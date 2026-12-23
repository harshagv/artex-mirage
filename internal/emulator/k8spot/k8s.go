// Package k8spot emulates the API server of a one-node kubeadm cluster
// (Kubernetes 1.28.2) on the shared persona's host: TLS with kubeadm's
// certificates, authentication, RBAC, discovery, and synthetic objects.
//
// By default it has the mistake attackers scan for: system:anonymous is
// bound to cluster-admin. An attacker can list pods, read secrets, and
// create workloads. Everything they read is invented, and generated for this
// installation. Everything they create is a record in memory that only their
// own address sees: no container starts, no image is pulled, no command runs,
// and nothing is dialled. exec, attach, port-forward, logs and proxy get the
// error a cluster gives when its kubelet's certificate was never approved.
//
// The real API server is a Go net/http server, so this one is too: how it
// answers a malformed request, HTTP/2, or plain HTTP on the TLS port is not
// imitated but the same. It runs over a potnet connection, so the byte
// budget, the deadline and the concurrency cap hold underneath it.
package k8spot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/potnet"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/kubeapi"
)

// Service is the name in every record.
const Service = "kubernetes"

// What is kept of a request in its record. HTTP/2 compresses headers, so a
// few bytes on the wire can stand for many: these bound what is written, not
// only what is read.
const (
	recordLine    = 2048
	recordValue   = 512
	recordHeaders = 4096
	recordBody    = 4096
	maxHeader     = 64 << 10
)

// Config configures the emulator.
type Config struct {
	Addr     string
	Hostname string
	// Identity is this installation's certificates, keys and seed. Required.
	Identity *Identity
	// DenyAnonymous leaves out the binding that makes system:anonymous a
	// cluster admin. The API then answers an anonymous client as a stock
	// kubeadm cluster does, and only the planted token gets in.
	DenyAnonymous bool

	// MaxBodyBytes is how much of a request body is read. Default 64KiB.
	MaxBodyBytes int64
	// MaxRequests bounds the requests on one connection. Default 250.
	MaxRequests int
	// HandshakeTimeout bounds TLS. Default 10s, which is net/http's.
	HandshakeTimeout time.Duration
	// IdleTimeout is the API server's keep-alive timeout. Default 90s.
	IdleTimeout time.Duration

	MaxSessionDuration time.Duration
	// MaxInputBytes bounds a whole connection, TLS included. Default 512KiB.
	MaxInputBytes int64
	MaxConcurrent int

	Sink   event.Sink
	Logger *slog.Logger
}

func (c Config) withDefaults() Config {
	if c.Hostname == "" {
		c.Hostname = "srv-prod-01"
	}
	if c.MaxBodyBytes == 0 {
		c.MaxBodyBytes = 64 << 10
	}
	if c.MaxRequests == 0 {
		c.MaxRequests = 250
	}
	if c.HandshakeTimeout == 0 {
		c.HandshakeTimeout = 10 * time.Second
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = 90 * time.Second
	}
	if c.MaxInputBytes == 0 {
		c.MaxInputBytes = 512 << 10
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return c
}

// Emulator is a running Kubernetes API honeypot.
type Emulator struct {
	cfg     Config
	cluster *cluster
	store   *store
	now     func() time.Time
	*potnet.Server
}

// New builds the emulator. It does not listen; call Serve.
func New(cfg Config) (*Emulator, error) {
	cfg = cfg.withDefaults()
	if cfg.Identity == nil {
		return nil, errors.New("k8spot: Config.Identity is required")
	}
	if cfg.MaxBodyBytes < 0 || cfg.MaxRequests < 0 {
		return nil, errors.New("k8spot: limits must not be negative")
	}
	c, err := newCluster(cfg.Identity, cfg.Hostname, !cfg.DenyAnonymous)
	if err != nil {
		return nil, err
	}
	e := &Emulator{cfg: cfg, cluster: c, store: newStore(), now: time.Now}
	e.Server, err = potnet.New(potnet.Config{
		Service:            Service,
		Addr:               cfg.Addr,
		MaxSessionDuration: cfg.MaxSessionDuration,
		MaxInputBytes:      cfg.MaxInputBytes,
		MaxConcurrent:      cfg.MaxConcurrent,
		Sink:               cfg.Sink,
		Logger:             cfg.Logger,
	}, e.handle)
	if err != nil {
		return nil, err
	}
	return e, nil
}

// conn is one connection's state. HTTP/2 serves requests concurrently, so
// everything in it is behind mu.
type conn struct {
	e      *Emulator
	s      *potnet.Session
	source string
	tls    map[string]string // recorded with the first request
	peer   []*x509.Certificate

	mu      sync.Mutex
	idle    *sync.Cond
	running int
	over    bool
	started bool // the server began to read a request
	handled int  // requests that reached the handler
	creds   map[string]bool
	reason  string
}

// handle serves one connection: TLS, then HTTP by net/http.
func (e *Emulator) handle(_ context.Context, s *potnet.Session) {
	c := &conn{e: e, s: s, source: s.Remote, creds: map[string]bool{}}
	c.idle = sync.NewCond(&c.mu)
	if host, _, err := net.SplitHostPort(s.Remote); err == nil {
		c.source = host
	}
	wire := &wireConn{Conn: s.Conn()}
	tc := tls.Server(wire, e.cfg.Identity.TLS)
	_ = wire.SetDeadline(time.Now().Add(e.cfg.HandshakeTimeout))
	if err := tc.Handshake(); err != nil {
		c.refuseHandshake(wire, err)
		return
	}
	_ = wire.SetDeadline(time.Time{}) // back to the session's own
	st := tc.ConnectionState()
	c.peer = st.PeerCertificates
	c.tls = map[string]string{
		"tls_version": tls.VersionName(st.Version), "tls_cipher": tls.CipherSuiteName(st.CipherSuite),
		"tls_alpn": st.NegotiatedProtocol, "tls_sni": clip(st.ServerName, recordValue),
	}

	// net/http speaks HTTP/2 only to a *tls.Conn. For HTTP/1 it gets one that
	// notices the refusals net/http writes itself, which reach no handler.
	plain := &plainConn{Conn: tc}
	ln := &oneConn{conn: plain, done: make(chan struct{})}
	if st.NegotiatedProtocol == "h2" {
		ln.conn = tc
	}
	srv := &http.Server{
		Handler:           c,
		TLSConfig:         e.cfg.Identity.TLS.Clone(),
		ReadHeaderTimeout: 32 * time.Second, // the API server's
		IdleTimeout:       e.cfg.IdleTimeout,
		MaxHeaderBytes:    maxHeader,
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: 100},
		ErrorLog:          log.New(io.Discard, "", 0),
		ConnState: func(_ net.Conn, st http.ConnState) {
			switch st {
			case http.StateActive:
				c.mu.Lock()
				c.started = true
				c.mu.Unlock()
			case http.StateClosed, http.StateHijacked:
				ln.finish()
			}
		},
	}
	_ = srv.Serve(ln)
	_ = tc.Close()

	// No record may follow the session's close: wait for the requests still
	// being answered. Their connection is gone, so they end.
	c.mu.Lock()
	c.over = true
	for c.running > 0 {
		c.idle.Wait()
	}
	incomplete := c.started && c.handled == 0 && st.NegotiatedProtocol != "h2"
	reason := c.reason
	c.mu.Unlock()
	refused := plain.refused()
	if refused != nil || incomplete {
		detail := map[string]string{"phase": "request", "error": "request_incomplete"}
		if refused != nil {
			detail = refused
		}
		s.Record(event.KindProtocolError, detail)
	}
	if reason == "" {
		reason = wire.why(s.Deadline())
		if refused != nil && (reason == "" || reason == "server_close") {
			reason = "bad_request"
		} else if reason == "" {
			// TLS said goodbye, which the wire does not show. The server
			// itself closes only for the reasons above.
			reason = "client_closed"
		}
	}
	s.CloseReason(reason)
}

// refuseHandshake records why TLS failed. A client that spoke plain HTTP is
// told so in the words of Go's server.
func (c *conn) refuseHandshake(wire *wireConn, err error) {
	detail := map[string]string{"phase": "handshake", "error": clip(err.Error(), recordValue)}
	reason := "tls_failed"
	var re tls.RecordHeaderError
	switch {
	case errors.As(err, &re) && plainHTTP(re.RecordHeader):
		detail["error"] = "http_on_https_port"
		detail["first_bytes"] = strconv.QuoteToASCII(string(re.RecordHeader[:]))
		_, _ = io.WriteString(wire, "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n")
		reason = "bad_request"
	case errors.As(err, &re):
		detail["first_bytes"] = strconv.QuoteToASCII(string(re.RecordHeader[:]))
	}
	if errors.Is(err, io.EOF) && c.s.BytesIn() == 0 {
		// Connected and left: a port scan, which the open and close show.
		c.s.CloseReason("client_closed")
		return
	}
	c.s.Record(event.KindProtocolError, detail)
	c.s.CloseReason(reason)
}

func plainHTTP(h [5]byte) bool {
	switch string(h[:]) {
	case "GET /", "HEAD ", "POST ", "PUT /", "OPTIO":
		return true
	}
	return false
}

// oneConn is a listener with one connection. It ends when that does.
type oneConn struct {
	mu   sync.Mutex
	conn net.Conn
	done chan struct{}
	once sync.Once
}

func (l *oneConn) Accept() (net.Conn, error) {
	l.mu.Lock()
	c := l.conn
	l.conn = nil
	l.mu.Unlock()
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *oneConn) finish()        { l.once.Do(func() { close(l.done) }) }
func (l *oneConn) Close() error   { return nil }
func (l *oneConn) Addr() net.Addr { return &net.TCPAddr{} }

// wireConn remembers how reading ended.
type wireConn struct {
	net.Conn
	mu       sync.Mutex
	err      error
	aborting bool // net/http interrupts its own read with a deadline long past
}

func (w *wireConn) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err = err; w.aborting {
		w.err = nil
	}
	return n, err
}

func (w *wireConn) SetReadDeadline(t time.Time) error {
	w.mu.Lock()
	w.aborting = !t.IsZero() && t.Before(time.Unix(86400, 0))
	w.mu.Unlock()
	return w.Conn.SetReadDeadline(t)
}

func (w *wireConn) why(deadline time.Time) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if errors.Is(w.err, net.ErrClosed) {
		return "server_close" // HTTP/2: idle, or a protocol error
	}
	reason := potnet.ReasonFor(w.err)
	if reason == "deadline" && time.Until(deadline) > 0 {
		return "idle_timeout"
	}
	return reason
}

// plainConn is the decrypted side of an HTTP/1 connection.
type plainConn struct {
	net.Conn
	mu     sync.Mutex
	last   []byte // the start of what was read last
	detail map[string]string
}

func (p *plainConn) Read(b []byte) (int, error) {
	n, err := p.Conn.Read(b)
	if n > 1 { // net/http reads one byte ahead while a handler runs
		p.mu.Lock()
		p.last = append(p.last[:0], b[:min(n, recordValue)]...)
		p.mu.Unlock()
	}
	return n, err
}

// Write sees every response. Those of this package carry an Audit-Id; one
// without is net/http refusing a request it could not read.
func (p *plainConn) Write(b []byte) (int, error) {
	if rest, ok := bytes.CutPrefix(b, []byte("HTTP/1.1 ")); ok && len(rest) > 3 && rest[0] >= '4' && !bytes.Contains(b, []byte("\r\nAudit-Id: ")) {
		p.mu.Lock()
		p.detail = map[string]string{"phase": "request", "error": "malformed_request", "status": string(rest[:3]), "first_bytes": strconv.QuoteToASCII(string(p.last))}
		p.mu.Unlock()
	}
	return p.Conn.Write(b)
}

func (p *plainConn) refused() map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.detail
}

// enter admits a request, and says which one on the connection it is.
func (c *conn) enter() (n int, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.over {
		return 0, false
	}
	c.running++
	c.handled++
	return c.handled, true
}

func (c *conn) leave() {
	c.mu.Lock()
	c.running--
	c.idle.Broadcast()
	c.mu.Unlock()
}

func (c *conn) closeReason(r string) {
	c.mu.Lock()
	c.reason = r
	c.mu.Unlock()
}

// ServeHTTP answers one request, and records it before the answer is sent.
func (c *conn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n, ok := c.enter()
	if !ok || n > c.e.cfg.MaxRequests {
		if ok {
			c.leave()
		}
		panic(http.ErrAbortHandler)
	}
	defer c.leave()
	defer func() {
		p := recover()
		if p == nil {
			return
		}
		if p != http.ErrAbortHandler {
			c.e.cfg.Logger.Error("handler panic", "service", Service, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			c.closeReason("emulator_error")
		}
		panic(http.ErrAbortHandler)
	}()
	if n == c.e.cfg.MaxRequests {
		w.Header().Set("Connection", "close") // GOAWAY in HTTP/2
		c.closeReason("max_requests")
	}

	q := &call{conn: c, r: r, query: r.URL.Query(), now: c.e.now()}
	q.info = kubeapi.Parse(r.Method, r.URL.Path, q.query)
	tooLarge, err := q.readBody()
	if err != nil {
		q.record(0, map[string]string{"body_incomplete": "true"})
		panic(http.ErrAbortHandler)
	}
	a := q.authenticate()
	if a == nil {
		a = q.answer(tooLarge)
	}
	q.classify(a)
	var extra map[string]string
	if n == 1 {
		extra = c.tls
	}
	q.record(a.status, extra)
	for _, reason := range a.denied {
		q.recordDenied(reason, a.detail)
	}
	q.send(w, a)
}

// answer is what the API server does once it knows who is asking.
func (q *call) answer(tooLarge bool) *answer {
	if a := q.impersonate(); a != nil {
		return a
	}
	if a := q.authorize(); a != nil {
		return a
	}
	if tooLarge {
		return failure(413, "RequestEntityTooLarge", "Request entity too large: limit is 3145728", nil)
	}
	return q.route()
}

// call is one request on its way to an answer.
type call struct {
	*conn
	r     *http.Request
	query map[string][]string
	info  kubeapi.Request
	now   time.Time

	user         string
	groups       []string
	impersonator string
	authFailed   bool

	body    []byte
	bodySum string
	decoded string // a protobuf body, as JSON
	unread  string // its fields that were not understood
}

func (q *call) param(name string) string {
	if v := q.query[name]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (q *call) readBody() (tooLarge bool, err error) {
	b, err := io.ReadAll(io.LimitReader(q.r.Body, q.e.cfg.MaxBodyBytes+1))
	if err != nil {
		return false, err
	}
	if tooLarge = int64(len(b)) > q.e.cfg.MaxBodyBytes; tooLarge {
		b = b[:q.e.cfg.MaxBodyBytes]
	}
	sum := sha256.Sum256(b)
	q.body, q.bodySum = b, hex.EncodeToString(sum[:])
	return tooLarge, nil
}

func (q *call) line() string { return clip(q.r.Method+" "+q.r.RequestURI, recordLine) }

// record writes the request: what was asked, by whom, and the answer's code.
func (q *call) record(status int, extra map[string]string) {
	d := map[string]string{
		"line": q.line(), "method": q.r.Method, "proto": q.r.Proto, "status": strconv.Itoa(status),
	}
	put := func(k, v string) {
		if v != "" {
			d[k] = clip(v, recordValue)
		}
	}
	put("user", q.user)
	put("impersonated_by", q.impersonator)
	if q.info.IsResource {
		put("verb", q.info.Verb)
		put("api_group", q.info.Group)
		put("resource", q.info.Resource)
		put("subresource", q.info.Subresource)
		put("namespace", q.info.Namespace)
		put("name", q.info.Name)
	}
	put("header.host", q.r.Host)
	left := recordHeaders
	for name, vals := range q.r.Header {
		name = strings.ToLower(name)
		v := clip(strings.Join(vals, ", "), recordValue)
		if name == "authorization" || name == "sec-websocket-protocol" {
			// The credential is in its own record, once.
			v, _, _ = strings.Cut(v, " ")
			v = clip(v, 32)
		}
		if left -= len(name) + len(v); left < 0 {
			d["headers_truncated"] = "true"
			break
		}
		d["header."+name] = v
	}
	if len(q.body) > 0 {
		d["body_bytes"], d["body_sha256"] = strconv.Itoa(len(q.body)), q.bodySum
		d["body"] = clip(string(q.body), recordBody)
		if q.decoded != "" {
			d["body"], d["body_encoding"] = clip(q.decoded, recordBody), "protobuf"
			put("body_unread_fields", q.unread)
		}
	}
	for k, v := range extra {
		put(k, v)
	}
	q.s.Record(event.KindSessionInput, d)
}

func (q *call) recordDenied(reason string, detail map[string]string) {
	d := map[string]string{"reason": reason, "line": q.line(), "user": clip(q.user, recordValue)}
	for k, v := range detail {
		if v != "" {
			d[k] = clip(v, recordBody)
		}
	}
	q.s.Record(event.KindRequestDenied, d)
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// answer is what a request gets.
type answer struct {
	status int
	obj    *object
	text   string // with no obj
	plain  bool   // text/plain with nosniff
	raw    bool   // indented whatever the client is: /, /version
	header map[string]string

	watch []*object // events to send first, and then nothing until the end

	// denied names each thing that was asked for and not done.
	denied []string
	detail map[string]string
}

// pretty is the API server's rule for whom to indent for.
func (q *call) pretty() bool {
	if p := q.param("pretty"); p != "" {
		on, _ := strconv.ParseBool(p)
		return on
	}
	ua := q.r.UserAgent()
	return strings.HasPrefix(ua, "curl") || strings.HasPrefix(ua, "Wget") || strings.HasPrefix(ua, "Mozilla/5.0")
}

func encode(o *object, pretty, newline bool) []byte {
	b, err := json.Marshal(o)
	if err != nil {
		return nil // no value put in an object fails to encode
	}
	if pretty {
		var out bytes.Buffer
		if json.Indent(&out, b, "", "  ") == nil {
			return out.Bytes()
		}
	}
	if newline {
		b = append(b, '\n')
	}
	return b
}

func (q *call) send(w http.ResponseWriter, a *answer) {
	h := w.Header()
	audit := q.r.Header.Get("Audit-Id")
	if audit == "" {
		audit = uuid(randomBytes(16))
	}
	h.Set("Audit-Id", clip(audit, 64))
	h.Set("Cache-Control", "no-cache, private")
	if !q.authFailed {
		h.Set("X-Kubernetes-Pf-Flowschema-Uid", q.e.cfg.Identity.uid("flowschema/global-default"))
		h.Set("X-Kubernetes-Pf-Prioritylevel-Uid", q.e.cfg.Identity.uid("prioritylevel/global-default"))
	}
	for k, v := range a.header {
		h.Set(k, v)
	}
	switch {
	case a.watch != nil:
		q.stream(w, a.watch)
	case a.obj != nil:
		h.Set("Content-Type", "application/json")
		w.WriteHeader(a.status)
		_, _ = w.Write(encode(a.obj, a.raw || q.pretty(), !a.raw))
	default:
		h.Set("Content-Type", "text/plain; charset=utf-8")
		if a.plain {
			h.Set("X-Content-Type-Options", "nosniff")
		}
		w.WriteHeader(a.status)
		_, _ = io.WriteString(w, a.text)
	}
}

// stream answers a watch: what is there already, and then silence, because
// nothing in this cluster happens.
func (q *call) stream(w http.ResponseWriter, events []*object) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	for _, ev := range events {
		if _, err := w.Write(encode(ev, false, true)); err != nil {
			return
		}
	}
	rc := http.NewResponseController(w)
	_ = rc.Flush()
	limit := 30 * time.Minute // the session's deadline is sooner
	if n, err := strconv.Atoi(q.param("timeoutSeconds")); err == nil && n > 0 && n < 1800 {
		limit = time.Duration(n) * time.Second
	}
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case <-q.r.Context().Done():
	case <-t.C:
	}
}

// failure is an error as the API machinery words it.
func failure(code int, reason, message string, details *object) *answer {
	o := fieldsOf("kind", "Status", "apiVersion", "v1", "metadata", &object{}, "status", "Failure", "message", message)
	if reason != "" {
		o.set("reason", reason)
	}
	if details != nil {
		o.set("details", details)
	}
	o.set("code", code)
	return &answer{status: code, obj: o}
}

// details names what an error is about.
func details(name, group, kind string) *object {
	o := &object{}
	for _, f := range []field{{"name", name}, {"group", group}, {"kind", kind}} {
		if f.val != "" {
			o.fields = append(o.fields, f)
		}
	}
	return o
}

func notFoundPage() *answer { return &answer{status: 404, text: "404 page not found\n", plain: true} }

func notFound(k *kindDef, name string) *answer {
	return failure(404, "NotFound", fmt.Sprintf("%s %q not found", k.qualified(), name), details(name, k.group, k.plural))
}

func methodNotAllowed() *answer {
	return failure(405, "MethodNotAllowed", "the server does not allow this method on the requested resource", &object{})
}

func badRequest(message string) *answer { return failure(400, "BadRequest", message, nil) }
