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
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/netweb"
	"github.com/harshagv/artex-mirage/internal/emulator/potnet"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/kubeapi"
	"github.com/harshagv/artex-mirage/internal/planted"
)

// Service is the name in every record.
const Service = "kubernetes"

// What is kept of a request in its record, besides its line and headers.
const (
	recordValue = 512
	recordBody  = 4096
	maxHeader   = 64 << 10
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
	planted map[string]string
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
	secrets, err := cfg.Identity.Planted()
	if err != nil {
		return nil, err
	}
	e := &Emulator{cfg: cfg, cluster: c, store: newStore(), planted: secrets, now: time.Now}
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

// conn is one connection. HTTP/2 serves requests concurrently, so what
// changes in it is behind mu.
type conn struct {
	*netweb.Conn
	e *Emulator

	mu    sync.Mutex
	creds map[string]bool // the credentials already recorded
}

// handle serves one connection: TLS, then HTTP by net/http.
func (e *Emulator) handle(_ context.Context, s *potnet.Session) {
	c := &conn{e: e, creds: map[string]bool{}, Conn: netweb.New(s, netweb.Config{
		TLS:               e.cfg.Identity.TLS,
		HandshakeTimeout:  e.cfg.HandshakeTimeout,
		ReadHeaderTimeout: 32 * time.Second, // the API server's
		IdleTimeout:       e.cfg.IdleTimeout,
		MaxHeaderBytes:    maxHeader,
		MaxRequests:       e.cfg.MaxRequests,
		Logger:            e.cfg.Logger,
	})}
	c.Serve(c.serve)
}

// serve answers one request, and records it before the answer is sent.
func (c *conn) serve(w http.ResponseWriter, r *http.Request, n int) {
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
	extra := map[string]string{planted.Gave: q.gives(a)}
	if n == 1 {
		maps.Copy(extra, c.TLS)
	}
	q.record(a.status, extra)
	for _, reason := range a.denied {
		q.recordDenied(reason, a.detail)
	}
	q.send(w, a)
}

// gives names the planted credentials in an answer.
func (q *call) gives(a *answer) string {
	var b []byte
	if a.obj != nil {
		b = encode(a.obj, false, true)
	}
	for _, ev := range a.watch {
		b = append(b, encode(ev, false, true)...)
	}
	return planted.Within(q.e.planted, b)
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

	warnings []string // what the client is told besides the answer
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

// record writes the request: what was asked, by whom, and the answer's code.
func (q *call) record(status int, extra map[string]string) {
	// The credential is in its own record, once.
	d := netweb.Describe(q.r, "authorization", "sec-websocket-protocol")
	d["status"] = strconv.Itoa(status)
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
	q.S.Record(event.KindSessionInput, d)
}

func (q *call) recordDenied(reason string, detail map[string]string) {
	d := map[string]string{"reason": reason, "line": netweb.Line(q.r), "user": clip(q.user, recordValue)}
	for k, v := range detail {
		if v != "" {
			d[k] = clip(v, recordBody)
		}
	}
	q.S.Record(event.KindRequestDenied, d)
}

func clip(s string, n int) string { return netweb.Clip(s, n) }

// answer is what a request gets.
type answer struct {
	status  int
	obj     *object
	text    string // with no obj
	plain   bool   // text/plain with nosniff
	raw     bool   // indented whatever the client is: /, /version
	header  map[string]string
	sniffed bool // leaves the Content-Type to net/http, as the health checks do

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
	if !q.authFailed && !longRunning[q.info.Subresource] {
		schema, level := q.flow()
		h.Set("X-Kubernetes-Pf-Flowschema-Uid", q.e.cfg.Identity.uid("flowschemas.flowcontrol.apiserver.k8s.io//"+schema))
		h.Set("X-Kubernetes-Pf-Prioritylevel-Uid", q.e.cfg.Identity.uid("prioritylevelconfigurations.flowcontrol.apiserver.k8s.io//"+level))
	}
	for k, v := range a.header {
		h[k] = strings.Split(v, "\x00")
	}
	for _, text := range q.warnings {
		h.Add("Warning", "299 - "+strconv.Quote(text))
	}
	switch {
	case a.watch != nil:
		q.stream(w, a.watch)
	case a.obj != nil:
		h.Set("Content-Type", "application/json")
		b := encode(a.obj, a.raw || q.pretty(), !a.raw)
		if len(b) > gzipAbove && a.status == 200 && q.gzips() {
			h.Set("Content-Encoding", "gzip")
			h.Set("Vary", "Accept-Encoding")
			w.WriteHeader(a.status)
			z, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
			_, _ = z.Write(b)
			_ = z.Close()
			return
		}
		w.WriteHeader(a.status)
		_, _ = w.Write(b)
	default:
		if h.Get("Content-Type") == "" && !a.sniffed && a.status != http.StatusNoContent && a.status != http.StatusNotModified {
			h.Set("Content-Type", "text/plain; charset=utf-8")
		}
		if a.plain {
			h.Set("X-Content-Type-Options", "nosniff")
		}
		w.WriteHeader(a.status)
		_, _ = io.WriteString(w, a.text)
	}
}

// longRunning are the requests that wait for no turn, and so are answered
// without the headers that say whose turn it was.
var longRunning = map[string]bool{"exec": true, "attach": true, "portforward": true, "proxy": true, "log": true}

// gzipAbove is the size from which the API server compresses an answer.
const gzipAbove = 128 << 10

func (q *call) gzips() bool {
	for _, v := range strings.Split(q.r.Header.Get("Accept-Encoding"), ",") {
		if v, _, _ = strings.Cut(v, ";"); strings.TrimSpace(v) == "gzip" {
			return true
		}
	}
	return false
}

// flow is the flow schema and the priority level the server would have put
// the request in, whose uids it answers with.
func (q *call) flow() (schema, level string) {
	ns, _, isAccount := account(q.user)
	switch kind, _, _ := strings.Cut(strings.TrimPrefix(q.info.Path, "/"), "/"); {
	case kind == "healthz" || kind == "livez" || kind == "readyz":
		return "probes", "exempt"
	case isAccount && ns == "kube-system":
		return "kube-system-service-accounts", "workload-high"
	case isAccount:
		return "service-accounts", "workload-low"
	}
	return "global-default", "global-default"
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
