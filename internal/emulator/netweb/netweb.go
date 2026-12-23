// Package netweb serves HTTP on a potnet session with Go's net/http.
//
// It is for emulators of servers that are themselves Go net/http servers
// (the Kubernetes API server, the Docker Engine), whose answer to a malformed
// request, HTTP/2, or the wrong protocol is then not imitated but the same.
// An emulator of another kind of server gives its own words: see Refusal.
// Underneath, the session's byte budget and deadline hold. On top, a request
// limit does, and nothing is recorded after the session's close.
//
// It serves a connection it is given. It opens none.
package netweb

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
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
)

// What is kept of a request's line and headers. HTTP/2 compresses headers, so
// a few bytes on the wire can stand for many: these bound what is written,
// not only what is read.
const (
	recordLine    = 2048
	recordValue   = 512
	recordHeaders = 4096
)

// Config bounds the server on one connection.
type Config struct {
	TLS              *tls.Config // nil serves plain HTTP
	HandshakeTimeout time.Duration
	// ReadHeaderTimeout and IdleTimeout are the emulated server's own. Zero
	// means it has none, and the session's deadline is the limit.
	ReadHeaderTimeout time.Duration
	IdleTimeout       time.Duration
	MaxHeaderBytes    int
	MaxRequests       int
	// Refusal, if set, is the whole answer to an HTTP/1 request that net/http
	// refuses itself, in place of Go's. OPTIONS * then reaches the handler.
	Refusal func(status int) string
	Logger  *slog.Logger
}

// Conn is one connection being served. HTTP/2 serves requests concurrently,
// so everything that changes in it is behind mu.
type Conn struct {
	S      *potnet.Session
	Source string // the client's address, without its port
	// TLS and Peer are set before the first request.
	TLS  map[string]string
	Peer []*x509.Certificate

	cfg Config
	ln  *oneConn

	mu       sync.Mutex
	idle     *sync.Cond
	running  int
	over     bool
	started  bool // the server began to read a request
	handled  int  // requests that reached the handler
	heads    int  // responses begun by the handler, HTTP/1 only
	hijacked bool
	reason   string
}

// Handler answers request n of a connection, counted from 1.
type Handler func(w http.ResponseWriter, r *http.Request, n int)

// New prepares a session to be served.
func New(s *potnet.Session, cfg Config) *Conn {
	c := &Conn{S: s, Source: s.Remote, cfg: cfg}
	c.idle = sync.NewCond(&c.mu)
	if host, _, err := net.SplitHostPort(s.Remote); err == nil {
		c.Source = host
	}
	return c
}

// Serve answers the connection's requests until it ends, and sets the
// session's close reason.
func (c *Conn) Serve(h Handler) {
	wire := &wireConn{Conn: c.S.Conn()}
	var conn net.Conn = wire
	h2 := false
	if c.cfg.TLS != nil {
		tc := tls.Server(wire, c.cfg.TLS)
		_ = wire.SetDeadline(time.Now().Add(c.cfg.HandshakeTimeout))
		if err := tc.Handshake(); err != nil {
			c.refuseHandshake(wire, err)
			return
		}
		_ = wire.SetDeadline(time.Time{}) // back to the session's own
		st := tc.ConnectionState()
		c.Peer = st.PeerCertificates
		c.TLS = map[string]string{
			"tls_version": tls.VersionName(st.Version), "tls_cipher": tls.CipherSuiteName(st.CipherSuite),
			"tls_alpn": st.NegotiatedProtocol, "tls_sni": Clip(st.ServerName, recordValue),
		}
		conn, h2 = tc, st.NegotiatedProtocol == "h2"
	}
	// net/http speaks HTTP/2 only to a *tls.Conn. For HTTP/1 it gets one that
	// notices the refusals net/http writes itself, which reach no handler.
	plain := &plainConn{Conn: conn, c: c}
	c.ln = &oneConn{conn: plain, done: make(chan struct{})}
	if h2 {
		c.ln.conn = conn
	}
	srv := &http.Server{
		Handler:                      http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { c.serve(h, w, r) }),
		ReadHeaderTimeout:            c.cfg.ReadHeaderTimeout,
		IdleTimeout:                  c.cfg.IdleTimeout,
		MaxHeaderBytes:               c.cfg.MaxHeaderBytes,
		HTTP2:                        &http.HTTP2Config{MaxConcurrentStreams: 100},
		ErrorLog:                     log.New(io.Discard, "", 0),
		DisableGeneralOptionsHandler: c.cfg.Refusal != nil,
		ConnState: func(_ net.Conn, st http.ConnState) {
			c.mu.Lock()
			defer c.mu.Unlock()
			switch st {
			case http.StateActive:
				c.started = true
			case http.StateHijacked:
				c.hijacked = true // its handler still uses it: see leave
			case http.StateClosed:
				c.ln.finish()
			}
		},
	}
	if c.cfg.TLS != nil {
		srv.TLSConfig = c.cfg.TLS.Clone()
	}
	_ = srv.Serve(c.ln)
	_ = conn.Close()

	// No record may follow the session's close: wait for the requests still
	// being answered. Their connection is gone, so they end.
	c.mu.Lock()
	c.over = true
	for c.running > 0 {
		c.idle.Wait()
	}
	incomplete := c.started && c.handled == 0 && !h2
	reason, hijacked := c.reason, c.hijacked
	c.mu.Unlock()
	refused := plain.refused()
	if refused != nil || incomplete {
		detail := map[string]string{"phase": "request", "error": "request_incomplete"}
		if refused != nil {
			detail = refused
		}
		c.S.Record(event.KindProtocolError, detail)
	}
	if reason == "" {
		reason = wire.why(c.S.Deadline())
		switch {
		case refused != nil && (reason == "" || reason == "server_close"):
			reason = "bad_request"
		case reason == "" && hijacked:
			reason = "stream_ended"
		case reason == "":
			// TLS said goodbye, which the wire does not show. The server
			// itself closes only for the reasons above.
			reason = "client_closed"
		}
	}
	c.S.CloseReason(reason)
}

// serve admits a request, within the limit, and answers for its handler's
// panics.
func (c *Conn) serve(h Handler, w http.ResponseWriter, r *http.Request) {
	n, ok := c.enter()
	if !ok || n > c.cfg.MaxRequests {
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
			c.cfg.Logger.Error("handler panic", "service", c.S.Service, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			c.CloseReason("emulator_error")
		}
		panic(http.ErrAbortHandler)
	}()
	if n == c.cfg.MaxRequests {
		w.Header().Set("Connection", "close") // GOAWAY in HTTP/2
		c.CloseReason("max_requests")
	}
	h(w, r, n)
}

// CloseReason sets the close reason, over what the connection itself shows.
func (c *Conn) CloseReason(r string) {
	c.mu.Lock()
	c.reason = r
	c.mu.Unlock()
}

// Hijack takes an HTTP/1 connection from net/http, for a protocol that goes
// on without it. It stays this package's: it is closed when the handler
// returns.
func (c *Conn) Hijack(w http.ResponseWriter) (net.Conn, *bufio.Reader, error) {
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return nil, nil, err
	}
	return conn, rw.Reader, nil
}

func (c *Conn) enter() (n int, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.over {
		return 0, false
	}
	c.running++
	c.handled++
	return c.handled, true
}

func (c *Conn) leave() {
	c.mu.Lock()
	c.running--
	c.idle.Broadcast()
	if c.hijacked {
		c.ln.finish()
	}
	c.mu.Unlock()
}

// refuseHandshake records why TLS failed. A client that spoke plain HTTP is
// told so in the words of Go's server.
func (c *Conn) refuseHandshake(wire *wireConn, err error) {
	detail := map[string]string{"phase": "handshake", "error": Clip(err.Error(), recordValue)}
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
	if errors.Is(err, io.EOF) && c.S.BytesIn() == 0 {
		// Connected and left: a port scan, which the open and close show.
		c.S.CloseReason("client_closed")
		return
	}
	c.S.Record(event.KindProtocolError, detail)
	c.S.CloseReason(reason)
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

// plainConn is an HTTP/1 connection, decrypted.
type plainConn struct {
	net.Conn
	c      *Conn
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

// Write sees every response begin. A handler begins one for each request it
// was given; one more is net/http refusing a request it could not read.
func (p *plainConn) Write(b []byte) (int, error) {
	if len(b) > 12 && (bytes.HasPrefix(b, []byte("HTTP/1.1 ")) || bytes.HasPrefix(b, []byte("HTTP/1.0 "))) && b[9] != '1' && !p.c.ownHead() && b[9] >= '4' {
		p.mu.Lock()
		p.detail = map[string]string{
			"phase": "request", "error": "malformed_request", "status": string(b[9:12]), "first_bytes": strconv.QuoteToASCII(string(p.last)),
		}
		if bytes.HasPrefix(p.last, []byte{0x16, 0x03}) {
			p.detail["error"] = "tls_on_http_port"
		}
		p.mu.Unlock()
		if p.c.cfg.Refusal != nil {
			status, _ := strconv.Atoi(string(b[9:12]))
			if _, err := io.WriteString(p.Conn, p.c.cfg.Refusal(status)); err != nil {
				return 0, err
			}
			return len(b), nil // net/http writes a refusal at once, and closes
		}
	}
	return p.Conn.Write(b)
}

// ownHead reports whether a response that begins now is a handler's.
func (c *Conn) ownHead() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.heads < c.handled {
		c.heads++
		return true
	}
	return c.running > 0
}

func (p *plainConn) refused() map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.detail
}

// Line is the request line as it is recorded.
func Line(r *http.Request) string { return Clip(r.Method+" "+r.RequestURI, recordLine) }

// Describe is a request as it is recorded, without its body: its line and
// headers. Of a header named in secret, only the first word is kept: its
// credential has a record of its own.
func Describe(r *http.Request, secret ...string) map[string]string {
	d := map[string]string{"line": Line(r), "method": Clip(r.Method, recordValue), "proto": r.Proto}
	if r.Host != "" {
		d["header.host"] = Clip(r.Host, recordValue)
	}
	left := recordHeaders
	for name, vals := range r.Header {
		name = strings.ToLower(name)
		v := Clip(strings.Join(vals, ", "), recordValue)
		for _, s := range secret {
			if name == s {
				v, _, _ = strings.Cut(v, " ")
				v = Clip(v, 32)
			}
		}
		if left -= len(name) + len(v); left < 0 {
			d["headers_truncated"] = "true"
			break
		}
		d["header."+name] = v
	}
	return d
}

// Clip shortens s to n bytes.
func Clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
