// Package potnet is what every TCP emulator after SSH shares: the accept
// loop, the concurrency cap, the per-connection deadline, the input budget,
// session ids, and the open and close records.
//
// It exists so the limits are written once. An emulator built on it cannot
// forget to bound a connection, because it never holds an unbounded one: the
// handler gets a Session whose reads are already budgeted and whose
// connection already has a deadline.
//
// Like the emulators themselves it executes nothing and dials nothing. It
// listens, reads, writes, and records.
package potnet

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/harshagv/artex-mirage/internal/event"
)

// ErrBudgetExhausted is returned by a Session's reads once the client has
// sent more than MaxInputBytes.
var ErrBudgetExhausted = errors.New("session_input_budget_exhausted")

// Config is one listener's limits.
type Config struct {
	// Service names the emulator in every record: telnet, ftp, ...
	Service string
	// Addr is the listen address, e.g. "0.0.0.0:2323".
	Addr string

	// MaxSessionDuration bounds one connection's lifetime. Default 5m.
	MaxSessionDuration time.Duration
	// MaxInputBytes bounds everything one connection may send, protocol
	// overhead included. Default 64KiB.
	MaxInputBytes int64
	// MaxConcurrent bounds simultaneous connections. Further connections are
	// accepted, recorded, and closed. Default 64.
	MaxConcurrent int

	// Sink receives evidence. Required.
	Sink event.Sink
	// Logger receives operational messages, never evidence.
	Logger *slog.Logger
}

func (c Config) withDefaults() Config {
	if c.MaxSessionDuration == 0 {
		c.MaxSessionDuration = 5 * time.Minute
	}
	if c.MaxInputBytes == 0 {
		c.MaxInputBytes = 64 * 1024
	}
	if c.MaxConcurrent == 0 {
		c.MaxConcurrent = 64
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return c
}

// Handler serves one connection. It returns when the conversation is over;
// the Session is closed, and its close recorded, after it returns.
type Handler func(ctx context.Context, s *Session)

// Server is one emulator's listener.
type Server struct {
	cfg     Config
	handler Handler
	sem     chan struct{}
	wg      sync.WaitGroup
	counter atomic.Uint64

	mu        sync.Mutex
	ln        net.Listener
	ready     chan struct{}
	readyOnce sync.Once
}

// New validates the configuration. It does not listen; call Serve.
func New(cfg Config, h Handler) (*Server, error) {
	cfg = cfg.withDefaults()
	switch {
	case cfg.Service == "":
		return nil, errors.New("potnet: Config.Service is required")
	case cfg.Sink == nil:
		return nil, errors.New("potnet: Config.Sink is required")
	case h == nil:
		return nil, errors.New("potnet: a handler is required")
	case cfg.MaxConcurrent < 0 || cfg.MaxInputBytes < 0 || cfg.MaxSessionDuration < 0:
		return nil, errors.New("potnet: limits must not be negative")
	}
	return &Server{cfg: cfg, handler: h, sem: make(chan struct{}, cfg.MaxConcurrent), ready: make(chan struct{})}, nil
}

// Addr returns the bound address, or nil before Serve has bound one.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

// Ready is closed once the listener is bound.
func (s *Server) Ready() <-chan struct{} { return s.ready }

// Serve listens and handles connections until ctx is cancelled, then waits
// for in-flight connections, which their deadline bounds.
func (s *Server) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return fmt.Errorf("%s: listen %s: %w", s.cfg.Service, s.cfg.Addr, err)
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	s.readyOnce.Do(func() { close(s.ready) })
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	s.cfg.Logger.Info(s.cfg.Service+" emulator listening", "addr", ln.Addr().String())

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				s.wg.Wait()
				return nil
			}
			s.cfg.Logger.Warn("accept failed", "service", s.cfg.Service, "err", err)
			// A persistent accept error must not become a busy loop.
			time.Sleep(10 * time.Millisecond)
			continue
		}
		select {
		case s.sem <- struct{}{}:
		default:
			// Closed first, so that the client does not wait for the disk.
			remote := addrString(conn.RemoteAddr())
			_ = conn.Close()
			s.record(event.Event{
				At: time.Now().UTC(), Kind: event.KindRequestDenied, Service: s.cfg.Service,
				RemoteAddr: remote,
				Detail:     map[string]string{"reason": "max_concurrent_reached"},
			})
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			s.serve(ctx, conn)
		}()
	}
}

func (s *Server) serve(ctx context.Context, conn net.Conn) {
	start := time.Now()
	sess := &Session{
		ID:      s.nextID(),
		Remote:  addrString(conn.RemoteAddr()),
		Service: s.cfg.Service,
		raw:     conn,
		conn:    conn,
		srv:     s,
	}
	sess.in = &budgetReader{r: conn, remaining: s.cfg.MaxInputBytes}
	sess.rd = sess.in
	// One deadline for the whole connection: a client that sends nothing
	// must not hold a slot.
	sess.deadline = start.Add(s.cfg.MaxSessionDuration)
	_ = conn.SetDeadline(sess.deadline)
	// Cancelling Serve ends live sessions promptly instead of at their
	// deadline.
	stop := context.AfterFunc(ctx, sess.Expire)
	defer stop()

	sess.Record(event.KindSessionOpen, nil)
	defer func() {
		if r := recover(); r != nil {
			// A handler bug must not take the daemon down with it, and the
			// panic text is not evidence: it is the emulator's own failure.
			s.cfg.Logger.Error("handler panic", "service", s.cfg.Service, "panic", fmt.Sprint(r))
			sess.closeReason = "emulator_error"
		}
		_ = conn.Close()
		detail := map[string]string{
			"duration_ms": strconv.FormatInt(time.Since(start).Milliseconds(), 10),
			"bytes_in":    strconv.FormatInt(sess.in.used.Load(), 10),
		}
		if sess.closeReason != "" {
			detail["reason"] = sess.closeReason
		}
		sess.Record(event.KindSessionClose, detail)
	}()
	s.handler(ctx, sess)
}

func (s *Server) record(ev event.Event) {
	if err := s.cfg.Sink.Append(ev); err != nil {
		// Losing evidence is the one failure worth shouting about.
		s.cfg.Logger.Error("evidence append failed", "service", s.cfg.Service, "err", err, "kind", string(ev.Kind))
	}
}

func (s *Server) nextID() string {
	n := s.counter.Add(1)
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%s-%d", s.cfg.Service, n)
	}
	// The service prefix keeps ids unique across emulators sharing one log,
	// where each has its own counter.
	return fmt.Sprintf("%s-%d-%s", s.cfg.Service, n, base64.RawURLEncoding.EncodeToString(buf))
}

// Session is one connection, already bounded.
type Session struct {
	ID      string
	Remote  string
	Service string

	raw         net.Conn // the TCP connection
	conn        net.Conn // what Write writes to: raw, or the TLS layer over it
	deadline    time.Time
	in          *budgetReader // counts bytes on the wire
	rd          io.Reader     // what Read reads: in, or the TLS layer over it
	srv         *Server
	closeReason string

	limitMu sync.Mutex
	expired bool // the time was ended: no later limit gives any back
}

// Read reads from the client, within the input budget.
func (s *Session) Read(p []byte) (int, error) { return s.rd.Read(p) }

// Write writes to the client.
func (s *Session) Write(p []byte) (int, error) { return s.conn.Write(p) }

// WriteString writes to the client.
func (s *Session) WriteString(str string) error {
	_, err := io.WriteString(s.conn, str)
	return err
}

// BytesIn is how much the client has sent so far.
func (s *Session) BytesIn() int64 { return s.in.used.Load() }

// LocalAddr is the address the client connected to.
func (s *Session) LocalAddr() net.Addr { return s.conn.LocalAddr() }

// Expire ends the connection's time now: pending and future reads and
// writes fail with a timeout. It can only shorten the session, never extend
// it past MaxSessionDuration, which is why there is no SetDeadline.
// Safe to call from another goroutine, such as a protocol's own timer.
func (s *Session) Expire() {
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	s.expired = true
	_ = s.raw.SetDeadline(time.Now())
}

// limit calls set with t, or with the session's deadline if t is later or is
// none at all, or with now if the session's time was ended.
func (s *Session) limit(t time.Time, set func(time.Time) error) error {
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	switch {
	case s.expired:
		t = time.Now()
	case t.IsZero() || t.After(s.deadline):
		t = s.deadline
	}
	return set(t)
}

// ReadWithin limits the next reads to d from now: a protocol's idle timeout,
// such as HTTP keep-alive. Like Expire it can only shorten the session; a
// limit past the session's deadline is the deadline.
func (s *Session) ReadWithin(d time.Duration) {
	_ = s.limit(time.Now().Add(d), s.raw.SetReadDeadline)
}

// Conn is the session as a net.Conn, for a protocol that a library serves
// and that starts on the raw connection, such as TLS from the first byte.
//
// Its reads are charged to the input budget. Its deadlines can shorten the
// session and never extend it: a library that clears a deadline gets the
// session's own.
func (s *Session) Conn() net.Conn { return boundConn{budgetConn{Conn: s.raw, in: s.in}, s} }

type boundConn struct {
	budgetConn
	s *Session
}

func (b boundConn) SetDeadline(t time.Time) error      { return b.s.limit(t, b.Conn.SetDeadline) }
func (b boundConn) SetReadDeadline(t time.Time) error  { return b.s.limit(t, b.Conn.SetReadDeadline) }
func (b boundConn) SetWriteDeadline(t time.Time) error { return b.s.limit(t, b.Conn.SetWriteDeadline) }

// StartTLS turns the connection into a TLS server connection, as a
// STARTTLS command does, and returns the negotiated state. Call it from the
// handler's goroutine, after the reply that agrees to it has been written.
//
// The TLS layer reads through the input budget, so every byte on the wire
// counts, handshake included: a client cannot spend the budget's worth of
// bytes on a handshake for free. The session's deadline still bounds the
// handshake and everything after it.
//
// Bytes the caller has buffered from before the upgrade are not the TLS
// stream. A protocol that allows STARTTLS must discard them (RFC 3207 says
// so for SMTP) and should record that they were sent.
func (s *Session) StartTLS(cfg *tls.Config) (tls.ConnectionState, error) {
	tc := tls.Server(budgetConn{Conn: s.raw, in: s.in}, cfg)
	if err := tc.Handshake(); err != nil {
		return tls.ConnectionState{}, err
	}
	s.conn, s.rd = tc, tc
	return tc.ConnectionState(), nil
}

// budgetConn is the raw connection with its reads charged to the budget.
type budgetConn struct {
	net.Conn
	in *budgetReader
}

func (b budgetConn) Read(p []byte) (int, error) { return b.in.Read(p) }

// Deadline is when the session ends. A protocol's secondary connections,
// such as FTP's data channel, must end no later.
func (s *Session) Deadline() time.Time { return s.deadline }

// CloseReason sets the reason recorded with the session's close: why the
// emulator ended it, or what the client did to end it.
func (s *Session) CloseReason(reason string) { s.closeReason = reason }

// Record appends one observation about this session.
func (s *Session) Record(kind event.Kind, detail map[string]string) {
	s.srv.record(event.Event{
		At: time.Now().UTC(), Kind: kind, Service: s.Service,
		SessionID: s.ID, RemoteAddr: s.Remote, Detail: detail,
	})
}

// ReasonFor names a read error for the close record: what ended the session.
func ReasonFor(err error) string {
	var ne net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, io.EOF):
		return "client_closed"
	case errors.Is(err, ErrBudgetExhausted):
		return ErrBudgetExhausted.Error()
	case errors.As(err, &ne) && ne.Timeout():
		return "deadline"
	}
	return "read_error"
}

type budgetReader struct {
	r         io.Reader
	remaining int64
	// used is read for the close record while a library's own goroutine may
	// still be in Read.
	used atomic.Int64
}

// Read never asks the connection for more than the budget allows, so an
// over-budget client is cut off at the limit rather than one buffer past it.
func (b *budgetReader) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		return 0, ErrBudgetExhausted
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.r.Read(p)
	b.remaining -= int64(n)
	b.used.Add(int64(n))
	return n, err
}

func addrString(a net.Addr) string {
	if a == nil {
		return ""
	}
	return a.String()
}
