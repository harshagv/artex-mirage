package potnet

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/event"
)

type memSink struct {
	mu  sync.Mutex
	evs []event.Event
}

func (m *memSink) Append(e event.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.evs = append(m.evs, e)
	return nil
}

func (m *memSink) all() []event.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]event.Event(nil), m.evs...)
}

// waitFor polls until pred holds over the recorded events.
func (m *memSink) waitFor(t *testing.T, what string, pred func([]event.Event) bool) []event.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if evs := m.all(); pred(evs) {
			return evs
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s; have %+v", what, m.all())
	return nil
}

func closes(evs []event.Event) []event.Event {
	var out []event.Event
	for _, e := range evs {
		if e.Kind == event.KindSessionClose {
			out = append(out, e)
		}
	}
	return out
}

func start(t *testing.T, cfg Config, h Handler) (*Server, *memSink, context.CancelFunc, chan error) {
	t.Helper()
	sink := &memSink{}
	cfg.Sink = sink
	if cfg.Service == "" {
		cfg.Service = "test"
	}
	cfg.Addr = "127.0.0.1:0"
	srv, err := New(cfg, h)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	select {
	case <-srv.Ready():
	case err := <-done:
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Serve did not return after cancel")
		}
	})
	return srv, sink, cancel, done
}

func dial(t *testing.T, srv *Server) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// drain reads until the session ends. io.Copy reports a clean EOF as nil;
// for a handler that is the client closing, so it is returned as io.EOF.
func drain(s *Session) error {
	_, err := io.Copy(io.Discard, s)
	if err == nil {
		err = io.EOF
	}
	return err
}

func TestNewRefusesAnIncompleteConfig(t *testing.T) {
	h := func(context.Context, *Session) {}
	sink := &memSink{}
	for name, c := range map[string]struct {
		cfg Config
		h   Handler
	}{
		"no service":     {Config{Sink: sink}, h},
		"no sink":        {Config{Service: "x"}, h},
		"no handler":     {Config{Service: "x", Sink: sink}, nil},
		"negative limit": {Config{Service: "x", Sink: sink, MaxInputBytes: -1}, h},
	} {
		if _, err := New(c.cfg, c.h); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOpenAndCloseAreRecordedWithTheReason(t *testing.T) {
	srv, sink, _, _ := start(t, Config{Service: "echo"}, func(_ context.Context, s *Session) {
		buf := make([]byte, 5)
		_, err := io.ReadFull(s, buf)
		_ = s.WriteString(strings.ToUpper(string(buf)))
		if err == nil {
			err = drain(s)
		}
		s.CloseReason(ReasonFor(err))
	})
	c := dial(t, srv)
	_, _ = c.Write([]byte("hello"))
	got := make([]byte, 5)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "HELLO" {
		t.Fatalf("echo: %q %v", got, err)
	}
	c.Close()
	evs := sink.waitFor(t, "close", func(e []event.Event) bool { return len(closes(e)) == 1 })
	open, cl := evs[0], closes(evs)[0]
	if open.Kind != event.KindSessionOpen || open.Service != "echo" || !strings.HasPrefix(open.SessionID, "echo-1-") {
		t.Errorf("open = %+v", open)
	}
	if cl.SessionID != open.SessionID || cl.Detail["reason"] != "client_closed" || cl.Detail["bytes_in"] != "5" || cl.Detail["duration_ms"] == "" {
		t.Errorf("close = %+v", cl)
	}
	if open.RemoteAddr == "" || open.RemoteAddr != cl.RemoteAddr {
		t.Errorf("remote addr: %q / %q", open.RemoteAddr, cl.RemoteAddr)
	}
}

func TestTheInputBudgetStopsAtTheLimit(t *testing.T) {
	srv, sink, _, _ := start(t, Config{MaxInputBytes: 100}, func(_ context.Context, s *Session) {
		s.CloseReason(ReasonFor(drain(s)))
	})
	c := dial(t, srv)
	_, _ = c.Write([]byte(strings.Repeat("A", 1000)))
	evs := sink.waitFor(t, "close", func(e []event.Event) bool { return len(closes(e)) == 1 })
	cl := closes(evs)[0]
	if cl.Detail["reason"] != ErrBudgetExhausted.Error() || cl.Detail["bytes_in"] != "100" {
		t.Errorf("close = %+v; want the budget reason and exactly 100 bytes read", cl.Detail)
	}
}

func TestASilentClientIsCutOffAtTheDeadline(t *testing.T) {
	srv, sink, _, _ := start(t, Config{MaxSessionDuration: 150 * time.Millisecond}, func(_ context.Context, s *Session) {
		s.CloseReason(ReasonFor(drain(s)))
	})
	began := time.Now()
	_ = dial(t, srv)
	evs := sink.waitFor(t, "close", func(e []event.Event) bool { return len(closes(e)) == 1 })
	if r := closes(evs)[0].Detail["reason"]; r != "deadline" {
		t.Errorf("reason %q", r)
	}
	if d := time.Since(began); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
}

func TestConnectionsBeyondTheCapAreRecordedAndDropped(t *testing.T) {
	release := make(chan struct{})
	srv, sink, _, _ := start(t, Config{MaxConcurrent: 1}, func(_ context.Context, s *Session) {
		<-release
	})
	defer close(release)
	_ = dial(t, srv)
	sink.waitFor(t, "first open", func(e []event.Event) bool { return len(e) == 1 })
	second := dial(t, srv)
	evs := sink.waitFor(t, "denial", func(e []event.Event) bool { return len(e) == 2 })
	if evs[1].Kind != event.KindRequestDenied || evs[1].Detail["reason"] != "max_concurrent_reached" {
		t.Errorf("second connection: %+v", evs[1])
	}
	_ = second.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := second.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("the dropped connection reads %v; want EOF", err)
	}
}

func TestCancellingServeEndsLiveSessions(t *testing.T) {
	srv, sink, cancel, done := start(t, Config{MaxSessionDuration: time.Hour}, func(_ context.Context, s *Session) {
		s.CloseReason(ReasonFor(drain(s)))
	})
	_ = dial(t, srv)
	sink.waitFor(t, "open", func(e []event.Event) bool { return len(e) == 1 })
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve: %v", err)
		}
		done <- nil // for the cleanup
	case <-time.After(3 * time.Second):
		t.Fatal("a session with an hour left held Serve open")
	}
	if cl := closes(sink.all()); len(cl) != 1 {
		t.Errorf("closes: %+v", cl)
	}
}

func TestAHandlerPanicIsContained(t *testing.T) {
	calls := 0
	var mu sync.Mutex
	srv, sink, _, _ := start(t, Config{}, func(_ context.Context, s *Session) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			panic("emulator bug")
		}
	})
	dial(t, srv)
	sink.waitFor(t, "first close", func(e []event.Event) bool { return len(closes(e)) == 1 })
	dial(t, srv)
	evs := sink.waitFor(t, "second close", func(e []event.Event) bool { return len(closes(e)) == 2 })
	if r := closes(evs)[0].Detail["reason"]; r != "emulator_error" {
		t.Errorf("panic close reason %q", r)
	}
	if _, has := closes(evs)[1].Detail["reason"]; has {
		t.Errorf("the next session inherited a reason: %+v", closes(evs)[1].Detail)
	}
}

func TestExpireCutsAPendingRead(t *testing.T) {
	srv, sink, _, _ := start(t, Config{MaxSessionDuration: time.Hour}, func(_ context.Context, s *Session) {
		time.AfterFunc(100*time.Millisecond, s.Expire)
		s.CloseReason(ReasonFor(drain(s)))
	})
	_ = dial(t, srv)
	evs := sink.waitFor(t, "close", func(e []event.Event) bool { return len(closes(e)) == 1 })
	if r := closes(evs)[0].Detail["reason"]; r != "deadline" {
		t.Errorf("reason %q", r)
	}
}

func TestReasonFor(t *testing.T) {
	for err, want := range map[error]string{
		nil:                      "",
		io.EOF:                   "client_closed",
		ErrBudgetExhausted:       "session_input_budget_exhausted",
		os.ErrDeadlineExceeded:   "deadline",
		errors.New("ECONNRESET"): "read_error",
	} {
		if got := ReasonFor(err); got != want {
			t.Errorf("ReasonFor(%v) = %q; want %q", err, got, want)
		}
	}
}

func TestTwoServersNeverShareASessionID(t *testing.T) {
	a, _ := New(Config{Service: "a", Sink: &memSink{}}, func(context.Context, *Session) {})
	b, _ := New(Config{Service: "b", Sink: &memSink{}}, func(context.Context, *Session) {})
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		for _, id := range []string{a.nextID(), b.nextID()} {
			if seen[id] {
				t.Fatalf("duplicate id %s", id)
			}
			seen[id] = true
		}
	}
}

func TestReadWithinCannotOutliveTheSession(t *testing.T) {
	srv, sink, _, _ := start(t, Config{MaxSessionDuration: 200 * time.Millisecond}, func(_ context.Context, s *Session) {
		s.ReadWithin(time.Hour) // asks for more than the session has
		s.CloseReason(ReasonFor(drain(s)))
	})
	began := time.Now()
	_ = dial(t, srv)
	evs := sink.waitFor(t, "close", func(e []event.Event) bool { return len(closes(e)) == 1 })
	if r := closes(evs)[0].Detail["reason"]; r != "deadline" || time.Since(began) > 3*time.Second {
		t.Errorf("reason %q after %v; want the session deadline to hold", r, time.Since(began))
	}

	srv2, sink2, _, _ := start(t, Config{MaxSessionDuration: time.Hour}, func(_ context.Context, s *Session) {
		s.ReadWithin(100 * time.Millisecond)
		s.CloseReason(ReasonFor(drain(s)))
	})
	_ = dial(t, srv2)
	evs = sink2.waitFor(t, "idle close", func(e []event.Event) bool { return len(closes(e)) == 1 })
	if r := closes(evs)[0].Detail["reason"]; r != "deadline" {
		t.Errorf("idle limit: %q", r)
	}
}

func selfSigned(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

func TestStartTLSKeepsTheBudgetAndTheDeadline(t *testing.T) {
	cfg := selfSigned(t)
	got := make(chan string, 1)
	srv, sink, _, _ := start(t, Config{MaxInputBytes: 4096, MaxSessionDuration: 3 * time.Second}, func(_ context.Context, s *Session) {
		if _, err := s.StartTLS(cfg); err != nil {
			got <- "handshake: " + err.Error()
			s.CloseReason(ReasonFor(err))
			return
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(s, buf); err != nil {
			got <- "read: " + err.Error()
			return
		}
		_ = s.WriteString("pong:" + string(buf))
		got <- fmt.Sprint(s.BytesIn())
		s.CloseReason(ReasonFor(drain(s)))
	})

	raw := dial(t, srv)
	c := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || string(reply) != "pong:hello" {
		t.Fatalf("reply %q, %v", reply, err)
	}
	// The handshake's bytes were counted, not just the five plaintext ones.
	if n, _ := strconv.Atoi(<-got); n <= 5 {
		t.Errorf("BytesIn %d after a TLS handshake", n)
	}
	// Past the budget, over TLS, the session ends on the budget.
	_, _ = c.Write(make([]byte, 8192))
	evs := sink.waitFor(t, "close", func(e []event.Event) bool { return len(closes(e)) == 1 })
	if r := closes(evs)[0].Detail["reason"]; r != "session_input_budget_exhausted" {
		t.Errorf("reason %q, want the budget", r)
	}

	// A client that never completes the handshake is held no longer than
	// the session deadline.
	srv2, _, _, _ := start(t, Config{MaxSessionDuration: 200 * time.Millisecond}, func(_ context.Context, s *Session) {
		_, err := s.StartTLS(cfg)
		got <- fmt.Sprint(err != nil)
	})
	_ = dial(t, srv2)
	select {
	case v := <-got:
		if v != "true" {
			t.Error("a silent client completed a handshake")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the handshake outlived the session deadline")
	}
}

// A library that serves the connection sets deadlines of its own, and clears
// them. Neither may give the client more than the session has.
func TestConnCannotOutliveTheSession(t *testing.T) {
	for name, set := range map[string]func(net.Conn){
		"cleared":     func(c net.Conn) { _ = c.SetDeadline(time.Time{}) },
		"read clear":  func(c net.Conn) { _ = c.SetReadDeadline(time.Time{}) },
		"far":         func(c net.Conn) { _ = c.SetReadDeadline(time.Now().Add(time.Hour)) },
		"write clear": func(c net.Conn) { _ = c.SetWriteDeadline(time.Time{}) },
	} {
		srv, sink, _, _ := start(t, Config{MaxSessionDuration: 200 * time.Millisecond}, func(_ context.Context, s *Session) {
			c := s.Conn()
			set(c)
			_, err := io.Copy(io.Discard, c)
			s.CloseReason(ReasonFor(err))
		})
		began := time.Now()
		_ = dial(t, srv)
		evs := sink.waitFor(t, "close", func(e []event.Event) bool { return len(closes(e)) == 1 })
		if r := closes(evs)[0].Detail["reason"]; r != "deadline" || time.Since(began) > 3*time.Second {
			t.Errorf("%s: %q after %v", name, r, time.Since(began))
		}
	}

	// Once the time is ended, no later limit gives any back.
	srv, sink, _, _ := start(t, Config{MaxSessionDuration: time.Hour}, func(_ context.Context, s *Session) {
		s.Expire()
		_ = s.Conn().SetDeadline(time.Now().Add(time.Hour))
		s.ReadWithin(time.Hour)
		s.CloseReason(ReasonFor(drain(s)))
	})
	_ = dial(t, srv)
	evs := sink.waitFor(t, "close", func(e []event.Event) bool { return len(closes(e)) == 1 })
	if r := closes(evs)[0].Detail["reason"]; r != "deadline" {
		t.Errorf("after Expire: %q", r)
	}
}

func TestConnSpendsTheInputBudget(t *testing.T) {
	srv, sink, _, _ := start(t, Config{MaxInputBytes: 100}, func(_ context.Context, s *Session) {
		_, err := io.Copy(io.Discard, s.Conn())
		s.CloseReason(ReasonFor(err))
	})
	c := dial(t, srv)
	_, _ = c.Write(make([]byte, 500))
	evs := sink.waitFor(t, "close", func(e []event.Event) bool { return len(closes(e)) == 1 })
	if d := closes(evs)[0].Detail; d["reason"] != ErrBudgetExhausted.Error() || d["bytes_in"] != "100" {
		t.Errorf("close: %v", d)
	}
}

// A library may still be reading when the handler returns, and the close
// record counts the bytes. Run under -race.
func TestAReaderMayOutliveTheHandler(t *testing.T) {
	var readers sync.WaitGroup
	srv, sink, _, _ := start(t, Config{}, func(_ context.Context, s *Session) {
		c, began := s.Conn(), make(chan struct{})
		readers.Add(1)
		go func() {
			defer readers.Done()
			b := make([]byte, 1)
			for first := true; ; first = false {
				if _, err := c.Read(b); err != nil {
					return
				}
				if first {
					close(began)
				}
			}
		}()
		<-began
	})
	c := dial(t, srv)
	_, _ = c.Write(make([]byte, 50_000))
	evs := sink.waitFor(t, "close", func(e []event.Event) bool { return len(closes(e)) == 1 })
	if n := closes(evs)[0].Detail["bytes_in"]; n == "0" {
		t.Errorf("bytes_in %s", n)
	}
	readers.Wait()
}
