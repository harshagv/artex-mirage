package relay

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// echoServer echoes every connection and counts them.
func echoServer(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().String(), &n
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func start(t *testing.T, cfg Config) (*Relay, *syncBuf, context.CancelFunc, chan error) {
	t.Helper()
	logs := &syncBuf{}
	cfg.Logger = slog.New(slog.NewTextHandler(logs, nil))
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:0"
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = 8
	}
	if cfg.Idle == 0 {
		cfg.Idle = 5 * time.Second
	}
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return r, logs, cancel, done
}

func roundTrip(t *testing.T, addr, msg string) (string, error) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		return "", err
	}
	c.(*net.TCPConn).CloseWrite()
	b, err := io.ReadAll(c)
	return string(b), err
}

func TestTheTargetIsFixedAndPrivate(t *testing.T) {
	hosts := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(hosts, []byte("127.0.0.1 localhost\n192.168.65.254 host.docker.internal\n"), 0o600)
	for _, ok := range []string{"172.30.3.10:8787", "127.0.0.1:1", "[fd00::1]:80", "host-gateway:11434"} {
		if _, err := Target(ok, hosts); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	if ap, _ := Target("host-gateway:11434", hosts); ap.String() != "192.168.65.254:11434" {
		t.Errorf("host-gateway resolved to %s", ap)
	}
	for _, bad := range []string{"1.1.1.1:443", "203.0.113.1:80", "169.254.169.254:80", "ollama:11434", "localhost:11434", "10.0.0.1", "10.0.0.1:0", "0.0.0.0:80"} {
		if _, err := Target(bad, hosts); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
	if _, err := Target("host-gateway:1", filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Error("host-gateway with no hosts file: accepted")
	}
	for name, c := range map[string]Config{
		"no listen":  {To: "127.0.0.1:1", MaxConns: 1, Idle: time.Second},
		"public":     {Listen: "127.0.0.1:0", To: "8.8.8.8:53", MaxConns: 1, Idle: time.Second},
		"no cap":     {Listen: "127.0.0.1:0", To: "127.0.0.1:1", Idle: time.Second},
		"huge cap":   {Listen: "127.0.0.1:0", To: "127.0.0.1:1", MaxConns: 5000, Idle: time.Second},
		"no idle":    {Listen: "127.0.0.1:0", To: "127.0.0.1:1", MaxConns: 1},
		"bad listen": {Listen: "nowhere", To: "127.0.0.1:1", MaxConns: 1, Idle: time.Second},
	} {
		if r, err := New(c); err == nil {
			r.ln.Close()
			t.Errorf("%s: built", name)
		}
	}
}

// Whatever a client sends, the relay connects to its one target. The
// content never reaches the log.
func TestForwardsOnlyToItsTargetAndLogsNoContent(t *testing.T) {
	echo, hits := echoServer(t)
	r, logs, _, _ := start(t, Config{To: echo})
	const marker = "operator-session-cookie-value"
	for _, msg := range []string{
		"CONNECT 203.0.113.9:443 HTTP/1.1\r\nHost: 203.0.113.9\r\n\r\n",
		"GET http://198.51.100.7/ HTTP/1.1\r\nHost: elsewhere\r\nCookie: " + marker + "\r\n\r\n",
		"\x16\x03\x01 a TLS hello naming another server",
	} {
		got, err := roundTrip(t, r.Addr().String(), msg)
		if err != nil || got != msg {
			t.Errorf("round trip: %q %v", got, err)
		}
	}
	if hits.Load() != 3 {
		t.Errorf("the target saw %d connections, want 3", hits.Load())
	}
	time.Sleep(50 * time.Millisecond)
	if strings.Contains(logs.String(), marker) || strings.Contains(logs.String(), "CONNECT") {
		t.Errorf("content reached the log:\n%s", logs.String())
	}
	if !strings.Contains(logs.String(), "bytes_to_target=") {
		t.Errorf("connections were not logged:\n%s", logs.String())
	}
}

func TestClientsOutsideTheAllowedNetworksAreRefused(t *testing.T) {
	echo, hits := echoServer(t)
	r, logs, _, _ := start(t, Config{To: echo, Allow: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	got, _ := roundTrip(t, r.Addr().String(), "hello")
	if got != "" || hits.Load() != 0 {
		t.Errorf("a loopback client outside 10/8 got %q; target saw %d", got, hits.Load())
	}
	time.Sleep(50 * time.Millisecond)
	if !strings.Contains(logs.String(), "outside the allowed networks") {
		t.Errorf("the refusal was not logged:\n%s", logs.String())
	}
	r2, _, _, _ := start(t, Config{To: echo, Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	if got, err := roundTrip(t, r2.Addr().String(), "hello"); got != "hello" {
		t.Errorf("an allowed client: %q %v", got, err)
	}
}

func TestTheConnectionCapHolds(t *testing.T) {
	echo, hits := echoServer(t)
	r, logs, _, _ := start(t, Config{To: echo, MaxConns: 1})
	held, err := net.Dial("tcp", r.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	held.Write([]byte("x"))
	buf := make([]byte, 1)
	held.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(held, buf); err != nil {
		t.Fatalf("the first connection: %v", err)
	}
	if got, _ := roundTrip(t, r.Addr().String(), "second"); got != "" {
		t.Errorf("a connection over the cap was forwarded: %q", got)
	}
	if hits.Load() != 1 {
		t.Errorf("the target saw %d connections, want 1", hits.Load())
	}
	time.Sleep(50 * time.Millisecond)
	if !strings.Contains(logs.String(), "connection limit") {
		t.Errorf("the refusal was not logged:\n%s", logs.String())
	}
}

func TestIdleConnectionsAndShutdownClose(t *testing.T) {
	echo, _ := echoServer(t)
	r, _, cancel, done := start(t, Config{To: echo, Idle: 300 * time.Millisecond})
	idle, err := net.Dial("tcp", r.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	idle.SetReadDeadline(time.Now().Add(5 * time.Second))
	began := time.Now()
	if _, err := idle.Read(make([]byte, 1)); err == nil {
		t.Error("an idle connection read data")
	}
	if took := time.Since(began); took < 250*time.Millisecond || took > 3*time.Second {
		t.Errorf("an idle connection closed after %s, want about 300ms", took)
	}

	open, err := net.Dial("tcp", r.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve: %v", err)
		}
		done <- nil // for the cleanup
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after cancel")
	}
	open.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := open.Read(make([]byte, 1)); err == nil {
		t.Error("an open connection survived shutdown")
	}
}
