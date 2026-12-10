package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
)

func evidenceLog(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "evidence.jsonl")
	s, err := evidence.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Append(event.Event{At: time.Now(), Service: "ssh", SessionID: "s-1", RemoteAddr: "127.0.0.1:1", Kind: event.KindSessionOpen}); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRefusals(t *testing.T) {
	ev := evidenceLog(t)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "-evidence is required"},
		{[]string{"-evidence", ev, "-listen", "0.0.0.0:8790"}, "not loopback"},
		{[]string{"-evidence", ev, "-listen", "192.168.1.5:8790"}, "not loopback"},
		{[]string{"-evidence", ev, "-listen", "localhost:8790"}, "not IP:port"},
		{[]string{"-evidence", ev, "extra"}, ""},
	} {
		var out, errb bytes.Buffer
		if code := run(context.Background(), tc.args, &out, &errb, nil); code != 2 || !strings.Contains(errb.String(), tc.want) {
			t.Errorf("%v: %d %s", tc.args, code, errb.String())
		}
	}
}

// It serves on loopback, answers a page, and stops when told.
func TestServesAndStops(t *testing.T) {
	ev := evidenceLog(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan int, 1)
	var out, errb bytes.Buffer
	manifest, _ := filepath.Abs("../../deploy/lab/manifest.json")
	gate := t.TempDir() // empty: its section says it could not be read
	go func() {
		done <- run(ctx, []string{"-evidence", ev, "-lab-manifest", manifest, "-gate", gate, "-listen", addr}, &out, &errb, ready)
	}()
	select {
	case got := <-ready:
		if got != addr {
			t.Errorf("bound %s, want %s", got, addr)
		}
	case code := <-done:
		t.Fatalf("exited %d: %s", code, errb.String())
	case <-time.After(10 * time.Second):
		t.Fatal("did not start")
	}
	res, err := http.Get("http://" + addr + "/honeypot")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "Honeypot intelligence") {
		t.Errorf("GET /honeypot: %d", res.StatusCode)
	}
	res, err = http.Get("http://" + addr + "/artex")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "<code>artex-web</code> at <code>172.30.3.30:8787</code>") {
		t.Errorf("GET /artex: %d, the lab manifest is not shown", res.StatusCode)
	}
	if !strings.Contains(string(body), "The gate's files could not be read") {
		t.Error("-gate does not reach the page")
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit %d: %s", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not stop")
	}
	if !strings.Contains(out.String(), "serving http://"+addr) {
		t.Errorf("stdout: %s", out.String())
	}
}
