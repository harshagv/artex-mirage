package mcp

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a bytes.Buffer the server's handler goroutines may share.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) lines() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := strings.TrimSuffix(b.b.String(), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// refusalServer logs as deceptiond does, as text, and runs on a clock the
// test moves.
func refusalServer(t *testing.T) (*Server, *syncBuffer, *time.Time) {
	t.Helper()
	buf := &syncBuffer{}
	s, err := NewServer(Config{Token: testToken, EvidencePath: seedEvidence(t), Surface: SurfaceEvidence,
		Logger: slog.New(slog.NewTextHandler(buf, nil))})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 11, 3, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	return s, buf, &now
}

func send(t *testing.T, s *Server, method, target, auth string) int {
	t.Helper()
	r := httptest.NewRequest(method, "http://172.30.8.10:8822/", strings.NewReader(`{}`))
	r.URL.Path = target
	r.RemoteAddr = "172.30.2.50:40000"
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w.Code
}

func TestARefusedRequestIsLogged(t *testing.T) {
	s, buf, _ := refusalServer(t)
	wrong := "Bearer " + strings.Repeat("w", 30)
	if code := send(t, s, "POST", "/mcp", ""); code != http.StatusUnauthorized {
		t.Fatalf("code %d", code)
	}
	if code := send(t, s, "GET", "/", wrong); code != http.StatusUnauthorized {
		t.Fatalf("code %d", code)
	}
	// A valid token is not a refusal.
	send(t, s, "DELETE", "/mcp", "Bearer "+testToken)
	lines := buf.lines()
	if len(lines) != 2 {
		t.Fatalf("lines %q", lines)
	}
	for i, want := range []string{
		`level=WARN msg="mcp: refused a request without a valid token" surface=evidence remote=172.30.2.50:40000 method=POST path=/mcp authorization=false`,
		`level=WARN msg="mcp: refused a request without a valid token" surface=evidence remote=172.30.2.50:40000 method=GET path=/ authorization=true`,
	} {
		if !strings.HasSuffix(lines[i], want) {
			t.Errorf("line %d:\n%s\nwant suffix\n%s", i, lines[i], want)
		}
	}
	if strings.Contains(strings.Join(lines, "\n"), strings.Repeat("w", 30)) {
		t.Error("the presented token was logged")
	}
}

// The caller writes the path and the method: they are bounded and quoted,
// so they cannot forge a line or flood one.
func TestARefusedRequestsWordsAreBounded(t *testing.T) {
	s, buf, _ := refusalServer(t)
	send(t, s, "POST", "/mcp\nlevel=INFO msg=forged", "")
	send(t, s, "POST", "/"+strings.Repeat("p", 300), "")
	send(t, s, strings.Repeat("M", 40), "/", "")
	lines := buf.lines()
	if len(lines) != 3 {
		t.Fatalf("a path broke the line: %q", lines)
	}
	if !strings.Contains(lines[0], `path="/mcp\nlevel=INFO msg=forged"`) {
		t.Errorf("not quoted: %s", lines[0])
	}
	if !strings.Contains(lines[1], " path=/"+strings.Repeat("p", maxLoggedPath-1)+"... ") {
		t.Errorf("not cut at %d: %s", maxLoggedPath, lines[1])
	}
	if !strings.Contains(lines[2], " method="+strings.Repeat("M", 16)+"... ") {
		t.Errorf("method not cut: %s", lines[2])
	}
	// At the limits exactly, nothing is cut; one byte over, it is.
	exact, over := "/"+strings.Repeat("e", maxLoggedPath-1), "/"+strings.Repeat("o", maxLoggedPath)
	send(t, s, strings.Repeat("X", 16), exact, "")
	send(t, s, strings.Repeat("Y", 17), over, "")
	lines = buf.lines()
	if !strings.Contains(lines[3], " method="+strings.Repeat("X", 16)+" path="+exact+" ") {
		t.Errorf("cut at the limit: %s", lines[3])
	}
	if !strings.Contains(lines[4], " method="+strings.Repeat("Y", 16)+"... path="+over[:maxLoggedPath]+"... ") {
		t.Errorf("not cut one over: %s", lines[4])
	}
}

// At most refusalBurst lines a window; the rest are counted, and the count
// is logged when the next window has a refusal.
func TestRefusalsAreRateLimited(t *testing.T) {
	s, buf, now := refusalServer(t)
	for i := 0; i < refusalBurst+5; i++ {
		send(t, s, "POST", fmt.Sprintf("/%d", i), "")
	}
	if n := len(buf.lines()); n != refusalBurst {
		t.Fatalf("%d lines in one window", n)
	}
	// Still the same window a moment before it ends.
	*now = now.Add(refusalWindow - time.Nanosecond)
	send(t, s, "POST", "/late", "")
	if n := len(buf.lines()); n != refusalBurst {
		t.Fatalf("%d lines: the window ended early", n)
	}
	*now = now.Add(time.Nanosecond)
	send(t, s, "POST", "/next", "")
	lines := buf.lines()
	if len(lines) != refusalBurst+2 ||
		!strings.HasSuffix(lines[refusalBurst], `level=WARN msg="mcp: refused requests not logged" surface=evidence count=6 window=1m0s`) ||
		!strings.Contains(lines[refusalBurst+1], "path=/next ") {
		t.Fatalf("lines %q", lines[refusalBurst:])
	}
	// A window with nothing dropped logs no count.
	*now = now.Add(refusalWindow)
	send(t, s, "POST", "/quiet", "")
	lines = buf.lines()
	if len(lines) != refusalBurst+3 || !strings.Contains(lines[refusalBurst+2], "path=/quiet ") {
		t.Fatalf("lines %q", lines[refusalBurst+2:])
	}
}

// A clock that steps back starts a new window rather than silencing the
// log until it catches up.
func TestRefusalsAfterTheClockStepsBack(t *testing.T) {
	s, buf, now := refusalServer(t)
	for i := 0; i < refusalBurst+1; i++ {
		send(t, s, "POST", "/", "")
	}
	*now = now.Add(-time.Hour)
	send(t, s, "POST", "/back", "")
	lines := buf.lines()
	if len(lines) != refusalBurst+2 || !strings.Contains(lines[refusalBurst], "count=1") || !strings.Contains(lines[refusalBurst+1], "path=/back ") {
		t.Fatalf("lines %q", lines[refusalBurst:])
	}
}

// Many callers at once are counted, not lost and not raced.
func TestRefusalsFromManyCallers(t *testing.T) {
	s, buf, now := refusalServer(t)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			send(t, s, "POST", "/", "")
		}()
	}
	wg.Wait()
	*now = now.Add(refusalWindow)
	send(t, s, "POST", "/", "")
	lines := buf.lines()
	if len(lines) != refusalBurst+2 || !strings.Contains(lines[refusalBurst], "count=30") {
		t.Fatalf("%d lines; %q", len(lines), lines[refusalBurst:])
	}
}
