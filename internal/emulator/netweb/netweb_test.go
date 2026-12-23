package netweb

import (
	"bufio"
	"context"
	"crypto/tls"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/potnet"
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

// closed waits for the first session to end, and returns why, and the
// protocol error recorded before it.
func (m *memSink) closed(t *testing.T) (reason string, problem map[string]string) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		m.mu.Lock()
		evs := slices.Clone(m.evs)
		m.mu.Unlock()
		for i, e := range evs {
			if e.Kind == event.KindProtocolError {
				problem = e.Detail
			}
			if e.Kind == event.KindSessionClose {
				if i != len(evs)-1 {
					t.Errorf("records after the close: %v", evs[i+1:])
				}
				return e.Detail["reason"], problem
			}
		}
	}
	t.Fatal("the session did not end")
	return "", nil
}

func serve(t *testing.T, cfg Config, h func(*Conn) Handler) (net.Conn, *bufio.Reader, *memSink) {
	t.Helper()
	sink := &memSink{}
	if cfg.MaxRequests == 0 {
		cfg.MaxRequests = 10
	}
	cfg.Logger = slog.New(slog.DiscardHandler)
	cfg.HandshakeTimeout = 5 * time.Second
	srv, err := potnet.New(potnet.Config{Service: "web", Addr: "127.0.0.1:0", Sink: sink, Logger: cfg.Logger, MaxSessionDuration: 5 * time.Second},
		func(_ context.Context, s *potnet.Session) {
			c := New(s, cfg)
			c.Serve(h(c))
		})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ctx) }()
	<-srv.Ready()
	t.Cleanup(func() { cancel(); <-done })
	conn, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn, bufio.NewReader(conn), sink
}

func hello(*Conn) Handler {
	return func(w http.ResponseWriter, r *http.Request, n int) {
		_, _ = io.WriteString(w, r.URL.Path+" "+strconv.Itoa(n))
	}
}

const get = "GET /a HTTP/1.1\r\nHost: x\r\n\r\n"

func TestRequestsAreCountedAndLimited(t *testing.T) {
	conn, r, sink := serve(t, Config{MaxRequests: 2}, hello)
	_, _ = io.WriteString(conn, get+get+get)
	b, _ := io.ReadAll(r)
	if s := string(b); !strings.Contains(s, "/a 1") || !strings.HasSuffix(s, "/a 2") || !strings.Contains(s, "Connection: close") {
		t.Errorf("%q", b)
	}
	if reason, problem := sink.closed(t); reason != "max_requests" || problem != nil {
		t.Errorf("%s %v", reason, problem)
	}
}

func TestWhatIsNotARequestIsRecorded(t *testing.T) {
	for name, x := range map[string]struct{ in, reason, err, answer string }{
		"nonsense":          {"nonsense\r\n\r\n", "bad_request", "malformed_request", "HTTP/1.1 400 Bad Request"},
		"after a good one":  {get + "nonsense\r\n\r\n", "bad_request", "malformed_request", "HTTP/1.1 400 Bad Request"},
		"tls":               {"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x03\r\n\r\n", "bad_request", "tls_on_http_port", "HTTP/1.1 400 Bad Request"},
		"half a request":    {"GET / HT", "client_closed", "malformed_request", "HTTP/1.1 400 Bad Request"},
		"nothing":           {"", "client_closed", "", ""},
		"one good, and bye": {get, "client_closed", "", "/a 1"},
	} {
		t.Run(name, func(t *testing.T) {
			conn, r, sink := serve(t, Config{}, hello)
			_, _ = io.WriteString(conn, x.in)
			if x.reason == "client_closed" {
				_ = conn.(*net.TCPConn).CloseWrite()
			}
			b, _ := io.ReadAll(r)
			if !strings.Contains(string(b), x.answer) {
				t.Errorf("answer %q", b)
			}
			reason, problem := sink.closed(t)
			if reason != x.reason || problem["error"] != x.err {
				t.Errorf("%s %v, want %s %s", reason, problem, x.reason, x.err)
			}
		})
	}
}

// An emulator of a server that is not Go's refuses in its own words.
func TestRefusalsInAnothersWords(t *testing.T) {
	own := Config{Refusal: func(status int) string { return "no " + strconv.Itoa(status) }}
	for in, want := range map[string]string{
		"nonsense\r\n\r\n":       "no 400",
		"GET / HTTP/3.0\r\n\r\n": "no 505",
	} {
		conn, r, sink := serve(t, own, hello)
		_, _ = io.WriteString(conn, in)
		if b, _ := io.ReadAll(r); string(b) != want {
			t.Errorf("%q: %q, want %q", in, b, want)
		}
		if reason, problem := sink.closed(t); reason != "bad_request" || problem["status"] != want[3:] {
			t.Errorf("%q: %s %v", in, reason, problem)
		}
	}
	// Go answers OPTIONS * before any handler. Another server's reaches it.
	const options = "OPTIONS * HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
	for i, cfg := range []Config{{}, own} {
		conn, r, _ := serve(t, cfg, hello)
		_, _ = io.WriteString(conn, options)
		if b, _ := io.ReadAll(r); strings.HasSuffix(string(b), "* 1") != (i == 1) {
			t.Errorf("%d: %q", i, b)
		}
	}
}

func TestARequestThatNeverComes(t *testing.T) {
	conn, r, sink := serve(t, Config{ReadHeaderTimeout: 50 * time.Millisecond}, hello)
	_, _ = io.WriteString(conn, "GET / HT")
	if b, _ := io.ReadAll(r); !strings.HasPrefix(string(b), "HTTP/1.1 400 Bad Request") {
		t.Errorf("%q", b)
	}
	if reason, problem := sink.closed(t); reason != "idle_timeout" || problem["first_bytes"] != `"GET / HT"` {
		t.Errorf("%s %v", reason, problem)
	}
}

func TestIdleConnectionsEnd(t *testing.T) {
	conn, r, sink := serve(t, Config{IdleTimeout: 50 * time.Millisecond}, hello)
	_, _ = io.WriteString(conn, get)
	_, _ = io.ReadAll(r)
	if reason, _ := sink.closed(t); reason != "idle_timeout" {
		t.Error(reason)
	}
}

func TestAHijackedConnection(t *testing.T) {
	conn, r, sink := serve(t, Config{}, func(c *Conn) Handler {
		return func(w http.ResponseWriter, _ *http.Request, _ int) {
			raw, rd, err := c.Hijack(w)
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = io.WriteString(raw, "HTTP/1.1 400 mine\r\n\r\n") // not net/http's refusal
			line, _ := rd.ReadString('\n')
			_, _ = io.WriteString(raw, "got "+line)
			c.S.Record(event.KindSessionExec, map[string]string{"command": line})
		}
	})
	_, _ = io.WriteString(conn, get+"early\n") // sent before the answer
	b, err := io.ReadAll(r)
	if err != nil || string(b) != "HTTP/1.1 400 mine\r\n\r\ngot early\n" {
		t.Errorf("%q %v", b, err)
	}
	if reason, problem := sink.closed(t); reason != "stream_ended" || problem != nil {
		t.Errorf("%s %v", reason, problem)
	}
}

// A client that leaves while its request is still being written down.
func TestTheCloseWaitsForTheLastRecord(t *testing.T) {
	begun := make(chan struct{})
	conn, _, sink := serve(t, Config{}, func(c *Conn) Handler {
		return func(_ http.ResponseWriter, r *http.Request, _ int) {
			close(begun)
			<-r.Context().Done()
			time.Sleep(50 * time.Millisecond)
			c.S.Record(event.KindSessionInput, map[string]string{"line": Line(r)})
		}
	})
	_, _ = io.WriteString(conn, get)
	<-begun
	conn.Close()
	sink.closed(t)
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if n := len(sink.evs); n != 3 || sink.evs[1].Kind != event.KindSessionInput {
		t.Errorf("records: %v", sink.evs)
	}
}

func TestAPanicEndsTheConnection(t *testing.T) {
	conn, r, sink := serve(t, Config{}, func(*Conn) Handler {
		return func(http.ResponseWriter, *http.Request, int) { panic("a bug") }
	})
	_, _ = io.WriteString(conn, get)
	if b, _ := io.ReadAll(r); len(b) != 0 {
		t.Errorf("%q", b)
	}
	if reason, _ := sink.closed(t); reason != "emulator_error" {
		t.Error(reason)
	}
}

func TestPlainHTTPToATLSPort(t *testing.T) {
	ts := httptest.NewUnstartedServer(nil) // for its certificate
	ts.StartTLS()
	defer ts.Close()
	conf := &tls.Config{Certificates: ts.TLS.Certificates}
	conn, r, sink := serve(t, Config{TLS: conf}, hello)
	_, _ = io.WriteString(conn, get)
	if b, _ := io.ReadAll(r); !strings.Contains(string(b), "Client sent an HTTP request to an HTTPS server.") {
		t.Errorf("%q", b)
	}
	if reason, problem := sink.closed(t); reason != "bad_request" || problem["error"] != "http_on_https_port" {
		t.Errorf("%s %v", reason, problem)
	}

	var saw map[string]string
	conn, _, sink = serve(t, Config{TLS: conf}, func(c *Conn) Handler {
		return func(w http.ResponseWriter, r *http.Request, n int) { saw = c.TLS; hello(c)(w, r, n) }
	})
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: "name.example"})
	_, _ = io.WriteString(tc, strings.Replace(get, "\r\n\r\n", "\r\nConnection: close\r\n\r\n", 1))
	if b, _ := io.ReadAll(tc); !strings.HasSuffix(string(b), "/a 1") {
		t.Errorf("%q", b)
	}
	if sink.closed(t); saw["tls_sni"] != "name.example" || saw["tls_version"] != "TLS 1.3" {
		t.Errorf("%v", saw)
	}
}

func TestDescribe(t *testing.T) {
	r := httptest.NewRequest("GET", "/x?"+strings.Repeat("y", 5000), nil)
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("X-A", strings.Repeat("a", 5000))
	d := Describe(r, "authorization")
	if len(d["line"]) != recordLine || len(d["header.x-a"]) != recordValue || d["header.authorization"] != "Bearer" || d["header.host"] != "example.com" {
		t.Errorf("%v", d)
	}
	for i := range 20 {
		r.Header.Set("X-"+strconv.Itoa(i), strings.Repeat("a", 500))
	}
	size := 0
	d = Describe(r)
	for k, v := range d {
		if strings.HasPrefix(k, "header.") {
			size += len(v)
		}
	}
	if size > recordHeaders+recordValue || d["headers_truncated"] != "true" {
		t.Errorf("%d bytes of headers", size)
	}
}

// The package answers a connection it is given. It opens none, and runs
// nothing.
func TestThePackageCannotDialOrRun(t *testing.T) {
	banned := map[string][]string{
		"http": {"Get", "Head", "Post", "PostForm", "Client", "DefaultClient", "Transport", "DefaultTransport", "NewRequest", "NewRequestWithContext", "FileServer", "Dir", "ServeFile"},
		"net":  {"Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "DialUnix", "Dialer", "Listen", "ListenPacket", "LookupHost", "LookupIP", "Resolver"},
		"tls":  {"Dial", "DialWithDialer", "Dialer", "Client"},
	}
	imports := []string{"os", "os/exec", "syscall", "unsafe", "plugin", "net/http/httputil", "net/rpc", "net/smtp"}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 2 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range parsed.Imports {
			if p, _ := strconv.Unquote(i.Path.Value); slices.Contains(imports, p) {
				t.Errorf("%s imports %s", f, p)
			}
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := s.X.(*ast.Ident); ok && slices.Contains(banned[x.Name], s.Sel.Name) {
					t.Errorf("%s uses %s.%s", f, x.Name, s.Sel.Name)
				}
			}
			return true
		})
	}
}
