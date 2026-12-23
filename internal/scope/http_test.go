package scope

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	pathpkg "path"
	"strings"
	"testing"
	"time"
)

func TestHTTPRuleValidation(t *testing.T) {
	bad := map[string]string{
		`"http":{"methods":[],"path_prefixes":["/"]}`:            "nothing is allowed by default",
		`"http":{"methods":["GET"],"path_prefixes":[]}`:          "nothing is allowed by default",
		`"http":{"methods":["get"],"path_prefixes":["/"]}`:       "upper-case token",
		`"http":{"methods":["G-T"],"path_prefixes":["/"]}`:       "upper-case token",
		`"http":{"methods":["CONNECT"],"path_prefixes":["/"]}`:   "tunnel",
		`"http":{"methods":["GET"],"path_prefixes":["api"]}`:     "clean absolute path",
		`"http":{"methods":["GET"],"path_prefixes":["/a/../b"]}`: "clean absolute path",
		`"http":{"methods":["GET"],"path_prefixes":["/a?x"]}`:    "clean absolute path",
		`"http":{"methods":["GET"],"path_prefixes":["/a%2f"]}`:   "clean absolute path",
		`"http":{"methods":["GET"],"path_prefixes":["//a"]}`:     "clean absolute path",
		`"http_only":true`: "no http rule",
	}
	for frag, want := range bad {
		_, err := Parse([]byte(`{"version":1,"targets":[{"name":"api","address":"127.0.0.1:8080","authorized_by":"t",` + frag + `}]}`))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", frag, err, want)
		}
	}
	if _, err := Parse([]byte(`{"version":1,"targets":[{"name":"api","address":"127.0.0.1:8080","authorized_by":"t","http_only":true,
		"http":{"methods":["GET","POST"],"path_prefixes":["/api/v1/","/healthz"]}}]}`)); err != nil {
		t.Errorf("a good rule: %v", err)
	}
}

func TestHTTPRuleAllows(t *testing.T) {
	r := &HTTPRule{Methods: []string{"GET"}, PathPrefixes: []string{"/api/", "/healthz"}}
	ok := []string{"/api/", "/api/runs", "/api/runs/1", "/healthz", "/healthz/live"}
	for _, p := range ok {
		if err := r.allows("GET", p); err != nil {
			t.Errorf("%s refused: %v", p, err)
		}
	}
	refused := []string{
		"/", "/admin", "/api", "/apix", "/healthzx", // outside
		"/api/../admin", "/api/%2e%2e/admin", "/api/..%2fadmin", // climbing out
		"/api/%zz",                                           // does not decode
		"/api/%252e%252e/admin", "/api/%252e%252e%252fadmin", // climbing out, for a server that decodes twice
		"/api/%25252525252e", // encoded deeper than anyone needs
	}
	for _, p := range refused {
		if err := r.allows("GET", p); err == nil || !errors.Is(err, ErrOutOfScope) {
			t.Errorf("%s allowed: %v", p, err)
		}
	}
	if err := r.allows("POST", "/api/runs"); err == nil {
		t.Error("a method outside the rule was allowed")
	}
	all := &HTTPRule{Methods: []string{"GET"}, PathPrefixes: []string{"/"}}
	for _, p := range []string{"/", "/x/../../etc/passwd", "/a%2fb", "/a%25zz"} {
		if err := all.allows("GET", p); err != nil {
			t.Errorf(`"/" refused %s: %v`, p, err)
		}
	}
}

func httpScope(t *testing.T, addr string, rule string) *Dialer {
	t.Helper()
	s := scopeWith(t, `{"name":"api","address":"`+addr+`","authorized_by":"test"`+rule+`}`)
	return NewDialer(s, 2*time.Second)
}

func TestHTTPClientReachesOnlyItsTarget(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.RequestURI())
		if r.URL.Path == "/api/redirect" {
			http.Redirect(w, r, "http://8.8.8.8/elsewhere", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	d := httpScope(t, addr, `,"http_only":true,"http":{"methods":["GET"],"path_prefixes":["/api/"]}`)

	c, err := d.HTTPClient("api")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get(srv.URL + "/api/runs?x=1")
	if err != nil {
		t.Fatalf("an allowed request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok" {
		t.Errorf("body %q", body)
	}

	// A redirect is handed back, not followed.
	resp, err = c.Get(srv.URL + "/api/redirect")
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("redirect: %v %v", resp, err)
	}
	resp.Body.Close()

	for _, u := range []string{
		srv.URL + "/admin",
		srv.URL + "/api/../admin",
		"http://8.8.8.8/api/x",
		"https://" + addr + "/api/x",
		"http://user:pw@" + addr + "/api/x",
		"http://localhost:" + addr[strings.LastIndexByte(addr, ':')+1:] + "/api/x",
	} {
		if _, err := c.Get(u); err == nil || !errors.Is(err, ErrOutOfScope) {
			t.Errorf("%s: %v", u, err)
		}
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/runs", strings.NewReader("x"))
	if _, err := c.Do(req); err == nil || !errors.Is(err, ErrOutOfScope) {
		t.Errorf("a POST outside the rule: %v", err)
	}
	if strings.Join(got, ",") != "GET /api/runs?x=1,GET /api/redirect" {
		t.Errorf("the server saw %v; nothing refused may reach it", got)
	}

	// http_only: no raw socket.
	if _, err := d.Dial(context.Background(), "api"); err == nil || !strings.Contains(err.Error(), "http_only") {
		t.Errorf("a raw dial to an http_only target: %v", err)
	}
}

func TestHTTPClientNeedsARuleAndIgnoresTheEnvironmentProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	d := httpScope(t, ln.Addr().String(), ``)
	if _, err := d.HTTPClient("api"); err == nil || !strings.Contains(err.Error(), "no http rule") {
		t.Errorf("a target without a rule: %v", err)
	}
	if _, err := d.HTTPClient("other"); err == nil {
		t.Error("an unknown target")
	}

	// A proxy in the environment would send the request somewhere else.
	t.Setenv("HTTP_PROXY", "http://8.8.8.8:3128")
	t.Setenv("http_proxy", "http://8.8.8.8:3128")
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	d = httpScope(t, strings.TrimPrefix(srv.URL, "http://"), `,"http":{"methods":["GET"],"path_prefixes":["/"]}`)
	c, _ := d.HTTPClient("api")
	resp, err := c.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("with a proxy in the environment: %v", err)
	}
	resp.Body.Close()
	if hits != 1 {
		t.Errorf("the target saw %d requests", hits)
	}
}

// Go never proxies loopback, so the test above cannot see a proxy taken from
// the environment; the transport is checked directly. (The dial hook would
// refuse the proxy's address too, but neither guard should rest on the
// other.)
func TestHTTPClientTakesNoProxy(t *testing.T) {
	d := httpScope(t, "10.0.0.5:8080", `,"http":{"methods":["GET"],"path_prefixes":["/"]}`)
	c, err := d.HTTPClient("api")
	if err != nil {
		t.Fatal(err)
	}
	tr := c.Transport.(ruleTransport).next.(*http.Transport)
	if tr.Proxy != nil {
		t.Error("the transport has a proxy function")
	}
	if _, err := tr.DialContext(context.Background(), "tcp", "8.8.8.8:3128"); err == nil || !errors.Is(err, ErrOutOfScope) {
		t.Errorf("the transport dialled another address: %v", err)
	}
}

// Whatever the rule allows under "/api/" resolves, as a server would resolve
// it, to somewhere under "/api/".
func FuzzHTTPRuleNeverClimbsOut(f *testing.F) {
	for _, s := range []string{"/api/x", "/api/../admin", "/api/%2e%2e/x", "/api/..%2f..%2fx", "/api//x", "/api/./x", "/api/%252e%252e/x", "/api/%25zz"} {
		f.Add(s)
	}
	r := &HTTPRule{Methods: []string{"GET"}, PathPrefixes: []string{"/api/"}}
	f.Fuzz(func(t *testing.T, p string) {
		if r.allows("GET", p) != nil {
			return
		}
		for range 3 { // decode repeatedly: a server may decode more than once
			if d, err := url.PathUnescape(p); err == nil {
				p = d
			}
		}
		if res := pathpkg.Clean("/" + p); res != "/api" && !strings.HasPrefix(res, "/api/") {
			t.Fatalf("allowed a path that resolves to %s", res)
		}
	})
}

// A honeypot's certificate is its own, so it is not checked; everything else
// about the client is as it is without TLS.
func TestATLSTargetIsReachedOverTLSOnly(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Proto) }))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")
	const rule = `,"http":{"methods":["GET"],"path_prefixes":["/api/"]}`
	d := httpScope(t, addr, `,"tls":true`+rule)
	c, err := d.HTTPClient("api")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get(srv.URL + "/api/x")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "HTTP/1.1" {
		t.Errorf("answered over %q", b)
	}
	for _, u := range []string{"http://" + addr + "/api/x", srv.URL + "/other", "https://127.0.0.1:1/api/x"} {
		if _, err := c.Get(u); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("%s: %v", u, err)
		}
	}
	plain, _ := httpScope(t, addr, rule).HTTPClient("api")
	if _, err := plain.Get(srv.URL + "/api/x"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("https to a target the scope does not say speaks it: %v", err)
	}
	if _, err := Parse([]byte(`{"version":1,"targets":[{"name":"x","address":"127.0.0.1:1","authorized_by":"t","tls":true}]}`)); err == nil || !strings.Contains(err.Error(), "no http rule") {
		t.Errorf("tls with no http rule: %v", err)
	}
}
