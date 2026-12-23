package webbait

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/httppot"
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

func (m *memSink) kind(k event.Kind) (out []map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.evs {
		if e.Kind == k {
			out = append(out, e.Detail)
		}
	}
	return out
}

func (m *memSink) last(t *testing.T, k event.Kind) map[string]string {
	t.Helper()
	all := m.kind(k)
	if len(all) == 0 {
		t.Fatalf("no %s record", k)
	}
	return all[len(all)-1]
}

var began = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func testIdentity(b byte) *Identity { return &Identity{key: bytes.Repeat([]byte{b}, 32), first: began} }

var allPorts = Ports{SSH: "22", MySQL: "3306", SMTP: "25", Redis: "6379", Docker: "2375", Kubernetes: "6443", Metadata: "8169"}

func metadata(path string) (int, string, map[string]string) {
	return 200, "answer for " + path, map[string]string{"asks_for": "credentials", "access_key_id": "K1"}
}

func newSite(t testing.TB, cfg Config) *Site {
	t.Helper()
	if cfg.Identity == nil {
		cfg.Identity = testIdentity(7)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return began.Add(time.Hour) }
	return s
}

type target struct {
	t    *testing.T
	site *Site
	sink *memSink
	addr string
}

func start(t *testing.T, cfg Config) *target {
	t.Helper()
	g := &target{t: t, site: newSite(t, cfg), sink: &memSink{}}
	e, err := httppot.New(httppot.Config{Addr: "127.0.0.1:0", Site: g.site, Sink: g.sink})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = e.Serve(ctx) }()
	<-e.Ready()
	t.Cleanup(func() { cancel(); <-done })
	g.addr = e.Addr().String()
	return g
}

// raw sends one request and returns all that comes back.
func (g *target) raw(method, path, body string, headers ...string) string {
	g.t.Helper()
	c, err := net.Dial("tcp", g.addr)
	if err != nil {
		g.t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	req := method + " " + path + " HTTP/1.1\r\nHost: shop.test:8080\r\nConnection: close\r\n"
	for _, h := range headers {
		req += h + "\r\n"
	}
	if body != "" {
		req += "Content-Length: " + strconv.Itoa(len(body)) + "\r\n"
	}
	if _, err := io.WriteString(c, req+"\r\n"+body); err != nil {
		g.t.Fatal(err)
	}
	b, err := io.ReadAll(c)
	if err != nil {
		g.t.Fatal(err)
	}
	return string(b)
}

func (g *target) do(method, path, body string, headers ...string) (*http.Response, string) {
	g.t.Helper()
	out := g.raw(method, path, body, headers...)
	r, err := http.ReadResponse(bufio.NewReader(strings.NewReader(out)), &http.Request{Method: method})
	if err != nil {
		g.t.Fatalf("%v: %q", err, out)
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		g.t.Fatal(err)
	}
	return r, string(b)
}

const formType = "Content-Type: application/x-www-form-urlencoded"

func (g *target) post(path string, f url.Values, headers ...string) (*http.Response, string) {
	g.t.Helper()
	return g.do("POST", path, f.Encode(), append(headers, formType)...)
}

// login returns the session cookie, as a header to send.
func (g *target) login() string {
	g.t.Helper()
	r, _ := g.post("/login.php", url.Values{"email": {AdminUser}, "password": {g.site.cfg.Identity.Planted()["web/env-admin"]}})
	if r.StatusCode != 302 || r.Header.Get("Location") != "admin.php" || len(r.Cookies()) != 1 {
		g.t.Fatalf("the planted password does not log in: %v", r)
	}
	return "Cookie: a=b; PHPSESSID=" + r.Cookies()[0].Value
}

func TestTheSettingsFileOnTheWire(t *testing.T) {
	g := start(t, Config{Hostname: "web-9", Ports: allPorts})
	out := g.raw("GET", "/.env", "")
	head, body, _ := strings.Cut(out, "\r\n\r\n")
	lines := strings.Split(head, "\r\n")
	var names []string
	for _, l := range lines[1:] {
		n, _, _ := strings.Cut(l, ":")
		names = append(names, n)
	}
	// A file Apache has no type for is sent without one.
	if want := []string{"Date", "Server", "Last-Modified", "ETag", "Accept-Ranges", "Content-Length", "Connection"}; lines[0] != "HTTP/1.1 200 OK" || !slices.Equal(names, want) {
		t.Errorf("%s: %v", lines[0], names)
	}
	p := g.site.cfg.Identity.Planted()
	for _, want := range []string{
		"ADMIN_EMAIL=" + AdminUser + "\nADMIN_PASSWORD=" + p["web/env-admin"], "DB_PORT=3306\n", "DB_USERNAME=" + DatabaseUser + "\nDB_PASSWORD=" + p["web/env-database"],
		"MAIL_PASSWORD=" + p["web/env-smtp"], "SFTP_USERNAME=" + SystemUser + "\nSFTP_PASSWORD=" + p["web/env-sftp"],
		"REDIS_URL=redis://web-9:6379\n", "DOCKER_HOST=tcp://web-9:2375\n", "KUBERNETES_API=https://web-9:6443\n", "AWS_EC2_METADATA_SERVICE_ENDPOINT=http://web-9:8169\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q", want)
		}
	}
	if d := g.sink.last(t, event.KindSessionInput); d["gave"] != "web/env-admin,web/env-database,web/env-sftp,web/env-smtp" || d["status"] != "200" {
		t.Errorf("record: %v", d)
	}
	// What is off is not named.
	_, body = start(t, Config{}).do("GET", "/.env", "")
	for _, no := range []string{"REDIS", "DOCKER", "KUBERNETES", "AWS"} {
		if strings.Contains(body, no) {
			t.Errorf("%s is named and is off", no)
		}
	}
	if !strings.Contains(body, "DB_PORT=3306\n") || !strings.Contains(body, "SFTP_PORT=22\n") || !strings.HasSuffix(body, "\n") || strings.HasSuffix(body, "\n\n") {
		t.Errorf("%q", body)
	}
}

func TestStatuses(t *testing.T) {
	g := start(t, Config{})
	for _, c := range []struct {
		method, path string
		status       int
		location     string
	}{
		{"GET", "/", 302, "login.php"}, {"GET", "/index.php", 302, "login.php"}, {"GET", "/index.html", 404, ""},
		{"GET", "/admin.php", 302, "login.php"}, {"POST", "/webhook.php", 302, "login.php"},
		{"GET", "/login.php", 200, ""}, {"GET", "/config.php", 200, ""}, {"GET", "/login.html.php", 200, ""}, {"GET", "/admin.html.php", 200, ""}, {"GET", "/webhook.html.php", 200, ""},
		{"GET", "/README.md", 200, ""}, {"GET", "/.gitignore", 200, ""}, {"GET", "/.env/", 404, ""}, {"GET", "/.env.bak", 404, ""},
		{"GET", "/.git", 301, "http://shop.test:8080/.git/"}, {"GET", "/.git/?C=M;O=A", 200, ""}, {"GET", "/.git/refs", 301, "http://shop.test:8080/.git/refs/"},
		{"GET", "/.git/refs/tags/", 200, ""}, {"GET", "/.git/HEAD", 200, ""}, {"GET", "/.git/packed-refs", 404, ""}, {"GET", "/.git/nope/", 404, ""},
		{"POST", "/.env", 405, ""}, {"DELETE", "/.git/", 405, ""}, {"OPTIONS", "/.env", 200, ""}, {"GET", "/server-status", 403, ""}, {"GET", "/%2e%67it/HEAD", 200, ""},
	} {
		r, body := g.do(c.method, c.path, "")
		if r.StatusCode != c.status || r.Header.Get("Location") != c.location {
			t.Errorf("%s %s: %d to %q", c.method, c.path, r.StatusCode, r.Header.Get("Location"))
		}
		if own := strings.Contains(body, "<address>"+httppot.ServerHeader+" Server at shop.test Port "); (c.status == 301 || c.status >= 400) && !own {
			t.Errorf("%s %s: not Apache's page: %q", c.method, c.path, body)
		}
		if c.status == 301 && !strings.Contains(body, `<p>The document has moved <a href="`+c.location+`">here</a>.</p>`) {
			t.Errorf("%s: %q", c.path, body)
		}
		if allowed := r.Header.Get("Allow") != ""; allowed != (c.status == 405 || c.method == "OPTIONS") {
			t.Errorf("%s %s: Allow %q", c.method, c.path, r.Header.Get("Allow"))
		}
		if strings.Contains(body, "<?") {
			t.Errorf("%s shows PHP: %q", c.path, body)
		}
	}
	if got := g.raw("HEAD", "/.env", ""); !strings.HasSuffix(got, "\r\n\r\n") {
		t.Errorf("HEAD: %q", got)
	}
	r, _ := g.do("GET", "/README.md", "")
	if r.Header.Get("Content-Type") != "text/markdown" {
		t.Errorf("README.md is %q", r.Header.Get("Content-Type"))
	}
	if p := g.site.Answer(httppot.Visit{Method: "GET", Path: "/.git", Dir: true, HostName: `"><b>`}); strings.Contains(p.Body, "<b>") {
		t.Errorf("%q", p.Body)
	}
}

// crawl follows a directory's listing as a tool that rebuilds a repository does.
func (g *target) crawl(p string, out map[string][]byte) {
	g.t.Helper()
	r, body := g.do("GET", p, "")
	if r.StatusCode != 200 || r.Header.Get("Content-Type") != "text/html;charset=UTF-8" || !strings.Contains(body, "<h1>Index of "+strings.TrimSuffix(p, "/")+"</h1>") {
		g.t.Fatalf("%s: %d %q", p, r.StatusCode, body)
	}
	for _, m := range regexp.MustCompile(`<td><a href="([^"/][^"]*)">([^<]*)</a>`).FindAllStringSubmatch(body, -1) {
		if m[1] != m[2] {
			g.t.Errorf("%s: %q leads to %q", p, m[2], m[1])
		}
		if strings.HasSuffix(m[1], "/") {
			g.crawl(p+m[1], out)
			continue
		}
		r, file := g.do("GET", p+m[1], "")
		if r.StatusCode != 200 {
			g.t.Fatalf("%s%s: %d", p, m[1], r.StatusCode)
		}
		out[p+m[1]] = []byte(file)
	}
}

// The repository is rebuilt from what the server gives alone, and read as git
// reads one: every object under its own hash, every name leading to one.
func TestTheRepositoryIsWhole(t *testing.T) {
	g := start(t, Config{Hostname: "web-9"})
	got := map[string][]byte{}
	g.crawl("/.git/", got)
	objects := map[string]string{} // kind, space, content
	for p, b := range got {
		name, ok := strings.CutPrefix(p, "/.git/objects/")
		if !ok {
			continue
		}
		z, err := zlib.NewReader(bytes.NewReader(b))
		if err != nil {
			t.Fatal(p, err)
		}
		raw, err := io.ReadAll(z)
		if err != nil {
			t.Fatal(p, err)
		}
		sum := sha1.Sum(raw)
		name = strings.Replace(name, "/", "", 1)
		if hex.EncodeToString(sum[:]) != name {
			t.Errorf("%s is not its content's hash", p)
		}
		head, content, _ := strings.Cut(string(raw), "\x00")
		kind, size, _ := strings.Cut(head, " ")
		if size != strconv.Itoa(len(content)) {
			t.Errorf("%s says it has %s bytes, and has %d", p, size, len(content))
		}
		objects[name] = kind + " " + content
	}
	seen := map[string]bool{}
	need := func(name, kind string) string {
		t.Helper()
		content, ok := strings.CutPrefix(objects[name], kind+" ")
		if !ok {
			t.Fatalf("no %s %s", kind, name)
		}
		seen[name] = true
		return content
	}
	tree := func(name string) map[string]string {
		out, last, b := map[string]string{}, "", need(name, "tree")
		for b != "" {
			head, rest, _ := strings.Cut(b, "\x00")
			mode, file, _ := strings.Cut(head, " ")
			if mode != "100644" || file <= last || len(rest) < 20 {
				t.Fatalf("tree entry %q", head)
			}
			out[file], last, b = need(hex.EncodeToString([]byte(rest[:20])), "blob"), file, rest[20:]
		}
		return out
	}
	if string(got["/.git/HEAD"]) != "ref: refs/heads/main\n" {
		t.Errorf("HEAD: %q", got["/.git/HEAD"])
	}
	at := strings.TrimSpace(string(got["/.git/refs/heads/main"]))
	log := strings.Split(strings.TrimSpace(string(got["/.git/logs/HEAD"])), "\n")
	var history []map[string]string
	for at != "" {
		c := need(at, "commit")
		fields := strings.Fields(c)
		history = append(history, tree(fields[1]))
		line := log[len(log)-len(history)]
		before := strings.Repeat("0", 40)
		next := ""
		if fields[2] == "parent" {
			next = fields[3]
			before = next
		}
		_, message, _ := strings.Cut(c, "\n\n")
		if !strings.HasPrefix(line, before+" "+at+" Platform Team <platform@prod.internal> ") || !strings.HasSuffix(line, ": "+strings.TrimSpace(message)) {
			t.Errorf("the log says %q of %s", line, at)
		}
		at = next
	}
	if len(history) != 3 || len(log) != 3 || len(seen) != len(objects) {
		t.Errorf("%d commits, %d log lines, %d objects of which %d are reached", len(history), len(log), len(objects), len(seen))
	}

	// What is checked out is the last commit, and the index says so.
	ix := got["/.git/index"]
	sum := sha1.Sum(ix[:len(ix)-20])
	if !bytes.Equal(sum[:], ix[len(ix)-20:]) || string(ix[:8]) != "DIRC\x00\x00\x00\x02" || int(binary.BigEndian.Uint32(ix[8:])) != len(history[0]) {
		t.Error("the index is damaged")
	}
	off := 12
	for _, name := range slices.Sorted(keys(history[0])) {
		e := ix[off:]
		n := int(binary.BigEndian.Uint16(e[60:]) & 0xfff)
		blob := need(hex.EncodeToString(e[40:60]), "blob")
		if string(e[62:62+n]) != name || blob != history[0][name] || int(binary.BigEndian.Uint32(e[36:])) != len(blob) || e[62+n] != 0 {
			t.Errorf("index entry %q, want %q", e[62:62+n], name)
		}
		off += (62 + n + 8) / 8 * 8
	}
	if off != len(ix)-20 {
		t.Errorf("the index ends at %d of %d", off, len(ix)-20)
	}
	for _, name := range []string{"README.md", ".gitignore"} {
		if _, body := g.do("GET", "/"+name, ""); body != history[0][name] {
			t.Errorf("%s is not the one committed", name)
		}
	}

	// The password is in the first commit and gone from the last.
	old := g.site.cfg.Identity.Planted()["web/git-history"]
	if !strings.Contains(history[2]["config.php"], old) || !strings.Contains(history[2]["config.php"], "host=web-9;") || strings.Contains(history[0]["config.php"]+history[1]["config.php"], old) {
		t.Error("the history does not hold what it should")
	}
	if remote := g.site.cfg.Identity.Planted()["web/git-config"]; !strings.Contains(string(got["/.git/config"]), gitUser+":"+remote+"@") {
		t.Error("the remote has no token")
	}
	gave := map[string]bool{}
	for _, d := range g.sink.kind(event.KindSessionInput) {
		if d["gave"] != "" {
			gave[d["gave"]] = true
		}
	}
	if !gave["web/git-config"] || !gave["web/git-history"] || len(gave) != 2 {
		t.Errorf("recorded as given: %v", gave)
	}
}

func keys(m map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func TestLogin(t *testing.T) {
	g := start(t, Config{})
	r, body := g.do("GET", "/login.php", "")
	if c := r.Cookies(); len(c) != 1 || c[0].Name != "PHPSESSID" || !regexp.MustCompile(`^[0-9a-v]{26}$`).MatchString(c[0].Value) {
		t.Errorf("cookies: %v", c)
	}
	if r.Header.Get("Expires") != "Thu, 19 Nov 1981 08:52:00 GMT" || r.Header.Get("Content-Type") != "text/html; charset=UTF-8" || strings.Contains(body, "Invalid") {
		t.Errorf("%v %q", r.Header, body)
	}
	if r, _ := g.do("GET", "/login.php", "", "Cookie: PHPSESSID=theirs"); len(r.Cookies()) != 0 {
		t.Error("a second session for one who has one")
	}
	admin := g.site.cfg.Identity.Planted()["web/env-admin"]
	for _, c := range []struct{ user, pass string }{{AdminUser, "x"}, {"root", admin}, {AdminUser, ""}, {"<b>'", "a&b=c"}} {
		r, body := g.post("/login.php", url.Values{"email": {c.user}, "password": {c.pass}})
		if r.StatusCode != 200 || !strings.Contains(body, `<p class="error">Invalid email or password.</p>`) || strings.Contains(body, "<b>") {
			t.Errorf("%v: %d %q", c, r.StatusCode, body)
		}
		if d := g.sink.last(t, event.KindAuthAttempt); d["user"] != c.user || d["password"] != c.pass || d["accepted"] != "false" || d["scheme"] != "http-form" || d["method"] != "password" {
			t.Errorf("record: %v", d)
		}
		if _, page := g.do("GET", "/admin.php", "", "Cookie: PHPSESSID="+r.Cookies()[0].Value); page != "" {
			t.Error("a session that did not log in is let in")
		}
	}
	n := len(g.sink.kind(event.KindAuthAttempt))
	g.do("POST", "/login.php", `{"email":"a"}`, "Content-Type: application/json")
	g.do("POST", "/login.php", "")
	g.do("POST", "/login.php", "email=a&password=b", "Content-Type: text/plain") // PHP reads no fields from it
	if got := len(g.sink.kind(event.KindAuthAttempt)); got != n {
		t.Error("a login without a user or a password was recorded")
	}
	session := g.login()
	if d := g.sink.last(t, event.KindAuthAttempt); d["accepted"] != "true" {
		t.Errorf("record: %v", d)
	}
	if r, body := g.do("GET", "/admin.php", "", session); r.StatusCode != 200 || strings.Count(body, "<tr>") != 6 || !strings.Contains(body, "webhook.php") {
		t.Errorf("%d %q", r.StatusCode, body)
	}
}

func TestSessions(t *testing.T) {
	id := testIdentity(7)
	now := began
	s := id.session(now, true)
	for name, c := range map[string]struct {
		s    string
		at   time.Time
		want bool
	}{
		"good": {s, now, true}, "to its end": {s, now.Add(sessionLife - time.Second), true}, "over": {s, now.Add(sessionLife), false},
		"not logged in": {id.session(now, false), now, false}, "another's": {testIdentity(8).session(now, true), now, false},
		"empty": {"", now, false}, "short": {s[:20], now, false}, "altered": {"0" + s[1:25] + "0", now, false}, "nonsense": {"!!", now, false},
	} {
		if got := id.loggedIn(c.s, c.at); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	for i := range s { // no digit of one can be changed
		for _, c := range "0v" {
			if other := s[:i] + string(c) + s[i+1:]; other != s && i < 25 && id.loggedIn(other, now) {
				t.Errorf("%s is let in as %s", other, s)
			}
		}
	}
	// One is not like another, or its end could be read from it.
	if t2 := id.session(now, true); t2 == s || t2[:4] == s[:4] {
		t.Errorf("%s and %s", s, t2)
	}
}

func TestAURLIsNotFetched(t *testing.T) {
	g := start(t, Config{Hostname: "web-9", Ports: allPorts, Metadata: metadata})
	session := g.login()
	_, port, _ := net.SplitHostPort(g.addr)
	const refused = "cURL error 7: Failed to connect to "
	const ssrf, meta = "http_ssrf", "http_ssrf_metadata"
	for _, c := range []struct{ url, want, reason string }{
		{"http://169.254.169.254/latest/x", "HTTP 200\n\nanswer for /latest/x", meta},
		{"169.254.169.254", "HTTP 200\n\nanswer for /", meta},
		{"http://169.254.169.254:80/a", "HTTP 200\n\nanswer for /a", meta},
		{"http://2852039166/a", "HTTP 200\n\nanswer for /a", meta}, {"http://0xa9fea9fe/a", "HTTP 200\n\nanswer for /a", meta},
		{"http://0251.0376.0251.0376/a", "HTTP 200\n\nanswer for /a", meta}, {"http://169.254.43518/a", "HTTP 200\n\nanswer for /a", meta},
		{"http://[::ffff:a9fe:a9fe]/a", "HTTP 200\n\nanswer for /a", meta},
		{"http://web-9:8169/a", "HTTP 200\n\nanswer for /a", meta}, {"http://localhost:8169/a", "HTTP 200\n\nanswer for /a", meta},
		{"https://web-9:8169/a", "cURL error 35: error:0A00010B:SSL routines::wrong version number", meta},
		{"https://169.254.169.254:80/a", "cURL error 35: error:0A00010B:SSL routines::wrong version number", meta},
		{"https://localhost:6443/", "cURL error 60: SSL certificate problem: unable to get local issuer certificate", ssrf},
		{"https://localhost:9/", refused + "localhost port 9 after 0 ms: Connection refused", ssrf},
		{"http://169.254.169.254/<i>", "HTTP 200\n\nanswer for /<i>", meta},
		{"http://1.2.3.256/", "cURL error 6: Could not resolve host: 1.2.3.256", ssrf}, {"http://169.254.169.254:81/a", refused + "169.254.169.254 port 81 after 0 ms: Connection refused", meta},
		{"https://169.254.169.254/a", refused + "169.254.169.254 port 443 after 0 ms: Connection refused", meta},
		{"http://10.0.0.5/", refused + "10.0.0.5 port 80 after 0 ms: Connection refused", ssrf},
		{"http://10.0.0.5:8169/", refused + "10.0.0.5 port 8169 after 0 ms: Connection refused", ssrf},
		{"https://192.0.2.1:8443/", refused + "192.0.2.1 port 8443 after 0 ms: Connection refused", ssrf},
		{"http://evil.example/x?<b>\"'&", "cURL error 6: Could not resolve host: evil.example", ssrf},
		{"http://1.2.3.4.5/", "cURL error 6: Could not resolve host: 1.2.3.4.5", ssrf}, {"http://300.1.1.1/", "cURL error 6: Could not resolve host: 300.1.1.1", ssrf},
		{"http://4294967296/", "cURL error 6: Could not resolve host: 4294967296", ssrf},
		{"file:///etc/passwd", `cURL error 1: Protocol "file" not supported or disabled in libcurl`, ssrf},
		{"gopher://127.0.0.1:6379/_x", `cURL error 1: Protocol "gopher" not supported or disabled in libcurl`, ssrf},
		{"http://", "cURL error 3: URL using bad/illegal format or missing URL", ssrf}, {"http://[::1", "cURL error 3: URL using bad/illegal format or missing URL", ssrf},
		{"http://127.0.0.1:22/", "cURL error 1: Received HTTP/0.9 when not allowed", ssrf}, {"http://web-9:3306/", "cURL error 1: Received HTTP/0.9 when not allowed", ssrf},
		{"http://127.1:6379/", "cURL error 52: Empty reply from server", ssrf}, {"http://WEB-9:2375/", "HTTP 404\n\n{\"message\":\"page not found\"}\n", ssrf},
		{"http://[::1]:6443/", "HTTP 400\n\nClient sent an HTTP request to an HTTPS server.\n", ssrf},
		{"http://localhost:" + port + "/", "cURL error 28: Operation timed out after 5001 milliseconds with 0 bytes received", ssrf},
		{"http://127.0.0.1:9/", refused + "127.0.0.1 port 9 after 0 ms: Connection refused", ssrf},
	} {
		r, body := g.post("/webhook.php", url.Values{"url": {c.url}}, session)
		_, rest, _ := strings.Cut(body, "<pre>")
		got, _, _ := strings.Cut(rest, "</pre>")
		if r.StatusCode != 200 || html.UnescapeString(got) != c.want {
			t.Errorf("%s: %q, want %q", c.url, got, c.want)
		}
		if strings.Contains(body, "<b>") || strings.Contains(body, "<i>") || !strings.Contains(body, `value="`+escape(c.url)+`"`) {
			t.Errorf("%s is not given back as PHP would: %q", c.url, body)
		}
		d := g.sink.last(t, event.KindRequestDenied)
		if d["reason"] != c.reason || d["target"] != c.url || (d["access_key_id"] == "K1") != strings.Contains(c.want, "answer for") {
			t.Errorf("record of %s: %v", c.url, d)
		}
	}
	if got := escape(`<'"&>`); got != "&lt;&#039;&quot;&amp;&gt;" {
		t.Errorf("escaped: %s", got)
	}
	n := len(g.sink.kind(event.KindRequestDenied))
	if _, body := g.do("GET", "/webhook.php", "", session); strings.Contains(body, "<pre>") || !strings.Contains(body, `value=""`) {
		t.Errorf("%q", body)
	}
	g.post("/webhook.php", url.Values{"url": {"http://10.0.0.1/"}}) // not logged in
	if got := len(g.sink.kind(event.KindRequestDenied)); got != n {
		t.Error("a fetch was recorded that was not asked for")
	}
	// With no metadata emulator there is no such service.
	off := newSite(t, Config{})
	if got, reason, _ := off.fetch("http://169.254.169.254/", "80"); !strings.HasPrefix(got, refused) || reason != meta {
		t.Errorf("%q %s", got, reason)
	}
}

func TestIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "w.json")
	a, err := LoadOrCreateIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreateIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	other := testIdentity(8)
	for name, v := range a.Planted() {
		if b.Planted()[name] != v || other.Planted()[name] == v || len(v) < 20 {
			t.Errorf("%s: %q", name, v)
		}
	}
	if _, err := LoadOrCreateIdentity(filepath.Join(path, "x")); err == nil {
		t.Error("made below a file")
	}
	if _, err := New(Config{}); err == nil {
		t.Error("a site without an identity")
	}
	if x, y := newSite(t, Config{Identity: a}), newSite(t, Config{Identity: other}); x.files["/.git/refs/heads/main"].body == y.files["/.git/refs/heads/main"].body {
		t.Error("two installations have one commit")
	}
}

func TestFileSizes(t *testing.T) {
	for n, want := range map[int]string{0: "  0 ", 972: "972 ", 973: "1.0K", 1536: "1.5K", 10188: "9.9K", 10240: " 10K", 204800: "200K"} {
		if got := fileSize(n); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
}

// The package answers from memory: nothing in it can reach out, run or read.
func TestThePackageCannotDialOrRun(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 5 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			if i, ok := n.(*ast.ImportSpec); ok {
				p, _ := strconv.Unquote(i.Path.Value)
				if slices.Contains([]string{"os", "os/exec", "io/fs", "net", "net/http", "crypto/tls", "syscall", "plugin", "unsafe"}, p) {
					t.Errorf("%s imports %s", f, p)
				}
			}
			return true
		})
	}
}

func FuzzAnswer(f *testing.F) {
	s := newSite(f, Config{Ports: allPorts, Metadata: metadata})
	in := s.cfg.Identity.session(began.Add(time.Hour), true)
	f.Add("GET", "/.git", true, "", "")
	f.Add("POST", "/webhook.php", false, "PHPSESSID="+in, "url=http://0xa9fea9fe/latest")
	f.Add("POST", "/login.php", false, "", "email=a&password=b")
	f.Fuzz(func(t *testing.T, method, path string, dir bool, cookie, body string) {
		p := s.Answer(httppot.Visit{Method: method, Path: path, Dir: dir, Cookie: cookie, Body: body, ContentType: "application/x-www-form-urlencoded", Host: "h", HostName: "h", Port: "80"})
		if p == nil {
			return
		}
		if path == "/admin.php" && p.Status == 200 && !s.cfg.Identity.loggedIn(sessionID(cookie), s.now()) {
			t.Fatal("let in without a login")
		}
		if strings.Contains(p.Body, "<?") && strings.HasSuffix(path, ".php") && !strings.Contains(body, "%3C") && !strings.Contains(body, "<") {
			t.Fatalf("%s shows PHP", path)
		}
		for _, h := range append(p.Header, p.Location) {
			if strings.ContainsAny(h, "\r\n") {
				t.Fatalf("header %q", h)
			}
		}
	})
}

func TestAHeadIsNotGivenTheFile(t *testing.T) {
	s := newSite(t, Config{})
	for method, want := range map[string]bool{"GET": true, "HEAD": false} {
		if p := s.Answer(httppot.Visit{Method: method, Path: "/.env"}); p == nil || (p.Gave != "") != want {
			t.Errorf("%s: %+v", method, p)
		}
	}
}
