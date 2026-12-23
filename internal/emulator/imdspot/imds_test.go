package imdspot

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base32"
	"encoding/base64"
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
	"path/filepath"
	"regexp"
	"slices"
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

var began = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func testIdentity(b byte) *Identity { return &Identity{key: bytes.Repeat([]byte{b}, 32), first: began} }

type target struct {
	t    *testing.T
	e    *Emulator
	sink *memSink
}

func start(t *testing.T, cfg Config) *target {
	t.Helper()
	sink := &memSink{}
	cfg.Sink, cfg.Addr = sink, "127.0.0.1:0"
	if cfg.Identity == nil {
		cfg.Identity = testIdentity(7)
	}
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.now = func() time.Time { return began.Add(time.Hour) }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = e.Serve(ctx) }()
	<-e.Ready()
	t.Cleanup(func() { cancel(); <-done })
	return &target{t: t, e: e, sink: sink}
}

// raw sends bytes and returns all that comes back until the server closes.
func (g *target) raw(send string) string {
	g.t.Helper()
	c, err := net.Dial("tcp", g.e.Addr().String())
	if err != nil {
		g.t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, send); err != nil {
		g.t.Fatal(err)
	}
	b, err := io.ReadAll(c)
	if err != nil {
		g.t.Fatalf("the server did not close: %v", err)
	}
	return string(b)
}

// do sends one request, its headers as "Name: value".
func (g *target) do(method, path string, headers ...string) (int, string, http.Header) {
	g.t.Helper()
	head := ""
	for _, h := range headers {
		head += h + "\r\n"
	}
	out := g.raw(method + " " + path + " HTTP/1.1\r\nHost: 169.254.169.254\r\n" + head + "\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(out)), &http.Request{Method: method})
	if err != nil {
		g.t.Fatalf("%v: %q", err, out)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		g.t.Fatal(err)
	}
	return resp.StatusCode, string(b), resp.Header
}

func (g *target) get(path string, headers ...string) string {
	g.t.Helper()
	status, body, _ := g.do("GET", path, headers...)
	if status != 200 {
		g.t.Fatalf("GET %s: %d", path, status)
	}
	return body
}

func (g *target) last(k event.Kind) map[string]string {
	g.t.Helper()
	all := g.sink.kind(k)
	if len(all) == 0 {
		g.t.Fatalf("no %s record", k)
	}
	return all[len(all)-1]
}

func TestTheAnswerOnTheWire(t *testing.T) {
	g := start(t, Config{})
	want := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nAccept-Ranges: none\r\nLast-Modified: Tue, 21 Oct 2025 05:00:00 GMT\r\n" +
		"Content-Length: 9\r\nDate: Sun, 01 Mar 2026 13:00:00 GMT\r\nServer: EC2ws\r\nConnection: close\r\n\r\n"
	if got := g.raw("GET /latest/meta-data/local-ipv4 HTTP/1.1\r\nHost: x\r\n\r\n"); got != want+"10.0.2.15" {
		t.Errorf("GET: %q", got)
	}
	if got := g.raw("HEAD /latest/meta-data/local-ipv4 HTTP/1.1\r\nHost: x\r\n\r\n"); got != want {
		t.Errorf("HEAD: %q", got)
	}
	for _, c := range []struct {
		send, allow string
		status      int
	}{
		{"GET /latest/nope HTTP/1.1\r\nHost: x\r\n\r\n", "", 404},
		{"GET /1999-01-01/meta-data/ HTTP/1.1\r\nHost: x\r\n\r\n", "", 404},
		{"GET /computeMetadata/v1/ HTTP/1.1\r\nHost: x\r\n\r\n", "", 404},
		{"POST /latest/meta-data/ HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n", "GET, HEAD", 405},
		{"OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n", "GET, HEAD", 405},
		{"GET /latest/api/token HTTP/1.1\r\nHost: x\r\n\r\n", "OPTIONS, PUT", 405},
		{"GARBAGE\r\n\r\n", "", 400},
		{"GET / HTTP/1.1\r\n\r\n", "", 400}, // no Host
	} {
		out := g.raw(c.send)
		title := fmt.Sprintf("%d - %s", c.status, http.StatusText(c.status))
		if !strings.HasPrefix(out, fmt.Sprintf("HTTP/1.1 %d ", c.status)) || !strings.Contains(out, "\r\nServer: EC2ws\r\n") || strings.Count(out, title) != 2 {
			t.Errorf("%q: %q", c.send, out)
		}
		if has := strings.Contains(out, "\r\nAllow: "+c.allow+"\r\n"); has != (c.allow != "") {
			t.Errorf("%q: Allow in %q", c.send, out)
		}
		if _, err := http.ReadResponse(bufio.NewReader(strings.NewReader(out)), nil); err != nil {
			t.Errorf("%q: %v", c.send, err)
		}
	}
	if d := g.sink.kind(event.KindProtocolError); len(d) != 2 || d[0]["first_bytes"] != `"GARBAGE\r\n\r\n"` {
		t.Errorf("malformed requests: %v", d)
	}
}

func TestEveryPathThatIsListedAnswers(t *testing.T) {
	e := start(t, Config{}).e
	leaves := map[string]bool{}
	var walk func(p string)
	walk = func(p string) {
		text, ok := e.read(p, e.now())
		if !ok || text == "" {
			t.Fatalf("%s is listed and does not answer", p)
		}
		for _, name := range strings.Split(text, "\n") {
			if n, _, keys := strings.Cut(name, "="); keys {
				name = n + "/"
			}
			if sub, dir := strings.CutSuffix(name, "/"); dir || p == "/latest" && name != "user-data" {
				walk(p + "/" + sub)
			} else {
				leaves[p+"/"+name] = true
			}
		}
	}
	walk("/latest")
	want := e.tree(e.now())
	if len(leaves) != len(want) {
		t.Errorf("%d leaves are reached, of %d", len(leaves), len(want))
	}
	for l := range leaves {
		if v, ok := e.read(l, e.now()); !ok || v != want[strings.TrimPrefix(l, "/latest/")] {
			t.Errorf("%s: %q", l, v)
		}
	}
	for p, want := range map[string]string{
		"/latest": "dynamic\nmeta-data\nuser-data", "/2021-07-15/meta-data/iam": "info\nsecurity-credentials/",
		"/latest/meta-data/iam/security-credentials/": roleName, "/latest/meta-data/public-keys/": "0=" + keyName, "/latest/../latest//meta-data/mac": e.tree(e.now())["meta-data/mac"],
	} {
		if got, ok := e.read(p, e.now()); !ok || got != want {
			t.Errorf("%s: %q", p, got)
		}
	}
	for _, p := range []string{"/latest/meta", "/latest/meta-data/ia", "/latest/meta-data/iam/info/x", "/late", "/latest/meta-data/public-keys/1/"} {
		if got, ok := e.read(p, e.now()); ok {
			t.Errorf("%s answered %q", p, got)
		}
	}
}

// What the instance says of itself in one place, it says in all.
func TestTheStoryHolds(t *testing.T) {
	g := start(t, Config{Hostname: "web-9"})
	var doc struct{ AccountID, InstanceID, ImageID, InstanceType, PrivateIP, Region, AvailabilityZone string }
	parse := func(s string, v any) {
		t.Helper()
		if err := json.Unmarshal([]byte(s), v); err != nil {
			t.Fatalf("%v: %s", err, s)
		}
	}
	const m = "/latest/meta-data/"
	text := g.get("/latest/dynamic/instance-identity/document")
	parse(text, &doc)
	if !strings.HasPrefix(text, "{\n  \"accountId\" : \"") || !strings.Contains(text, "\n  \"kernelId\" : null,\n") {
		t.Errorf("not in the service's form: %s", text)
	}
	var info struct{ Code, InstanceProfileArn, InstanceProfileId string }
	parse(g.get(m+"iam/info"), &info)
	mac := g.get(m + "mac")
	if !regexp.MustCompile(`^[1-9]\d{11}$`).MatchString(doc.AccountID) {
		t.Errorf("account %q", doc.AccountID)
	}
	for path, want := range map[string]string{
		"instance-id": doc.InstanceID, "ami-id": doc.ImageID, "instance-type": doc.InstanceType, "local-ipv4": doc.PrivateIP,
		"placement/region": doc.Region, "placement/availability-zone": doc.AvailabilityZone, "tags/instance/Name": "web-9",
		"network/interfaces/macs/" + mac + "/owner-id": doc.AccountID, "network/interfaces/macs/" + mac + "/mac": mac,
	} {
		if got := g.get(m + path); got != want || got == "" {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
	if info.Code != "Success" || info.InstanceProfileArn != "arn:aws:iam::"+doc.AccountID+":instance-profile/"+roleName {
		t.Errorf("%+v", info)
	}
	data := g.get("/latest/user-data")
	for name, v := range g.e.cfg.Identity.Planted() {
		if len(v) != 24 || !strings.Contains(data, v) {
			t.Errorf("%s is not in the user data", name)
		}
	}
	if !strings.Contains(data, "web-9:3306") || !strings.Contains(data, doc.AccountID) {
		t.Error("the user data is another machine's")
	}

	// Tools read the account's number out of a key id. It is the same one.
	var c struct {
		Code, Type, AccessKeyId, SecretAccessKey, Token string
		LastUpdated, Expiration                         time.Time
	}
	parse(g.get(m+"iam/security-credentials/"+roleName), &c)
	for id, prefix := range map[string]string{c.AccessKeyId: "ASIA", info.InstanceProfileId: "AIPA"} {
		if len(id) != 20 || !strings.HasPrefix(id, prefix) {
			t.Fatalf("id %q", id)
		}
		b, err := base32.StdEncoding.DecodeString(id[4:])
		if err != nil {
			t.Fatal(err)
		}
		var n uint64
		for _, x := range b[:6] {
			n = n<<8 | uint64(x)
		}
		if got := fmt.Sprintf("%012d", n&0x7fffffffff80>>7); got != doc.AccountID {
			t.Errorf("%s is of account %s, not %s", prefix, got, doc.AccountID)
		}
	}
	now := g.e.now()
	if c.Code != "Success" || c.Type != "AWS-HMAC" || len(c.SecretAccessKey) != 40 || len(c.Token) < 900 || c.LastUpdated.After(now) || !c.Expiration.After(now) {
		t.Errorf("credentials: %+v", c)
	}
	if b, err := base64.StdEncoding.DecodeString(c.Token); err != nil || !bytes.Contains(b[:16], []byte("origin_ec")) {
		t.Errorf("token: %v", err)
	}
	if d := g.last(event.KindSessionInput); d["access_key_id"] != c.AccessKeyId || d["asks_for"] != "credentials" {
		t.Errorf("record: %v", d)
	}
	var inst struct{ AccessKeyId string }
	parse(g.get("/latest/"+instanceCreds), &inst)
	if d := g.last(event.KindSessionInput); inst.AccessKeyId == c.AccessKeyId || d["access_key_id"] != inst.AccessKeyId {
		t.Errorf("record: %v", d)
	}
	g.get(m + "iam/info")
	if d := g.last(event.KindSessionInput); d["access_key_id"] != "" {
		t.Errorf("no key was given: %v", d)
	}
}

func TestKeysRotateAndAreThisInstallationsOwn(t *testing.T) {
	id := testIdentity(7)
	at := func(h time.Duration) credentials { return id.role(roleName, began.Add(h*time.Hour)) }
	a, b, c := at(0), at(5), at(6)
	if a != b || a.id == c.id || a.secret == c.secret || a.token == c.token {
		t.Error("keys do not change every six hours, together")
	}
	for h := range time.Duration(30) {
		if k, now := at(h), began.Add(h*time.Hour); k.updated.After(now) || !k.expires.After(now.Add(15*time.Minute)) {
			t.Errorf("after %d hours: %v to %v", h, k.updated, k.expires)
		}
	}
	if k := id.role(roleName, c.updated.Add(-time.Second)); k != a || !k.expires.After(c.updated.Add(15*time.Minute)) {
		t.Errorf("just before the change: %v to %v", k.updated, k.expires)
	}
	if got := at(-9); got != a {
		t.Error("a clock set back gives other keys")
	}
	other := testIdentity(8)
	if o := other.role(roleName, began); o.id == a.id || o.secret == a.secret || o.token == a.token || other.account() == id.account() ||
		other.resource("i") == id.resource("i") || other.sshKey("x") == id.sshKey("x") {
		t.Error("two installations share something")
	}
	for name, v := range id.Planted() {
		if other.Planted()[name] == v {
			t.Errorf("two installations share %s", name)
		}
	}

	path := filepath.Join(t.TempDir(), "m.json")
	one, err := LoadOrCreateIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	two, err := LoadOrCreateIdentity(path)
	if err != nil || one.role("x", began) != two.role("x", began) || one.account() != two.account() {
		t.Errorf("not the same after a restart: %v", err)
	}
	if _, err := LoadOrCreateIdentity(filepath.Join(path, "x")); err == nil {
		t.Error("made below a file")
	}
}

func TestSessionTokens(t *testing.T) {
	g := start(t, Config{RequireToken: true})
	const ttl, tok = "X-aws-ec2-metadata-token-ttl-seconds: ", "X-aws-ec2-metadata-token: "
	status, token, h := g.do("PUT", "/latest/api/token", ttl+"60")
	if status != 200 || len(token) != 56 || h.Get(ttlHeader) != "60" || h.Get("Last-Modified") != "" {
		t.Fatalf("%d %q %v", status, token, h)
	}
	if d := g.last(event.KindSessionInput); d["asks_for"] != "session_token" || d["cloud"] != "aws" {
		t.Errorf("record: %v", d)
	}
	try := func(want int, state, reason string, headers ...string) {
		t.Helper()
		before := len(g.sink.kind(event.KindRequestDenied))
		if got, _, _ := g.do("GET", "/latest/meta-data/iam/security-credentials/"+roleName, headers...); got != want {
			t.Errorf("%v: %d, want %d", headers, got, want)
		}
		if d := g.last(event.KindSessionInput); d["session_token"] != state || d["status"] != strconv.Itoa(want) || (d["access_key_id"] != "") != (want == 200) {
			t.Errorf("record: %v", d)
		}
		if after := g.sink.kind(event.KindRequestDenied); reason == "" && len(after) != before || reason != "" && after[len(after)-1]["reason"] != reason {
			t.Errorf("refusals: %v", after)
		}
	}
	try(200, "valid", "", tok+token)
	try(401, "none", "metadata_token_required")
	try(401, "invalid", "metadata_token_invalid", tok+"x")
	try(401, "invalid", "metadata_token_invalid", tok+"B"+token[1:])
	try(401, "invalid", "metadata_token_invalid", tok+testIdentity(9).sessionToken(g.e.now().Add(time.Hour)))
	try(401, "expired", "metadata_token_expired", tok+g.e.cfg.Identity.sessionToken(g.e.now()))
	// What is not there is refused before it is looked for.
	if status, _, _ := g.do("GET", "/nope"); status != 401 {
		t.Errorf("without a token: %d", status)
	}

	for v, want := range map[string]int{"1": 200, "21600": 200, "0": 400, "21601": 400, "-1": 400, "x": 400, "": 400} {
		if got, _, _ := g.do("PUT", "/latest/api/token", ttl+v); got != want {
			t.Errorf("ttl %q: %d, want %d", v, got, want)
		}
	}
	if got, _, _ := g.do("PUT", "/latest/api/token"); got != 400 {
		t.Errorf("no ttl: %d", got)
	}
	if got, body, _ := g.do("PUT", "/latest/api/token", ttl+"60", "X-Forwarded-For: 192.0.2.1"); got != 403 || strings.Contains(body, token[:8]) {
		t.Errorf("through a proxy: %d", got)
	}
	if d := g.last(event.KindRequestDenied); d["reason"] != "metadata_token_via_proxy" || d["line"] != "PUT /latest/api/token" {
		t.Errorf("record: %v", d)
	}

	// Where none is required, a bad one is still refused.
	open := start(t, Config{})
	open.get("/latest/meta-data/mac")
	if got, _, _ := open.do("GET", "/latest/meta-data/mac", tok+"x"); got != 401 {
		t.Errorf("a bad token: %d", got)
	}
}

func TestWhatIsRecorded(t *testing.T) {
	g := start(t, Config{})
	// An SSRF often leaves the application's own headers on.
	g.get("/latest/user-data", "User-Agent: billing-app/2.1", "X-Forwarded-For: 203.0.113.9")
	d := g.last(event.KindSessionInput)
	for k, want := range map[string]string{
		"line": "GET /latest/user-data", "header.host": "169.254.169.254", "header.user-agent": "billing-app/2.1", "header.x-forwarded-for": "203.0.113.9",
		"asks_for": "user_data", "cloud": "aws", "session_token": "none", "status": "200",
	} {
		if d[k] != want {
			t.Errorf("%s: %q, want %q", k, d[k], want)
		}
	}
	if n := len(g.sink.kind(event.KindRequestDenied)); n != 0 {
		t.Errorf("%d refusals of a plain read", n)
	}

	// Meant for another cloud.
	g.do("GET", "/computeMetadata/v1/instance/service-accounts/default/token", "Metadata-Flavor: Google")
	if d := g.last(event.KindSessionInput); d["cloud"] != "gcp" || d["asks_for"] != "credentials" || d["status"] != "404" {
		t.Errorf("record: %v", d)
	}
	g.do("GET", "/favicon.ico")
	if d := g.last(event.KindSessionInput); d["cloud"] != "" || d["asks_for"] != "" {
		t.Errorf("record: %v", d)
	}

	// Taken for a proxy to the real one.
	const real = "http://169.254.169.254/latest/meta-data/mac"
	if got, body, _ := g.do("GET", real); got != 200 || body != g.e.tree(g.e.now())["meta-data/mac"] {
		t.Errorf("%d %q", got, body)
	}
	if d := g.last(event.KindRequestDenied); d["reason"] != "metadata_proxy_request" || d["line"] != "GET "+real {
		t.Errorf("record: %v", d)
	}
	if got := g.raw("CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n"); !strings.HasPrefix(got, "HTTP/1.1 405 ") {
		t.Errorf("CONNECT: %q", got)
	}
	if n := len(g.sink.kind(event.KindRequestDenied)); n != 2 {
		t.Errorf("%d proxy records", n)
	}

	body := strings.Repeat("a", 2000)
	g.raw("POST /latest/user-data HTTP/1.1\r\nHost: x\r\nContent-Length: 2000\r\n\r\n" + body)
	if d := g.last(event.KindSessionInput); d["body_bytes"] != "2000" || len(d["body"]) != recordBody || len(d["body_sha256"]) != 64 || d["body_truncated"] != "" {
		t.Errorf("record: %v", d)
	}
	g.raw(fmt.Sprintf("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", maxBody) + strings.Repeat("a", maxBody))
	if d := g.last(event.KindSessionInput); d["body_bytes"] != strconv.Itoa(maxBody) || d["body_truncated"] != "true" {
		t.Errorf("record: %v %v", d["body_bytes"], d["body_truncated"])
	}
}

// What another decoy shows of the service is what the service says.
func TestReadForAnotherDecoy(t *testing.T) {
	g := start(t, Config{})
	status, body, about := g.e.Read("/latest/meta-data/iam/security-credentials/" + roleName)
	if status != 200 || body != g.get("/latest/"+credentialsPath) || about["asks_for"] != "credentials" || !strings.Contains(body, about["access_key_id"]) || about["access_key_id"] == "" {
		t.Errorf("%d %q %v", status, body, about)
	}
	if status, body, _ := g.e.Read("/nope"); status != 404 || !strings.Contains(body, "404 - Not Found") {
		t.Errorf("%d %q", status, body)
	}
	if status, body, _ := start(t, Config{RequireToken: true}).e.Read("/latest/user-data"); status != 401 || strings.Contains(body, "#!") {
		t.Errorf("without a session token: %d", status)
	}
}

func TestOneRequestToAConnection(t *testing.T) {
	g := start(t, Config{})
	one := "GET /latest/meta-data/mac HTTP/1.1\r\nHost: x\r\n\r\n"
	if got := strings.Count(g.raw(one+one), "HTTP/1.1 "); got != 1 {
		t.Errorf("%d answers", got)
	}
	var closed []map[string]string
	for end := time.Now().Add(5 * time.Second); len(closed) == 0 && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		closed = g.sink.kind(event.KindSessionClose)
	}
	if len(closed) != 1 || closed[0]["reason"] != "server_close" || len(g.sink.kind(event.KindSessionInput)) != 1 {
		t.Errorf("close: %v", closed)
	}
}

// On a cloud machine, answering at the real address would hand made-up keys
// to the machine's own software.
func TestNeverAtARealServicesAddress(t *testing.T) {
	for addr, ok := range map[string]bool{
		"127.0.0.1:80": true, "0.0.0.0:8169": true, ":8169": true, "localhost:0": true, "[::]:80": true, "192.168.1.4:80": true, "[fd00::1]:80": true,
		"169.254.169.254:80": false, "169.254.170.2:80": false, "169.254.0.1:80": false, "[::ffff:169.254.169.254]:80": false, "[fe80::1%en0]:80": false,
		"[fd00:ec2::254]:80": false, "[fd20:ce::254]:80": false, "100.100.100.200:80": false, "[::ffff:100.100.100.200]:80": false, "168.63.129.16:80": false,
		"metadata.google.internal:80": false, "2852039166:80": false, "nope": false,
	} {
		_, err := New(Config{Addr: addr, Identity: testIdentity(7), Sink: &memSink{}})
		if (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
	}
	if _, err := New(Config{Addr: "127.0.0.1:0", Sink: &memSink{}}); err == nil {
		t.Error("made without an identity")
	}
	if _, err := New(Config{Addr: "127.0.0.1:0", Identity: testIdentity(7)}); err == nil {
		t.Error("made without a sink")
	}
}

func TestTheSSHKeyIsOne(t *testing.T) {
	f := strings.Fields(testIdentity(7).sshKey("c"))
	b, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil || len(f) != 3 || f[0] != "ssh-ed25519" || len(b) != 51 || string(b[:19]) != "\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" {
		t.Errorf("%q %v", f, err)
	}
}

// The package answers from memory: nothing in it can reach out, run or read.
func TestThePackageCannotDialOrRun(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 4 {
		t.Fatal(files, err)
	}
	imports := []string{"os", "os/exec", "syscall", "plugin", "net/rpc", "net/smtp", "crypto/tls", "unsafe"}
	allowed := map[string][]string{
		"net":  {"SplitHostPort"},
		"http": {"ResponseWriter", "Request", "MethodGet", "MethodHead", "MethodPut", "MethodConnect", "StatusText", "TimeFormat"},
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
			if p, _ := strconv.Unquote(i.Path.Value); slices.Contains(imports, p) || i.Name != nil {
				t.Errorf("%s imports %s", f, i.Path.Value)
			}
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := s.X.(*ast.Ident); ok {
					if names, ok := allowed[x.Name]; ok && !slices.Contains(names, s.Sel.Name) {
						t.Errorf("%s uses %s.%s", f, x.Name, s.Sel.Name)
					}
				}
			}
			return true
		})
	}
}

func FuzzAnswer(f *testing.F) {
	id := testIdentity(7)
	f.Add("GET", "/latest/meta-data/iam/security-credentials/billing-prod-node", "", "", "")
	f.Add("PUT", "/latest/api/token", "", "60", "")
	f.Add("GET", "/latest/user-data/../meta-data/", id.sessionToken(began.Add(9*time.Hour)), "", "1.2.3.4")
	open, err := New(Config{Addr: "127.0.0.1:0", Identity: id, Sink: &memSink{}})
	if err != nil {
		f.Fatal(err)
	}
	strict, err := New(Config{Addr: "127.0.0.1:0", Identity: id, Sink: &memSink{}, RequireToken: true})
	if err != nil {
		f.Fatal(err)
	}
	now := began.Add(time.Hour)
	f.Fuzz(func(t *testing.T, method, path, tok, ttl, via string) {
		r := httptest.NewRequest("GET", "/", nil)
		r.Method, r.URL = method, &url.URL{Path: path}
		for k, v := range map[string]string{tokenHeader: tok, ttlHeader: ttl, "X-Forwarded-For": via} {
			if v != "" {
				r.Header.Set(k, v)
			}
		}
		for _, e := range []*Emulator{open, strict} {
			d := map[string]string{}
			a := e.answer(r, now, d)
			valid := id.checkToken(tok, now) == "valid"
			if a.status == 200 && a.ttl == 0 && (e == strict || tok != "") && !valid {
				t.Fatalf("%s %q was answered without a token", method, path)
			}
			if a.ttl > 0 && (method != "PUT" || via != "" || id.checkToken(a.body, now) != "valid") {
				t.Fatalf("%s %q gave a token", method, path)
			}
			if d["access_key_id"] != "" && (a.status != 200 || !strings.Contains(a.body, d["access_key_id"]) || d["asks_for"] != "credentials") {
				t.Fatalf("%s %q: %v", method, path, d)
			}
			if _, err := http.ReadResponse(bufio.NewReader(strings.NewReader(a.wire("GET", now, began))), nil); err != nil {
				t.Fatalf("%s %q: %v", method, path, err)
			}
		}
	})
}

func TestWhatIsGivenAwayIsRecorded(t *testing.T) {
	g := start(t, Config{})
	g.get("/latest/user-data")
	if got := g.last(event.KindSessionInput)["gave"]; got != "metadata/backup-db,metadata/registry" {
		t.Errorf("the first-boot script gave %q", got)
	}
	g.do("HEAD", "/latest/user-data")
	if got, there := g.last(event.KindSessionInput)["gave"]; there {
		t.Errorf("a HEAD, whose answer has no body, gave %q", got)
	}
	g.get("/latest/meta-data/mac")
	if got, there := g.last(event.KindSessionInput)["gave"]; there {
		t.Errorf("a network address gave %q", got)
	}
	if _, _, about := g.e.Read("/latest/user-data"); about["gave"] != "metadata/backup-db,metadata/registry" {
		t.Errorf("by way of another decoy: %v", about)
	}
}
