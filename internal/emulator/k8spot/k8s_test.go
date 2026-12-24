package k8spot

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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
	"github.com/harshagv/artex-mirage/internal/kubeapi"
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

func (m *memSink) kind(k event.Kind) (out []event.Event) {
	for _, e := range m.all() {
		if e.Kind == k {
			out = append(out, e)
		}
	}
	return out
}

func (m *memSink) wait(t *testing.T, k event.Kind, n int) []event.Event {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if got := m.kind(k); len(got) >= n {
			return got
		}
	}
	t.Fatalf("want %d %s records, got %v", n, k, m.all())
	return nil
}

// reasons are the request.denied reasons recorded, in order.
func (m *memSink) reasons() (out []string) {
	for _, e := range m.kind(event.KindRequestDenied) {
		out = append(out, e.Detail["reason"])
	}
	return out
}

var testIdentity = sync.OnceValue(func() *Identity {
	b, err := generateIdentity(time.Now(), "srv-prod-01")
	if err != nil {
		panic(err)
	}
	id, err := parseIdentity(b)
	if err != nil {
		panic(err)
	}
	return id
})

type client struct {
	t    *testing.T
	e    *Emulator
	sink *memSink
	base string
	hc   *http.Client
	stop func()
}

func start(t *testing.T, cfg Config) *client {
	t.Helper()
	sink := &memSink{}
	cfg.Sink, cfg.Addr = sink, "127.0.0.1:0"
	if cfg.Identity == nil {
		cfg.Identity = testIdentity()
	}
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = e.Serve(ctx) }()
	<-e.Ready()
	c := &client{t: t, e: e, sink: sink, base: "https://" + e.Addr().String(), hc: newHTTP()}
	c.stop = func() { cancel(); <-done }
	t.Cleanup(c.stop)
	return c
}

func newHTTP() *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}}
}

type reply struct {
	status int
	body   []byte
	header http.Header
	obj    *object
}

func (c *client) do(method, path, body string, headers ...string) reply {
	c.t.Helper()
	r, err := http.NewRequest(method, c.base+path, strings.NewReader(body))
	if err != nil {
		c.t.Fatal(err)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	resp, err := c.hc.Do(r)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	o, _ := decode(b)
	return reply{resp.StatusCode, b, resp.Header, o}
}

func (c *client) want(status int, r reply) reply {
	c.t.Helper()
	if r.status != status {
		c.t.Fatalf("status %d, want %d: %s", r.status, status, r.body)
	}
	return r
}

func names(r reply) (out []string) {
	for _, i := range r.obj.list("items") {
		out = append(out, name(i.(*object)))
	}
	return out
}

func plantedToken(t *testing.T, c *client) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(c.e.cluster.find(t, "secrets", deployerSecret).at("data").str("token"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (c *cluster) find(t *testing.T, resource, n string) *object {
	t.Helper()
	for _, o := range c.objects[resource] {
		if name(o) == n {
			return o
		}
	}
	t.Fatalf("no %s %s", resource, n)
	return nil
}

const evilPod = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"node-shell","namespace":"prod"},"spec":{"hostPID":true,"hostNetwork":true,
"containers":[{"name":"c","image":"evil.example/x:1","command":["nsenter","-t","1"],"args":["sh"],"securityContext":{"privileged":true,"capabilities":{"add":["SYS_ADMIN","NET_RAW"]}}}],
"volumes":[{"name":"h","hostPath":{"path":"/"}}]}}`

func TestIdentityIsKeptAndIsThisInstallationsOwn(t *testing.T) {
	dir := t.TempDir()
	load := func(name string) *Identity {
		id, err := LoadOrCreateIdentity(filepath.Join(dir, name), "srv-prod-01")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, again, b := load("a"), load("a"), load("b")
	if fi, err := os.Stat(filepath.Join(dir, "a")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("identity file: %v %v", fi.Mode(), err)
	}
	if !bytes.Equal(a.TLS.Certificates[0].Certificate[0], again.TLS.Certificates[0].Certificate[0]) || a.password("x") != again.password("x") || a.kid != again.kid {
		t.Error("a restart changed the identity")
	}
	mine, err1 := a.Planted()
	same, err2 := again.Planted()
	theirs, err3 := b.Planted()
	if err1 != nil || err2 != nil || err3 != nil || len(mine) != 3 {
		t.Fatal(err1, err2, err3, len(mine))
	}
	for name, v := range mine {
		if v != same[name] || v == theirs[name] || len(v) < 20 {
			t.Errorf("%s is not this installation's own", name)
		}
	}
	if a.password("x") == b.password("x") || a.uid("x") == b.uid("x") || a.kid == b.kid {
		t.Error("two installations share something planted")
	}
	tok, err := a.sign(claims{Issuer: "i", Subject: deployerUser})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := again.verify(tok, time.Now()); !ok {
		t.Error("a token does not survive a restart")
	}
	if _, ok := b.verify(tok, time.Now()); ok {
		t.Error("one installation accepts another's token")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("left behind: %v", entries)
	}
	if err := os.WriteFile(filepath.Join(dir, "c"), []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateIdentity(filepath.Join(dir, "c"), "h"); err == nil {
		t.Error("a damaged identity was accepted")
	}
}

func TestAnswersAsAnAPIServer(t *testing.T) {
	c := start(t, Config{})
	r := c.want(200, c.do("GET", "/version", ""))
	if r.obj.str("gitVersion") != Version || !strings.HasPrefix(string(r.body), "{\n  \"major\": \"1\",\n") {
		t.Errorf("version: %s", r.body)
	}
	if r.header.Get("Audit-Id") == "" || r.header.Get("Cache-Control") != "no-cache, private" || r.header.Get("X-Kubernetes-Pf-Flowschema-Uid") == "" {
		t.Errorf("headers: %v", r.header)
	}
	// Indented for curl and browsers, compact with a newline for others.
	compact := c.do("GET", "/api", "", "User-Agent", "Go-http-client/2.0").body
	pretty := c.do("GET", "/api", "", "User-Agent", "curl/8.1").body
	if !bytes.HasPrefix(compact, []byte(`{"kind":"APIVersions","versions":["v1"]`)) || compact[len(compact)-1] != '\n' {
		t.Errorf("compact: %s", compact)
	}
	if !bytes.HasPrefix(pretty, []byte("{\n  \"kind\": \"APIVersions\"")) || pretty[len(pretty)-1] == '\n' {
		t.Errorf("pretty: %s", pretty)
	}
	r = c.want(404, c.do("GET", "/api/v1/namespaces/prod/pods/x", ""))
	if want := `{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"pods \"x\" not found","reason":"NotFound","details":{"name":"x","kind":"pods"},"code":404}` + "\n"; string(r.body) != want {
		t.Errorf("not found:\n%s", r.body)
	}
	if r = c.want(404, c.do("GET", "/nope", "")); string(r.body) != "404 page not found\n" {
		t.Errorf("unknown path: %q", r.body)
	}
	// Every resource discovery offers is served.
	for _, k := range resources {
		if !k.reviewOnly && (k.verbs == nil || slices.Contains(k.verbs, "list")) {
			path := "/apis/" + k.group + "/" + k.version + "/" + k.plural
			if k.group == "" {
				path = "/api/v1/" + k.plural
			}
			if r := c.want(200, c.do("GET", path, "")); r.obj.str("kind") != k.kind+"List" {
				t.Errorf("%s: kind %q", path, r.obj.str("kind"))
			}
		}
	}
}

func TestWhatKubectlPrints(t *testing.T) {
	c := start(t, Config{})
	accept := []string{"Accept", "application/json;as=Table;v=v1;g=meta.k8s.io,application/json"}
	for path, cols := range map[string]string{
		"/api/v1/nodes":                   "Name Status Roles Age Version",
		"/api/v1/pods":                    "Name Ready Status Restarts Age",
		"/api/v1/namespaces/prod/secrets": "Name Type Data Age",
		"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings": "Name Role Age",
		"/apis/storage.k8s.io/v1/storageclasses":                 "Name Provisioner ReclaimPolicy VolumeBindingMode AllowVolumeExpansion Age",
	} {
		r := c.want(200, c.do("GET", path, "", accept...))
		var got []string
		for _, d := range r.obj.list("columnDefinitions") {
			if d := d.(*object); integer(d.get("priority")) == 0 {
				got = append(got, d.str("name"))
			}
		}
		if r.obj.str("kind") != "Table" || strings.Join(got, " ") != cols {
			t.Errorf("%s: %s %v", path, r.obj.str("kind"), got)
		}
		for _, row := range r.obj.list("rows") {
			if n := len(row.(*object).list("cells")); n != len(r.obj.list("columnDefinitions")) {
				t.Errorf("%s: %d cells for %d columns", path, n, len(r.obj.list("columnDefinitions")))
			}
		}
	}
	for d, want := range map[time.Duration]string{
		-5 * time.Second: "<invalid>", 0: "0s", 119 * time.Second: "119s", 125 * time.Second: "2m5s", 9 * time.Minute: "9m",
		170 * time.Minute: "170m", 3*time.Hour + 5*time.Minute: "3h5m", 47 * time.Hour: "47h", 50 * time.Hour: "2d2h", 97 * day: "97d", 800 * day: "2y70d", 4000 * day: "10y",
	} {
		if got := humanDuration(d); got != want {
			t.Errorf("humanDuration(%v) = %s, want %s", d, got, want)
		}
	}
}

func TestSelectors(t *testing.T) {
	c := start(t, Config{})
	for query, want := range map[string]int{
		"labelSelector=app%3Dbilling-api":              2,
		"labelSelector=app+in+(billing-api,x)":         2,
		"labelSelector=app!%3Dbilling-api":             1,
		"labelSelector=app+notin+(billing-api)":        1,
		"labelSelector=!app":                           0,
		"labelSelector=pod-template-hash":              3,
		"fieldSelector=status.phase%3DRunning":         3,
		"fieldSelector=status.phase!%3DRunning":        0,
		"fieldSelector=spec.nodeName%3D%3Dsrv-prod-01": 3,
	} {
		if got := names(c.want(200, c.do("GET", "/api/v1/namespaces/prod/pods?"+query, ""))); len(got) != want {
			t.Errorf("%s: %v, want %d", query, got, want)
		}
	}
	for _, query := range []string{"fieldSelector=spec.color%3Dred", "fieldSelector=nothing", "labelSelector=a+b+c"} {
		c.want(400, c.do("GET", "/api/v1/pods?"+query, ""))
	}
}

func TestAStolenTokenIsRecognised(t *testing.T) {
	c := start(t, Config{DenyAnonymous: true})
	tok := plantedToken(t, c)
	for range 3 {
		c.want(200, c.do("GET", "/api/v1/secrets", "", "Authorization", "Bearer "+tok))
	}
	got := c.sink.kind(event.KindAuthAttempt)
	if len(got) != 1 {
		t.Fatalf("one credential on one connection, %d records", len(got))
	}
	d := got[0].Detail
	if d["accepted"] != "true" || d["issued_here"] != "true" || d["user"] != deployerUser || d["token_sha256"] != hash([]byte(tok)) {
		t.Errorf("record: %v", d)
	}
	for _, e := range c.sink.all() {
		if b, _ := json.Marshal(e); bytes.Contains(b, []byte(tok)) {
			t.Errorf("%s keeps the planted token itself", e.Kind)
		}
	}

	// Someone else's token, an altered one, and a password.
	c.want(401, c.do("GET", "/version", "", "Authorization", "Bearer "+tok[:len(tok)-8]+"AAAAAAAA"))
	r := c.want(401, c.do("GET", "/version", "", "Authorization", "Bearer foreign"))
	if r.header.Get("X-Kubernetes-Pf-Flowschema-Uid") != "" || r.obj.str("message") != "Unauthorized" {
		t.Errorf("401: %v %s", r.header, r.body)
	}
	c.want(200, c.do("GET", "/version", "", "Authorization", "Basic "+b64("root:toor")))
	got = c.sink.kind(event.KindAuthAttempt)
	if len(got) != 4 {
		t.Fatalf("%d records", len(got))
	}
	if d := got[2].Detail; d["accepted"] != "false" || d["issued_here"] != "false" || d["token"] != "foreign" {
		t.Errorf("foreign token: %v", d)
	}
	if d := got[3].Detail; d["method"] != "password" || d["user"] != "root" || d["password"] != "toor" || d["accepted"] != "false" {
		t.Errorf("basic: %v", d)
	}
}

func TestDenyAnonymousAnswersAsAStockCluster(t *testing.T) {
	c := start(t, Config{DenyAnonymous: true})
	for _, p := range []string{"/version", "/healthz", "/livez", "/readyz", "/api/v1/namespaces/kube-public/configmaps/cluster-info"} {
		c.want(200, c.do("GET", p, ""))
	}
	for p, message := range map[string]string{
		"/":                              `forbidden: User "system:anonymous" cannot get path "/"`,
		"/apis":                          `forbidden: User "system:anonymous" cannot get path "/apis"`,
		"/api/v1/pods":                   `pods is forbidden: User "system:anonymous" cannot list resource "pods" in API group "" at the cluster scope`,
		"/apis/apps/v1/deployments":      `deployments.apps is forbidden: User "system:anonymous" cannot list resource "deployments" in API group "apps" at the cluster scope`,
		"/api/v1/namespaces/a/secrets/b": `secrets "b" is forbidden: User "system:anonymous" cannot get resource "secrets" in API group "" in the namespace "a"`,
		"/api/v1/namespaces/kube-public/configmaps/kube-root-ca.crt": `configmaps "kube-root-ca.crt" is forbidden: User "system:anonymous" cannot get resource "configmaps" in API group "" in the namespace "kube-public"`,
	} {
		r := c.want(403, c.do("GET", p, ""))
		if r.obj.str("message") != message || r.header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s:\n got %s\nwant %s", p, r.obj.str("message"), message)
		}
	}
	// A refused attempt says as much as one that seemed to work.
	c.want(403, c.do("POST", "/api/v1/namespaces/prod/pods", evilPod))
	c.want(403, c.do("POST", "/api/v1/namespaces/prod/pods/x/exec?command=id", ""))
	c.want(403, c.do("GET", "/version", "", "Impersonate-User", "system:admin"))
	if got := strings.Join(c.sink.reasons(), " "); got != "k8s_deploy_container k8s_host_escape k8s_exec" {
		t.Errorf("reasons: %s", got)
	}
	if len(c.e.store.byKey) != 0 {
		t.Error("a refused pod was kept")
	}
}

func TestAPodIsRecordedAndNeverRuns(t *testing.T) {
	c := start(t, Config{})
	r := c.want(201, c.do("POST", "/api/v1/namespaces/prod/pods", evilPod))
	if r.obj.at("status").str("phase") != "Pending" || r.obj.at("spec").str("serviceAccountName") != "default" || r.obj.at("spec").str("nodeName") != "" {
		t.Errorf("created: %s", r.body)
	}
	denied := c.sink.kind(event.KindRequestDenied)
	if got := strings.Join(c.sink.reasons(), " "); got != "k8s_deploy_container k8s_host_escape" {
		t.Fatalf("reasons: %s", got)
	}
	for k, want := range map[string]string{
		"images": "evil.example/x:1", "commands": "nsenter -t 1 sh", "escape": "hostPID privileged capability:SYS_ADMIN hostPath:/",
		"host_network": "true", "name": "node-shell", "namespace": "prod", "user": anonymousUser,
	} {
		if got := denied[1].Detail[k]; got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	c.want(409, c.do("POST", "/api/v1/namespaces/prod/pods", evilPod))
	if got := names(c.do("GET", "/api/v1/namespaces/prod/pods", "")); !slices.Contains(got, "node-shell") {
		t.Errorf("not there afterwards: %v", got)
	}

	// Time passes; it is never more than waiting for its image. It is counted
	// from the pod's own time, which has no fraction of a second.
	created, err := time.Parse(time.RFC3339, r.obj.at("metadata").str("creationTimestamp"))
	if err != nil {
		t.Fatal(err)
	}
	for after, want := range map[time.Duration]string{time.Second: "Pending", 10 * time.Second: "ContainerCreating", time.Minute: "ImagePullBackOff", 20 * time.Hour: "ImagePullBackOff"} {
		q := testCall(c.e, "127.0.0.1", "GET", "/api/v1/namespaces/prod/pods/node-shell", "", "")
		q.now = created.Add(after)
		o := q.find(findResource("", "v1", "pods"), "prod", "node-shell")
		if row := podRow(o, q.now); row[2] != want || row[1] != "0/1" {
			t.Errorf("after %v: %v", after, row)
		}
	}

	r = c.want(200, c.do("DELETE", "/api/v1/namespaces/prod/pods/node-shell", ""))
	if r.obj.at("metadata").str("deletionTimestamp") == "" {
		t.Errorf("deleted: %s", r.body)
	}
	c.want(404, c.do("GET", "/api/v1/namespaces/prod/pods/node-shell", ""))
}

func TestOneSourceDoesNotSeeAnothersChanges(t *testing.T) {
	c := start(t, Config{})
	c.want(201, c.do("POST", "/api/v1/namespaces/prod/pods", evilPod))
	c.want(200, c.do("DELETE", "/api/v1/namespaces/prod/secrets/registry-credentials", ""))
	c.want(200, c.do("DELETE", "/api/v1/namespaces/kube-flannel", ""))
	c.want(403, c.do("DELETE", "/api/v1/namespaces/kube-system", ""))
	pods, secrets := findResource("", "v1", "pods"), findResource("", "v1", "secrets")
	// The other one has changed something too.
	theirs := testCall(c.e, "192.0.2.9", "POST", "/api/v1/namespaces/prod/pods", "", strings.Replace(evilPod, "node-shell", "theirs", 1))
	if a := theirs.answer(false); a.status != 201 {
		t.Fatal(a.status)
	}
	mine, other := testCall(c.e, "127.0.0.1", "GET", "/", "", ""), testCall(c.e, "192.0.2.9", "GET", "/", "", "")
	if mine.find(pods, "prod", "theirs") != nil || other.find(pods, "prod", "theirs") == nil {
		t.Error("the other source's pod is in the wrong place")
	}
	if mine.find(pods, "prod", "node-shell") == nil || mine.find(secrets, "prod", "registry-credentials") != nil || len(mine.items(pods, "kube-flannel")) != 0 {
		t.Error("the source does not see its own changes")
	}
	if other.find(pods, "prod", "node-shell") != nil || other.find(secrets, "prod", "registry-credentials") == nil || len(other.items(pods, "kube-flannel")) != 1 {
		t.Error("another source sees them")
	}
}

func TestABackdoorAccountWorksAsItWould(t *testing.T) {
	c := start(t, Config{})
	c.want(201, c.do("POST", "/api/v1/namespaces/default/serviceaccounts", `{"kind":"ServiceAccount","apiVersion":"v1","metadata":{"name":"bd"}}`))
	r := c.want(201, c.do("POST", "/api/v1/namespaces/default/serviceaccounts/bd/token", `{"spec":{"expirationSeconds":600}}`))
	tok := r.obj.at("status").str("token")
	auth := []string{"Authorization", "Bearer " + tok}
	c.want(403, c.do("GET", "/api/v1/secrets", "", auth...))
	c.want(201, c.do("POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", `{"kind":"ClusterRoleBinding","apiVersion":"rbac.authorization.k8s.io/v1","metadata":{"name":"bd"},
		"subjects":[{"kind":"ServiceAccount","name":"bd","namespace":"default"}],"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cluster-admin"}}`))
	c.want(200, c.do("GET", "/api/v1/secrets", "", auth...))
	if got := strings.Join(c.sink.reasons(), " "); got != "k8s_write k8s_token_request k8s_rbac_write" {
		t.Errorf("reasons: %s", got)
	}
	last := c.sink.kind(event.KindRequestDenied)[2].Detail
	if last["role"] != "ClusterRole/cluster-admin" || last["subjects"] != "ServiceAccount:default/bd" {
		t.Errorf("binding: %v", last)
	}
	if _, ok := c.e.cfg.Identity.verify(tok, time.Now().Add(601*time.Second)); ok {
		t.Error("the token does not expire")
	}
	c.want(422, c.do("POST", "/api/v1/namespaces/default/serviceaccounts/bd/token", `{"spec":{"expirationSeconds":60}}`))
	c.want(200, c.do("DELETE", "/api/v1/namespaces/default/serviceaccounts/bd", ""))
	c.want(401, c.do("GET", "/api/v1/secrets", "", auth...))
}

func TestReviews(t *testing.T) {
	c := start(t, Config{})
	const authz = "/apis/authorization.k8s.io/v1/"
	ask := `{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","spec":{"resourceAttributes":{"verb":"*","resource":"*","group":"*"}}}`
	r := c.want(201, c.do("POST", authz+"selfsubjectaccessreviews", ask))
	if s := r.obj.at("status"); !s.flag("allowed") || s.str("reason") != `RBAC: allowed by ClusterRoleBinding "cluster-system-anonymous" of ClusterRole "cluster-admin" to User "system:anonymous"` {
		t.Errorf("can-i: %s", r.body)
	}
	other := strings.Replace(ask, `"spec":{`, `"spec":{"user":"nobody",`, 1)
	if r = c.want(201, c.do("POST", authz+"subjectaccessreviews", other)); r.obj.at("status").flag("allowed") {
		t.Errorf("nobody is allowed: %s", r.body)
	}
	if r = c.want(201, c.do("POST", authz+"selfsubjectrulesreviews", `{"spec":{"namespace":"prod"}}`)); len(r.obj.at("status").list("resourceRules")) == 0 {
		t.Errorf("rules: %s", r.body)
	}
	if r = c.want(201, c.do("POST", "/apis/authentication.k8s.io/v1/selfsubjectreviews", `{}`)); r.obj.at("status", "userInfo").str("username") != anonymousUser {
		t.Errorf("whoami: %s", r.body)
	}
	token := `{"spec":{"token":"` + plantedToken(t, c) + `"}}`
	if r = c.want(201, c.do("POST", "/apis/authentication.k8s.io/v1/tokenreviews", token)); r.obj.at("status", "user").str("username") != deployerUser {
		t.Errorf("token review: %s", r.body)
	}
	c.want(422, c.do("POST", authz+"selfsubjectaccessreviews", `{"spec":{}}`))
	c.want(405, c.do("GET", authz+"selfsubjectaccessreviews", ""))
	r = c.want(200, c.do("GET", "/api/v1/nodes", "", "Impersonate-User", "system:admin", "Impersonate-Group", "system:masters"))
	in := c.sink.kind(event.KindSessionInput)
	if d := in[len(in)-1].Detail; d["user"] != "system:admin" || d["impersonated_by"] != anonymousUser {
		t.Errorf("impersonation: %v", d)
	}
}

func TestNothingGoesThroughTheKubelet(t *testing.T) {
	c := start(t, Config{})
	pod := "/api/v1/namespaces/prod/pods/" + names(c.do("GET", "/api/v1/namespaces/prod/pods", ""))[0]
	r := c.want(500, c.do("POST", pod+"/exec?command=sh&command=-c&command=id&container=api&tty=true", ""))
	if r.obj.str("message") != "error dialing backend: remote error: tls: internal error" {
		t.Errorf("exec: %s", r.body)
	}
	c.want(500, c.do("GET", pod+"/attach", ""))
	c.want(500, c.do("POST", pod+"/portforward?ports=80", ""))
	if r = c.want(500, c.do("GET", pod+"/log", "")); !strings.Contains(r.obj.str("message"), "/containerLogs/prod/") {
		t.Errorf("log: %s", r.body)
	}
	c.want(503, c.do("GET", "/api/v1/nodes/srv-prod-01/proxy/run/prod/x/y?cmd=id", ""))
	c.want(503, c.do("GET", "/api/v1/namespaces/prod/services/billing-api/proxy/admin", ""))
	c.want(404, c.do("POST", "/api/v1/namespaces/prod/pods/nope/exec?command=id", ""))
	c.want(404, c.do("GET", pod+"/nope", ""))
	d := c.sink.kind(event.KindRequestDenied)
	if got := strings.Join(c.sink.reasons(), " "); got != "k8s_exec k8s_exec k8s_port_forward k8s_proxy_not_dialed k8s_proxy_not_dialed k8s_exec" {
		t.Fatalf("reasons: %s", got)
	}
	if d[0].Detail["command"] != "sh -c id" || d[0].Detail["container"] != "api" || d[3].Detail["path"] != "/run/prod/x/y" {
		t.Errorf("details: %v %v", d[0].Detail, d[3].Detail)
	}
}

func TestChangingWhatIsThere(t *testing.T) {
	c := start(t, Config{})
	const dep = "/apis/apps/v1/namespaces/prod/deployments/billing-api"
	before := c.do("GET", dep, "").obj
	patch := `{"metadata":{"uid":"stolen","labels":{"x":"y"}},"spec":{"template":{"spec":{"hostPID":true}}}}`
	r := c.want(200, c.do("PATCH", dep, patch, "Content-Type", "application/strategic-merge-patch+json"))
	if m := r.obj.at("metadata"); m.str("uid") != before.at("metadata").str("uid") || m.at("labels").str("app") != "billing-api" || m.at("labels").str("x") != "y" {
		t.Errorf("patched: %s", r.body)
	}
	if got := strings.Join(c.sink.reasons(), " "); got != "k8s_deploy_container k8s_host_escape" {
		t.Errorf("reasons: %s", got)
	}
	r = c.want(200, c.do("PATCH", dep+"/scale", `{"spec":{"replicas":9}}`, "Content-Type", "application/merge-patch+json"))
	if integer(r.obj.at("spec").get("replicas")) != 9 || replicas(c.do("GET", dep, "").obj.at("spec")) != 9 {
		t.Errorf("scaled: %s", r.body)
	}
	full := c.do("GET", dep, "").body
	c.want(200, c.do("PUT", dep, string(full)))
	c.want(404, c.do("PUT", dep+"x", string(full)))
	c.want(405, c.do("PUT", "/api/v1/pods", string(full)))
	// Server-side apply makes what is not there.
	c.want(201, c.do("PATCH", "/api/v1/namespaces/prod/pods/node-shell?fieldManager=k", evilPod, "Content-Type", "application/apply-patch+yaml"))
	c.want(422, c.do("PATCH", dep, `[{"op":"remove","path":"/spec"}]`, "Content-Type", "application/json-patch+json"))
	// dry-run keeps nothing.
	c.want(201, c.do("POST", "/api/v1/namespaces?dryRun=All", `{"kind":"Namespace","apiVersion":"v1","metadata":{"name":"dry"}}`))
	c.want(404, c.do("GET", "/api/v1/namespaces/dry", ""))
	if r = c.want(200, c.do("DELETE", "/api/v1/namespaces/prod/pods?labelSelector=app%3Dbilling-api", "")); len(names(r)) != 2 {
		t.Errorf("deletecollection: %v", names(r))
	}
}

func TestBadObjectsAreRefusedInTheServersWords(t *testing.T) {
	c := start(t, Config{})
	const pods = "/api/v1/namespaces/default/pods"
	for _, tc := range []struct {
		path, body string
		status     int
		message    string
	}{
		{pods, `{"kind":"Pod","apiVersion":"v1","metadata":{"name":"x"},"spec":{}}`, 422, `Pod "x" is invalid: spec.containers: Required value`},
		{pods, `{"kind":"Pod","apiVersion":"v1","metadata":{"name":"x"},"spec":{"containers":[{"name":"a"}]}}`, 422, `Pod "x" is invalid: spec.containers[0].image: Required value`},
		{pods, `{"kind":"Pod","apiVersion":"v1","metadata":{"name":"x"},"spec":{"containers":[3]}}`, 400, "cannot unmarshal"},
		{pods, `{"kind":"Pod","apiVersion":"v1","spec":{"containers":[{"name":"a","image":"b"}]}}`, 422, "name or generateName is required"},
		{pods, `{"kind":"Pod","apiVersion":"v1","metadata":{"name":"../x"},"spec":{"containers":[{"name":"a","image":"b"}]}}`, 422, "a lowercase RFC 1123 subdomain"},
		{pods, `{"kind":"Pod","apiVersion":"v1","metadata":{"name":"x","namespace":"prod"}}`, 400, "the namespace of the provided object does not match"},
		{pods, `{"metadata":{}}`, 422, `Pod "" is invalid: [metadata.name: Required value: name or generateName is required, spec.containers: Required value]`},
		{pods, `{"kind":"Secret","apiVersion":"v1"}`, 400, "cannot be handled as a Pod"},
		{pods, `{"kind":`, 400, "json parse error"},
		{pods, `[]`, 400, "json parse error"},
		{pods, `{}{}`, 400, "json parse error"},
		{pods, `{"a":` + strings.Repeat("[", 5000) + strings.Repeat("]", 5000) + "}", 400, "exceeded max depth"},
		{"/api/v1/namespaces/nope/pods", strings.Replace(evilPod, `"namespace":"prod"`, `"namespace":"nope"`, 1), 404, `namespaces "nope" not found`},
		{"/api/v1/pods", evilPod, 405, "does not allow this method"},
	} {
		if r := c.do("POST", tc.path, tc.body); r.status != tc.status || !strings.Contains(r.obj.str("message"), tc.message) {
			t.Errorf("%s %.60s: %d %s", tc.path, tc.body, r.status, r.body)
		}
	}
	r := c.want(201, c.do("POST", pods, `{"kind":"Pod","apiVersion":"v1","metadata":{"generateName":"x-"},"spec":{"containers":[{"name":"a","image":"b"}]}}`))
	if n := name(r.obj); len(n) != 7 || !strings.HasPrefix(n, "x-") {
		t.Errorf("generated name %q", n)
	}
	// YAML is not read, and what it plainly says is still recorded.
	n := len(c.sink.reasons())
	c.want(415, c.do("POST", pods, "kind: Pod\nspec:\n  hostPID: true\n  containers:\n  - securityContext:\n      privileged: true\n", "Content-Type", "application/yaml"))
	d := c.sink.kind(event.KindRequestDenied)[n:]
	if len(d) != 2 || d[1].Detail["reason"] != "k8s_host_escape" || d[1].Detail["escape"] != "hostPID privileged" {
		t.Errorf("yaml: %v", d)
	}
}

// --- protobuf ---------------------------------------------------------------

func pb(num int, v any) []byte {
	switch v := v.(type) {
	case int:
		return binary.AppendUvarint(binary.AppendUvarint(nil, uint64(num)<<3), uint64(v))
	case string:
		return append(binary.AppendUvarint(binary.AppendUvarint(nil, uint64(num)<<3|2), uint64(len(v))), v...)
	case []byte:
		return pb(num, string(v))
	}
	panic("pb")
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func envelope(apiVersion, kind string, raw []byte) string {
	return protoMagic + string(cat(pb(1, cat(pb(1, apiVersion), pb(2, kind))), pb(2, raw), pb(3, ""), pb(4, "")))
}

func TestProtobufIsReadAsTheJSONItStandsFor(t *testing.T) {
	c := start(t, Config{})
	container := cat(pb(1, "c"), pb(2, "evil"), pb(3, "sh"), pb(3, "-c"), pb(12, "lifecycle"), pb(15, cat(pb(1, pb(1, "SYS_ADMIN")), pb(2, 1))))
	label := cat(pb(1, "k"), pb(2, "v"))
	meta := func(n string) []byte {
		return pb(1, cat(pb(1, n), pb(2, ""), pb(8, ""), pb(11, label)))
	}
	spec := cat(pb(1, cat(pb(1, "h"), pb(2, pb(1, cat(pb(1, "/"), pb(2, "")))))), pb(2, container), pb(11, 0), pb(12, 1))
	dep := envelope("apps/v1", "Deployment", cat(meta("d"), pb(2, cat(pb(1, 2), pb(2, pb(1, label)), pb(3, cat(pb(1, pb(11, label)), pb(2, spec))))), pb(3, "")))
	r := c.want(201, c.do("POST", "/apis/apps/v1/namespaces/prod/deployments", dep, "Content-Type", protobufType))
	if r.obj.at("metadata", "labels").str("k") != "v" || replicas(r.obj.at("spec")) != 2 {
		t.Errorf("created: %s", r.body)
	}
	if got := strings.Join(c.sink.reasons(), " "); got != "k8s_deploy_container k8s_host_escape" {
		t.Errorf("reasons: %s", got)
	}
	if d := c.sink.kind(event.KindRequestDenied)[1].Detail; d["escape"] != "hostPID privileged capability:SYS_ADMIN hostPath:/" || d["commands"] != "sh -c" {
		t.Errorf("inspected: %v", d)
	}
	in := c.sink.kind(event.KindSessionInput)[0].Detail
	if !strings.HasPrefix(in["body"], `{"kind":"Deployment","apiVersion":"apps/v1","metadata":{"name":"d"`) || in["body_encoding"] != "protobuf" || in["body_unread_fields"] != "Container.12" {
		t.Errorf("body: %v", in)
	}
	for _, bad := range []string{"", "k8s", "k8s\x00\xff", protoMagic + "\x12\xff\xff\xff\xff\x0f", envelope("v1", "Nope", nil), envelope("apps/v1", "Deployment", []byte("\x0a\x05a")), envelope("apps/v1", "Deployment", pb(2, 7))} {
		c.want(400, c.do("POST", "/apis/apps/v1/namespaces/prod/deployments", bad, "Content-Type", protobufType))
	}
}

func TestTheSchemaRefersOnlyToWhatItHas(t *testing.T) {
	for name, fields := range schema {
		for _, f := range fields {
			if len(f.typ) > 1 && schema[f.typ] == nil || f.typ == "" || f.num == 0 {
				t.Errorf("%s.%s: type %q, number %d", name, f.name, f.typ, f.num)
			}
		}
	}
	for _, k := range resources {
		if k.reviewOnly || isWorkload(k.kind) && k.kind != "ReplicationController" || k.group == rbacGroup {
			group, _, _ := strings.Cut(k.group, ".")
			if schema[strings.TrimPrefix(group+"."+k.kind, ".")] == nil {
				t.Errorf("a client may send a %s as protobuf, and it could not be read", k.kind)
			}
		}
	}
}

// --- the connection ---------------------------------------------------------

func (c *client) dial(proto string) *tls.Conn {
	c.t.Helper()
	conn, err := tls.Dial("tcp", c.e.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{proto}})
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	return conn
}

func (c *client) closed() map[string]string {
	c.t.Helper()
	return c.sink.wait(c.t, event.KindSessionClose, 1)[0].Detail
}

func TestTheCertificateIsKubeadms(t *testing.T) {
	c := start(t, Config{})
	for _, proto := range []string{"h2", "http/1.1"} {
		conn := c.dial(proto)
		st := conn.ConnectionState()
		if st.NegotiatedProtocol != proto || len(st.PeerCertificates) != 1 {
			t.Fatalf("alpn %q, %d certificates", st.NegotiatedProtocol, len(st.PeerCertificates))
		}
		crt := st.PeerCertificates[0]
		if crt.Subject.CommonName != "kube-apiserver" || crt.Issuer.CommonName != "kubernetes" || crt.VerifyHostname("srv-prod-01") != nil || crt.VerifyHostname(serviceIP) != nil {
			t.Errorf("certificate: %v from %v", crt.Subject, crt.Issuer)
		}
	}
}

func TestNotTLSAndNotHTTP(t *testing.T) {
	for name, tc := range map[string]struct{ send, answer, errText, reason string }{
		"plain http": {"GET / HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n", "http_on_https_port", "bad_request"},
		"garbage":    {"\x03\x00\x00\x13\x0e\xe0", "", "tls: first record does not look like a TLS handshake", "tls_failed"},
	} {
		t.Run(name, func(t *testing.T) {
			c := start(t, Config{})
			conn, err := net.Dial("tcp", c.e.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.WriteString(conn, tc.send)
			if got, _ := io.ReadAll(conn); tc.answer != "" && string(got) != tc.answer {
				t.Errorf("answer %q", got)
			}
			if d := c.closed(); d["reason"] != tc.reason {
				t.Errorf("close: %v", d)
			}
			if d := c.sink.kind(event.KindProtocolError); len(d) != 1 || d[0].Detail["error"] != tc.errText || d[0].Detail["phase"] != "handshake" {
				t.Errorf("records: %v", d)
			}
		})
	}
	t.Run("malformed request", func(t *testing.T) {
		c := start(t, Config{})
		conn := c.dial("http/1.1")
		_, _ = io.WriteString(conn, "GET /version HTTP/1.1\r\nHost: a\r\n\r\n")
		br := bufio.NewReader(conn)
		if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != 200 {
			t.Fatal(resp, err)
		} else {
			_, _ = io.Copy(io.Discard, resp.Body)
		}
		_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n")
		if got, _ := io.ReadAll(br); !strings.HasPrefix(string(got), "HTTP/1.1 400 Bad Request\r\n") {
			t.Errorf("answer %q", got)
		}
		if d := c.closed(); d["reason"] != "bad_request" {
			t.Errorf("close: %v", d)
		}
		if d := c.sink.kind(event.KindProtocolError); len(d) != 1 || d[0].Detail["error"] != "malformed_request" || d[0].Detail["status"] != "400" ||
			!strings.Contains(d[0].Detail["first_bytes"], `Host: a\r\nHost: b`) {
			t.Errorf("records: %v", d)
		}
	})
	t.Run("port scan", func(t *testing.T) {
		c := start(t, Config{})
		conn, err := net.Dial("tcp", c.e.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if d := c.closed(); d["reason"] != "client_closed" || len(c.sink.kind(event.KindProtocolError)) != 0 {
			t.Errorf("records: %v", c.sink.all())
		}
	})
}

func TestLimits(t *testing.T) {
	t.Run("body", func(t *testing.T) {
		c := start(t, Config{MaxBodyBytes: 1000})
		r := c.want(413, c.do("POST", "/api/v1/namespaces/prod/pods", evilPod+strings.Repeat(" ", 1000)))
		if r.obj.str("reason") != "RequestEntityTooLarge" {
			t.Errorf("answer: %s", r.body)
		}
		if d := c.sink.kind(event.KindSessionInput)[0].Detail; d["body_bytes"] != "1000" {
			t.Errorf("read %s bytes", d["body_bytes"])
		}
	})
	t.Run("requests", func(t *testing.T) {
		c := start(t, Config{MaxRequests: 3})
		for range 4 {
			c.want(200, c.do("GET", "/version", ""))
		}
		if d := c.closed(); d["reason"] != "max_requests" {
			t.Errorf("close: %v", d)
		}
		if opened := len(c.sink.kind(event.KindSessionOpen)); opened != 2 {
			t.Errorf("%d connections for 4 requests, 3 to each", opened)
		}
	})
	t.Run("requests at once", func(t *testing.T) {
		c := start(t, Config{MaxRequests: 3})
		c.want(200, c.do("GET", "/version", "")) // one connection, to share
		var wg sync.WaitGroup
		for range 30 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if resp, err := c.hc.Get(c.base + "/version"); err == nil {
					resp.Body.Close()
				}
			}()
		}
		wg.Wait()
		per := map[string]int{}
		for _, e := range c.sink.kind(event.KindSessionInput) {
			if per[e.SessionID]++; per[e.SessionID] > 3 {
				t.Fatalf("%s was answered more than 3 times", e.SessionID)
			}
		}
	})
	t.Run("input budget", func(t *testing.T) {
		c := start(t, Config{MaxInputBytes: 4000})
		conn := c.dial("http/1.1")
		_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nX: "+strings.Repeat("a", 8000))
		_, _ = io.ReadAll(conn)
		if d := c.closed(); d["reason"] != "session_input_budget_exhausted" || d["bytes_in"] != "4000" {
			t.Errorf("close: %v", d)
		}
	})
	t.Run("idle", func(t *testing.T) {
		c := start(t, Config{IdleTimeout: 50 * time.Millisecond})
		c.want(200, c.do("GET", "/version", ""))
		if d := c.closed(); d["reason"] != "server_close" {
			t.Errorf("HTTP/2: %v", d)
		}
		c = start(t, Config{IdleTimeout: 50 * time.Millisecond})
		_, _ = io.WriteString(c.dial("http/1.1"), "GET /version HTTP/1.1\r\nHost: a\r\n\r\n")
		if d := c.closed(); d["reason"] != "idle_timeout" || len(c.sink.kind(event.KindProtocolError)) != 0 {
			t.Errorf("HTTP/1.1: %v", c.sink.all())
		}
	})
	t.Run("half a request", func(t *testing.T) {
		c := start(t, Config{})
		conn := c.dial("http/1.1")
		_, _ = io.WriteString(conn, "GET /version HTTP/1.1\r\nHo")
		conn.Close()
		c.closed()
		if d := c.sink.kind(event.KindProtocolError); len(d) != 1 {
			t.Errorf("records: %v", c.sink.all())
		}
	})
	t.Run("silent handshake", func(t *testing.T) {
		c := start(t, Config{HandshakeTimeout: 50 * time.Millisecond})
		conn, err := net.Dial("tcp", c.e.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if d := c.closed(); d["reason"] != "tls_failed" {
			t.Errorf("close: %v", d)
		}
	})
	t.Run("a watch does not outlive the session", func(t *testing.T) {
		c := start(t, Config{MaxSessionDuration: 300 * time.Millisecond})
		begin := time.Now()
		resp, err := c.hc.Get(c.base + "/api/v1/pods?watch=true&timeoutSeconds=60")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if n := bytes.Count(b, []byte(`{"type":"ADDED"`)); n != 11 {
			t.Errorf("%d events", n)
		}
		if d := c.closed(); d["reason"] != "deadline" || time.Since(begin) > 5*time.Second {
			t.Errorf("close after %v: %v", time.Since(begin), d)
		}
	})
	// HTTP/2 compresses headers: a header sent once can be repeated for a
	// byte. What is written down must not grow with what it stands for.
	t.Run("record size", func(t *testing.T) {
		c := start(t, Config{})
		var h []string
		for i := range 60 {
			h = append(h, fmt.Sprintf("X-Pad-%d", i), strings.Repeat("a", 900))
		}
		c.want(404, c.do("GET", "/"+strings.Repeat("a", 5000), "", h...))
		b, _ := json.Marshal(c.sink.kind(event.KindSessionInput)[0])
		if !bytes.Contains(b, []byte("headers_truncated")) || len(b) > 12<<10 {
			t.Errorf("the record is %d bytes", len(b))
		}
	})
}

func TestTheCloseIsTheLastRecord(t *testing.T) {
	c := start(t, Config{})
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			path := "/api/v1/pods"
			if i%2 == 0 {
				path += "?watch=true"
			}
			if resp, err := c.hc.Get(c.base + path); err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}()
	}
	c.sink.wait(t, event.KindSessionInput, 20)
	begin := time.Now()
	c.stop()
	if d := time.Since(begin); d > 3*time.Second {
		t.Errorf("shutting down took %v with watches open", d)
	}
	wg.Wait()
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

// A client that leaves while its request is still being written down.
func TestTheCloseWaitsForASlowRecord(t *testing.T) {
	sink, release, waiting := &memSink{}, make(chan struct{}), make(chan struct{})
	slow := event.SinkFunc(func(e event.Event) error {
		if e.Kind == event.KindSessionInput {
			close(waiting)
			<-release
		}
		return sink.Append(e)
	})
	e, err := New(Config{Identity: testIdentity(), Sink: slow, Addr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = e.Serve(ctx) }()
	defer func() { cancel(); <-done }()
	<-e.Ready()
	c := &client{t: t, e: e, sink: sink}
	conn := c.dial("h2")
	// The preface, empty settings, and GET / with an indexed :method, :path
	// and :scheme.
	_, _ = io.WriteString(conn, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"+
		"\x00\x00\x03\x01\x05\x00\x00\x00\x01\x82\x84\x87")
	<-waiting
	conn.Close()
	time.Sleep(200 * time.Millisecond)
	if n := len(sink.kind(event.KindSessionClose)); n != 0 {
		t.Error("the close was recorded first")
	}
	close(release)
	sink.wait(t, event.KindSessionClose, 1)
	if all := sink.all(); all[len(all)-2].Kind != event.KindSessionInput {
		t.Errorf("records: %v", all)
	}
}

func TestAClientCertificateIsRecordedAndRefused(t *testing.T) {
	c := start(t, Config{})
	c.hc.Transport.(*http.Transport).TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &testIdentity().TLS.Certificates[0], nil
	}
	c.want(401, c.do("GET", "/version", ""))
	d := c.sink.kind(event.KindAuthAttempt)[0].Detail
	if d["method"] != "certificate" || d["user"] != "kube-apiserver" || d["issuer"] != "kubernetes" || d["accepted"] != "false" {
		t.Errorf("record: %v", d)
	}
}

// --- the store --------------------------------------------------------------

func TestTheStoreIsBounded(t *testing.T) {
	s, now := newStore(), time.Now()
	k := func(source string, i int) key { return key{source, "pods", "prod", strconv.Itoa(i)} }
	for i := range maxPerSource + 5 {
		s.put(k("a", i), &object{}, 10, now)
	}
	if got := s.of("a", "pods", now); len(got) != maxPerSource || got[0].key.name != "5" {
		t.Errorf("one source keeps %d, from %s", len(got), got[0].key.name)
	}
	for i := range maxStored + 50 {
		s.put(k("s"+strconv.Itoa(i), 0), &object{}, 10, now)
	}
	if s.order.Len() != maxStored || len(s.byKey) != maxStored || s.bytes != 10*maxStored {
		t.Errorf("%d kept, %d keyed, %d bytes", s.order.Len(), len(s.byKey), s.bytes)
	}
	s.put(k("big", 0), &object{}, maxBytes, now)
	if s.bytes > maxBytes || s.order.Len() != 1 || len(s.per) != 1 {
		t.Errorf("%d bytes in %d", s.bytes, s.order.Len())
	}
	if got := s.of("big", "pods", now.Add(storedFor+time.Second)); len(got) != 0 {
		t.Error("kept past its time")
	}
	s.put(k("later", 0), nil, 1, now.Add(storedFor+time.Second))
	if s.order.Len() != 1 || s.bytes != 1 {
		t.Errorf("old entries stay: %d, %d bytes", s.order.Len(), s.bytes)
	}
}

// --- safety -----------------------------------------------------------------

// net/http is here for its server. Nothing in the package may use it, or
// anything else, to reach out.
func TestThePackageCannotDialOrRun(t *testing.T) {
	banned := map[string][]string{
		"http": {"Get", "Head", "Post", "PostForm", "Client", "DefaultClient", "Transport", "DefaultTransport", "NewRequest", "NewRequestWithContext", "FileServer", "Dir", "ServeFile"},
		"net":  {"Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "Dialer", "Listen", "ListenPacket", "LookupHost", "LookupIP", "Resolver"},
		"tls":  {"Dial", "DialWithDialer", "Dialer", "Client"},
		"os":   {"Open", "OpenFile", "Create", "WriteFile", "Remove", "RemoveAll", "Getenv", "Environ", "Hostname"},
	}
	imports := map[string]bool{"os/exec": true, "syscall": true, "unsafe": true, "plugin": true, "net/http/httputil": true, "net/rpc": true, "net/smtp": true}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) < 8 {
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
			if p, _ := strconv.Unquote(i.Path.Value); imports[p] || p == "os" && f != "keys.go" {
				t.Errorf("%s imports %s", f, p)
			}
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := s.X.(*ast.Ident); ok && slices.Contains(banned[x.Name], s.Sel.Name) && !(f == "keys.go" && x.Name == "os" && s.Sel.Name == "Remove") {
					t.Errorf("%s uses %s.%s", f, x.Name, s.Sel.Name)
				}
			}
			return true
		})
	}
}

// testCall is a request without a connection, for what needs none.
func testCall(e *Emulator, source, method, target, contentType, body string) *call {
	r := httptest.NewRequest("GET", "/", nil)
	r.Method = method
	if u, err := r.URL.Parse(target); err == nil {
		r.URL = u
	}
	r.Header.Set("Content-Type", contentType)
	q := &call{conn: &conn{e: e, Conn: &netweb.Conn{Source: source}}, r: r, query: r.URL.Query(), body: []byte(body), now: time.Now()}
	q.info = kubeapi.Parse(method, r.URL.Path, q.query)
	q.setUser(anonymousUser)
	return q
}

func fuzzEmulator(f *testing.F) *Emulator {
	e, err := New(Config{Identity: testIdentity(), Sink: &memSink{}, Addr: "127.0.0.1:0"})
	if err != nil {
		f.Fatal(err)
	}
	return e
}

// Any request gets a well-formed answer, twice: the second time against what
// the first one left behind.
func FuzzAnswer(f *testing.F) {
	e := fuzzEmulator(f)
	const pods, dep = "/api/v1/namespaces/prod/pods", "/apis/apps/v1/namespaces/prod/deployments/billing-api"
	f.Add("POST", pods, "application/json", evilPod)
	f.Add("GET", pods+"?labelSelector=a+in+(b,c),!d&fieldSelector=status.phase%3DRunning", "", "")
	f.Add("PATCH", dep, "application/merge-patch+json", `{"spec":null,"metadata":{"labels":[1]}}`)
	f.Add("PATCH", dep+"/scale", "application/merge-patch+json", `{"spec":{"replicas":"x"}}`)
	f.Add("PUT", dep, "application/json", `{"kind":"Deployment","apiVersion":"apps/v1","spec":{"template":{"spec":{"containers":[{"name":"a","image":"b"}]}}}}`)
	f.Add("DELETE", pods, "", "")
	f.Add("POST", "/api/v1/namespaces/prod/services", "application/json", `{"kind":"Service","apiVersion":"v1","metadata":{"name":"s"}}`)
	f.Add("POST", "/api/v1/namespaces/prod/serviceaccounts/default/token", "application/json", `{"spec":{"expirationSeconds":1e9}}`)
	f.Add("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", "application/json", `{"spec":{"resourceAttributes":{"verb":"get"}}}`)
	f.Add("POST", pods, protobufType, envelope("v1", "Pod", cat(pb(1, pb(1, "p")), pb(2, pb(2, cat(pb(1, "a"), pb(2, "b")))))))
	f.Fuzz(func(t *testing.T, method, target, contentType, body string) {
		for range 2 {
			q := testCall(e, "192.0.2.1", method, target, contentType, body)
			q.r.Header.Set("Accept", "application/json;as=Table;g=meta.k8s.io;v=v1")
			for _, table := range []bool{true, false} {
				if !table {
					q.r.Header.Del("Accept")
				}
				a := q.answer(false)
				q.classify(a)
				if a.status < 200 || a.status > 599 {
					t.Fatalf("status %d", a.status)
				}
				if a.obj != nil && !json.Valid(encode(a.obj, false, true)) {
					t.Fatalf("not JSON: %.200s", encode(a.obj, false, true))
				}
			}
			for _, o := range q.items(findResource("", "v1", "pods"), "") {
				podRow(o, q.now)
			}
		}
	})
}

func FuzzDecodeProto(f *testing.F) {
	f.Add([]byte(envelope("v1", "Pod", cat(pb(1, pb(1, "p")), pb(2, pb(2, cat(pb(1, "a"), pb(2, "b"))))))))
	f.Add([]byte(envelope("batch/v1", "CronJob", pb(2, cat(pb(1, "* * * * *"), pb(5, pb(2, pb(6, ""))))))))
	f.Fuzz(func(t *testing.T, b []byte) {
		if o, _, err := decodeProto(b); err == nil {
			if out := encode(o, false, false); !json.Valid(out) {
				t.Fatalf("not JSON: %.200s", out)
			} else if len(out) > 200+64*len(b) {
				t.Fatalf("%d bytes became %d", len(b), len(out))
			}
		}
	})
}

// What an answer held is recorded by name, however it was asked for, so that
// a credential can be followed from here to where it is used.
func TestWhatIsGivenAwayIsRecorded(t *testing.T) {
	c := start(t, Config{})
	const all = "kubernetes/billing-db,kubernetes/ci-deployer-token,kubernetes/registry"
	for path, want := range map[string]string{
		"/api/v1/namespaces/prod/secrets":                               all,
		"/api/v1/secrets":                                               all,
		"/api/v1/namespaces/prod/secrets/billing-db-credentials":        "kubernetes/billing-db",
		"/api/v1/namespaces/prod/secrets/registry-credentials":          "kubernetes/registry",
		"/api/v1/namespaces/prod/secrets?watch=true&timeoutSeconds=1":   all,
		"/api/v1/namespaces/prod/pods":                                  "",
		"/api/v1/namespaces/prod/secrets?labelSelector=nothing%3Dthere": "",
	} {
		n := len(c.sink.kind(event.KindSessionInput))
		c.want(200, c.do("GET", path, ""))
		got := c.sink.wait(t, event.KindSessionInput, n+1)[n].Detail
		if got["gave"] != want {
			t.Errorf("%s gave %q, want %q", path, got["gave"], want)
		}
		if _, there := got["gave"]; there && want == "" {
			t.Errorf("%s: an empty gave", path)
		}
	}
	// kubectl's table has the secrets' names and not what is in them.
	n := len(c.sink.kind(event.KindSessionInput))
	c.want(200, c.do("GET", "/api/v1/namespaces/prod/secrets", "", "Accept", "application/json;as=Table;v=v1;g=meta.k8s.io"))
	if got := c.sink.wait(t, event.KindSessionInput, n+1)[n].Detail["gave"]; got != "" {
		t.Errorf("a table gave %q", got)
	}
	if first := c.sink.kind(event.KindSessionInput)[0].Detail; first["tls_version"] == "" {
		t.Error("the first request has lost its TLS details")
	}
}
