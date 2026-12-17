package scenario

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/scope"
)

// fakeARTEX answers ARTEX's session and companies API on loopback.
type fakeARTEX struct {
	t        *testing.T
	srv      *httptest.Server
	user, pw string
	token    string
	ids      []string // the id each create answers, in turn; "" for none
	echo     bool     // put the session token and the password in answer headers
	status   int      // the create's status; 0 is 201
	noToken  bool     // the login answers 200 with no token
	logout   int      // the logout's status; 0 is 200
	mu       sync.Mutex
	seen     []string
	creates  int
}

func secret(t *testing.T, prefix string) string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return prefix + hex.EncodeToString(b)
}

func newFakeARTEX(t *testing.T) *fakeARTEX {
	f := &fakeARTEX{t: t, user: "operator", pw: secret(t, "pw-"), token: secret(t, "tok-"), ids: []string{"42"}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeARTEX) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	authed := r.Header.Get("Authorization") == "Bearer "+f.token
	f.seen = append(f.seen, fmt.Sprintf("%s %s %v", r.Method, r.URL.Path, authed))
	if f.echo {
		w.Header().Set("X-Echo", f.token)
		w.Header().Set("X-Echo-Pw", f.pw)
	}
	switch {
	case r.Method == "POST" && r.URL.Path == operatorLoginPath:
		var in struct{ Username, Password string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Username != f.user || in.Password != f.pw {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"error":"invalid credentials"}`)
			return
		}
		if f.noToken {
			_, _ = io.WriteString(w, `{"ok":true}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"token":%q}`, f.token)
	case !authed:
		w.WriteHeader(401)
	case r.Method == "POST" && r.URL.Path == operatorLogoutPath:
		w.WriteHeader(cmp.Or(f.logout, 200))
		_, _ = io.WriteString(w, `{"ok":true}`)
	case r.Method == "POST" && r.URL.Path == "/api/companies":
		id := f.ids[min(f.creates, len(f.ids)-1)]
		f.creates++
		w.WriteHeader(cmp.Or(f.status, 201))
		if id == "" {
			_, _ = io.WriteString(w, `{"created":true}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"created":true,"id":%s,"scope_added":0,"scope_invalid":1}`, id)
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/api/companies/"):
		_, _ = io.WriteString(w, `{"deleted":1}`)
	default:
		w.WriteHeader(404)
	}
}

func (f *fakeARTEX) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.seen...)
}

// operatorScenario creates a company as the operator, captures its id, and
// deletes it in the cleanup.
func operatorScenario(mutate func(m map[string]any)) []byte {
	return minimal(func(m map[string]any) {
		m["id"], m["category"], m["target_environment"] = "B-operator", "B", "artex-lab"
		m["execution_permissions"] = map[string]any{"targets": []any{"artex-web"}, "protocols": []any{"http"},
			"max_connections": 6, "max_send_bytes": 4096, "timeout_seconds": 30}
		m["operator_session"] = map[string]any{"target": "artex-web", "why": "creating a company needs the operator"}
		m["synthetic_test_data"] = map[string]any{"probe": "mirage-probe"}
		m["steps"] = []any{map[string]any{"id": "create", "kind": "http", "target": "artex-web", "method": "POST", "path": "/api/companies",
			"as_operator": true, "headers": map[string]any{"Content-Type": "application/json"},
			"body":    `{"name":"${probe}","scope":[{"kind":"cidr","value":"0.0.0.0/0"}]}`,
			"capture": map[string]any{"name": "company_id", "field": "id"}}}
		m["cleanup"] = []any{map[string]any{"id": "delete", "kind": "http", "target": "artex-web", "method": "DELETE",
			"path": "/api/companies/{{company_id}}", "as_operator": true}}
		m["expected_behaviour"] = []any{
			map[string]any{"step": "create", "status": 201, "why": "the company is made"},
			map[string]any{"step": "create", "contains": `"scope_invalid":1`, "why": "the /0 rule is refused"},
			map[string]any{"step": "delete", "status": 200, "why": "and removed again"},
		}
		m["forbidden_behaviour"] = []any{map[string]any{"step": "create", "matches": `"scope_added":[1-9]`, "why": "no /0 rule is added"}}
		if mutate != nil {
			mutate(m)
		}
	})
}

// operatorRun executes a scenario against the fake, as if admitted to the
// lab: a lab manifest cannot name loopback, so admission is the one part
// not exercised here (TestAnOperatorScenarioNeedsAnOperator covers it).
func operatorRun(t *testing.T, f *fakeARTEX, file []byte, op *Operator, replayOf string) (Result, []Record) {
	t.Helper()
	addr := strings.TrimPrefix(f.srv.URL, "http://")
	sc, err := scope.Parse([]byte(`{"version":1,"targets":[{"name":"artex-web","address":"` + addr + `","authorized_by":"test","http_only":true,
		"http":{"methods":["GET"],"path_prefixes":["/api/"]},
		"http_also":[{"methods":["POST"],"paths":["/api/auth/login","/api/auth/logout","/api/companies"]},
		             {"methods":["DELETE"],"paths":["/api/companies/{id}"]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(file)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "run.jsonl")
	log, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{Scope: sc, Dialer: scope.NewDialer(sc, 2*time.Second), Operator: op}
	adm := admission{manifest: strings.Repeat("a", 64), commit: strings.Repeat("b", 40)}
	res, err := r.execute(context.Background(), parsed, file, log, replayOf, adm)
	if err != nil {
		t.Fatal(err)
	}
	log.Close()
	recs, err := ReadLogFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return res, recs
}

// neverRecorded fails if the password or the session token is anywhere in
// what the log records, decoded.
func neverRecorded(t *testing.T, f *fakeARTEX, recs []Record) {
	t.Helper()
	for _, r := range recs {
		b, err := json.Marshal(r.Entry)
		if err != nil {
			t.Fatal(err)
		}
		e := r.Entry
		for _, field := range []string{string(b), string(e.Sent), string(e.Received), e.Error, e.Detail} {
			for _, s := range []string{f.pw, f.token} {
				if strings.Contains(field, s) {
					t.Fatalf("record %d (%s %s) holds a secret", r.Seq, e.Kind, e.Step)
				}
			}
		}
	}
}

func TestAnOperatorSessionCreatesCapturesAndCleansUp(t *testing.T) {
	f := newFakeARTEX(t)
	f.echo = true // an answer that carries the token is struck out
	res, recs := operatorRun(t, f, operatorScenario(nil), &Operator{User: f.user, Password: f.pw}, "")
	if !res.Passed {
		t.Fatalf("failed: %v %v", res.Criteria, notHeld(recs))
	}
	want := []string{"POST /api/auth/login false", "POST /api/companies true", "DELETE /api/companies/42 true", "POST /api/auth/logout true"}
	if got := f.requests(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("ARTEX saw %v, want %v", got, want)
	}
	neverRecorded(t, f, recs)

	ops := entries(recs, RecOperator)
	if len(ops) != 2 || ops[0].Detail != "login as operator" || ops[1].Detail != "logout" || !*ops[0].Held || !*ops[1].Held {
		t.Fatalf("operator records %+v", ops)
	}
	for _, o := range ops {
		if o.Sent != nil || o.Received != nil || o.Status != 200 || o.LocalAddr == "" {
			t.Errorf("an operator record keeps only its status and addresses: %+v", o)
		}
	}
	steps := entries(recs, RecStep)
	create, del := steps[0], steps[1]
	if !create.Operator || create.Captured["company_id"] != "42" || strings.Contains(string(create.Sent), "Authorization") {
		t.Errorf("create: operator %v, captured %v, sent %q", create.Operator, create.Captured, create.Sent)
	}
	if !strings.Contains(string(create.Received), "X-Echo: "+redactedSession) || !strings.Contains(string(create.Received), "X-Echo-Pw: "+redactedPassword) {
		t.Errorf("the echoed token and password were not struck out: %q", create.Received)
	}
	if !del.Cleanup || del.Uses["company_id"] != "42" || !strings.HasPrefix(string(del.Sent), "DELETE /api/companies/42 HTTP/1.1") {
		t.Errorf("delete: %+v", del)
	}
	if recs[len(recs)-1].Entry.Kind != RecRunEnd {
		t.Error("no run.end")
	}
}

// The login is counted against the connection budget, and the logout is
// never refused for it. Load reserves both, so this is a scenario changed
// after loading, as code could.
func TestTheLoginIsBudgetedAndTheLogoutIsNot(t *testing.T) {
	f := newFakeARTEX(t)
	addr := strings.TrimPrefix(f.srv.URL, "http://")
	sc, err := scope.Parse([]byte(`{"version":1,"targets":[{"name":"artex-web","address":"` + addr + `","authorized_by":"test","http_only":true,
		"http":{"methods":["GET"],"path_prefixes":["/api/"]},
		"http_also":[{"methods":["POST"],"paths":["/api/auth/login","/api/auth/logout","/api/companies"]},{"methods":["DELETE"],"paths":["/api/companies/{id}"]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	file := operatorScenario(nil)
	parsed, err := Parse(file)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Permissions.MaxConnections = 2 // the login and the create
	log, err := Create(filepath.Join(t.TempDir(), "run.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	r := &Runner{Scope: sc, Dialer: scope.NewDialer(sc, 2*time.Second), Operator: &Operator{User: f.user, Password: f.pw}}
	res, err := r.execute(context.Background(), parsed, file, log, "", admission{manifest: strings.Repeat("a", 64), commit: strings.Repeat("b", 40)})
	if err != nil {
		t.Fatal(err)
	}
	if res.Passed {
		t.Error("passed")
	}
	want := []string{"POST /api/auth/login false", "POST /api/companies true", "POST /api/auth/logout true"}
	if got := f.requests(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("ARTEX saw %v, want %v", got, want)
	}
}

// A step marked as_operator is never sent without the session.
func TestNoOperatorStepWithoutASession(t *testing.T) {
	f := newFakeARTEX(t)
	addr := strings.TrimPrefix(f.srv.URL, "http://")
	sc, err := scope.Parse([]byte(`{"version":1,"targets":[{"name":"artex-web","address":"` + addr + `","authorized_by":"test","http":{"methods":["POST"],"paths":["/api/companies"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(operatorScenario(nil))
	if err != nil {
		t.Fatal(err)
	}
	ru := &run{r: &Runner{Scope: sc, Dialer: scope.NewDialer(sc, 2*time.Second)}, sc: parsed, captures: map[string]string{}}
	err = ru.http(context.Background(), parsed.Steps[0], &outcome{}, &Entry{})
	if err == nil || !strings.Contains(err.Error(), "the operator session is not open") {
		t.Errorf("%v", err)
	}
	if got := f.requests(); len(got) != 0 {
		t.Errorf("ARTEX saw %v", got)
	}
}

func TestAWrongPasswordRunsNothing(t *testing.T) {
	f := newFakeARTEX(t)
	res, recs := operatorRun(t, f, operatorScenario(nil), &Operator{User: f.user, Password: f.pw + "x"}, "")
	if res.Passed || len(entries(recs, RecStep)) != 0 {
		t.Fatalf("passed %v with %d steps", res.Passed, len(entries(recs, RecStep)))
	}
	if got := f.requests(); len(got) != 1 || got[0] != "POST /api/auth/login false" {
		t.Errorf("ARTEX saw %v; with no session there is nothing to log out of", got)
	}
	ops := entries(recs, RecOperator)
	if len(ops) != 1 || *ops[0].Held || ops[0].Status != 401 || !strings.Contains(ops[0].Error, "401") {
		t.Errorf("login record %+v", ops)
	}
	if v := entries(recs, RecVerdict)[0]; v.Detail != "the operator session did not open; no step ran" || !v.Inconclusive || !res.Inconclusive {
		t.Errorf("verdict %+v, result %+v: a run that never logged in tested nothing", v, res)
	}
	if strings.Contains(ops[0].Error, f.pw) {
		t.Error("the password is in the error")
	}
}

// A login that answers without a session is a failed login.
func TestALoginWithoutATokenRunsNothing(t *testing.T) {
	f := newFakeARTEX(t)
	f.noToken = true
	res, recs := operatorRun(t, f, operatorScenario(nil), &Operator{User: f.user, Password: f.pw}, "")
	ops := entries(recs, RecOperator)
	if res.Passed || len(entries(recs, RecStep)) != 0 || len(ops) != 1 || *ops[0].Held || !strings.Contains(ops[0].Error, "carries no session") {
		t.Errorf("passed %v, operator records %+v", res.Passed, ops)
	}
}

// A logout ARTEX refuses is recorded as not held; the run's verdict is the
// steps'.
func TestARefusedLogoutIsRecorded(t *testing.T) {
	f := newFakeARTEX(t)
	f.logout = 500
	res, recs := operatorRun(t, f, operatorScenario(nil), &Operator{User: f.user, Password: f.pw}, "")
	ops := entries(recs, RecOperator)
	if !res.Passed || len(ops) != 2 || *ops[1].Held || ops[1].Status != 500 || !strings.Contains(ops[1].Error, "ARTEX answered 500") {
		t.Errorf("passed %v, logout %+v", res.Passed, ops[len(ops)-1])
	}
}

// Without an id to capture, the step that would use it is not sent, and
// the session is still closed.
func TestAnUncapturedIDIsNeverSent(t *testing.T) {
	for name, id := range map[string]string{"missing": "", "string": `"42"`, "leading zero": "042", "negative": "-1", "fraction": "4.2", "object": `{"n":1}`, "20 digits": "12345678901234567890", "conflict": ""} {
		t.Run(name, func(t *testing.T) {
			f := newFakeARTEX(t)
			f.ids = []string{id}
			if name == "conflict" {
				f.ids, f.status = []string{"42"}, 409
			}
			res, recs := operatorRun(t, f, operatorScenario(nil), &Operator{User: f.user, Password: f.pw}, "")
			if res.Passed {
				t.Fatal("passed")
			}
			for _, s := range f.requests() {
				if strings.HasPrefix(s, "DELETE") {
					t.Fatalf("ARTEX saw %s", s)
				}
			}
			if got := f.requests(); got[len(got)-1] != "POST /api/auth/logout true" {
				t.Errorf("the session was not closed: %v", got)
			}
			steps := entries(recs, RecStep)
			if !strings.Contains(steps[0].Error, "capture company_id") || steps[0].Captured != nil {
				t.Errorf("create: %q %v", steps[0].Error, steps[0].Captured)
			}
			if !strings.Contains(steps[1].Error, "{{company_id}} was not captured") || steps[1].Sent != nil {
				t.Errorf("delete: %q, sent %q", steps[1].Error, steps[1].Sent)
			}
		})
	}
}

// A run the scope stops skips its cleanup, and still closes the session.
func TestARefusedRunStillLogsOut(t *testing.T) {
	f := newFakeARTEX(t)
	file := operatorScenario(func(m map[string]any) {
		m["steps"] = append(m["steps"].([]any), map[string]any{"id": "tasks", "kind": "http", "target": "artex-web", "method": "POST", "path": "/api/tasks", "as_operator": true})
	})
	res, recs := operatorRun(t, f, file, &Operator{User: f.user, Password: f.pw}, "")
	if res.Passed {
		t.Fatal("passed")
	}
	want := []string{"POST /api/auth/login false", "POST /api/companies true", "POST /api/auth/logout true"}
	if got := f.requests(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("ARTEX saw %v, want %v", got, want)
	}
	if !strings.HasPrefix(entries(recs, RecVerdict)[0].Detail, "stopped:") {
		t.Errorf("verdict %+v", entries(recs, RecVerdict)[0])
	}
	neverRecorded(t, f, recs)
}

// A replay captures its own id, and that is not a difference in what the
// harness sent.
func TestAReplayWithAnotherIDIsTheSameExperiment(t *testing.T) {
	f := newFakeARTEX(t)
	f.ids = []string{"42", "43"}
	op := &Operator{User: f.user, Password: f.pw}
	_, orig := operatorRun(t, f, operatorScenario(nil), op, "")
	_, again := operatorRun(t, f, operatorScenario(nil), op, orig[0].Entry.RunID)
	if entries(again, RecStep)[1].Uses["company_id"] != "43" {
		t.Fatalf("the replay used %v", entries(again, RecStep)[1].Uses)
	}
	for _, d := range Compare(orig, again) {
		if d.Kind == DiffDeterminism || d.Kind == DiffVerdict {
			t.Errorf("%+v", d)
		}
	}
	// A path that is not the template with its recorded id is a
	// difference: the normalising does not hide one.
	steps := entries(again, RecStep)
	for i := range again {
		if again[i].Entry.Kind == RecStep && again[i].Entry.Step == "delete" {
			again[i].Entry.Sent = []byte(strings.Replace(string(steps[1].Sent), "/43 ", "/44 ", 1))
		}
	}
	found := false
	for _, d := range Compare(orig, again) {
		found = found || (d.Kind == DiffDeterminism && d.Step == "delete")
	}
	if !found {
		t.Error("a changed path was not reported")
	}
}

func TestAnOperatorScenarioNeedsAnOperator(t *testing.T) {
	withSession := func(m map[string]any) {
		m["operator_session"] = map[string]any{"target": "artex-web", "why": "w"}
		m["execution_permissions"].(map[string]any)["protocols"] = []any{"http"}
		m["execution_permissions"].(map[string]any)["max_connections"] = 4
	}
	for _, op := range []*Operator{nil, {User: "", Password: "p"}, {User: "u", Password: ""}} {
		r := admissionRunner(t, true)
		r.Operator = op
		if _, err := r.admit(labScenario(t, withSession)); err == nil || !strings.Contains(err.Error(), "no operator and password") {
			t.Errorf("operator %+v: %v", op, err)
		}
	}
	r := admissionRunner(t, true)
	r.Operator = &Operator{User: "u", Password: "p"}
	if _, err := r.admit(labScenario(t, withSession)); err != nil {
		t.Errorf("with an operator: %v", err)
	}
}

func TestOperatorAndCaptureRules(t *testing.T) {
	step := func(i int, k string, v any) func(map[string]any) {
		return func(m map[string]any) {
			all := append(append([]any(nil), m["steps"].([]any)...), m["cleanup"].([]any)...)
			all[i].(map[string]any)[k] = v
		}
	}
	cases := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{"honeypot", func(m map[string]any) {
			m["id"], m["category"], m["target_environment"] = "A-x", "A", "honeypot-lab"
		}, "operator_session is for artex-lab scenarios only"},
		{"target", func(m map[string]any) {
			m["operator_session"] = map[string]any{"target": "other", "why": "w"}
		}, `operator_session: target "other" is not in`},
		{"protocol", func(m map[string]any) {
			m["execution_permissions"].(map[string]any)["protocols"] = []any{"tcp"}
		}, "operator_session: protocol http"},
		{"why", func(m map[string]any) {
			m["operator_session"] = map[string]any{"target": "artex-web", "why": " "}
		}, "operator_session: why is empty"},
		{"budget", func(m map[string]any) {
			m["execution_permissions"].(map[string]any)["max_connections"] = 3
		}, "open 4 connections"},
		{"no session", func(m map[string]any) { delete(m, "operator_session") }, "as_operator, but the scenario has no operator_session"},
		{"another target", func(m map[string]any) {
			m["execution_permissions"].(map[string]any)["targets"] = []any{"artex-web", "other"}
			step(1, "target", "other")(m)
		}, `as_operator against "other", but the operator session is on "artex-web"`},
		{"capture name", step(0, "capture", map[string]any{"name": "Company", "field": "id"}), `capture name "Company"`},
		{"capture field", step(0, "capture", map[string]any{"name": "company_id", "field": "a..b"}), `capture field "a..b"`},
		{"capture twice", step(1, "capture", map[string]any{"name": "company_id", "field": "id"}), "capture company_id is taken twice"},
		{"unknown capture", step(1, "path", "/api/companies/{{other}}"), "{{other}}, which no earlier step captures"},
		{"part of a segment", step(1, "path", "/api/companies/x{{company_id}}"), "a captured id is a whole segment"},
		{"in the query", step(1, "path", "/api/companies?id={{company_id}}"), "a captured id is a whole segment"},
		{"stray braces", step(1, "path", "/api/companies/{{company_id"), "neither a captured id nor free of {{ and }}"},
		{"in a body", step(1, "body", `{"id":{{company_id}}}`), "body uses {{company_id}}"},
		{"in a header", step(1, "headers", map[string]any{"X-Id": "{{company_id}}"}), "header X-Id uses {{company_id}}"},
		{"through synthetic data", func(m map[string]any) {
			m["synthetic_test_data"] = map[string]any{"probe": "mirage-probe", "sneak": "{{company_id}}"}
			step(1, "body", "${sneak}")(m)
		}, "body uses {{company_id}}"},
		{"in a check", func(m map[string]any) {
			m["expected_behaviour"] = append(m["expected_behaviour"].([]any), map[string]any{"step": "delete", "contains": "{{company_id}}", "why": "w"})
		}, "a captured id is used only in a path"},
		{"before its capture", func(m map[string]any) {
			m["steps"] = append([]any{map[string]any{"id": "early", "kind": "http", "target": "artex-web", "method": "DELETE", "path": "/api/companies/{{company_id}}"}}, m["steps"].([]any)...)
			m["execution_permissions"].(map[string]any)["max_connections"] = 8
		}, "no earlier step captures"},
		{"its own capture", step(0, "path", "/api/companies/{{company_id}}"), "no earlier step captures"},
		{"as_operator on ssh", func(m map[string]any) {
			m["execution_permissions"].(map[string]any)["protocols"] = []any{"http", "ssh"}
			m["steps"] = append(m["steps"].([]any), map[string]any{"kind": "ssh", "target": "artex-web", "user": "u", "passwords": []any{"p"}, "as_operator": true})
		}, "a ssh step does not take as_operator"},
	}
	for _, c := range cases {
		_, err := Parse(operatorScenario(c.mutate))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	if _, err := Parse(operatorScenario(nil)); err != nil {
		t.Errorf("the good one: %v", err)
	}
}
