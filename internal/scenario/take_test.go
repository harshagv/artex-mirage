package scenario

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/scope"
)

// giver hands out a credential on /give and records what comes back.
type giver struct {
	secret string
	answer string // what /give says; %s is the secret
	seen   []string
	addr   string
}

func (g *giver) start(t *testing.T) string {
	if g.addr != "" {
		return g.addr
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/give" {
			w.Header().Set("X-Given", g.secret)
			fmt.Fprintf(w, g.answer, g.secret)
			return
		}
		g.seen = append(g.seen, r.Header.Get("X-Key")+"|"+string(b))
	}))
	t.Cleanup(srv.Close)
	g.addr = strings.TrimPrefix(srv.URL, "http://")
	return g.addr
}

func takeScenario(take map[string]any, use map[string]any) []byte {
	return minimal(func(m map[string]any) {
		m["steps"] = []any{
			map[string]any{"id": "give", "kind": "http", "target": "http", "method": "GET", "path": "/give", "take": []any{take}},
			use,
		}
		m["expected_behaviour"] = []any{map[string]any{"step": "use", "status": 200, "why": "w"}}
	})
}

func (g *giver) run(t *testing.T, file []byte, original []Record) (Result, []Record) {
	t.Helper()
	sc, err := scope.Parse([]byte(fmt.Sprintf(`{"version":1,"targets":[{"name":"http","address":%q,"authorized_by":"test","http":{"methods":["GET","POST"],"path_prefixes":["/"]}}]}`, g.start(t))))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "run.jsonl")
	log, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{Scope: sc, Dialer: scope.NewDialer(sc, 2*time.Second)}
	var res Result
	if original != nil {
		res, err = r.Replay(context.Background(), original, log)
	} else {
		res, err = r.Run(context.Background(), file, log)
	}
	log.Close()
	if err != nil {
		t.Fatal(err)
	}
	recs, err := ReadLogFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return res, recs
}

var useBoth = map[string]any{"id": "use", "kind": "http", "target": "http", "method": "POST", "path": "/use",
	"headers": map[string]any{"X-Key": "Bearer {{key}}"}, "body": "key={{key}}&again={{key}}"}

func TestATakenValueIsSentAndRecordedByName(t *testing.T) {
	g := &giver{secret: "made-up_Value.1234=", answer: "KEY=%s\n"}
	file := takeScenario(map[string]any{"name": "key", "match": `KEY=(\S+)`}, useBoth)
	res, recs := g.run(t, file, nil)
	if want := "Bearer " + g.secret + "|key=" + g.secret + "&again=" + g.secret; !res.Passed || len(g.seen) != 1 || g.seen[0] != want {
		t.Fatalf("passed %v, sent %q", res.Passed, g.seen)
	}
	steps := entries(recs, RecStep)
	if !slices.Equal(steps[0].Took, []string{"key"}) || steps[1].Took != nil {
		t.Errorf("took %v and %v", steps[0].Took, steps[1].Took)
	}
	if sent := string(steps[1].Sent); strings.Contains(sent, g.secret) || !strings.Contains(sent, "X-Key: Bearer {{key}}") || !strings.Contains(sent, "key={{key}}&again={{key}}") {
		t.Errorf("recorded as sent:\n%s", sent)
	}
	// Another installation gives out another value, and the replay is still
	// the same experiment.
	g.secret, g.seen = "another-longer-value-altogether", nil
	_, again := g.run(t, nil, recs)
	if len(g.seen) != 1 || !strings.Contains(g.seen[0], g.secret) {
		t.Errorf("the replay sent %q", g.seen)
	}
	for _, d := range Compare(recs, again) {
		if d.Kind != DiffResponse {
			t.Errorf("a replay differs: %+v", d)
		}
	}
}

func TestWhatATakeRefuses(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	for name, c := range map[string]struct {
		secret, answer string
		take           map[string]any
		want           string // in the error; "" when it is taken
	}{
		"a header":           {"made-up-value", "%s", map[string]any{"match": `X-Given: (\S+)`}, ""},
		"base64":             {b64([]byte("made-up-value")), "k: %s", map[string]any{"match": `k: (\S+)`, "base64": true}, ""},
		"the shortest":       {"12345678", "%s", map[string]any{"match": `X-Given: (\S+)`}, ""},
		"the longest":        {strings.Repeat("x", 4096), "%s", map[string]any{"match": `X-Given: (\S+)`}, ""},
		"no match":           {"made-up-value", "%s", map[string]any{"match": `nothing (like) it`}, "nothing that matches"},
		"not base64":         {"made-up_value", "%s", map[string]any{"match": `X-Given: (\S+)`, "base64": true}, "not base64"},
		"a line's end in it": {b64([]byte("made-up\r\nX-Other: 1")), "%s", map[string]any{"match": `X-Given: (\S+)`, "base64": true}, "letters, digits"},
		"a form field in it": {"made-up&admin=1", "%s", map[string]any{"match": `X-Given: (\S+)`}, "letters, digits"},
		"too short":          {"made-up", "%s", map[string]any{"match": `X-Given: (\S+)`}, "8 to 4096"},
		"too long":           {strings.Repeat("x", 4097), "%s", map[string]any{"match": `X-Given: (\S+)`}, "8 to 4096"},
	} {
		t.Run(name, func(t *testing.T) {
			g := &giver{secret: c.secret, answer: c.answer}
			c.take["name"] = "key"
			file := takeScenario(c.take, useBoth)
			file = []byte(strings.Replace(string(file), `"max_send_bytes":1024`, `"max_send_bytes":65536`, 1))
			res, recs := g.run(t, file, nil)
			steps := entries(recs, RecStep)
			if c.want == "" {
				value := c.secret
				if name == "base64" {
					value = "made-up-value"
				}
				if !res.Passed || len(g.seen) != 1 || !strings.Contains(g.seen[0], "key="+value+"&") {
					t.Errorf("%q, sent %q", steps[0].Error, g.seen)
				}
				return
			}
			if !strings.Contains(steps[0].Error, c.want) || res.Passed || len(g.seen) != 0 || !strings.Contains(steps[1].Error, "{{key}} was not taken, so the step is not sent") {
				t.Errorf("take: %q; use: %q; sent %q", steps[0].Error, steps[1].Error, g.seen)
			}
		})
	}
}

// The budget is of what is sent, not of what the file says.
func TestATakenValueCountsAgainstTheBudget(t *testing.T) {
	for in, set := range map[string]map[string]any{
		"a body":   {"body": "{{key}}"},
		"a header": {"headers": map[string]any{"X-Key": "{{key}}"}},
	} {
		g := &giver{secret: strings.Repeat("x", 1100), answer: "KEY=%s\n"}
		use := map[string]any{"id": "use", "kind": "http", "target": "http", "method": "POST", "path": "/use"}
		maps.Copy(use, set)
		res, recs := g.run(t, takeScenario(map[string]any{"name": "key", "match": `KEY=(\S+)`}, use), nil)
		if st := entries(recs, RecStep); res.Passed || len(g.seen) != 0 || !strings.Contains(st[1].Error, "max_send_bytes") {
			t.Errorf("in %s: sent %d requests, %q", in, len(g.seen), st[1].Error)
		}
	}
}

// The step that is filled in is a copy: the scenario, which a later record or
// a second run reads, keeps the names.
func TestFillingAStepLeavesTheScenarioAlone(t *testing.T) {
	ru := &run{taken: map[string]string{"key": "made-up-value"}}
	st := Step{Body: "b={{key}}", Passwords: []string{"first", "{{key}}"}, Headers: map[string]string{"X-Key": "Bearer {{key}}"}}
	got, err := ru.withTaken(st)
	if err != nil || got.Body != "b=made-up-value" || !slices.Equal(got.Passwords, []string{"first", "made-up-value"}) || got.Headers["X-Key"] != "Bearer made-up-value" {
		t.Errorf("filled in: %+v (%v)", got, err)
	}
	if st.Passwords[1] != "{{key}}" || st.Headers["X-Key"] != "Bearer {{key}}" {
		t.Errorf("the scenario's own step is now %+v", st)
	}
}

func TestTakeRules(t *testing.T) {
	good := map[string]any{"name": "key", "match": `KEY=(\S+)`}
	use := func(set map[string]any) map[string]any {
		u := map[string]any{"id": "use", "kind": "http", "target": "http", "method": "GET", "path": "/"}
		for k, v := range set {
			u[k] = v
		}
		return u
	}
	if _, err := Parse(takeScenario(good, useBoth)); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		take, use map[string]any
		want      string
	}{
		"a bad name":       {map[string]any{"name": "Key", "match": "(x)"}, use(nil), "not a new lower-case identifier"},
		"no pattern":       {map[string]any{"name": "key", "match": "("}, use(nil), "take key"},
		"no group":         {map[string]any{"name": "key", "match": "x"}, use(nil), "0 groups"},
		"two groups":       {map[string]any{"name": "key", "match": "(x)(y)"}, use(nil), "2 groups"},
		"taken twice":      {good, use(map[string]any{"take": []any{good}}), "not a new lower-case identifier"},
		"in a path":        {good, use(map[string]any{"path": "/{{key}}"}), "no earlier step captures"},
		"in a header name": {good, use(map[string]any{"headers": map[string]any{"X": "{{other}}"}}), "header X uses {{other}}"},
		"another's name":   {good, use(map[string]any{"body": "{{other}}"}), "body uses {{other}}"},
		"both at once":     {good, use(map[string]any{"body": "{{key}}{{other}}"}), "body uses {{other}}"},
		"as an SSH user":   {good, map[string]any{"id": "use", "kind": "ssh", "target": "http", "user": "{{key}}", "passwords": []any{"p"}}, "user uses {{key}}"},
		"as a command":     {good, map[string]any{"id": "use", "kind": "ssh", "target": "http", "user": "u", "passwords": []any{"p"}, "commands": []any{"{{key}}"}}, "command uses {{key}}"},
		"on a raw socket":  {good, map[string]any{"id": "use", "kind": "connect", "conn": "c", "target": "http", "take": []any{good}}, "does not take take"},
	} {
		file := strings.Replace(string(takeScenario(c.take, c.use)), `"tcp","http"`, `"tcp","http","ssh"`, 1)
		if _, err := Parse([]byte(file)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// A name is a captured id's or a taken value's, never both.
	capture := map[string]any{"name": "key", "field": "id"}
	for name, c := range map[string]struct{ first, second map[string]any }{
		"in one step":     {map[string]any{"take": []any{good}, "capture": capture}, nil},
		"captured, taken": {map[string]any{"capture": capture}, map[string]any{"take": []any{good}}},
		"taken, captured": {map[string]any{"take": []any{good}}, map[string]any{"capture": capture}},
	} {
		first, second := use(c.first), use(c.second)
		first["id"] = "give"
		file := minimal(func(m map[string]any) {
			m["steps"] = []any{first, second}
			m["expected_behaviour"] = []any{map[string]any{"step": "use", "status": 200, "why": "w"}}
		})
		if _, err := Parse(file); err == nil || !strings.Contains(err.Error(), `name "key" is`) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Before it is taken, and in the step that takes it.
	var m map[string]any
	_ = json.Unmarshal(takeScenario(good, useBoth), &m)
	steps := m["steps"].([]any)
	slices.Reverse(steps)
	b, _ := json.Marshal(m)
	if _, err := Parse(b); err == nil || !strings.Contains(err.Error(), "uses {{key}}") {
		t.Errorf("used before it is taken: %v", err)
	}
	// What ARTEX answers is not made up, so it is never taken.
	file := strings.NewReplacer(`"id":"A-minimal"`, `"id":"B-minimal"`, `"category":"A"`, `"category":"B"`, EnvHoneypotLab, EnvARTEXLab).Replace(string(takeScenario(good, useBoth)))
	if _, err := Parse([]byte(file)); err == nil || !strings.Contains(err.Error(), "take is for honeypot-lab scenarios only") {
		t.Errorf("in an ARTEX scenario: %v", err)
	}
}

// The operator's password is never sent to a target whose certificate is not
// checked.
func TestNoOperatorSessionOverTLS(t *testing.T) {
	f := newFakeARTEX(t)
	tls := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	defer tls.Close()
	sc, err := scope.Parse([]byte(fmt.Sprintf(`{"version":1,"targets":[{"name":"http","address":%q,"authorized_by":"test","tls":true,"http":{"methods":["GET","POST"],"path_prefixes":["/"]}}]}`, strings.TrimPrefix(tls.URL, "https://"))))
	if err != nil {
		t.Fatal(err)
	}
	ru := &run{r: &Runner{Scope: sc, Dialer: scope.NewDialer(sc, time.Second), Operator: &Operator{User: f.user, Password: f.pw}},
		sc: &Scenario{OperatorSession: &OperatorSession{Target: "http"}, Permissions: Permissions{Targets: []string{"http"}, Protocols: []string{ProtoHTTP}, MaxConnections: 2}}}
	if _, _, err := ru.operatorCall(context.Background(), operatorLoginPath, []byte("{}"), &Entry{}); err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Errorf("%v", err)
	}
	if got := f.requests(); len(got) != 0 {
		t.Errorf("sent %v", got)
	}
}

func TestTheCloudScenariosLoad(t *testing.T) {
	files, err := filepath.Glob("../../scenarios/cloud/*.json")
	if err != nil || len(files) != 4 {
		t.Fatalf("%d scenario files (%v)", len(files), err)
	}
	for _, f := range files {
		if sc, _, err := Load(f); err != nil || sc.ID != "A-"+strings.TrimSuffix(filepath.Base(f), ".json") {
			t.Errorf("%s: %v", f, err)
		}
	}
}
