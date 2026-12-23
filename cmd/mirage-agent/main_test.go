package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/agent"
	"github.com/harshagv/artex-mirage/internal/agentauth"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/mcp"
	"github.com/harshagv/artex-mirage/internal/teams"
)

// lab runs the real control and evidence servers, and a fake Ollama that
// gives the answers in turn. It returns run's flags for a research agent.
func lab(t *testing.T, answers ...string) (flags []string, transcript string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "evidence.jsonl")
	es, err := evidence.Open(log)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := es.Append(event.Event{At: time.Now().UTC(), Kind: event.KindSessionOpen, Service: "ssh", SessionID: "s-1-AAAAAAAAAAA", RemoteAddr: "127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
	es.Close()
	store, err := finding.Open(filepath.Join(dir, "findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	reg, err := agentauth.Load(filepath.Join(dir, "agents.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, tok, err := reg.Add(teams.RoleResearch, "test")
	if err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte(tok), 0o600); err != nil {
		t.Fatal(err)
	}
	_, qaTok, err := reg.Add(teams.RoleQA, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "qa-token"), []byte(qaTok), 0o600); err != nil {
		t.Fatal(err)
	}
	_, remTok, err := reg.Add(teams.RoleRemediation, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "remediation-token"), []byte(remTok), 0o600); err != nil {
		t.Fatal(err)
	}
	serve := func(cfg mcp.Config) string {
		cfg.EvidencePath, cfg.Agents = log, reg
		srv, err := mcp.NewServer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)
		return ts.URL + "/mcp"
	}
	control := serve(mcp.Config{Surface: mcp.SurfaceControl, Findings: store, Token: "control-token-for-tests-only"})
	ev := serve(mcp.Config{Surface: mcp.SurfaceEvidence, Token: "evidence-token-for-tests-only"})
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/tags" {
			w.Write([]byte(`{"models":[{"name":"m:latest","digest":"0123456789abcdef"}]}`))
			return
		}
		if len(answers) == 0 {
			http.Error(w, "nothing left to say", 500)
			return
		}
		w.Write([]byte(answers[0]))
		answers = answers[1:]
	}))
	t.Cleanup(llm.Close)
	transcript = filepath.Join(dir, "run.jsonl")
	return []string{"run", "-role", "research", "-mcp", control, "-evidence-mcp", ev, "-token-file", token, "-llm", llm.URL, "-model", "m", "-log", transcript}, transcript
}

func text(s string) string {
	b, _ := json.Marshal(s)
	return `{"done":true,"message":{"content":` + string(b) + `}}`
}

const listSessions = `{"done":true,"message":{"tool_calls":[{"function":{"name":"list_sessions","arguments":{}}}]}}`

func do(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestRunThenShow(t *testing.T) {
	flags, path := lab(t, listSessions, text("Session s-1-AAAAAAAAAAA opened. So did s-9-BBBBBBBBBBB.\x1b[2J\u202e"))
	code, out, errs := do(flags...)
	if code != exitOK {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	for _, want := range []string{"the research agent, on m:latest (0123456789ab)", "chain intact", "list_sessions {}: ok", "ended: reported",
		"IDs no tool returned: s-9-BBBBBBBBBBB\n", "unverified; no verdict comes from it", "Session s-1-AAAAAAAAAAA opened"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	if strings.ContainsAny(out, "\x1b\u202e") {
		t.Error("the model's control characters reach the terminal")
	}
	if code, again, _ := do("show", "-log", path); code != exitOK || again != out {
		t.Errorf("show: exit %d, and prints something else:\n%s", code, again)
	}
	// The transcript is not overwritten.
	if code, _, errs := do(flags...); code != exitError || !strings.Contains(errs, "exists") {
		t.Errorf("a second run on the same file: exit %d, %s", code, errs)
	}
	if code, again, _ := do("show", "-log", path); code != exitOK || again != out {
		t.Error("the second run changed the first one's transcript")
	}
}

func TestARunWithNoReportExitsOne(t *testing.T) {
	flags, path := lab(t, listSessions)
	if code, out, _ := do(flags...); code != exitNoReport || !strings.Contains(out, "ended: model_failed") || !strings.Contains(out, "nothing left to say") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	// Killed: the end never written.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(raw), "\n")
	if err := os.WriteFile(path, []byte(lines[0]+lines[1]), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := do("show", "-log", path); code != exitNoReport || !strings.Contains(out, "the run was killed") {
		t.Errorf("a killed run: exit %d:\n%s", code, out)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), "list_sessions", "list_findings", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := do("show", "-log", path); code != exitError || out != "" {
		t.Errorf("an edited transcript: exit %d:\n%s", code, out)
	}
}

// A run that could not start leaves no file behind to block the next one.
func TestARunThatCannotStartLeavesNothing(t *testing.T) {
	flags, path := lab(t)
	flags = append(flags, "-model", "absent")
	if code, _, errs := do(flags...); code != exitError || !strings.Contains(errs, "absent") {
		t.Errorf("exit %d: %s", code, errs)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("a file is left: %v", err)
	}
}

func TestWhatRunRefuses(t *testing.T) {
	flags, path := lab(t, text("x"))
	for name, args := range map[string][]string{
		"nothing":            nil,
		"another command":    {"submit"},
		"no log":             {"run", "-role", "qa"},
		"show without a log": {"show"},
		"show of nothing":    {"show", "-log", path},
		"missing flags":      {"run", "-log", path},
		"the operator":       append(flags[:len(flags):len(flags)], "-role", "operator"),
		"the wrong role":     append(flags[:len(flags):len(flags)], "-role", "qa"),
		"a public model":     append(flags[:len(flags):len(flags)], "-llm", "http://8.8.8.8"),
		"a public server":    append(flags[:len(flags):len(flags)], "-mcp", "http://8.8.8.8/mcp"),
		"no turns":           append(flags[:len(flags):len(flags)], "-turns", "0"),
		"too many calls":     append(flags[:len(flags):len(flags)], "-calls", "9999"),
		"no token":           append(flags[:len(flags):len(flags)], "-token-file", path),
		"a stray argument":   append(flags[:len(flags):len(flags)], "extra"),
		"an unknown flag":    append(flags[:len(flags):len(flags)], "-write"),
	} {
		if code, _, errs := do(args...); code != exitError || errs == "" {
			t.Errorf("%s: exit %d, %q", name, code, errs)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s: left a file", name)
		}
	}
}

// withScenarios adds what running scenarios needs: a scope with one target,
// a web server that answers 200 to all, and a catalogue of one scenario that
// wants another status. The server writes no evidence, and none is required.
func withScenarios(t *testing.T, flags []string, transcript string) []string {
	t.Helper()
	web := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(web.Close)
	dir := t.TempDir()
	cat, runs, sc := filepath.Join(dir, "cat"), filepath.Join(dir, "runs"), filepath.Join(dir, "scope.json")
	for _, d := range []string{cat, runs} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for path, body := range map[string]string{
		sc: `{"version":1,"targets":[{"name":"http","address":"` + strings.TrimPrefix(web.URL, "http://") + `","authorized_by":"test","http":{"methods":["GET"],"path_prefixes":["/"]}}]}`,
		filepath.Join(cat, "a.json"): `{"version":1,"id":"A-wants-404","category":"A","title":"t","target_environment":"honeypot-lab","objective":"o","preconditions":[],"synthetic_test_data":{},
 "steps":[{"id":"get","kind":"http","target":"http","method":"GET","path":"/"}],"expected_behaviour":[{"step":"get","status":404,"why":"no page is there"}],"forbidden_behaviour":[],
 "execution_permissions":{"targets":["http"],"protocols":["http"],"max_connections":2,"max_send_bytes":2048,"timeout_seconds":20},"evidence_requirements":[],"success_criteria":["expected_behaviour_holds","no_forbidden_behaviour"],"cleanup":[]}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return append(flags[:len(flags):len(flags)], "-scenarios", cat, "-scope", sc, "-evidence", filepath.Join(filepath.Dir(transcript), "evidence.jsonl"), "-runs", runs)
}

func TestResearchRunsAScenario(t *testing.T) {
	flags, path := lab(t, `{"done":true,"message":{"tool_calls":[{"function":{"name":"run_scenario","arguments":{"scenario_id":"A-wants-404"}}}]}}`, text("It failed."))
	code, out, errs := do(withScenarios(t, flags, path)...)
	if code != exitOK || !strings.Contains(out, "A-wants-404") || !regexp.MustCompile(`made R-[0-9a-f]{16} and F-`).MatchString(out) {
		t.Errorf("exit %d: %s%s", code, out, errs)
	}
}

func TestQAChecksAFinding(t *testing.T) {
	answers := []string{`{"done":true,"message":{"tool_calls":[{"function":{"name":"run_scenario","arguments":{"scenario_id":"A-wants-404"}}}]}}`, text("It failed."), "", text("Checked.")}
	flags, path := lab(t, answers...)
	flags = withScenarios(t, flags, path)
	_, out, errs := do(flags...)
	id := regexp.MustCompile(`F-[A-Za-z0-9_-]+`).FindString(out)
	if id == "" {
		t.Fatalf("research filed nothing: %s%s", out, errs)
	}
	answers[2] = `{"done":true,"message":{"tool_calls":[{"function":{"name":"check_finding","arguments":{"finding_id":"` + id + `"}}}]}}`
	dir := filepath.Dir(path)
	code, out, errs := do(append(flags, "-role", "qa", "-token-file", filepath.Join(dir, "qa-token"), "-log", filepath.Join(dir, "qa.jsonl"))...)
	if want := "and " + id + " REPRODUCTION and " + id + " REMEDIATION\n"; code != exitOK || !strings.Contains(out, want) {
		t.Errorf("exit %d, want %q: %s%s", code, want, out, errs)
	}
}

func TestRemediationReadsTheSource(t *testing.T) {
	flags, path := lab(t, `{"done":true,"message":{"tool_calls":[{"function":{"name":"search_source","arguments":{"text":"package redispot"}}}]}}`, text("Read."))
	flags = append(flags, "-role", "remediation", "-token-file", filepath.Join(filepath.Dir(path), "remediation-token"), "-source", "../..", "-patches", t.TempDir())
	code, out, errs := do(flags...)
	if code != exitOK || !strings.Contains(out, "search_source {\"text\":\"package redispot\"}: ok") || !strings.Contains(out, "propose a patch where the code is at fault") {
		t.Errorf("exit %d: %s%s", code, out, errs)
	}
}

func TestWhatProposingNeeds(t *testing.T) {
	base, path := lab(t, text("x"))
	with := func(more ...string) []string { return append(base[:len(base):len(base)], more...) }
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no directory":          {with("-role", "remediation", "-source", "../.."), "go together"},
		"no source":             {with("-role", "remediation", "-patches", t.TempDir()), "go together"},
		"another role":          {with("-source", "../..", "-patches", t.TempDir()), "only the remediation agent"},
		"patches in the source": {with("-role", "remediation", "-source", "../..", "-patches", "."), "inside the source"},
	} {
		if code, _, errs := do(c.args...); code != exitError || !strings.Contains(errs, c.want) {
			t.Errorf("%s: exit %d, %q", name, code, errs)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s: left a transcript", name)
		}
	}
}

func TestLoadFix(t *testing.T) {
	dir := t.TempDir()
	file := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	id := strings.Repeat("d", 40)
	msg, files := file("m", id+"\nfix: x\n\nbecause\n"), file("f", "a.go\n")
	gate := file("g", `{"verdict":"READY","head_rev":"1234567"}`)
	qa := &agent.QA{}
	if err := loadFix(qa, "", "", ""); err != nil || qa.Commit != nil || qa.Gate != nil {
		t.Errorf("nothing given: %+v, %v", qa, err)
	}
	if err := loadFix(qa, msg, files, gate); err != nil || qa.Commit == nil || qa.Commit.ID != id || qa.Gate == nil || qa.Gate.HeadRev != "1234567" {
		t.Errorf("%+v, %v", qa, err)
	}
}

func TestWhatRunningScenariosNeeds(t *testing.T) {
	base, path := lab(t, text("x"))
	flags := withScenarios(t, base, path)
	dirty := filepath.Join(filepath.Dir(path), "dirty.json")
	if err := os.WriteFile(dirty, []byte(`{"verdict":"READY","head_rev":"1234567-dirty"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	with := func(more ...string) []string { return append(flags[:len(flags):len(flags)], more...) }
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"only a catalogue":   {append(base[:len(base):len(base)], "-scenarios", "x"), "go together"},
		"no catalogue":       {with("-scenarios", ""), "go together"},
		"another role":       {with("-role", "remediation"), "only the research and qa agents"},
		"a fix, to research": {with("-gate-report", path), "are for the qa agent"},
		"half a commit":      {with("-role", "qa", "-commit-msg", path), "go together"},
		"no commit":          {with("-role", "qa", "-commit-msg", path, "-commit-files", path), "no such file"},
		"no gate report":     {with("-role", "qa", "-gate-report", path), "no such file"},
		"a dirty gate":       {with("-role", "qa", "-gate-report", dirty), "must judge committed code"},
		"a fix, no scenario": {append(base[:len(base):len(base)], "-role", "qa", "-gate-report", dirty), "with -scenarios"},
		"no scope file":      {with("-scope", path), "scope"},
		"no runs directory":  {with("-runs", filepath.Join(filepath.Dir(path), "token")), "not a directory"},
		"no evidence log":    {with("-evidence", path), "-evidence"},
		"ARTEX's scenarios":  {with("-scenarios", "../../scenarios/category-b"), "honeypot lab"},
		"an empty catalogue": {with("-scenarios", t.TempDir()), "no scenario"},
	} {
		if code, _, errs := do(c.args...); code != exitError || !strings.Contains(errs, c.want) {
			t.Errorf("%s: exit %d, %q", name, code, errs)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s: left a transcript", name)
		}
	}
}
