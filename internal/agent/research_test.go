package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/labtest"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/scope"
	"github.com/harshagv/artex-mirage/internal/teams"
	"github.com/harshagv/artex-mirage/internal/trace"
)

const catalogue = "../../scenarios/category-a"

// broken is a scenario the emulator fails: it wants a page that is not there.
// ssh adds an SSH check that fails too, so no one component is to blame.
func broken(id, evidenceKind string, ssh bool) string {
	steps := `{"id":"get","kind":"http","target":"http","method":"GET","path":"/"}`
	expect := `{"step":"get","status":299,"why":"a status no server gives"}`
	if ssh {
		steps += `,{"id":"in","kind":"ssh","target":"ssh","user":"root","passwords":["synthetic-1"]}`
		expect += `,{"step":"in","auth_accepted":true,"why":"one guess gets in"}`
	}
	return `{"version":1,"id":"` + id + `","category":"A","title":"A page that is not there","target_environment":"honeypot-lab","objective":"o",
 "preconditions":[],"synthetic_test_data":{},"steps":[` + steps + `],
 "expected_behaviour":[` + expect + `],"forbidden_behaviour":[{"step":"*","contains":"goroutine","why":"no crash"}],
 "execution_permissions":{"targets":["http","ssh"],"protocols":["tcp","http","ssh"],"max_connections":4,"max_send_bytes":2048,"timeout_seconds":20},
 "evidence_requirements":[{"service":"http","kind":"` + evidenceKind + `","why":"the request is recorded"}],
 "success_criteria":["expected_behaviour_holds","no_forbidden_behaviour","evidence_captured"],"cleanup":[]}`
}

// field is the real emulators, the real MCP servers over their evidence, and
// a research toolbox with the given scenarios as its catalogue.
func field(t *testing.T, scenarios ...string) (*Research, *finding.Store) {
	t.Helper()
	lab, err := labtest.Start(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lab.Close() })
	c, e, store := platform(t, teams.RoleResearch, false, lab.Evidence)
	dir := catalogue
	if len(scenarios) > 0 {
		dir = write2(t, scenarios...)
	}
	r := &Research{MCP: MCP{Control: c, Evidence: e, Role: teams.RoleResearch}, Lab: Lab{Dir: t.TempDir(),
		Runner: &scenario.Runner{Scope: lab.Scope, Dialer: scope.NewDialer(lab.Scope, 2*time.Second), EvidencePath: lab.Evidence, EvidenceWait: time.Second}}}
	if err := r.LoadCatalogue(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Tools(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r, store
}

func write2(t *testing.T, files ...string) string {
	t.Helper()
	dir := t.TempDir()
	for i, f := range files {
		if err := os.WriteFile(filepath.Join(dir, string(rune('a'+i))+".json"), []byte(f), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func runIt(r *Research, id string) (Output, error) {
	return r.Call(context.Background(), ToolRunScenario, json.RawMessage(`{"scenario_id":"`+id+`"}`))
}

func TestAPassingScenarioFilesNothing(t *testing.T) {
	r, store := field(t)
	out, err := runIt(r, "A-redis-cron-write")
	if err != nil || !strings.Contains(out.Text, "PASSED") || len(out.Made) != 1 || !strings.HasPrefix(out.Made[0], "R-") {
		t.Fatalf("%+v, %v", out, err)
	}
	if n := len(store.List()); n != 0 {
		t.Errorf("%d findings", n)
	}
	logs, _ := filepath.Glob(filepath.Join(r.Dir, "*.jsonl"))
	if len(logs) != 1 {
		t.Fatalf("run logs: %v", logs)
	}
	if run, err := trace.LoadScenarioRun(logs[0]); err != nil || run.RunID != out.Made[0] || !run.Passed {
		t.Errorf("the run log: %+v, %v", run, err)
	}
	// Once each.
	var no *Refusal
	if _, err := runIt(r, "A-redis-cron-write"); !errors.As(err, &no) || !strings.Contains(no.Reason, "has run already") {
		t.Errorf("a second run: %v", err)
	}
}

func TestAFailedScenarioIsFiledFromItsLog(t *testing.T) {
	r, store := field(t, broken("A-broken-page", "session.input", false), broken("A-broken-page-ssh", "session.input", true))
	out, err := runIt(r, "A-broken-page")
	if err != nil || !strings.Contains(out.Text, "FAILED") || len(out.Made) != 2 {
		t.Fatalf("%+v, %v", out, err)
	}
	all := store.List()
	if len(all) != 1 || all[0].ID != out.Made[1] {
		t.Fatalf("findings %v, made %v", all, out.Made)
	}
	f := all[0]
	if f.SubmittedBy != teams.RoleResearch || f.Status != finding.StatusDiscovery || f.Target != finding.TargetEmulator ||
		f.Opened.Component != "internal/emulator/httppot" || f.Opened.Severity != finding.SeverityLow {
		t.Errorf("finding %+v", f)
	}
	for _, want := range []string{out.Made[0], "a status no server gives", "nobody has judged it"} {
		if !strings.Contains(f.Opened.Summary, want) {
			t.Errorf("the summary lacks %q: %s", want, f.Opened.Summary)
		}
	}
	// Pinned to the record the run cites, not to wherever the log had got to.
	logs, _ := filepath.Glob(filepath.Join(r.Dir, "*.jsonl"))
	recs, err := scenario.ReadLogFile(logs[0])
	if err != nil {
		t.Fatal(err)
	}
	var cited []uint64
	for _, rec := range recs {
		cited = append(cited, rec.Entry.EvidenceSeqs...)
	}
	if p := f.Opened.Evidence; len(cited) != 1 || p.FirstSeq != cited[0] || p.LastSeq != cited[0] {
		t.Errorf("pin %+v, cited %v", p, cited)
	}
	// QA's rule accepts the run as evidence about this finding.
	run, err := trace.LoadScenarioRun(logs[0])
	if err != nil {
		t.Fatal(err)
	}
	if ok, why := run.Reproduced(f); !ok {
		t.Errorf("a run like it does not reproduce it: %s", why)
	}

	// Two services failed: no one emulator is to blame. A finding that names
	// a longer ID is not one that names this scenario.
	out, err = runIt(r, "A-broken-page-ssh")
	if err != nil || len(out.Made) != 2 {
		t.Fatalf("%+v, %v", out, err)
	}
	if g := find(store, out.Made[1]); g.Opened.Component != "internal/emulator" {
		t.Errorf("component %q", g.Opened.Component)
	}

	// Another agent run meets the same failure: the open finding stands.
	r.ran = nil
	again, err := runIt(r, "A-broken-page")
	if err != nil || len(again.Made) != 1 || !strings.Contains(again.Text, f.ID+" already names this scenario") || len(store.List()) != 2 {
		t.Errorf("%+v, %v, %d findings", again, err, len(store.List()))
	}
	// Rejected, it no longer stands in the way.
	for _, m := range []teams.MessageType{teams.MsgTestRequest, teams.MsgTestResult} {
		if _, err := store.Advance(f.ID, teams.RoleQA, m, "r"); err != nil {
			t.Fatal(err)
		}
	}
	r.ran = nil
	if again, err = runIt(r, "A-broken-page"); err != nil || len(again.Made) != 2 {
		t.Errorf("after a rejection: %+v, %v", again, err)
	}
}

func find(s *finding.Store, id string) finding.Finding {
	for _, f := range s.List() {
		if f.ID == id {
			return f
		}
	}
	return finding.Finding{}
}

// Missing evidence is a failure of the target only if the log was read.
func TestMissingEvidenceIsAFindingAndAnUnreadLogIsNot(t *testing.T) {
	r, store := field(t, strings.Replace(broken("A-no-record", "session.exec", false), "299", "200", 1))
	if out, err := runIt(r, "A-no-record"); err != nil || !strings.Contains(out.Text, "evidence_requirements 1: http session.exec: 0 of 1") {
		t.Errorf("%+v, %v", out, err)
	}
	if all := store.List(); len(all) != 1 || all[0].Opened.Component != "internal/emulator/httppot" {
		t.Errorf("findings %+v", all)
	}

	r, store = field(t, broken("A-no-record", "session.exec", false))
	r.Runner.EvidencePath = filepath.Join(t.TempDir(), "gone.jsonl")
	out, err := runIt(r, "A-no-record")
	var no *Refusal
	if err == nil || errors.As(err, &no) || !strings.Contains(err.Error(), "could not read the evidence log") || len(out.Made) != 1 {
		t.Errorf("%+v, %v", out, err)
	}
	if len(store.List()) != 0 {
		t.Error("a finding was filed from a run that read no evidence")
	}
}

// A record that is there with another reason is not one that is missing, and
// whoever reads the finding must be able to tell.
func TestAFindingSaysWhichEvidenceWasWanted(t *testing.T) {
	r, store := field(t, strings.Replace(broken("A-other", "session.input", false), `"kind":"session.input",`, `"kind":"session.input","detail":{"method":"PUT"},`, 1))
	const want = `http session.input with method "PUT": 0 of 1`
	if out, err := runIt(r, "A-other"); err != nil || !strings.Contains(out.Text, want) {
		t.Errorf("%+v, %v", out, err)
	}
	if all := store.List(); len(all) != 1 || !strings.Contains(all[0].Opened.Summary, want) {
		t.Errorf("findings %+v", all)
	}
}

// A run that stopped before it judged the target says nothing about it.
func TestAnInconclusiveRunFilesNothing(t *testing.T) {
	sc := strings.Replace(broken("A-closed", "session.input", false), `"preconditions":[]`, `"preconditions":[{"kind":"target_listening","target":"closed"}]`, 1)
	sc = strings.Replace(sc, `"targets":["http","ssh"]`, `"targets":["http","ssh","closed"]`, 1)
	r, store := field(t, sc)
	out, err := runIt(r, "A-closed")
	if err != nil || !strings.Contains(out.Text, "inconclusive") || len(store.List()) != 0 {
		t.Errorf("%+v, %v, %d findings", out, err, len(store.List()))
	}
}

func TestARunCutOffFilesNothing(t *testing.T) {
	r, store := field(t, broken("A-broken-page", "session.exec", false))
	r.Runner.EvidenceWait = 10 * time.Second // still waiting when time runs out
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := r.Call(ctx, ToolRunScenario, json.RawMessage(`{"scenario_id":"A-broken-page"}`)); !errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "failed") {
		t.Errorf("err = %v; want the time limit, and no claim that the scenario failed", err)
	}
	if n := len(store.List()); n != 0 {
		t.Errorf("%d findings from a run that was cut off", n)
	}
}

// The open finding can be on any page of the list.
func TestAnOpenFindingIsFoundAmongMany(t *testing.T) {
	r, store := field(t, broken("A-broken-page", "session.input", false))
	add := func(title string) string {
		id, err := store.Submit(teams.RoleResearch, finding.Opened{Title: title, Summary: "s", Severity: finding.SeverityLow, Component: "internal/emulator/httppot",
			Evidence: finding.EvidencePin{HeadSeq: 1, Head: strings.Repeat("a", 64)}})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	want := add("A-broken-page fails") // the list is newest first
	for range 100 {
		add("A-broken-page-two fails") // a longer ID is another scenario
	}
	if all := store.List(); all[len(all)-1].ID != want {
		t.Fatal("the finding is not on the second page, so this tests nothing")
	}
	if out, err := runIt(r, "A-broken-page"); err != nil || !strings.Contains(out.Text, want) || len(store.List()) != 101 {
		t.Errorf("%+v, %v, %d findings", out, err, len(store.List()))
	}
}

func TestWhichTargetAStepWentTo(t *testing.T) {
	r := &Research{}
	if err := r.LoadCatalogue(catalogue); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id, step string
		want     []string
	}{
		{"A-redis-cron-write", "plant-reply", []string{"redis"}}, // through its connection
		{"A-command-injection", "shell", []string{"ssh"}},
		{"A-command-injection", "*", []string{"http", "ssh"}},
		{"A-command-injection", "", []string{"http", "ssh"}},
	} {
		if got := targetsOf(r.find(c.id).sc, c.step); !slices.Equal(got, c.want) {
			t.Errorf("%s %q: %v, want %v", c.id, c.step, got, c.want)
		}
	}
}

func TestTheModelChoosesOnlyWhichScenario(t *testing.T) {
	r, store := field(t)
	for _, args := range []string{
		`{}`, `{"scenario_id":"A-nope"}`, `{"scenario_id":"../category-b/scope-guardrail"}`, `[]`, `{"scenario_id":7}`,
		`{"scenario_id":"A-ssh-auth","target":"10.0.0.9"}`, `{"scenario_id":"A-ssh-auth","steps":[]}`,
	} {
		var no *Refusal
		if _, err := r.Call(context.Background(), ToolRunScenario, json.RawMessage(args)); !errors.As(err, &no) {
			t.Errorf("%s: %v", args, err)
		}
	}
	if logs, _ := filepath.Glob(filepath.Join(r.Dir, "*")); len(logs) != 0 {
		t.Errorf("something ran: %v", logs)
	}
	// Still no way to write a finding itself.
	var no *Refusal
	if _, err := r.Call(context.Background(), "submit_finding", json.RawMessage(`{"title":"t","severity":"low"}`)); !errors.As(err, &no) || len(store.List()) != 0 {
		t.Errorf("submit_finding: %v", err)
	}
	tools, err := r.Tools(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range tools {
		names = append(names, tool.Name)
		if tool.Name == ToolRunScenario && (!strings.Contains(string(tool.Schema), "A-ssh-auth") || !strings.Contains(tool.Description, "A-ssh-auth: ")) {
			t.Errorf("the catalogue is not in the tool: %s", tool.Schema)
		}
	}
	slices.Sort(names)
	if want := []string{"get_finding", "get_session", "list_findings", "list_sessions", "map_attack", "run_scenario", "verify_evidence"}; !slices.Equal(names, want) {
		t.Errorf("offered %v", names)
	}
}

func TestWhatACatalogueMayHold(t *testing.T) {
	ok := broken("A-x", "session.input", false)
	for name, dir := range map[string]string{
		"ARTEX scenarios":  "../../scenarios/category-b",
		"nothing":          t.TempDir(),
		"a broken file":    write2(t, ok, "{"),
		"one ID twice":     write2(t, ok, ok),
		"another lab's":    write2(t, strings.Replace(ok, "honeypot-lab", "artex-lab", 1)),
		"no such director": filepath.Join(t.TempDir(), "none"),
	} {
		if err := (&Research{}).LoadCatalogue(dir); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
	// One against ARTEX that needs no operator is still not the honeypot's.
	lab, err := os.ReadFile("../../scenarios/category-b/anonymous-surface.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := (&Research{}).LoadCatalogue(write2(t, string(lab))); err == nil || !strings.Contains(err.Error(), "not against the honeypot lab") {
		t.Errorf("an ARTEX scenario with no operator session: %v", err)
	}
	if err := (&Research{}).LoadCatalogue(catalogue); err != nil {
		t.Errorf("Category A: %v", err)
	}
}

func TestOnlyResearchRunsScenarios(t *testing.T) {
	r, _ := field(t)
	for _, role := range []teams.Role{teams.RoleQA, teams.RoleRemediation} {
		r.Role = role
		if _, err := r.Tools(context.Background()); err == nil || !strings.Contains(err.Error(), "does not run scenarios") {
			t.Errorf("%s: %v", role, err)
		}
	}
	r.Role, r.Runner.EvidencePath = teams.RoleResearch, ""
	if _, err := r.Tools(context.Background()); err == nil {
		t.Error("ran without an evidence log")
	}
}

// The prompt says what the agent can do, and only when it can.
func TestThePromptMatchesTheTools(t *testing.T) {
	reads, _ := SystemPrompt(teams.RoleResearch)
	runs, _ := SystemPrompt(teams.RoleResearch, "list_findings", ToolRunScenario)
	if strings.Contains(reads, ToolRunScenario) || !strings.Contains(reads, "You can only read") {
		t.Error("the reading prompt")
	}
	if !strings.Contains(runs, ToolRunScenario) || strings.Contains(runs, "You can only read") {
		t.Error("the running prompt")
	}
	r, _ := field(t)
	m := &script{replies: []Reply{says("done")}}
	log, err := Create(filepath.Join(t.TempDir(), "t"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	if _, err := (&Runner{Role: teams.RoleResearch, Model: m, Tools: r}).Run(context.Background(), "t", log); err != nil {
		t.Fatal(err)
	}
	if m.asked[0][0].Content != runs {
		t.Error("the agent that runs scenarios was given another prompt")
	}
}
