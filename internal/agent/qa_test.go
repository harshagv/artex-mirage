package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/labtest"
	"github.com/harshagv/artex-mirage/internal/readiness"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/scope"
	"github.com/harshagv/artex-mirage/internal/teams"
	"github.com/harshagv/artex-mirage/internal/trace"
)

const good, bad = "A-ssh-auth", "A-broken-page"

// bench is the real emulators and MCP servers, and a QA toolbox whose
// catalogue is a scenario they pass, one they fail, and any others given.
func bench(t *testing.T, more ...string) (*QA, *finding.Store) {
	t.Helper()
	lab, err := labtest.Start(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lab.Close() })
	passes, err := os.ReadFile(filepath.Join(catalogue, "ssh-auth.json"))
	if err != nil {
		t.Fatal(err)
	}
	c, e, store := platform(t, teams.RoleQA, false, lab.Evidence)
	q := &QA{MCP: MCP{Control: c, Evidence: e, Role: teams.RoleQA}, Lab: Lab{Dir: t.TempDir(),
		Runner: &scenario.Runner{Scope: lab.Scope, Dialer: scope.NewDialer(lab.Scope, 2*time.Second), EvidencePath: lab.Evidence, EvidenceWait: time.Second}}}
	if err := q.LoadCatalogue(write2(t, append([]string{string(passes), broken(bad, "session.input", false)}, more...)...)); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Tools(context.Background()); err != nil {
		t.Fatal(err)
	}
	return q, store
}

func opened(title string) finding.Opened {
	return finding.Opened{Title: title, Summary: "s", Severity: finding.SeverityLow, Component: "internal/emulator/sshpot",
		Evidence: finding.EvidencePin{HeadSeq: 1, Head: strings.Repeat("a", 64)}}
}

func submit(t *testing.T, s *finding.Store, o finding.Opened) string {
	t.Helper()
	id, err := s.Submit(teams.RoleResearch, o)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func move1(t *testing.T, s *finding.Store, id string, m teams.MessageType) {
	t.Helper()
	if _, err := s.Advance(id, teams.RoleQA, m, "by the test"); err != nil {
		t.Fatal(err)
	}
}

// remediated is a finding in VERIFICATION, and the commit that fixes it.
func remediated(t *testing.T, s *finding.Store, title string) (string, *trace.Commit) {
	t.Helper()
	id := submit(t, s, opened(title))
	move1(t, s, id, teams.MsgTestRequest)
	move1(t, s, id, teams.MsgFindingValidated)
	c := &trace.Commit{ID: strings.Repeat("d", 40), Subject: "fix(sshpot): x", Body: "The cause was y.", Findings: []string{id}, Files: []string{"internal/emulator/sshpot/ssh.go"}}
	if _, err := s.Remediate(id, finding.Actor{Role: teams.RoleRemediation}, c.Remediation(), "fixed"); err != nil {
		t.Fatal(err)
	}
	return id, c
}

func check(q *QA, id string) (Output, error) {
	return q.Call(context.Background(), ToolCheckFinding, json.RawMessage(`{"finding_id":"`+id+`"}`))
}

func runLogs(t *testing.T, q *QA) int {
	t.Helper()
	logs, err := filepath.Glob(filepath.Join(q.Dir, "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return len(logs)
}

func refused(err error, want string) bool {
	var no *Refusal
	return errors.As(err, &no) && strings.Contains(no.Reason, want)
}

func TestOneFailureValidatesAFinding(t *testing.T) {
	q, store := bench(t)
	id := submit(t, store, opened(bad+" fails against the emulators"))
	out, err := check(q, id)
	if err != nil {
		t.Fatal(err)
	}
	f := find(store, id)
	if f.Status != finding.StatusRemediation || runLogs(t, q) != 1 {
		t.Errorf("status %s after %d runs", f.Status, runLogs(t, q))
	}
	if want := []string{out.Made[0], id + " REPRODUCTION", id + " REMEDIATION"}; !strings.HasPrefix(out.Made[0], "R-") || !slices.Equal(out.Made, want) {
		t.Errorf("made %v", out.Made)
	}
	last := f.History[len(f.History)-1]
	if last.Driver != teams.MsgFindingValidated || last.Actor != teams.RoleQA || !strings.Contains(last.Reason, out.Made[0]) || !strings.Contains(last.Reason, "a status no server gives") {
		t.Errorf("the record: %+v", last)
	}
	if !strings.Contains(out.Text, "FINDING_VALIDATED") || !strings.Contains(out.Text, "now in REMEDIATION") {
		t.Errorf("the model is told %q", out.Text)
	}
	// It now waits for remediation, not for QA.
	if _, err := check(q, id); !refused(err, "in REMEDIATION is not waiting for QA") {
		t.Errorf("a second check: %v", err)
	}
}

func TestOnlyThreePassesRejectAFinding(t *testing.T) {
	q, store := bench(t)
	id := submit(t, store, opened(good+" fails against the emulators"))
	move1(t, store, id, teams.MsgTestRequest) // picked up already
	out, err := check(q, id)
	if err != nil {
		t.Fatal(err)
	}
	f := find(store, id)
	if f.Status != finding.StatusRejected || runLogs(t, q) != checkRuns || len(out.Made) != checkRuns+1 {
		t.Fatalf("status %s, %d runs, made %v", f.Status, runLogs(t, q), out.Made)
	}
	for _, r := range out.Made[:checkRuns] {
		if last := f.History[len(f.History)-1]; last.Driver != teams.MsgTestResult || !strings.Contains(last.Reason, r) {
			t.Errorf("the record lacks run %s: %+v", r, last)
		}
	}
}

// flaky answers 200 but for the nth request, and calls then at each.
func flaky(t *testing.T, q *QA, nth int64, then func()) {
	t.Helper()
	var n atomic.Int64
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		then()
		if n.Add(1) == nth {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(web.Close)
	path := filepath.Join(t.TempDir(), "scope.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"targets":[{"name":"http","address":"`+strings.TrimPrefix(web.URL, "http://")+`","authorized_by":"test","http":{"methods":["GET"],"path_prefixes":["/"]}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := scope.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	q.Runner.Scope, q.Runner.Dialer = s, scope.NewDialer(s, 2*time.Second)
}

const flakyID = "A-flaky-page"

var flakyScenario = `{"version":1,"id":"` + flakyID + `","category":"A","title":"t","target_environment":"honeypot-lab","objective":"o","preconditions":[],"synthetic_test_data":{},
 "steps":[{"id":"get","kind":"http","target":"http","method":"GET","path":"/"}],"expected_behaviour":[{"step":"get","status":200,"why":"the page is there"}],"forbidden_behaviour":[],
 "execution_permissions":{"targets":["http"],"protocols":["http"],"max_connections":2,"max_send_bytes":2048,"timeout_seconds":20},"evidence_requirements":[],"success_criteria":["expected_behaviour_holds","no_forbidden_behaviour"],"cleanup":[]}`

// An emulator that fails now and then passes now and then too.
func TestAFlakyFailureIsNotRejectedOrPassed(t *testing.T) {
	q, store := bench(t, flakyScenario)
	flaky(t, q, 3, func() {})
	id := submit(t, store, opened(flakyID+" fails"))
	if _, err := check(q, id); err != nil || find(store, id).Status != finding.StatusRemediation || runLogs(t, q) != 3 {
		t.Errorf("reproduction: %v, %s, %d runs", err, find(store, id).Status, runLogs(t, q))
	}

	q, store = bench(t, flakyScenario)
	flaky(t, q, 3, func() {})
	id, q.Commit = remediated(t, store, flakyID+" fails")
	if _, err := check(q, id); err != nil || find(store, id).Status != finding.StatusRemediation {
		t.Errorf("verification: %v, %s", err, find(store, id).Status)
	}
}

// The server refuses a move the finding is no longer ready for, and the
// agent does not say it was made.
func TestAMoveTheServerRefusesIsNotReported(t *testing.T) {
	q, store := bench(t, flakyScenario)
	id := submit(t, store, opened(flakyID+" fails"))
	flaky(t, q, 1, func() {
		store.Advance(id, teams.RoleQA, teams.MsgTestRequest, "someone else")
		store.Advance(id, teams.RoleQA, teams.MsgFindingValidated, "someone else")
	})
	out, err := check(q, id)
	if err == nil || !strings.Contains(err.Error(), "TEST_REQUEST was not recorded") || out.Text != "" || len(out.Made) != 1 {
		t.Errorf("%+v, %v", out, err)
	}
}

func TestVerifyingAFix(t *testing.T) {
	q, store := bench(t)
	id, c := remediated(t, store, good+" fails")
	const need = "make trace-commit"
	if _, err := check(q, id); !refused(err, need) {
		t.Errorf("with no commit: %v", err)
	}
	other := *c
	other.ID = strings.Repeat("e", 40)
	q.Commit = &other
	if _, err := check(q, id); !refused(err, need) || find(store, id).Status != finding.StatusVerification || runLogs(t, q) != 0 {
		t.Errorf("with another commit: %v, %s", err, find(store, id).Status)
	}
	q.Commit = c
	out, err := check(q, id)
	f := find(store, id)
	if err != nil || f.Status != finding.StatusRegressionTesting || runLogs(t, q) != checkRuns {
		t.Fatalf("%v, %s, %d runs", err, f.Status, runLogs(t, q))
	}
	if last := f.History[len(f.History)-1]; !strings.Contains(last.Reason, c.ID) || !strings.Contains(last.Reason, out.Made[checkRuns-1]) {
		t.Errorf("the record: %s", last.Reason)
	}

	// Still failing.
	id, q.Commit = remediated(t, store, bad+" fails")
	if _, err := check(q, id); err != nil || find(store, id).Status != finding.StatusRemediation {
		t.Errorf("a fix that does not work: %v, %s", err, find(store, id).Status)
	}
	// Works, and the commit is not what the record says.
	id, c = remediated(t, store, good+" fails")
	c.Files = append(c.Files, "internal/emulator/sshpot/ssh_test.go")
	q.Commit = c
	_, err = check(q, id)
	f = find(store, id)
	if last := f.History[len(f.History)-1]; err != nil || last.Driver != teams.MsgVerificationFailed || !strings.Contains(last.Reason, "ssh_test.go") {
		t.Errorf("a commit that changes a test: %v, %+v", err, last)
	}
}

func TestTheGateReportDecidesRegression(t *testing.T) {
	q, store := bench(t)
	ready := func() string {
		id, _ := remediated(t, store, good+" fails")
		move1(t, store, id, teams.MsgVerificationPassed)
		return id
	}
	id := ready()
	if _, err := check(q, id); !refused(err, "make qa") {
		t.Errorf("with no report: %v", err)
	}
	q.Gate = &readiness.Report{Verdict: readiness.Ready, HeadRev: "1234567", GeneratedAt: time.Now().Add(-time.Hour)}
	if _, err := check(q, id); !refused(err, "older than the fix") || find(store, id).Status != finding.StatusRegressionTesting {
		t.Errorf("with an old report: %v", err)
	}
	q.Gate.GeneratedAt = time.Now()
	if out, err := check(q, id); err != nil || find(store, id).Status != finding.StatusAcceptance || !slices.Equal(out.Made, []string{id + " ACCEPTANCE"}) {
		t.Errorf("READY: %+v, %v, %s", out, err, find(store, id).Status)
	}
	id = ready()
	q.Gate = &readiness.Report{Verdict: readiness.NotReady, HeadRev: "1234567", GeneratedAt: time.Now()}
	if _, err := check(q, id); err != nil || find(store, id).Status != finding.StatusRemediation {
		t.Errorf("NOT_READY: %v, %s", err, find(store, id).Status)
	}
	id = ready()
	q.Gate = &readiness.Report{Verdict: readiness.Ready, HeadRev: "1234567-dirty", GeneratedAt: time.Now()}
	if _, err := check(q, id); err == nil || find(store, id).Status != finding.StatusRegressionTesting {
		t.Errorf("a dirty tree: %v, %s", err, find(store, id).Status)
	}
	if runLogs(t, q) != 0 {
		t.Error("a scenario ran")
	}
}

func TestWhatQARefusesToCheck(t *testing.T) {
	q, store := bench(t)
	mention := opened("the banner differs")
	mention.Summary = "seen while running " + good
	lab := opened(good + " fails")
	lab.Target, lab.Component = finding.TargetARTEXLab, "server/x"
	for name, c := range map[string]struct {
		o    finding.Opened
		want string
	}{
		"no scenario":           {opened("the banner differs"), "names no scenario"},
		"only in passing":       {mention, "names no scenario"},
		"a longer ID":           {opened(good + "-two fails"), "names no scenario"},
		"two scenarios":         {opened(good + " and " + bad + " fail"), "names both"},
		"against the ARTEX lab": {lab, "checked by a person"},
	} {
		id := submit(t, store, c.o)
		if _, err := check(q, id); !refused(err, c.want) || find(store, id).Status != finding.StatusDiscovery {
			t.Errorf("%s: %v, %s", name, err, find(store, id).Status)
		}
	}
	id := submit(t, store, opened(good+" fails"))
	if _, err := check(q, "F-none"); !refused(err, "F-none") {
		t.Errorf("a finding that is not there: %v", err)
	}
	for _, args := range []string{`{}`, `[]`, `{"finding_id":7}`, `{"finding_id":""}`,
		`{"finding_id":"` + id + `","message":"TEST_RESULT"}`, `{"finding_id":"` + id + `","verdict":"passed"}`} {
		if _, err := q.Call(context.Background(), ToolCheckFinding, json.RawMessage(args)); !refused(err, "and nothing else") {
			t.Errorf("%s: %v", args, err)
		}
	}
	// Still no way to move a finding itself.
	if _, err := q.Call(context.Background(), "advance_finding", json.RawMessage(`{"finding_id":"`+id+`","message":"TEST_REQUEST"}`)); !refused(err, "an agent may not call") {
		t.Errorf("advance_finding: %v", err)
	}
	if find(store, id).Status != finding.StatusDiscovery || runLogs(t, q) != 0 {
		t.Errorf("%s after %d runs", find(store, id).Status, runLogs(t, q))
	}
}

// A run that judges nothing moves nothing.
func TestNoVerdictLeavesTheFindingWhereItIs(t *testing.T) {
	closed := strings.Replace(broken("A-closed", "session.input", false), `"preconditions":[]`, `"preconditions":[{"kind":"target_listening","target":"closed"}]`, 1)
	closed = strings.Replace(closed, `"targets":["http","ssh"]`, `"targets":["http","ssh","closed"]`, 1)
	q, store := bench(t, closed)
	id := submit(t, store, opened("A-closed fails"))
	out, err := check(q, id)
	if err != nil || !strings.Contains(out.Text, "inconclusive") || !strings.Contains(out.Text, "stays in DISCOVERY") || find(store, id).Status != finding.StatusDiscovery {
		t.Errorf("inconclusive: %+v, %v, %s", out, err, find(store, id).Status)
	}
	if _, err := check(q, id); !refused(err, "was checked already: no verdict") || runLogs(t, q) != 1 {
		t.Errorf("again: %v, %d runs", err, runLogs(t, q))
	}

	id = submit(t, store, opened(bad+" fails"))
	log := q.Runner.EvidencePath
	q.Runner.EvidencePath = filepath.Join(t.TempDir(), "gone.jsonl")
	if _, err := check(q, id); err == nil || !strings.Contains(err.Error(), "could not read the evidence log") || find(store, id).Status != finding.StatusDiscovery {
		t.Errorf("no evidence log: %v, %s", err, find(store, id).Status)
	}

	q.Runner.EvidencePath, q.Runner.EvidenceWait = log, 10*time.Second
	id = submit(t, store, opened("A-no-record fails"))
	if err := q.LoadCatalogue(write2(t, broken("A-no-record", "session.exec", false))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := q.Call(ctx, ToolCheckFinding, json.RawMessage(`{"finding_id":"`+id+`"}`)); !errors.Is(err, context.DeadlineExceeded) || find(store, id).Status != finding.StatusDiscovery {
		t.Errorf("cut off: %v, %s", err, find(store, id).Status)
	}
}

func TestOnlyQAChecksFindings(t *testing.T) {
	q, _ := bench(t)
	tools, err := q.Tools(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	if want := []string{"check_finding", "get_finding", "get_session", "list_findings", "list_sessions", "map_attack", "verify_evidence"}; !slices.Equal(names, want) {
		t.Errorf("offered %v", names)
	}
	prompt, err := SystemPrompt(teams.RoleQA, names...)
	if err != nil || !strings.Contains(prompt, ToolCheckFinding) || strings.Contains(prompt, "You can only read") {
		t.Errorf("the prompt: %v, %s", err, prompt)
	}
	for _, role := range []teams.Role{teams.RoleResearch, teams.RoleRemediation} {
		q.Role = role
		if _, err := q.Tools(context.Background()); err == nil || !strings.Contains(err.Error(), "does not check findings") {
			t.Errorf("%s: %v", role, err)
		}
	}
	q.Role, q.Runner.EvidencePath = teams.RoleQA, ""
	if _, err := q.Tools(context.Background()); err == nil {
		t.Error("offered without an evidence log")
	}
}
