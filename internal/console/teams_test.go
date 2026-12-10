package console

import (
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/teams"
)

func TestOwnersFollowTheLifecycle(t *testing.T) {
	want := map[finding.Status][]teams.Role{
		finding.StatusDiscovery:         {teams.RoleQA, teams.RoleOperator}, // the operator may ask for a test too
		finding.StatusReproduction:      {teams.RoleQA},
		finding.StatusRemediation:       {teams.RoleRemediation},
		finding.StatusVerification:      {teams.RoleQA},
		finding.StatusRegressionTesting: {teams.RoleQA},
		finding.StatusAcceptance:        {teams.RoleOperator},
		finding.StatusClosed:            nil,
		finding.StatusRejected:          nil,
	}
	for _, st := range finding.AllStatuses {
		if got := Owners(st); !reflect.DeepEqual(got, want[st]) {
			t.Errorf("Owners(%s) = %v, want %v", st, got, want[st])
		}
	}
}

// commit builds a full object name at runtime.
func commit(c byte) string { return strings.Repeat(string(c), 40) }

// lifecycle drives one finding all the way to CLOSED, through a failed
// verification, and leaves another waiting for remediation.
func (l *lab) lifecycle(t *testing.T) (closed, waiting string) {
	t.Helper()
	fs, err := finding.Open(l.findings)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	research := finding.Actor{Role: teams.RoleResearch, AgentID: "research-1"}
	qa := finding.Actor{Role: teams.RoleQA, AgentID: "qa-1"}
	rem := finding.Actor{Role: teams.RoleRemediation, AgentID: "remediation-1"}
	op := finding.Actor{Role: teams.RoleOperator}
	must := func(_ finding.Status, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	closed, err = fs.SubmitBy(research, finding.Opened{Title: "accepts a login after rejecting it", Summary: "s", Severity: finding.SeverityCritical, Component: "internal/emulator/sshpot", Evidence: l.pin})
	if err != nil {
		t.Fatal(err)
	}
	must(fs.AdvanceBy(closed, research, teams.MsgDiscoveryReport, `<i>see</i> session s-1 `+strings.Repeat("é", 400)))
	must(fs.AdvanceBy(closed, qa, teams.MsgTestRequest, ""))
	must(fs.AdvanceBy(closed, qa, teams.MsgFindingValidated, "reproduced from the evidence"))
	fix := func(c byte, cause string) finding.Remediation {
		return finding.Remediation{Commit: commit(c), FilesChanged: []string{"internal/emulator/sshpot/auth.go"}, RootCause: cause}
	}
	must(fs.Remediate(closed, rem, fix('a', `<script>first</script> the accept-after check ran late`), ""))
	must(fs.AdvanceBy(closed, qa, teams.MsgVerificationFailed, "still accepts"))
	must(fs.Remediate(closed, rem, fix('b', "the check now runs before the reply. "+strings.Repeat("Long explanation. ", 60)+"TAIL-NOT-SHOWN"), ""))
	must(fs.AdvanceBy(closed, qa, teams.MsgVerificationPassed, ""))
	must(fs.AdvanceBy(closed, qa, teams.MsgTestResult, "suite clean"))
	must(fs.AdvanceBy(closed, op, teams.MsgIssueClosed, ""))

	waiting, err = fs.SubmitBy(research, finding.Opened{Title: "waits for a fix", Summary: "s", Severity: finding.SeverityMedium, Component: "internal/emulator/httppot", Evidence: l.pin})
	if err != nil {
		t.Fatal(err)
	}
	must(fs.AdvanceBy(waiting, qa, teams.MsgTestRequest, ""))
	must(fs.AdvanceBy(waiting, qa, teams.MsgFindingValidated, ""))
	return closed, waiting
}

func section(t *testing.T, body, from, to string) string {
	t.Helper()
	i := strings.Index(body, from)
	if i < 0 {
		t.Fatalf("no section %q", from)
	}
	rest := body[i:]
	if j := strings.Index(rest, to); j > 0 {
		return rest[:j]
	}
	return rest
}

func TestTheTeamsView(t *testing.T) {
	l := newLab(t)
	closed, waiting := l.lifecycle(t)
	s := l.server(t)
	res, body := get(t, s, "GET", "/teams", host)
	if res.StatusCode != 200 {
		t.Fatalf("%d\n%s", res.StatusCode, body)
	}

	own := section(t, body, "<h2>Task ownership", "<h2>Team 1")
	if strings.Contains(own, closed) {
		t.Error("a closed finding is shown as open")
	}
	for _, want := range []string{"<code>" + waiting + "</code>", "REMEDIATION</td><td>Team 3, remediation (remediation)</td>", "qa (qa-1)",
		"REPRODUCTION</td><td>Team 1, QA (qa)</td>", "DISCOVERY</td><td>Team 1, QA (qa), operator</td>"} {
		if !strings.Contains(own, want) {
			t.Errorf("ownership has no %q", want)
		}
	}
	// Longest waiting first: the fixture's DISCOVERY finding was opened first.
	if strings.Index(own, "DISCOVERY</td>") > strings.Index(own, "REMEDIATION</td>") {
		t.Error("ownership is not longest waiting first")
	}

	qa := section(t, body, "<h2>Team 1", "<h2>Team 2")
	for _, want := range []string{"Team 1, QA: test execution (", "VERIFICATION → REMEDIATION", "VERIFICATION → REGRESSION_TESTING", "REGRESSION_TESTING → ACCEPTANCE", "still accepts", "qa-1"} {
		if !strings.Contains(qa, want) {
			t.Errorf("Team 1 has no %q", want)
		}
	}
	if strings.Contains(qa, "research-1") || strings.Contains(qa, "remediation-1") {
		t.Error("Team 1 shows another team's actions")
	}
	res2 := section(t, body, "<h2>Team 2", "<h2>Team 3")
	for _, want := range []string{"submitted, DISCOVERY", ">note<", "&lt;i&gt;see&lt;/i&gt;", " …"} {
		if !strings.Contains(res2, want) {
			t.Errorf("Team 2 has no %q", want)
		}
	}
	rem := section(t, body, "<h2>Team 3", "<h2>Verification results")
	for _, want := range []string{"Team 3, remediation: remediation activity (2)", "commit <code>" + commit('b')[:16] + "</code>", "1 file(s): <code>internal/emulator/sshpot/auth.go</code>",
		"&lt;script&gt;first&lt;/script&gt;", "REMEDIATION → VERIFICATION", "the check now runs before the reply. Long explanation."} {
		if !strings.Contains(rem, want) {
			t.Errorf("Team 3 has no %q", want)
		}
	}
	if strings.Contains(body, "TAIL-NOT-SHOWN") {
		t.Error("a long root cause is not clipped")
	}
	ver := section(t, body, "<h2>Verification results", "<h2>Agent execution history")
	rows := strings.Split(ver, "<tr>")
	var got []string
	for _, r := range rows {
		if strings.Contains(r, closed) {
			passed := strings.Contains(r, `class="ok">passed`)
			failed := strings.Contains(r, `class="bad">failed`)
			c := ""
			switch {
			case strings.Contains(r, commit('a')[:16]):
				c = "a"
			case strings.Contains(r, commit('b')[:16]):
				c = "b"
			}
			stage := "verification"
			if strings.Contains(r, "regression testing") {
				stage = "regression"
			}
			got = append(got, map[bool]string{true: "pass", false: "fail"}[passed && !failed]+" "+stage+" "+c)
		}
	}
	// Newest first: regression clean on fix b, fix b verified, fix a failed.
	if want := []string{"pass regression b", "pass verification b", "fail verification a"}; !reflect.DeepEqual(got, want) {
		t.Errorf("verification results %v, want %v", got, want)
	}

	hist := section(t, body, "<h2>Agent execution history", "</main>")
	if !strings.Contains(hist, "The latest 19 of 19 actions") || !strings.Contains(hist, "ISSUE_CLOSED") || !strings.Contains(hist, "ACCEPTANCE → CLOSED") {
		t.Errorf("history:\n%s", hist[:min(len(hist), 400)])
	}
	// Newest first: the waiting finding's validation is the last action
	// taken; the closed finding's own actions run backwards to its
	// submission.
	hrows := strings.Split(hist, "<tr><td>")[1:]
	if !strings.Contains(hrows[0], waiting) || !strings.Contains(hrows[0], "FINDING_VALIDATED") {
		t.Errorf("first history row: %s", hrows[0])
	}
	var order []string
	for _, r := range hrows {
		// At, finding, role, agent, message, action, text.
		cells := strings.Split(r, "</td><td>")
		if len(cells) < 6 || !strings.Contains(cells[1], closed) || strings.HasPrefix(cells[5], "note<") {
			continue
		}
		order = append(order, strings.TrimSuffix(strings.TrimPrefix(cells[4], "<code>"), "</code>"))
	}
	if want := []string{"ISSUE_CLOSED", "TEST_RESULT", "VERIFICATION_PASSED", "REMEDIATION_SUBMITTED", "VERIFICATION_FAILED", "REMEDIATION_SUBMITTED",
		"FINDING_VALIDATED", "TEST_REQUEST", "FINDING_SUBMITTED"}; !reflect.DeepEqual(order, want) {
		t.Errorf("the closed finding's history runs %v", order)
	}
	for _, raw := range []string{"<script>", "<i>"} {
		if strings.Contains(body, raw) {
			t.Errorf("raw %q on the page", raw)
		}
	}
}

func TestTheTeamsViewWithoutAFindingLog(t *testing.T) {
	l := newLab(t)
	s, err := New(Config{Evidence: l.evidence}, netipHost(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, body := get(t, s, "GET", "/teams", host); !strings.Contains(body, "No finding log was given") {
		t.Error("no finding log is not said")
	}
}

func TestHistoryIsBounded(t *testing.T) {
	s := &Snapshot{Actions: make([]Action, maxHistory+5)}
	for i := range s.Actions {
		s.Actions[i].Role = teams.RoleQA
	}
	if len(s.History()) != maxHistory || len(s.ByRole("qa")) != maxHistory || len(s.ByRole("research")) != 0 {
		t.Errorf("history %d, qa %d", len(s.History()), len(s.ByRole("qa")))
	}
	// An odd prefix puts the byte limit inside a two-byte character.
	if got := clipText("a" + strings.Repeat("é", maxText)); !strings.HasSuffix(got, " …") || !utf8.ValidString(got) || len(got) > maxText+4 || len(got) < maxText {
		t.Errorf("clip: %q", got[len(got)-8:])
	}
	if got := clipText("short"); got != "short" {
		t.Error(got)
	}
}

// Actions at the same moment on one finding are newest first by its
// history's order; a finding's status time is its latest transition.
func TestTiesAndSince(t *testing.T) {
	at := t0
	f := finding.Finding{ID: "F-1", SubmittedBy: teams.RoleResearch, CreatedAt: at, Status: finding.StatusRemediation,
		History: []finding.Transition{
			{At: at.Add(time.Second), From: finding.StatusDiscovery, To: finding.StatusReproduction, Actor: teams.RoleQA, Driver: teams.MsgTestRequest},
			{At: at.Add(time.Second), From: finding.StatusReproduction, To: finding.StatusRemediation, Actor: teams.RoleQA, AgentID: "qa-2", Driver: teams.MsgFindingValidated},
		}}
	g := finding.Finding{ID: "F-0", SubmittedBy: teams.RoleResearch, CreatedAt: at.Add(time.Second), Status: finding.StatusDiscovery}
	var got []string
	for _, a := range Actions([]finding.Finding{f, g}) {
		got = append(got, a.Finding+" "+string(a.Driver))
	}
	want := []string{"F-0 FINDING_SUBMITTED", "F-1 FINDING_VALIDATED", "F-1 TEST_REQUEST", "F-1 FINDING_SUBMITTED"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("actions %v, want %v", got, want)
	}
	tasks := Ownership([]finding.Finding{f, g})
	if len(tasks) != 2 || tasks[0].ID != "F-1" || !tasks[0].Since.Equal(at.Add(time.Second)) || tasks[0].LastBy != "qa (qa-2)" ||
		tasks[1].ID != "F-0" || tasks[1].LastBy != "research" {
		t.Errorf("tasks %+v", tasks)
	}
}
