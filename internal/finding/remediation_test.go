package finding

import (
	"errors"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/teams"
)

var sampleRemediation = Remediation{
	Commit:       strings.Repeat("a", 40),
	FilesChanged: []string{"internal/emulator/sshpot/shell.go"},
	RootCause:    "uptime was computed from the host clock rather than the emulated boot time.",
	Approach:     "derive it from a per-emulator boot time",
}

// toRemediation brings a new finding to REMEDIATION.
func toRemediation(t *testing.T, s *Store) string {
	t.Helper()
	id, err := s.Submit(teams.RoleResearch, goodOpened())
	if err != nil {
		t.Fatal(err)
	}
	for _, mt := range []teams.MessageType{teams.MsgTestRequest, teams.MsgFindingValidated} {
		if _, err := s.Advance(id, teams.RoleQA, mt, ""); err != nil {
			t.Fatalf("%s: %v", mt, err)
		}
	}
	return id
}

func TestRemediationValidate(t *testing.T) {
	const comp = "internal/emulator/sshpot"
	with := func(f func(*Remediation)) Remediation {
		r := sampleRemediation
		r.FilesChanged = append([]string(nil), r.FilesChanged...)
		f(&r)
		return r
	}
	if err := sampleRemediation.Validate(comp); err != nil {
		t.Fatalf("a good remediation was refused: %v", err)
	}
	if err := with(func(r *Remediation) { r.Commit = strings.Repeat("b", 64) }).Validate(comp); err != nil {
		t.Errorf("a SHA-256 object name was refused: %v", err)
	}
	bad := map[string]Remediation{
		"abbreviated commit":      with(func(r *Remediation) { r.Commit = "1595375" }),
		"upper-case commit":       with(func(r *Remediation) { r.Commit = strings.Repeat("A", 40) }),
		"branch name":             with(func(r *Remediation) { r.Commit = "main" }),
		"no files":                with(func(r *Remediation) { r.FilesChanged = nil }),
		"a test":                  with(func(r *Remediation) { r.FilesChanged = []string{comp + "/ssh_test.go"} }),
		"a fixture":               with(func(r *Remediation) { r.FilesChanged = []string{comp + "/testdata/known.json"} }),
		"a top-level fixture":     with(func(r *Remediation) { r.FilesChanged = []string{"testdata/x"} }),
		"the gate's floors":       with(func(r *Remediation) { r.FilesChanged = []string{"qa/coverage-floors.json"} }),
		"outside the component":   with(func(r *Remediation) { r.FilesChanged = []string{"internal/mcp/server.go"} }),
		"a sibling with a prefix": with(func(r *Remediation) { r.FilesChanged = []string{comp + "x/evil.go"} }),
		"an absolute path":        with(func(r *Remediation) { r.FilesChanged = []string{"/etc/passwd"} }),
		"an escaping path":        with(func(r *Remediation) { r.FilesChanged = []string{comp + "/../mcp/server.go"} }),
		"a parent path":           with(func(r *Remediation) { r.FilesChanged = []string{"../x.go"} }),
		"a backslash":             with(func(r *Remediation) { r.FilesChanged = []string{`internal\emulator\sshpot\a.go`} }),
		"a duplicate":             with(func(r *Remediation) { r.FilesChanged = []string{comp + "/a.go", comp + "/a.go"} }),
		"no root cause":           with(func(r *Remediation) { r.RootCause = "  \n" }),
		"an essay":                with(func(r *Remediation) { r.RootCause = strings.Repeat("x", maxRemediationText+1) }),
	}
	for name, r := range bad {
		if err := r.Validate(comp); !errors.Is(err, ErrInvalidRemediation) {
			t.Errorf("%s: err = %v; want refused", name, err)
		}
	}
	// A component that is not a path cannot scope the files, and is not
	// pretended to: the other rules still apply.
	if err := with(func(r *Remediation) { r.FilesChanged = []string{"internal/mcp/server.go"} }).Validate("ssh emulator"); err != nil {
		t.Errorf("free-text component: %v", err)
	}
	if err := with(func(r *Remediation) { r.FilesChanged = []string{"x_test.go"} }).Validate("ssh emulator"); err == nil {
		t.Error("a test was accepted under a free-text component")
	}
}

func TestRemediationSubmittedCannotBeSentWithoutARecord(t *testing.T) {
	s, _ := newStore(t)
	id := toRemediation(t, s)
	if _, err := s.Advance(id, teams.RoleRemediation, teams.MsgRemediationSubmitted, "fixed it"); !errors.Is(err, ErrRemediationRequired) {
		t.Fatalf("err = %v; want ErrRemediationRequired", err)
	}
	if f, _ := s.Get(id); f.Status != StatusRemediation {
		t.Errorf("status = %s after a refused remediation", f.Status)
	}
}

func TestRemediateChecksTheRoleBeforeTheRecord(t *testing.T) {
	s, _ := newStore(t)
	id := toRemediation(t, s)
	// QA may not remediate, and is told so even with a broken record.
	_, err := s.Remediate(id, Actor{Role: teams.RoleQA}, Remediation{}, "")
	if !errors.Is(err, ErrNotPermitted) {
		t.Errorf("err = %v; want ErrNotPermitted", err)
	}
	// Remediation with a bad record is refused and nothing moves.
	bad := sampleRemediation
	bad.FilesChanged = []string{"internal/emulator/sshpot/ssh_test.go"}
	if _, err := s.Remediate(id, Actor{Role: teams.RoleRemediation}, bad, ""); !errors.Is(err, ErrInvalidRemediation) {
		t.Errorf("err = %v; want ErrInvalidRemediation", err)
	}
	if f, _ := s.Get(id); f.Status != StatusRemediation || len(f.History) != 2 {
		t.Errorf("status %s, %d transitions after refusals", f.Status, len(f.History))
	}
}

func TestARemediationRecordSurvivesReopenAndCannotBeEditedThroughACopy(t *testing.T) {
	s, path := newStore(t)
	id := toRemediation(t, s)
	to, err := s.Remediate(id, Actor{Role: teams.RoleRemediation, AgentID: "remediation-1"}, sampleRemediation, "see commit")
	if err != nil || to != StatusVerification {
		t.Fatalf("Remediate = %s, %v", to, err)
	}

	f, _ := s.Get(id)
	f.History[2].Remediation.FilesChanged[0] = "internal/mcp/server.go"
	if got := s.mustGet(t, id).LatestRemediation(); got.FilesChanged[0] != sampleRemediation.FilesChanged[0] {
		t.Fatal("editing a returned finding changed the store's record")
	}

	s.Close()
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	got := reopened.mustGet(t, id)
	r := got.LatestRemediation()
	if r == nil || r.Commit != sampleRemediation.Commit || r.RootCause != sampleRemediation.RootCause ||
		len(r.FilesChanged) != 1 || r.FilesChanged[0] != sampleRemediation.FilesChanged[0] {
		t.Fatalf("remediation after reopen = %+v", r)
	}
	if got.History[2].AgentID != "remediation-1" {
		t.Errorf("agent = %q", got.History[2].AgentID)
	}
}

func TestLatestRemediationIsTheOneUnderVerification(t *testing.T) {
	s, _ := newStore(t)
	id := toRemediation(t, s)
	first := sampleRemediation
	if _, err := s.Remediate(id, Actor{Role: teams.RoleRemediation}, first, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Advance(id, teams.RoleQA, teams.MsgVerificationFailed, "still leaks"); err != nil {
		t.Fatal(err)
	}
	second := sampleRemediation
	second.Commit = strings.Repeat("c", 40)
	if _, err := s.Remediate(id, Actor{Role: teams.RoleRemediation}, second, ""); err != nil {
		t.Fatal(err)
	}
	if got := s.mustGet(t, id).LatestRemediation(); got.Commit != second.Commit {
		t.Errorf("latest = %s; want the second attempt", got.Commit)
	}
	if (Finding{}).LatestRemediation() != nil {
		t.Error("a finding with no remediation returned one")
	}
}

func TestRemediationTextIsSanitisedLikeEveryOtherString(t *testing.T) {
	s, _ := newStore(t)
	id := toRemediation(t, s)
	r := sampleRemediation
	r.RootCause = "bad utf-8 \xff here"
	if _, err := s.Remediate(id, Actor{Role: teams.RoleRemediation}, r, ""); err != nil {
		t.Fatal(err)
	}
	got := s.mustGet(t, id).LatestRemediation()
	if strings.Contains(got.RootCause, "\xff") {
		t.Error("an invalid byte reached the folded record")
	}
	if _, err := VerifyFile(s.path); err != nil {
		t.Errorf("chain does not verify: %v", err)
	}
}

func (s *Store) mustGet(t *testing.T, id string) Finding {
	t.Helper()
	f, ok := s.Get(id)
	if !ok {
		t.Fatalf("no finding %s", id)
	}
	return f
}

// advanceOrRemediate applies mt, sending the sample record when mt is
// REMEDIATION_SUBMITTED, which since P5 cannot be sent without one.
func advanceOrRemediate(s *Store, id string, actor teams.Role, mt teams.MessageType) (Status, error) {
	if mt == teams.MsgRemediationSubmitted {
		return s.Remediate(id, Actor{Role: actor}, sampleRemediation, "")
	}
	return s.Advance(id, actor, mt, "")
}
