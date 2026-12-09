package finding

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/harshagv/artex-mirage/internal/teams"
)

func goodPin() EvidencePin {
	return EvidencePin{
		SessionIDs: []string{"s-1-abc"},
		FirstSeq:   1, LastSeq: 4,
		HeadSeq: 7, Head: strings.Repeat("c", 64),
	}
}

func goodOpened() Opened {
	return Opened{
		Title:        "Shell leaks the host's real uptime",
		Summary:      "uptime returns a value derived from the host clock.",
		Severity:     SeverityMedium,
		Component:    "internal/emulator/sshpot",
		Techniques:   []string{"T1082"},
		Reproduction: []string{"ssh in", "run uptime", "compare with the host"},
		Evidence:     goodPin(),
	}
}

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "findings.jsonl")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path
}

func TestSubmitOpensInDiscovery(t *testing.T) {
	s, _ := newStore(t)
	id, err := s.Submit(teams.RoleResearch, goodOpened())
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if !strings.HasPrefix(id, "F-") {
		t.Errorf("id = %q; want an F- prefix", id)
	}

	f, ok := s.Get(id)
	if !ok {
		t.Fatal("finding not found after submit")
	}
	if f.Status != StatusDiscovery {
		t.Errorf("status = %s; want DISCOVERY", f.Status)
	}
	if f.SubmittedBy != teams.RoleResearch {
		t.Errorf("submitted_by = %s", f.SubmittedBy)
	}
	if f.Opened.Title != goodOpened().Title {
		t.Error("the description was not stored")
	}
}

func TestOnlyResearchMaySubmit(t *testing.T) {
	s, _ := newStore(t)
	for _, r := range []teams.Role{teams.RoleQA, teams.RoleRemediation, teams.RoleOperator} {
		_, err := s.Submit(r, goodOpened())
		if !errors.Is(err, ErrNotPermitted) {
			t.Errorf("%s submitted a finding (err=%v)", r, err)
		}
	}
}

func TestSubmitValidatesItsInput(t *testing.T) {
	s, _ := newStore(t)

	bad := goodOpened()
	bad.Title = "   "
	if _, err := s.Submit(teams.RoleResearch, bad); err == nil {
		t.Error("a finding with a blank title was accepted")
	}

	bad = goodOpened()
	bad.Severity = "catastrophic"
	if _, err := s.Submit(teams.RoleResearch, bad); err == nil {
		t.Error("an unknown severity was accepted")
	}

	// The one that matters: no evidence pin means the finding can be
	// re-based onto a rewritten log.
	bad = goodOpened()
	bad.Evidence.Head = ""
	if _, err := s.Submit(teams.RoleResearch, bad); err == nil {
		t.Error("a finding with no evidence pin was accepted")
	}
}

func TestFullLifecycleThroughTheStore(t *testing.T) {
	s, path := newStore(t)
	id, err := s.Submit(teams.RoleResearch, goodOpened())
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}

	for i, step := range happyPath {
		got, err := advanceOrRemediate(s, id, step.actor, step.msg)
		if err != nil {
			t.Fatalf("step %d (%s by %s): %v", i, step.msg, step.actor, err)
		}
		if got != step.expect {
			t.Fatalf("step %d: got %s, want %s", i, got, step.expect)
		}
	}

	f, _ := s.Get(id)
	if f.Status != StatusClosed {
		t.Errorf("final status = %s; want CLOSED", f.Status)
	}
	if len(f.History) != len(happyPath) {
		t.Errorf("history has %d transitions; want %d", len(f.History), len(happyPath))
	}
	for i, h := range f.History {
		if h.Driver != happyPath[i].msg || h.Actor != happyPath[i].actor {
			t.Errorf("history[%d] = %s by %s; want %s by %s", i, h.Driver, h.Actor, happyPath[i].msg, happyPath[i].actor)
		}
	}

	// The whole history is on disk and chained.
	n, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if n != uint64(len(happyPath)+1) {
		t.Errorf("log holds %d records; want %d", n, len(happyPath)+1)
	}
}

func TestRefusedTransitionWritesNothing(t *testing.T) {
	s, path := newStore(t)
	id, _ := s.Submit(teams.RoleResearch, goodOpened())

	before, _ := s.Head()
	if _, err := s.Advance(id, teams.RoleRemediation, teams.MsgVerificationPassed, ""); err == nil {
		t.Fatal("remediation passed its own verification")
	}
	after, _ := s.Head()
	if before != after {
		t.Errorf("a refused transition appended a record (%d -> %d)", before, after)
	}

	f, _ := s.Get(id)
	if f.Status != StatusDiscovery {
		t.Errorf("status moved to %s on a refused transition", f.Status)
	}
	if n, err := VerifyFile(path); err != nil || n != 1 {
		t.Errorf("log holds %d records (err=%v); want 1", n, err)
	}
}

func TestInformationalMessageRecordsANoteWithoutMoving(t *testing.T) {
	s, _ := newStore(t)
	id, _ := s.Submit(teams.RoleResearch, goodOpened())

	got, err := s.Advance(id, teams.RoleResearch, teams.MsgDiscoveryReport, "scanned 12 commands")
	if err != nil {
		t.Fatalf("DISCOVERY_REPORT: %v", err)
	}
	if got != StatusDiscovery {
		t.Errorf("an informational message moved the finding to %s", got)
	}
	f, _ := s.Get(id)
	if len(f.Notes) != 1 || f.Notes[0].Text != "scanned 12 commands" {
		t.Errorf("notes = %+v", f.Notes)
	}
	if len(f.History) != 0 {
		t.Error("an informational message was recorded as a transition")
	}
}

func TestAdvanceRejectsUnknownFinding(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.Advance("F-nope", teams.RoleQA, teams.MsgTestRequest, ""); err == nil {
		t.Error("advanced a finding that does not exist")
	}
}

func TestStateSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "findings.jsonl")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	id, _ := s.Submit(teams.RoleResearch, goodOpened())
	if _, err := s.Advance(id, teams.RoleQA, teams.MsgTestRequest, ""); err != nil {
		t.Fatalf("Advance: %v", err)
	}
	if _, err := s.Advance(id, teams.RoleQA, teams.MsgFindingValidated, "reproduced"); err != nil {
		t.Fatalf("Advance: %v", err)
	}
	seqBefore, headBefore := s.Head()
	s.Close()

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()

	seqAfter, headAfter := reopened.Head()
	if seqBefore != seqAfter || headBefore != headAfter {
		t.Errorf("chain position changed across reopen: %d/%s -> %d/%s", seqBefore, headBefore, seqAfter, headAfter)
	}
	f, ok := reopened.Get(id)
	if !ok {
		t.Fatal("finding lost across reopen")
	}
	if f.Status != StatusRemediation {
		t.Errorf("status = %s after reopen; want REMEDIATION", f.Status)
	}
	if len(f.History) != 2 {
		t.Errorf("history has %d entries after reopen; want 2", len(f.History))
	}

	// And it can still be advanced from where it left off.
	if _, err := reopened.Remediate(id, Actor{Role: teams.RoleRemediation}, sampleRemediation, ""); err != nil {
		t.Errorf("advancing a reopened finding: %v", err)
	}
}

func TestOpenRefusesABrokenChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "findings.jsonl")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	id, _ := s.Submit(teams.RoleResearch, goodOpened())
	s.Advance(id, teams.RoleQA, teams.MsgTestRequest, "")
	s.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	tampered := strings.Replace(string(data), "medium", "trivial", 1)
	if tampered == string(data) {
		t.Fatal("tamper target not found")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if _, err := Open(path); err == nil {
		t.Fatal("Open accepted a tampered finding log")
	} else if !strings.Contains(err.Error(), "refusing to append") {
		t.Errorf("error = %v; want it to refuse to append", err)
	}
}

func TestGetReturnsACopy(t *testing.T) {
	s, _ := newStore(t)
	id, _ := s.Submit(teams.RoleResearch, goodOpened())

	f, _ := s.Get(id)
	f.Opened.Techniques[0] = "T9999"
	f.Opened.Evidence.SessionIDs[0] = "forged"
	f.Status = StatusClosed

	again, _ := s.Get(id)
	if again.Opened.Techniques[0] != "T1082" {
		t.Error("a caller edited the store's technique list through a returned copy")
	}
	if again.Opened.Evidence.SessionIDs[0] != "s-1-abc" {
		t.Error("a caller edited the store's evidence pin through a returned copy")
	}
	if again.Status != StatusDiscovery {
		t.Error("a caller changed the stored status")
	}
}

func TestListIsOrderedMostRecentlyUpdatedFirst(t *testing.T) {
	s, _ := newStore(t)
	first, _ := s.Submit(teams.RoleResearch, goodOpened())
	second, _ := s.Submit(teams.RoleResearch, goodOpened())

	// Touch the first one so it becomes the most recent.
	if _, err := s.Advance(first, teams.RoleQA, teams.MsgTestRequest, ""); err != nil {
		t.Fatalf("Advance: %v", err)
	}

	list := s.List()
	if len(list) != 2 {
		t.Fatalf("got %d findings; want 2", len(list))
	}
	if list[0].ID != first {
		t.Errorf("first = %s; want the most recently updated (%s), not %s", list[0].ID, first, second)
	}
}

func TestConcurrentAdvancesKeepTheChainIntact(t *testing.T) {
	s, path := newStore(t)

	ids := make([]string, 8)
	for i := range ids {
		id, err := s.Submit(teams.RoleResearch, goodOpened())
		if err != nil {
			t.Fatalf("Submit: %v", err)
		}
		ids[i] = id
	}

	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				// Half of these are refusals; both paths take the lock.
				s.Advance(id, teams.RoleResearch, teams.MsgDiscoveryReport, "note")
				s.Advance(id, teams.RoleRemediation, teams.MsgVerificationPassed, "")
			}
		}(id)
	}
	wg.Wait()
	s.Close()

	n, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("chain broken after concurrent writes: %v", err)
	}
	// 8 submits plus 8*20 accepted notes; the refusals wrote nothing.
	if want := uint64(8 + 8*20); n != want {
		t.Errorf("log holds %d records; want %d", n, want)
	}
}

func TestLogIsNotWorldReadable(t *testing.T) {
	_, path := newStore(t)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode = %v; want 0600", perm)
	}
}

// TestInvalidUTF8InAFindingDoesNotBrickTheLog covers a defect found while
// testing the chain primitive.
//
// Reproduction steps quote the attacker's own command lines, which are
// arbitrary bytes. chainlog.Hash is only round-trip stable for valid UTF-8,
// so before the fix a single non-UTF-8 byte wrote a record that failed its own
// verification -- and because Open refuses a broken chain, the finding log
// could never be opened again. One byte an attacker chose, relayed by an
// agent doing its job, permanently disabled the finding store.
func TestInvalidUTF8InAFindingDoesNotBrickTheLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "findings.jsonl")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	o := goodOpened()
	o.Reproduction = []string{"run \xcd\xff /tmp/implant", "then \xff\xfe"}
	o.Summary = "payload: \x80\x81"
	id, err := s.Submit(teams.RoleResearch, o)
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if _, err := s.Advance(id, teams.RoleResearch, teams.MsgDiscoveryReport, "note \xcd"); err != nil {
		t.Fatalf("Advance: %v", err)
	}
	s.Close()

	// The chain must verify, and the log must reopen.
	n, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("chain broken after %d records: %v", n, err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("the log could not be reopened: %v", err)
	}
	defer reopened.Close()

	f, ok := reopened.Get(id)
	if !ok {
		t.Fatal("finding lost")
	}
	// The finding survives, flagged, with the text made safe.
	for _, step := range f.Opened.Reproduction {
		if !utf8.ValidString(step) {
			t.Errorf("reproduction step is still invalid UTF-8: %q", step)
		}
	}
	if !utf8.ValidString(f.Opened.Summary) {
		t.Error("summary is still invalid UTF-8")
	}
	// And it is still recognisably the attacker's command, not discarded.
	if !strings.Contains(f.Opened.Reproduction[0], "/tmp/implant") {
		t.Errorf("the step was mangled beyond use: %q", f.Opened.Reproduction[0])
	}
}

func TestSanitisationIsRecordedInTheLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "findings.jsonl")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	o := goodOpened()
	o.Reproduction = []string{"\xcd"}
	if _, err := s.Submit(teams.RoleResearch, o); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	// A clean finding must not be flagged.
	if _, err := s.Submit(teams.RoleResearch, goodOpened()); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	s.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("log holds %d records; want 2", len(lines))
	}
	if !strings.Contains(lines[0], `"sanitised":true`) {
		t.Error("the record holding invalid UTF-8 is not flagged as sanitised")
	}
	if strings.Contains(lines[1], `"sanitised"`) {
		t.Error("a clean record was flagged as sanitised")
	}
}

func TestSanitiseDoesNotEditTheCallersOpened(t *testing.T) {
	s, _ := newStore(t)
	o := goodOpened()
	o.Reproduction = []string{"\xcd\xff"}
	before := o.Reproduction[0]

	if _, err := s.Submit(teams.RoleResearch, o); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if o.Reproduction[0] != before {
		t.Errorf("the caller's slice was edited: %q became %q", before, o.Reproduction[0])
	}
}
