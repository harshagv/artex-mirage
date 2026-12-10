package finding

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/teams"
)

// The P5 audit trail was written before findings had targets. It must
// still verify -- every record's hash is recomputed from the decoded entry
// on open -- and every finding in it must read as against the emulator,
// without the empty target being filled in.
func TestRecordsFromBeforeTargetsStillVerify(t *testing.T) {
	src, err := os.ReadFile("../../audit/p5/findings.jsonl")
	if err != nil {
		t.Fatalf("audit trail missing: %v", err)
	}
	if strings.Contains(string(src), `"target"`) {
		t.Fatal("the P5 trail already has targets; this test needs a log from before them")
	}
	path := filepath.Join(t.TempDir(), "findings.jsonl")
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatalf("a pre-P8a log no longer verifies: %v", err)
	}
	defer s.Close()
	all := s.List()
	if len(all) != 12 {
		t.Fatalf("%d findings, want 12", len(all))
	}
	for _, f := range all {
		if f.Target != TargetEmulator || f.Opened.TargetOf() != TargetEmulator {
			t.Errorf("%s reads as %q", f.ID, f.Target)
		}
		if f.Opened.Target != "" {
			t.Errorf("%s had its target filled in, which would change its hash", f.ID)
		}
	}
	// Re-encoding an old description gives back exactly what was written.
	b, _ := json.Marshal(all[0].Opened)
	if strings.Contains(string(b), "target") {
		t.Errorf("an old description re-encodes with a target: %s", b)
	}
}

func TestSubmitRecordsTheTarget(t *testing.T) {
	s, path := newStore(t)
	o := goodOpened()
	o.Target = TargetARTEXLab
	o.Component = "internal/intercept"
	lab, err := s.Submit(teams.RoleResearch, o)
	if err != nil {
		t.Fatal(err)
	}
	emu, err := s.Submit(teams.RoleResearch, goodOpened())
	if err != nil {
		t.Fatal(err)
	}
	bad := goodOpened()
	bad.Target = "production"
	if _, err := s.Submit(teams.RoleResearch, bad); err == nil || !strings.Contains(err.Error(), "not one of emulator, artex-lab") {
		t.Errorf("an unknown target was accepted: %v", err)
	}
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if f, _ := s.Get(lab); f.Target != TargetARTEXLab {
		t.Errorf("lab finding reads as %q after reopening", f.Target)
	}
	if f, _ := s.Get(emu); f.Target != TargetEmulator {
		t.Errorf("finding without a target reads as %q", f.Target)
	}
	if n := len(s.List()); n != 2 {
		t.Errorf("%d findings: the refused one was written", n)
	}
}

var sampleLabRemediation = Remediation{
	Commit:       strings.Repeat("b", 40),
	FilesChanged: []string{"lab/patches/F-x-intercept-argv.patch"},
	RootCause:    "the argv grammar accepted a flag after --",
	ARTEXCommit:  strings.Repeat("c", 40),
	Patch:        "lab/patches/F-x-intercept-argv.patch",
	PatchSHA256:  strings.Repeat("d", 64),
}

func TestLabRemediationRules(t *testing.T) {
	with := func(r Remediation, f func(*Remediation)) Remediation {
		r.FilesChanged = append([]string(nil), r.FilesChanged...)
		f(&r)
		return r
	}
	cases := []struct {
		name   string
		target Target
		r      Remediation
		want   string // empty: valid
	}{
		{"a lab patch", TargetARTEXLab, sampleLabRemediation, ""},
		{"a lab patch with notes beside it", TargetARTEXLab, with(sampleLabRemediation, func(r *Remediation) {
			r.FilesChanged = append(r.FilesChanged, "lab/patches/README.md")
		}), ""},
		{"an emulator fix", TargetEmulator, sampleRemediation, ""},
		{"lab fields on an emulator fix", TargetEmulator, with(sampleRemediation, func(r *Remediation) { r.Patch = "lab/patches/x.patch" }), "are for ARTEX lab findings"},
		{"no ARTEX commit", TargetARTEXLab, with(sampleLabRemediation, func(r *Remediation) { r.ARTEXCommit = "" }), "artex_commit"},
		{"an abbreviated ARTEX commit", TargetARTEXLab, with(sampleLabRemediation, func(r *Remediation) { r.ARTEXCommit = "cccccccc" }), "artex_commit"},
		{"no patch hash", TargetARTEXLab, with(sampleLabRemediation, func(r *Remediation) { r.PatchSHA256 = "" }), "patch_sha256"},
		{"an uppercase patch hash", TargetARTEXLab, with(sampleLabRemediation, func(r *Remediation) { r.PatchSHA256 = strings.Repeat("D", 64) }), "patch_sha256"},
		{"a patch outside lab/patches", TargetARTEXLab, with(sampleLabRemediation, func(r *Remediation) {
			r.Patch, r.FilesChanged = "patches/x.patch", []string{"patches/x.patch"}
		}), "not a .patch file under lab/patches/"},
		{"a patch that escapes", TargetARTEXLab, with(sampleLabRemediation, func(r *Remediation) {
			r.Patch = "lab/patches/../../internal/x.patch"
		}), "not a .patch file"},
		{"not a .patch", TargetARTEXLab, with(sampleLabRemediation, func(r *Remediation) {
			r.Patch, r.FilesChanged = "lab/patches/x.diff", []string{"lab/patches/x.diff"}
		}), "not a .patch file"},
		{"the patch not in the commit", TargetARTEXLab, with(sampleLabRemediation, func(r *Remediation) {
			r.FilesChanged = []string{"lab/patches/other.patch"}
		}), "does not include the patch"},
		{"a lab fix that changes this repository's code", TargetARTEXLab, with(sampleLabRemediation, func(r *Remediation) {
			r.FilesChanged = append(r.FilesChanged, "internal/scope/scope.go")
		}), "outside the lab patch directory"},
		{"a lab fix that changes a test", TargetARTEXLab, with(sampleLabRemediation, func(r *Remediation) {
			r.FilesChanged = append(r.FilesChanged, "lab/patches/x_test.go")
		}), "is a test"},
		{"no root cause", TargetARTEXLab, with(sampleLabRemediation, func(r *Remediation) { r.RootCause = " " }), "root_cause is empty"},
		{"an unknown target", "production", sampleLabRemediation, "unknown target"},
	}
	for _, c := range cases {
		comp := "internal/intercept" // an ARTEX path
		if c.target == TargetEmulator {
			comp = "internal/emulator/sshpot"
		}
		err := c.r.ValidateFor(c.target, comp)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: got %v, want a refusal containing %q", c.name, err, c.want)
		case c.want != "" && !errors.Is(err, ErrInvalidRemediation):
			t.Errorf("%s: %v is not ErrInvalidRemediation", c.name, err)
		}
	}
}

// The store applies the rules of the finding's own target.
func TestRemediateUsesTheFindingsTarget(t *testing.T) {
	s, _ := newStore(t)
	o := goodOpened()
	o.Target = TargetARTEXLab
	id, err := s.Submit(teams.RoleResearch, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, mt := range []teams.MessageType{teams.MsgTestRequest, teams.MsgFindingValidated} {
		if _, err := s.Advance(id, teams.RoleQA, mt, ""); err != nil {
			t.Fatal(err)
		}
	}
	by := Actor{Role: teams.RoleRemediation, AgentID: "remediation-1"}
	if _, err := s.Remediate(id, by, sampleRemediation, ""); err == nil || !strings.Contains(err.Error(), "artex_commit") {
		t.Errorf("an emulator-style fix for a lab finding: %v", err)
	}
	if _, err := s.Remediate(id, by, sampleLabRemediation, ""); err != nil {
		t.Fatalf("a lab patch: %v", err)
	}
	f, _ := s.Get(id)
	r := f.LatestRemediation()
	if r == nil || r.ARTEXCommit != sampleLabRemediation.ARTEXCommit || r.Patch != sampleLabRemediation.Patch || r.PatchSHA256 != sampleLabRemediation.PatchSHA256 {
		t.Errorf("remediation as folded: %+v", r)
	}

	emu := toRemediation(t, s)
	if _, err := s.Remediate(emu, by, sampleLabRemediation, ""); err == nil {
		t.Error("a lab patch was accepted as an emulator fix")
	}
}

// Load reads; it never creates a log, never writes to one, and refuses a
// tampered one.
func TestLoadOnlyReads(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.jsonl")
	if _, _, _, err := Load(missing); err == nil {
		t.Error("a missing log loaded")
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Load created the log: %v", err)
	}
	path := filepath.Join(dir, "f.jsonl")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.Submit(teams.RoleResearch, Opened{Title: "t", Summary: "s", Severity: SeverityLow, Component: "internal/emulator/sshpot",
		Evidence: EvidencePin{FirstSeq: 1, LastSeq: 1, HeadSeq: 1, Head: strings.Repeat("a", 64)}})
	if err != nil {
		t.Fatal(err)
	}
	wantSeq, wantHead := s.Head()
	s.Close()
	os.Chmod(path, 0o400)
	before, _ := os.ReadFile(path)
	fs, seq, head, err := Load(path)
	if err != nil || len(fs) != 1 || fs[0].ID != id || seq != wantSeq || head != wantHead {
		t.Fatalf("load: %v %d %s %v", fs, seq, head, err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("Load changed the log")
	}
	os.Chmod(path, 0o600)
	os.WriteFile(path, bytes.Replace(before, []byte(`"title":"t"`), []byte(`"title":"T"`), 1), 0o600)
	if _, _, _, err := Load(path); err == nil {
		t.Error("a tampered log loaded")
	}
}
