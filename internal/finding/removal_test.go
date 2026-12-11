package finding

import (
	"errors"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/teams"
)

var sampleRemoval = Remediation{
	Commit:       strings.Repeat("e", 40),
	FilesChanged: []string{LabManifestPath, ARTEXPatchDir + "demo3-scope-guardrail.patch"},
	RootCause:    "the lab build applied a deliberately introduced patch",
	ARTEXCommit:  strings.Repeat("c", 40),
	PatchSHA256:  strings.Repeat("d", 64),
	RemovesPatch: "demo3-scope-guardrail",
}

func TestRemovalRules(t *testing.T) {
	with := func(f func(*Remediation)) Remediation {
		r := sampleRemoval
		r.FilesChanged = append([]string(nil), r.FilesChanged...)
		f(&r)
		return r
	}
	cases := []struct {
		name   string
		target Target
		r      Remediation
		want   string
	}{
		{"a removal", TargetARTEXLab, sampleRemoval, ""},
		{"on an emulator finding", TargetEmulator, sampleRemoval, "are for ARTEX lab findings"},
		{"only removes_patch on an emulator finding", TargetEmulator, func() Remediation { r := sampleRemediation; r.RemovesPatch = "x"; return r }(), "are for ARTEX lab findings"},
		{"both kinds", TargetARTEXLab, with(func(r *Remediation) { r.Patch = "lab/patches/x.patch" }), "two kinds of lab fix"},
		{"a bad name", TargetARTEXLab, with(func(r *Remediation) { r.RemovesPatch = "Demo3" }), "not a lab manifest patch name"},
		{"a path for a name", TargetARTEXLab, with(func(r *Remediation) { r.RemovesPatch = "../x" }), "not a lab manifest patch name"},
		{"a long name", TargetARTEXLab, with(func(r *Remediation) { r.RemovesPatch = strings.Repeat("a", 65) }), "not a lab manifest patch name"},
		{"no ARTEX commit", TargetARTEXLab, with(func(r *Remediation) { r.ARTEXCommit = "5967e8f" }), "artex_commit"},
		{"no hash", TargetARTEXLab, with(func(r *Remediation) { r.PatchSHA256 = "" }), "patch_sha256"},
		{"no commit", TargetARTEXLab, with(func(r *Remediation) { r.Commit = "abc" }), "commit \"abc\""},
		{"the manifest only", TargetARTEXLab, with(func(r *Remediation) { r.FilesChanged = []string{LabManifestPath} }), "changes exactly"},
		{"the patch only", TargetARTEXLab, with(func(r *Remediation) { r.FilesChanged = r.FilesChanged[1:] }), "changes exactly"},
		{"another patch", TargetARTEXLab, with(func(r *Remediation) { r.FilesChanged[1] = ARTEXPatchDir + "other.patch" }), "changes exactly"},
		{"and code", TargetARTEXLab, with(func(r *Remediation) { r.FilesChanged = append(r.FilesChanged, "internal/scope/scope.go") }), "changes exactly"},
		{"and a test", TargetARTEXLab, with(func(r *Remediation) {
			r.FilesChanged = append(r.FilesChanged, "internal/labmanifest/patches_test.go")
		}), "changes exactly"},
		{"a file twice", TargetARTEXLab, with(func(r *Remediation) { r.FilesChanged = append(r.FilesChanged, LabManifestPath) }), "changes exactly"},
		{"no root cause", TargetARTEXLab, with(func(r *Remediation) { r.RootCause = "" }), "root_cause is empty"},
	}
	for _, c := range cases {
		err := c.r.ValidateFor(c.target, "db/company_scope.go")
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

// A removal goes through the store, folds back as written, and survives a
// reopen of the log.
func TestTheStoreKeepsARemoval(t *testing.T) {
	s, path := newStore(t)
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
	if _, err := s.Remediate(id, Actor{Role: teams.RoleRemediation, AgentID: "remediation-1"}, sampleRemoval, ""); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	f, _ := s2.Get(id)
	if r := f.LatestRemediation(); r == nil || r.RemovesPatch != "demo3-scope-guardrail" || r.PatchSHA256 != sampleRemoval.PatchSHA256 || r.Patch != "" {
		t.Errorf("as folded: %+v", r)
	}
}
