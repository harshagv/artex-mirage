package trace

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/labmanifest"
	"github.com/harshagv/artex-mirage/internal/teams"
)

const removed = "demo3-scope-guardrail"

// manifests are the lab manifest as committed with Demo 3's patch (a
// fixture, so these cases outlive the fix that removes it), and the same
// manifest with the patch removed as the fix removes it, with edit applied
// to the second's text.
func manifests(t *testing.T, edit func(string) string) (before, after *labmanifest.Manifest) {
	t.Helper()
	b, err := os.ReadFile("testdata/manifest-demo3.json")
	if err != nil {
		t.Fatal(err)
	}
	if before, err = labmanifest.Parse(b); err != nil {
		t.Fatal(err)
	}
	if _, ok := patchNamed(before, removed); !ok {
		t.Fatal("the fixture does not apply Demo 3's patch")
	}
	s := string(b)
	i := strings.Index(s, `  "artex_patches": [`)
	j := strings.Index(s[i:], "\n  ],\n") + i + len("\n  ],\n")
	s = strings.Replace(s[:i]+s[j:], "5967e8f-"+removed, "5967e8f", 1)
	if edit != nil {
		s = edit(s)
	}
	if after, err = labmanifest.Parse([]byte(s)); err != nil {
		t.Fatal(err)
	}
	return before, after
}

func removalFinding(before *labmanifest.Manifest, mutate func(*finding.Remediation)) (finding.Finding, Commit) {
	files := []string{finding.ARTEXPatchDir + removed + ".patch", finding.LabManifestPath}
	c := Commit{ID: commitID, Subject: "lab: remove Demo 3's defect", Body: "the lab build applied an introduced patch",
		Findings: []string{"F-lab"}, Files: files}
	r, err := c.LabRemoval(before, removed)
	if err != nil {
		panic(err)
	}
	if mutate != nil {
		mutate(&r)
	}
	f := finding.Finding{
		ID: "F-lab", Status: finding.StatusVerification, Target: finding.TargetARTEXLab,
		Opened: finding.Opened{Title: "B-scope-guardrail: ARTEX accepts a 0.0.0.0/0 company scope", Component: "db/company_scope.go", Target: finding.TargetARTEXLab},
		History: []finding.Transition{{
			At: time.Now().Add(-time.Hour), From: finding.StatusRemediation, To: finding.StatusVerification,
			Actor: teams.RoleRemediation, Driver: teams.MsgRemediationSubmitted, Remediation: &r,
		}},
	}
	return f, c
}

func TestLabRemovalRecord(t *testing.T) {
	before, _ := manifests(t, nil)
	f, _ := removalFinding(before, nil)
	r := f.LatestRemediation()
	p, _ := patchNamed(before, removed)
	if r.RemovesPatch != removed || r.PatchSHA256 != p.SHA256 || r.ARTEXCommit != before.ARTEXCommit || r.Patch != "" {
		t.Errorf("record %+v", r)
	}
	if err := r.ValidateFor(finding.TargetARTEXLab, "db/company_scope.go"); err != nil {
		t.Errorf("the record does not validate: %v", err)
	}
	if _, err := (Commit{ID: commitID}).LabRemoval(before, "other"); err == nil {
		t.Error("a record for a patch the manifest does not have")
	}
}

func TestCheckLabRemoval(t *testing.T) {
	before, after := manifests(t, nil)
	f, c := removalFinding(before, nil)
	if p := CheckLabRemoval(f, c, before, after); len(p) != 0 {
		t.Fatalf("a true record: %v", p)
	}
	cases := []struct {
		name  string
		edit  func(string) string
		f     func(*finding.Remediation)
		c     func(*Commit)
		after func() *labmanifest.Manifest
		want  string
	}{
		{name: "the hash", f: func(r *finding.Remediation) { r.PatchSHA256 = strings.Repeat("0", 64) }, want: "the record says 0000"},
		{name: "the ARTEX commit", f: func(r *finding.Remediation) { r.ARTEXCommit = strings.Repeat("a", 40) }, want: "the record says aaaa"},
		{name: "another patch", f: func(r *finding.Remediation) { r.RemovesPatch = "other" }, want: "has no patch other"},
		{name: "not a removal", f: func(r *finding.Remediation) { r.RemovesPatch = "" }, want: "does not remove a lab patch"},
		{name: "still applied", after: func() *labmanifest.Manifest { return before }, want: "still applies " + removed},
		{name: "limits changed", edit: func(s string) string { return strings.Replace(s, `"max_connections": 16`, `"max_connections": 64`, 1) }, want: "differs in limits"},
		{name: "authority changed", edit: func(s string) string {
			return strings.Replace(s, `"authorized_by": "`, `"authorized_by": "anyone; `, 1)
		}, want: "differs in authorized_by"},
		{name: "an image changed", edit: func(s string) string {
			return strings.Replace(s, "artex-lab/artex-runner:5967e8f", "elsewhere/artex-runner:5967e8f", 1)
		}, want: "differs in images"},
		{name: "a third file", c: func(c *Commit) { c.Files = append(c.Files, "scripts/lab.sh") }, want: "scripts/lab.sh"},
		{name: "no trailer", c: func(c *Commit) { c.Findings = nil }, want: "trailer"},
		{name: "another patch swapped in", edit: func(s string) string {
			s = strings.Replace(s, `  "lab_networks"`, `  "artex_patches": [{"name": "other", "file": "artex-patches/other.patch", "sha256": "`+strings.Repeat("ab", 32)+
				`", "images": ["artex-runner"], "note": "n"}],
  "lab_networks"`, 1)
			return strings.Replace(s, "artex-runner:5967e8f", "artex-runner:5967e8f-other", 1)
		}, want: "differs in artex_patches, images"},
	}
	for _, tc := range cases {
		_, a := manifests(t, tc.edit)
		if tc.after != nil {
			a = tc.after()
		}
		f, c := removalFinding(before, tc.f)
		if tc.c != nil {
			tc.c(&c)
		}
		p := strings.Join(CheckLabRemoval(f, c, before, a), "; ")
		if !strings.Contains(p, tc.want) {
			t.Errorf("%s: problems %q, want %q", tc.name, p, tc.want)
		}
	}
	emu := f
	emu.Opened.Target = finding.TargetEmulator
	if p := CheckLabRemoval(emu, c, before, after); len(p) != 1 || !strings.Contains(p[0], "not the ARTEX lab") {
		t.Errorf("an emulator finding: %v", p)
	}
}

func TestLabFixedNeedsTheFixedLab(t *testing.T) {
	before, after := manifests(t, nil)
	f, _ := removalFinding(before, nil)
	run := ScenarioRun{ScenarioID: "B-scope-guardrail", RunID: "R-1", Started: time.Now(), Passed: true, LabManifestSHA256: after.Digest()}
	if ok, why := run.LabFixed(f, after); !ok || !strings.Contains(why, "admitted by the lab manifest after the fix") {
		t.Errorf("a passing run on the fixed lab: %v %s", ok, why)
	}
	old := run
	old.LabManifestSHA256 = before.Digest()
	if ok, why := old.LabFixed(f, after); ok || !strings.Contains(why, "did not run against the fixed lab") {
		t.Errorf("a run on the patched lab: %v %s", ok, why)
	}
	failing := run
	failing.Passed = false
	if ok, _ := failing.LabFixed(f, after); ok {
		t.Error("a failing run")
	}
	early := run
	early.Started = time.Now().Add(-2 * time.Hour)
	if ok, _ := early.LabFixed(f, after); ok {
		t.Error("a run from before the remediation")
	}
}
