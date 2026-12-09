package trace

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/teams"
)

const labPatch = `diff --git a/internal/intercept/argv.go b/internal/intercept/argv.go
--- a/internal/intercept/argv.go
+++ b/internal/intercept/argv.go
@@ -10,7 +10,9 @@ func parse(argv []string) error {
-	if arg == "--" {
+	if arg == "--" && seenFlag {
 		break
 	}
`

func labFinding(patch string, mutate func(*finding.Remediation)) (finding.Finding, Commit) {
	sum := sha256.Sum256([]byte(patch))
	r := finding.Remediation{
		Commit:       commitID,
		FilesChanged: []string{"lab/patches/F-lab-argv.patch"},
		RootCause:    "the seeded defect: the argv grammar stops checking at --",
		ARTEXCommit:  strings.Repeat("e", 40),
		Patch:        "lab/patches/F-lab-argv.patch",
		PatchSHA256:  hex.EncodeToString(sum[:]),
	}
	if mutate != nil {
		mutate(&r)
	}
	f := finding.Finding{
		ID: "F-lab", Status: finding.StatusVerification, Target: finding.TargetARTEXLab,
		Opened: finding.Opened{Title: "argv grammar bypass in the lab", Component: "internal/intercept", Target: finding.TargetARTEXLab},
		History: []finding.Transition{{
			At: time.Now(), From: finding.StatusRemediation, To: finding.StatusVerification,
			Actor: teams.RoleRemediation, Driver: teams.MsgRemediationSubmitted, Remediation: &r,
		}},
	}
	c := Commit{ID: commitID, Subject: "lab: patch the seeded argv defect", Findings: []string{"F-lab"}, Files: []string{"lab/patches/F-lab-argv.patch"}}
	return f, c
}

func TestCheckLabPatch(t *testing.T) {
	f, c := labFinding(labPatch, nil)
	if p := CheckLabPatch(f, c, []byte(labPatch)); len(p) != 0 {
		t.Fatalf("a true record: %v", p)
	}

	cases := []struct {
		name  string
		patch string // what is on disk
		f     func(*finding.Remediation)
		c     func(*Commit)
		want  string
	}{
		{"the patch was changed after it was recorded", labPatch + "+extra\n", nil, nil, "the patch hashes to"},
		{"the commit also changes this repository's code", labPatch, nil, func(c *Commit) {
			c.Files = append(c.Files, "internal/scope/scope.go")
		}, "outside the lab patch directory"},
		{"the commit lacks the trailer", labPatch, nil, func(c *Commit) { c.Findings = nil }, `"Finding: F-lab" trailer`},
		{"the patch changes ARTEX's tests", strings.ReplaceAll(labPatch, "argv.go", "argv_test.go"), nil, nil, "a test: a fix may not change"},
		{"the patch changes a fixture", strings.ReplaceAll(labPatch, "internal/intercept/argv.go", "internal/intercept/testdata/argv.golden"), nil, nil, "a test fixture"},
		{"the patch reaches outside the component", strings.ReplaceAll(labPatch, "internal/intercept/argv.go", "internal/egress/guard.go"), nil, nil, "outside the finding's component internal/intercept"},
		{"the file is not a diff", "just some text\n", nil, nil, "not a unified diff"},
	}
	for _, tc := range cases {
		f, c := labFinding(tc.patch, tc.f)
		if tc.name == "the patch was changed after it was recorded" {
			f, c = labFinding(labPatch, tc.f) // recorded with the original
		}
		if tc.c != nil {
			tc.c(&c)
		}
		problems := CheckLabPatch(f, c, []byte(tc.patch))
		if !strings.Contains(strings.Join(problems, "\n"), tc.want) {
			t.Errorf("%s: problems %q, want one containing %q", tc.name, problems, tc.want)
		}
	}

	emu := remediated("F-emu", finding.Remediation{Commit: commitID, FilesChanged: []string{"internal/emulator/sshpot/ident.go"}, RootCause: "x"})
	if p := CheckLabPatch(emu, c, []byte(labPatch)); len(p) != 1 || !strings.Contains(p[0], "not the ARTEX lab") {
		t.Errorf("an emulator finding: %v", p)
	}
}

func TestPatchPaths(t *testing.T) {
	cases := []struct {
		name, patch string
		want        string // joined paths, or "error: ..."
	}{
		{"git style", labPatch, "internal/intercept/argv.go"},
		{"two files", labPatch + strings.ReplaceAll(labPatch, "argv.go", "judge.go"), "internal/intercept/argv.go,internal/intercept/judge.go"},
		{"a new file", "--- /dev/null\n+++ b/lab/new.go\n@@ -0,0 +1 @@\n+package lab\n", "lab/new.go"},
		{"a deleted file", "--- a/old.go\n+++ /dev/null\n@@ -1 +0,0 @@\n-package old\n", "old.go"},
		{"timestamps after a tab", "--- a/x.go\t2026-12-10 10:00:00\n+++ b/x.go\t2026-12-10 10:00:01\n@@ -1 +1 @@\n-a\n+b\n", "x.go"},
		{"no hunk", "--- a/x.go\n+++ b/x.go\n", "error: not a unified diff"},
		{"escaping", "--- a/../../etc/passwd\n+++ b/../../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n", "error: not clean and relative"},
		{"escaping from the middle", "--- a/internal/../../../etc/passwd\n+++ b/internal/../../../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n", "error: not clean and relative"},
		{"a dot segment", "--- a/internal/./x.go\n+++ b/internal/./x.go\n@@ -1 +1 @@\n-a\n+b\n", "error: not clean and relative"},
		{"absolute", "--- /etc/passwd\n+++ /etc/passwd\n@@ -1 +1 @@\n-a\n+b\n", "error: not clean and relative"},
		{"plus without minus", "+++ b/x.go\n@@ -1 +1 @@\n", "error: no --- before it"},
		{"null both sides", "--- /dev/null\n+++ /dev/null\n@@ -1 +1 @@\n", "error: /dev/null on both sides"},
	}
	for _, c := range cases {
		paths, err := PatchPaths([]byte(c.patch))
		got := strings.Join(paths, ",")
		if err != nil {
			got = "error: " + err.Error()
		}
		if !strings.HasPrefix(got, c.want) && !(strings.HasPrefix(c.want, "error: ") && strings.Contains(got, strings.TrimPrefix(c.want, "error: "))) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func FuzzPatchPaths(f *testing.F) {
	f.Add([]byte(labPatch))
	f.Add([]byte("--- /dev/null\n+++ b/x\n@@ -0,0 +1 @@\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		paths, err := PatchPaths(b)
		if err != nil {
			return
		}
		for _, p := range paths {
			if p == "" || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "../") || p == ".." {
				t.Fatalf("accepted path %q", p)
			}
		}
	})
}

func TestLoadPatch(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("lab/patches", 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("lab/patches/good.patch", labPatch)
	write("lab/patches/prose.patch", "not a diff\n")
	write("outside.patch", labPatch)

	if b, err := LoadPatch("lab/patches/good.patch"); err != nil || string(b) != labPatch {
		t.Errorf("a good patch: %v", err)
	}
	for path, want := range map[string]string{
		"outside.patch":                   "not a .patch file under lab/patches/",
		"lab/patches/../../outside.patch": "not a .patch file",
		"lab/patches/good.diff":           "not a .patch file",
		"./lab/patches/good.patch":        "not a .patch file",
		"lab/patches/prose.patch":         "not a unified diff",
		"lab/patches/missing.patch":       "no such file",
	} {
		if _, err := LoadPatch(path); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", path, err, want)
		}
	}
}

func TestLabRemediationIsBuiltFromTheCommitAndThePatch(t *testing.T) {
	c := Commit{ID: commitID, Subject: "lab: patch argv", Body: "the grammar stopped at --", Files: []string{"lab/patches/a.patch"}}
	r := c.LabRemediation(strings.Repeat("e", 40), "lab/patches/a.patch", []byte(labPatch))
	sum := sha256.Sum256([]byte(labPatch))
	if r.Commit != commitID || r.RootCause != c.Body || r.ARTEXCommit != strings.Repeat("e", 40) ||
		r.Patch != "lab/patches/a.patch" || r.PatchSHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("record %+v", r)
	}
	if err := r.ValidateFor(finding.TargetARTEXLab, "internal/intercept"); err != nil {
		t.Errorf("the built record does not validate: %v", err)
	}
	c.Files[0] = "changed"
	if r.FilesChanged[0] != "lab/patches/a.patch" {
		t.Error("the record shares the commit's file list")
	}
	if _, err := PatchPaths(make([]byte, maxInput+1)); err == nil {
		t.Error("an oversized patch was read")
	}
}
