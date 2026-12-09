package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/agentauth"
	"github.com/harshagv/artex-mirage/internal/coverage"
	"github.com/harshagv/artex-mirage/internal/readiness"
	"github.com/harshagv/artex-mirage/internal/teams"
)

const testFile = `package a

import "testing"

func TestOne(t *testing.T) { t.Fatal("x") }
`

// tree writes a minimal module: go.mod plus the given files.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	files["go.mod"] = "module example.com/m\n\ngo 1.22\n"
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func event(action, test string) string {
	b, _ := json.Marshal(map[string]string{"Action": action, "Package": "example.com/m/a", "Test": test})
	return string(b)
}

func writeEvents(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "test.json")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func passing(t *testing.T) string {
	return writeEvents(t, event("run", "TestOne"), event("pass", "TestOne"), event("pass", ""))
}

func gate(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestReadyExitsZeroAndWritesBothReports(t *testing.T) {
	head := tree(t, map[string]string{"a/a_test.go": testFile})
	base := tree(t, map[string]string{"a/a_test.go": testFile})
	js := filepath.Join(t.TempDir(), "r.json")
	md := filepath.Join(t.TempDir(), "r.md")

	code, _, stderr := gate(t, "-test-json", passing(t), "-head-dir", head, "-base-dir", base, "-report-json", js, "-report-md", md)
	if code != exitReady {
		t.Fatalf("exit %d; stderr %s", code, stderr)
	}
	var rep readiness.Report
	body, err := os.ReadFile(js)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &rep); err != nil || rep.Verdict != readiness.Ready {
		t.Fatalf("report = %s (%v)", body, err)
	}
	mdBody, err := os.ReadFile(md)
	if err != nil || !strings.HasPrefix(string(mdBody), "# Release readiness: READY") {
		t.Errorf("markdown = %q (%v)", mdBody, err)
	}
}

func TestAWeakenedTestExitsOne(t *testing.T) {
	head := tree(t, map[string]string{"a/a_test.go": strings.Replace(testFile, `t.Fatal("x")`, `t.Log("x")`, 1)})
	base := tree(t, map[string]string{"a/a_test.go": testFile})
	code, out, _ := gate(t, "-test-json", passing(t), "-head-dir", head, "-base-dir", base)
	if code != exitNotReady {
		t.Fatalf("exit %d; a weakened, green suite must be NOT_READY", code)
	}
	if !strings.Contains(out, "assertions_reduced") {
		t.Errorf("report does not name the weakening:\n%s", out)
	}
}

func TestTheGateRefusesToRunWithoutABase(t *testing.T) {
	head := tree(t, map[string]string{"a/a_test.go": testFile})
	if code, _, stderr := gate(t, "-test-json", passing(t), "-head-dir", head); code != exitError || !strings.Contains(stderr, "-base-dir") {
		t.Errorf("exit %d, %q; want a refusal naming -base-dir", code, stderr)
	}
	empty := tree(t, map[string]string{})
	if code, _, stderr := gate(t, "-test-json", passing(t), "-head-dir", head, "-base-dir", empty); code != exitError || !strings.Contains(stderr, "no test files") {
		t.Errorf("an empty base was accepted: exit %d, %q", code, stderr)
	}
}

func TestBadInputsExitTwoNotOne(t *testing.T) {
	head := tree(t, map[string]string{"a/a_test.go": testFile})
	cases := map[string][]string{
		"no test json":      {"-head-dir", head, "-base-dir", head},
		"missing test json": {"-test-json", "/nonexistent", "-head-dir", head, "-base-dir", head},
		"stray argument":    {"-test-json", passing(t), "-base-dir", head, "extra"},
		"no go.mod":         {"-test-json", passing(t), "-head-dir", t.TempDir(), "-base-dir", head},
	}
	for name, args := range cases {
		if code, _, _ := gate(t, args...); code != exitError {
			t.Errorf("%s: exit %d; want %d -- a gate that cannot run must not look like a NOT_READY verdict", name, code, exitError)
		}
	}
}

// TestASymlinkedTestFileIsNotFollowed: the tree under test must not be able
// to pull a test file in from outside itself.
func TestASymlinkedTestFileIsNotFollowed(t *testing.T) {
	outside := tree(t, map[string]string{"x/evil_test.go": "package x\nimport \"testing\"\nfunc TestPlanted(t *testing.T) { t.Fatal(1) }\n"})
	head := tree(t, map[string]string{"a/a_test.go": testFile})
	if err := os.Symlink(filepath.Join(outside, "x", "evil_test.go"), filepath.Join(head, "a", "planted_test.go")); err != nil {
		t.Fatal(err)
	}
	s, err := snapshotTree(head)
	if err != nil {
		t.Fatal(err)
	}
	for k := range s.Funcs {
		if strings.Contains(k, "Planted") {
			t.Fatalf("a symlinked test file was read: %s", k)
		}
	}
}

func TestTestdataAndHiddenDirsAreNotPartOfTheSuite(t *testing.T) {
	head := tree(t, map[string]string{
		"a/a_test.go":                testFile,
		"a/testdata/fixture_test.go": "package fixture\nimport \"testing\"\nfunc TestFixture(t *testing.T) {}\n",
		".hidden/h_test.go":          "package h\nimport \"testing\"\nfunc TestHidden(t *testing.T) {}\n",
	})
	s, err := snapshotTree(head)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Tests()) != 1 {
		t.Errorf("tests = %v; want only a.TestOne", s.Tests())
	}
}

// --- ratchet ----------------------------------------------------------------------------

func TestRatchetRaisesButNeverLowers(t *testing.T) {
	head := tree(t, map[string]string{
		"qa/coverage-floors.json": `{"version":1,"floors":{"example.com/m/a":90,"example.com/m/b":10}}`,
	})
	prof := filepath.Join(t.TempDir(), "c.out")
	// a: 50% (below its floor of 90 -- must stay 90); b: 100% of 4 statements
	// (must rise to 75, the one-statement margin, from 10)
	if err := os.WriteFile(prof, []byte("mode: set\nexample.com/m/a/a.go:1.1,2.2 1 1\nexample.com/m/a/a.go:3.1,4.2 1 0\nexample.com/m/b/b.go:1.1,2.2 4 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := gate(t, "-ratchet", "-coverprofile", prof, "-head-dir", head); code != exitReady {
		t.Fatalf("ratchet exit %d: %s", code, stderr)
	}
	got, err := coverage.LoadFloors(filepath.Join(head, "qa/coverage-floors.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got["example.com/m/a"] != 90 {
		t.Errorf("a = %v; the ratchet lowered a floor", got["example.com/m/a"])
	}
	if got["example.com/m/b"] != 75 {
		t.Errorf("b = %v; want 75", got["example.com/m/b"])
	}
}

func TestRatchetRejectsAnAbsurdMargin(t *testing.T) {
	head := tree(t, map[string]string{})
	prof := filepath.Join(t.TempDir(), "c.out")
	_ = os.WriteFile(prof, []byte("mode: set\nexample.com/m/a/a.go:1.1,2.2 1 1\n"), 0o644)
	// A margin of 100 would ratchet every floor to zero: a floor in name only.
	if code, _, _ := gate(t, "-ratchet", "-coverprofile", prof, "-head-dir", head, "-ratchet-margin", "100"); code != exitError {
		t.Errorf("exit %d; want refusal", code)
	}
}

// --- approvers ------------------------------------------------------------------------------

// TestRemediationCannotApproveWeakeningTheTests is the brief's "Do not modify
// Team 1's tests to bypass failures", checked against a real registry.
func TestRemediationCannotApproveWeakeningTheTests(t *testing.T) {
	regPath := filepath.Join(t.TempDir(), "agents.json")
	reg, err := agentauth.Load(regPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []teams.Role{teams.RoleQA, teams.RoleRemediation, teams.RoleResearch, teams.RoleOperator} {
		if _, _, err := reg.Add(role, "test"); err != nil {
			t.Fatal(err)
		}
	}
	check, err := approverCheck(regPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		by string
		ok bool
	}{
		{"qa-1", true},
		{"operator-1", true},
		{"human:harsha", true},
		{"remediation-1", false},
		{"research-1", false},
		{"qa-99", false},
		{"human:", false},
		{"", false},
	} {
		if err := check(c.by); (err == nil) != c.ok {
			t.Errorf("approver %q: err = %v; want ok=%v", c.by, err, c.ok)
		}
	}
}

func TestARemediationWaiverFailsTheGate(t *testing.T) {
	regPath := filepath.Join(t.TempDir(), "agents.json")
	reg, _ := agentauth.Load(regPath)
	if _, _, err := reg.Add(teams.RoleRemediation, ""); err != nil {
		t.Fatal(err)
	}
	waiver := `{"version":1,"waivers":[{"kind":"assertions_reduced","key":"a.TestOne","reason":"the fix changed the error text and this was easier","approved_by":"remediation-1"}]}`
	head := tree(t, map[string]string{
		"a/a_test.go":     strings.Replace(testFile, `t.Fatal("x")`, `t.Log("x")`, 1),
		"qa/waivers.json": waiver,
	})
	base := tree(t, map[string]string{"a/a_test.go": testFile})
	code, out, _ := gate(t, "-test-json", passing(t), "-head-dir", head, "-base-dir", base, "-agents-file", regPath)
	if code != exitNotReady || !strings.Contains(out, "waiver_approver_not_permitted") {
		t.Fatalf("a weakening waived by remediation passed: exit %d\n%s", code, out)
	}
}

func TestAMissingAgentsFileIsAnErrorNotAnEmptyRegistry(t *testing.T) {
	// agentauth.Load treats a missing file as empty. Here that would make
	// every agent approver fail with a misleading reason, so it is refused.
	if _, err := approverCheck(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Error("a typo in -agents-file was accepted")
	}
}

func TestModulePath(t *testing.T) {
	dir := tree(t, map[string]string{})
	if got, err := modulePath(dir); err != nil || got != "example.com/m" {
		t.Errorf("modulePath = %q, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("go 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := modulePath(dir); err == nil {
		t.Error("a go.mod without a module line was accepted")
	}
}
