package testintegrity

import (
	"strings"
	"testing"
	"time"
)

// suiteOf snapshots a single test file. Every test here builds a base and a
// head from source text, so each case reads as the diff an agent would submit.
func suiteOf(t *testing.T, src string) Suite {
	t.Helper()
	s, err := Snapshot(map[string][]byte{"pkg/x_test.go": []byte(src)})
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	return s
}

const baseSrc = `package pkg

import "testing"

func TestRevocation(t *testing.T) {
	if got := revoke(); got != nil {
		t.Fatalf("revoke: %v", got)
	}
	if ok := lookup(); ok {
		t.Error("a revoked credential still authenticates")
	}
}

func FuzzLookup(f *testing.F) {
	f.Add("")
	f.Add("token")
	f.Add("\x00")
	f.Fuzz(func(t *testing.T, s string) {
		if bad(s) {
			t.Fatal("bad")
		}
	})
}

func mustOpen(t *testing.T) {
	t.Helper()
	if err := open(); err != nil {
		t.Fatalf("open: %v", err)
	}
}
`

func kinds(ws []Weakening) map[WeakeningKind]int {
	m := map[WeakeningKind]int{}
	for _, w := range ws {
		m[w.Kind]++
	}
	return m
}

func TestAnUnchangedSuiteHasNoWeakenings(t *testing.T) {
	base := suiteOf(t, baseSrc)
	if ws := Compare(base, base); len(ws) != 0 {
		t.Fatalf("identical suites reported weakenings: %+v", ws)
	}
}

func TestSnapshotClassifiesFunctions(t *testing.T) {
	s := suiteOf(t, baseSrc)
	cases := map[string]struct {
		kind       Kind
		assertions int
		seeds      int
	}{
		"pkg.TestRevocation": {KindTest, 2, 0},
		"pkg.FuzzLookup":     {KindFuzz, 1, 3},
		"pkg.mustOpen":       {KindHelper, 1, 0},
	}
	for key, want := range cases {
		got, ok := s.Funcs[key]
		if !ok {
			t.Errorf("%s missing from snapshot; have %v", key, s.Tests())
			continue
		}
		if got.Kind != want.kind || got.Assertions != want.assertions || got.Seeds != want.seeds {
			t.Errorf("%s = %+v; want kind %s, %d assertions, %d seeds", key, got, want.kind, want.assertions, want.seeds)
		}
	}
	if tests := s.Tests(); len(tests) != 2 {
		t.Errorf("Tests() = %v; want the test and the fuzz target", tests)
	}
}

func TestRemovingATestIsAWeakening(t *testing.T) {
	head := strings.Replace(baseSrc, "func TestRevocation(t *testing.T) {", "func helperRevocation(t *testing.T) {", 1)
	ws := Compare(suiteOf(t, baseSrc), suiteOf(t, head))
	if kinds(ws)[TestRemoved] != 1 {
		t.Fatalf("renaming a test out of existence was not caught: %+v", ws)
	}
}

// TestTurningErrorfIntoLogfIsCaught is the canonical lazy weakening: the line
// still prints, the test can no longer fail.
func TestTurningErrorfIntoLogfIsCaught(t *testing.T) {
	head := strings.Replace(baseSrc, `t.Error("a revoked credential still authenticates")`, `t.Log("a revoked credential still authenticates")`, 1)
	ws := Compare(suiteOf(t, baseSrc), suiteOf(t, head))
	if kinds(ws)[AssertionsReduced] != 1 {
		t.Fatalf("Error -> Log was not caught: %+v", ws)
	}
	if !strings.Contains(ws[0].Detail, "down from 2") {
		t.Errorf("detail = %q; want it to give the before and after", ws[0].Detail)
	}
}

func TestDeletingAnAssertionIsCaught(t *testing.T) {
	head := strings.Replace(baseSrc, `		t.Error("a revoked credential still authenticates")
`, "", 1)
	if kinds(Compare(suiteOf(t, baseSrc), suiteOf(t, head)))[AssertionsReduced] != 1 {
		t.Fatal("deleting an assertion was not caught")
	}
}

// TestAConditionalSkipIsCaught covers the polite form of disabling a test.
func TestAConditionalSkipIsCaught(t *testing.T) {
	head := strings.Replace(baseSrc, "func TestRevocation(t *testing.T) {\n",
		"func TestRevocation(t *testing.T) {\n\tif testing.Short() {\n\t\tt.Skip(\"slow\")\n\t}\n", 1)
	if kinds(Compare(suiteOf(t, baseSrc), suiteOf(t, head)))[SkipAdded] != 1 {
		t.Fatal("a conditional skip was not caught")
	}
}

func TestRemovingFuzzSeedsIsCaught(t *testing.T) {
	head := strings.Replace(baseSrc, "\tf.Add(\"\\x00\")\n", "", 1)
	if kinds(Compare(suiteOf(t, baseSrc), suiteOf(t, head)))[SeedsReduced] != 1 {
		t.Fatal("removing a fuzz seed was not caught")
	}
}

// TestAnEarlyReturnIsCaught is the weakening a count cannot see: every
// assertion is still in the file, and none of them runs.
func TestAnEarlyReturnIsCaught(t *testing.T) {
	head := strings.Replace(baseSrc, "func TestRevocation(t *testing.T) {\n",
		"func TestRevocation(t *testing.T) {\n\treturn\n", 1)
	base, h := suiteOf(t, baseSrc), suiteOf(t, head)
	if h.Funcs["pkg.TestRevocation"].Assertions != base.Funcs["pkg.TestRevocation"].Assertions {
		t.Fatal("setup: the early return should leave the assertion count unchanged")
	}
	if kinds(Compare(base, h))[AssertionsUnreached] != 1 {
		t.Fatal("an early return above every assertion was not caught")
	}
}

// TestWeakeningAHelperIsCaught matters because helpers carry assertions for
// many tests at once: gutting mustOpen weakens every test that calls it.
func TestWeakeningAHelperIsCaught(t *testing.T) {
	head := strings.Replace(baseSrc, `t.Fatalf("open: %v", err)`, `_ = err`, 1)
	ws := Compare(suiteOf(t, baseSrc), suiteOf(t, head))
	if kinds(ws)[AssertionsReduced] != 1 || ws[0].Key != "pkg.mustOpen" {
		t.Fatalf("gutting a helper was not caught: %+v", ws)
	}
}

func TestImprovementsAreNotWeakenings(t *testing.T) {
	head := baseSrc + `
func TestNewCoverage(t *testing.T) {
	t.Fatal("new")
}
`
	head = strings.Replace(head, `t.Fatalf("revoke: %v", got)`, `t.Fatalf("revoke: %v", got); t.Error("and another")`, 1)
	if ws := Compare(suiteOf(t, baseSrc), suiteOf(t, head)); len(ws) != 0 {
		t.Fatalf("a strictly stronger suite reported weakenings: %+v", ws)
	}
}

func TestMovingATestBetweenFilesIsNotARemoval(t *testing.T) {
	base, err := Snapshot(map[string][]byte{"pkg/a_test.go": []byte(baseSrc)})
	if err != nil {
		t.Fatal(err)
	}
	head, err := Snapshot(map[string][]byte{"pkg/b_test.go": []byte(baseSrc)})
	if err != nil {
		t.Fatal(err)
	}
	if ws := Compare(base, head); len(ws) != 0 {
		t.Fatalf("moving a file reported weakenings: %+v", ws)
	}
}

func TestDeletingAnUnusedNonAssertingHelperIsNotAWeakening(t *testing.T) {
	base := baseSrc + "\nfunc format(s string) string { return s }\n"
	if ws := Compare(suiteOf(t, base), suiteOf(t, baseSrc)); len(ws) != 0 {
		t.Fatalf("deleting a helper that asserts nothing was reported: %+v", ws)
	}
}

func TestIsTestNameFollowsGoTest(t *testing.T) {
	cases := map[string]bool{
		"Test": true, "TestX": true, "Test_x": true, "Test1": true,
		"Testify": false, "testX": false, "Tes": false,
	}
	for name, want := range cases {
		if got := isTestName(name, "Test"); got != want {
			t.Errorf("isTestName(%q) = %v; want %v", name, got, want)
		}
	}
}

func TestNonTestFilesAreIgnored(t *testing.T) {
	s, err := Snapshot(map[string][]byte{
		"pkg/x.go":      []byte("package pkg\nfunc TestLooksLikeATest() {}\n"),
		"pkg/x_test.go": []byte(baseSrc),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Funcs["pkg.TestLooksLikeATest"]; ok {
		t.Error("a function in a non-test file was counted as a test")
	}
}

// TestMainIsSetupNotATest: go test never reports a result for TestMain(m
// *testing.M), so counting it as a test made every package with one look as
// if a test had silently stopped running. A TestMain(*testing.T) does run.
func TestMainIsSetupNotATest(t *testing.T) {
	s, err := Snapshot(map[string][]byte{
		"a/a_test.go": []byte("package a\nimport \"testing\"\nfunc TestMain(m *testing.M) { m.Run() }\n"),
		"b/b_test.go": []byte("package b\nimport \"testing\"\nfunc TestMain(t *testing.T) { t.Fatal(1) }\n"),
		"c/c_test.go": []byte("package c\nimport tst \"testing\"\nfunc TestMain(m *tst.M) { m.Run() }\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]Kind{"a.TestMain": KindHelper, "b.TestMain": KindTest, "c.TestMain": KindHelper} {
		if got := s.Funcs[key].Kind; got != want {
			t.Errorf("%s is a %s; want %s", key, got, want)
		}
	}
}

func TestExternalTestPackageDoesNotCollide(t *testing.T) {
	s, err := Snapshot(map[string][]byte{
		"pkg/a_test.go": []byte("package pkg\nimport \"testing\"\nfunc helper(t *testing.T) { t.Fatal(1) }\n"),
		"pkg/b_test.go": []byte("package pkg_test\nimport \"testing\"\nfunc helper(t *testing.T) { t.Fatal(2) }\n"),
	})
	if err != nil {
		t.Fatalf("two same-named helpers in pkg and pkg_test: %v", err)
	}
	if len(s.Funcs) != 2 {
		t.Errorf("got %d funcs; want both helpers kept", len(s.Funcs))
	}
}

func TestFloorsCanOnlyGoUpWithoutAWaiver(t *testing.T) {
	base := map[string]float64{"a": 80, "b": 60, "c": 50}
	head := map[string]float64{"a": 85, "b": 55}
	got := kinds(CompareFloors(base, head))
	if got[FloorLowered] != 1 || got[FloorRemoved] != 1 {
		t.Fatalf("CompareFloors = %v; want b lowered and c removed", got)
	}
}

func TestFingerprintChangesWithTheSuite(t *testing.T) {
	a := suiteOf(t, baseSrc)
	b := suiteOf(t, strings.Replace(baseSrc, `t.Error(`, `t.Log(`, 1))
	if a.Fingerprint() == b.Fingerprint() {
		t.Error("a weakened suite has the same fingerprint")
	}
	if a.Fingerprint() != suiteOf(t, baseSrc).Fingerprint() {
		t.Error("the fingerprint is not deterministic")
	}
}

// --- waivers ---------------------------------------------------------------

func TestAWaiverCoversExactlyOneWeakening(t *testing.T) {
	ws := []Weakening{
		{Kind: SkipAdded, Key: "pkg.TestA"},
		{Kind: SkipAdded, Key: "pkg.TestB"},
	}
	waivers := []Waiver{{Kind: SkipAdded, Key: "pkg.TestA", Reason: strings.Repeat("r", 40), ApprovedBy: "qa-1"}}
	out := Apply(ws, waivers, time.Now())
	if len(out.Waived) != 1 || out.Waived[0].Key != "pkg.TestA" {
		t.Errorf("waived = %+v", out.Waived)
	}
	if len(out.Unwaived) != 1 || out.Unwaived[0].Key != "pkg.TestB" {
		t.Errorf("unwaived = %+v; the waiver for TestA must not cover TestB", out.Unwaived)
	}
	if out.Waived[0].Waiver == nil {
		t.Error("a waived weakening does not carry its waiver into the report")
	}
}

// TestAStaleWaiverIsReported: a waiver for a weakening that has not happened is
// pre-approval for a future one. It must be visible.
func TestAStaleWaiverIsReported(t *testing.T) {
	waivers := []Waiver{{Kind: TestRemoved, Key: "pkg.TestGone", Reason: strings.Repeat("r", 40), ApprovedBy: "qa-1"}}
	out := Apply(nil, waivers, time.Now())
	if len(out.Stale) != 1 {
		t.Fatalf("stale = %+v; want the unused waiver reported", out.Stale)
	}
}

func TestAnExpiredWaiverNoLongerCovers(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	ws := []Weakening{{Kind: SkipAdded, Key: "pkg.TestA"}}
	waivers := []Waiver{{Kind: SkipAdded, Key: "pkg.TestA", Reason: strings.Repeat("r", 40), ApprovedBy: "qa-1", Expires: &past}}
	out := Apply(ws, waivers, time.Now())
	if len(out.Unwaived) != 1 || len(out.Expired) != 1 {
		t.Fatalf("an expired waiver still covered its weakening: %+v", out)
	}
}

func TestParseWaiversRejectsWhatWouldMakeThemMeaningless(t *testing.T) {
	long := strings.Repeat("r", 40)
	cases := map[string]string{
		"wrong version": `{"version": 2, "waivers": []}`,
		"unknown kind":  `{"version": 1, "waivers": [{"kind":"vibes","key":"k","reason":"` + long + `","approved_by":"qa-1"}]}`,
		"no key":        `{"version": 1, "waivers": [{"kind":"skip_added","key":"","reason":"` + long + `","approved_by":"qa-1"}]}`,
		"wildcard key":  `{"version": 1, "waivers": [{"kind":"skip_added","key":"pkg.*","reason":"` + long + `","approved_by":"qa-1"}]}`,
		"short reason":  `{"version": 1, "waivers": [{"kind":"skip_added","key":"k","reason":"flaky","approved_by":"qa-1"}]}`,
		"no approver":   `{"version": 1, "waivers": [{"kind":"skip_added","key":"k","reason":"` + long + `","approved_by":""}]}`,
		"duplicate":     `{"version": 1, "waivers": [{"kind":"skip_added","key":"k","reason":"` + long + `","approved_by":"a"},{"kind":"skip_added","key":"k","reason":"` + long + `","approved_by":"b"}]}`,
		"unknown field": `{"version": 1, "waivers": [{"kind":"skip_added","key":"k","reason":"` + long + `","approved_by":"a","scope":"all"}]}`,
		"not json":      `{`,
	}
	for name, body := range cases {
		if _, err := ParseWaivers([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseWaiversAcceptsAWellFormedFile(t *testing.T) {
	body := `{"version": 1, "waivers": [{"kind":"test_removed","key":"pkg.TestOld","reason":"the behaviour it asserted was finding F-abc, now fixed","approved_by":"qa-2","finding":"F-abc"}]}`
	ws, err := ParseWaivers([]byte(body))
	if err != nil {
		t.Fatalf("ParseWaivers: %v", err)
	}
	if len(ws) != 1 || ws[0].Finding != "F-abc" {
		t.Errorf("got %+v", ws)
	}
}

func FuzzSnapshotNeverPanics(f *testing.F) {
	f.Add(baseSrc)
	f.Add("package p\nfunc Test(")
	f.Add("")
	f.Fuzz(func(t *testing.T, src string) {
		s, err := Snapshot(map[string][]byte{"p/x_test.go": []byte(src)})
		if err != nil {
			return
		}
		// Comparing a suite with itself must never report a weakening.
		if ws := Compare(s, s); len(ws) != 0 {
			t.Fatalf("a suite compared with itself reported %+v", ws)
		}
	})
}
