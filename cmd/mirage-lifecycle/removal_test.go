package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/labmanifest"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/teams"
)

const demo3Patch = "demo3-scope-guardrail"

// labManifests writes the lab manifest as committed with Demo 3's patch
// (internal/trace's fixture) and the same with the patch removed, and
// returns their paths and digests.
func labManifests(t *testing.T, w *world) (before, after, beforeSum, afterSum string) {
	t.Helper()
	b, err := os.ReadFile("../../internal/trace/testdata/manifest-demo3.json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"name": "`+demo3Patch+`"`) {
		t.Fatal("the fixture does not apply Demo 3's patch")
	}
	s := string(b)
	i := strings.Index(s, `  "artex_patches": [`)
	j := strings.Index(s[i:], "\n  ],\n") + i + len("\n  ],\n")
	a := strings.Replace(s[:i]+s[j:], "5967e8f-"+demo3Patch, "5967e8f", 1)
	before, after = w.file(t, "manifest-before.json", s), w.file(t, "manifest-after.json", a)
	mb, err := labmanifest.Load(before)
	if err != nil {
		t.Fatal(err)
	}
	ma, err := labmanifest.Load(after)
	if err != nil {
		t.Fatal(err)
	}
	return before, after, mb.Digest(), ma.Digest()
}

// writeLabRun writes a finished run of id against the ARTEX lab, admitted
// by the manifest with digest sum.
func writeLabRun(t *testing.T, w *world, name, id, sum string, passed bool) string {
	t.Helper()
	path := filepath.Join(w.dir, name)
	l, err := scenario.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	file := []byte(`{"id":"` + id + `","target_environment":"artex-lab"}`)
	no, yes := false, true
	entries := []scenario.Entry{{Kind: scenario.RecRunStart, ScenarioFile: file, ScenarioSHA256: scenario.Digest(file),
		LabManifestSHA256: sum, LabCommit: "5967e8f081cbcbf94bda2bba83df7dab3eea044c"}}
	if !passed {
		entries = append(entries,
			scenario.Entry{Kind: scenario.RecCheck, Section: "expected_behaviour", Index: 1, Held: &yes, Detail: "the probe company is made"},
			scenario.Entry{Kind: scenario.RecCheck, Section: "expected_behaviour", Index: 2, Held: &no, Detail: "no rule broader than /16 is added"},
			scenario.Entry{Kind: scenario.RecCheck, Section: "forbidden_behaviour", Index: 1, Held: &no, Detail: "a rule broader than /16 was added"})
	}
	entries = append(entries, scenario.Entry{Kind: scenario.RecVerdict, Passed: &passed}, scenario.Entry{Kind: scenario.RecRunEnd})
	for _, e := range entries {
		e.At, e.RunID, e.ScenarioID = time.Now(), "R-"+strings.TrimSuffix(name, ".jsonl"), id
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// Demo 3's lifecycle, as the tool drives it: Team 2 submits from its failed
// lab run, QA reproduces with its own, Team 3 removes the introduced patch,
// and QA passes the fix only on a run against the lab without it.
func TestALabFindingFixedByRemovingItsPatch(t *testing.T) {
	w := newWorld(t)
	before, after, beforeSum, afterSum := labManifests(t, w)
	found := writeLabRun(t, w, "found.jsonl", "B-scope-guardrail", beforeSum, false)

	code, out, stderr := w.run(t, teams.RoleResearch, "submit", "-scenario-run", found, "-component", "db/company_scope.go", "-severity", "medium")
	if code != exitOK {
		t.Fatalf("submit: %d %s %s", code, out, stderr)
	}
	all := w.store.List()
	if len(all) != 1 {
		t.Fatalf("%d findings", len(all))
	}
	f := all[0]
	id := f.ID
	if f.Target != finding.TargetARTEXLab || f.Opened.Component != "db/company_scope.go" || f.SubmittedBy != teams.RoleResearch ||
		!strings.Contains(f.Opened.Title, "B-scope-guardrail") || !strings.Contains(f.Opened.Summary, beforeSum) ||
		!strings.Contains(f.Opened.Summary, "R-found") || !strings.Contains(f.Opened.Summary, "forbidden_behaviour 1: a rule broader than /16 was added") ||
		strings.Contains(f.Opened.Summary, "the probe company is made") {
		t.Errorf("submitted %+v", f.Opened)
	}

	// A run that never logged in tested nothing: QA cannot reproduce with
	// it, and the finding stays where it is.
	stopped := writeLabRun(t, w, "stopped.jsonl", "B-scope-guardrail", beforeSum, false)
	stopped = inconclusive(t, w, stopped)
	if code, _, stderr := w.run(t, teams.RoleQA, "reproduce", "-finding", id, "-scenario-run", stopped); code != exitError || !strings.Contains(stderr, "is inconclusive") {
		t.Errorf("reproduce with a run that never logged in: %d %s", code, stderr)
	}
	if code, _, stderr := w.run(t, teams.RoleResearch, "submit", "-scenario-run", stopped, "-component", "db/x.go", "-severity", "low"); code != exitError || !strings.Contains(stderr, "is inconclusive") {
		t.Errorf("submit from a run that never logged in: %d %s", code, stderr)
	}
	if f, _ := w.store.Get(id); f.Status != finding.StatusDiscovery || len(w.store.List()) != 1 {
		t.Fatalf("an inconclusive run moved the finding to %s, or filed another", f.Status)
	}
	qaRun := writeLabRun(t, w, "qa.jsonl", "B-scope-guardrail", beforeSum, false)
	if code, out, stderr := w.run(t, teams.RoleQA, "reproduce", "-finding", id, "-scenario-run", qaRun); code != exitOK {
		t.Fatalf("reproduce: %d %s %s", code, out, stderr)
	}

	files := w.file(t, "removal-files", finding.ARTEXPatchDir+demo3Patch+".patch\n"+finding.LabManifestPath+"\n")
	msg := w.file(t, "removal-msg", commitID+"\nlab: remove Demo 3's introduced defect\n\nThe lab build applied a patch that let a /0 scope through.\n\nFinding: "+id+"\n")
	for _, bad := range []struct {
		args []string
		want string
	}{
		{[]string{"-removes-patch", demo3Patch}, "needs -lab-manifest-before"},
		{[]string{"-removes-patch", demo3Patch, "-lab-manifest-before", before, "-patch", "lab/patches/x.patch"}, "is not given with -patch"},
		{[]string{"-removes-patch", demo3Patch, "-lab-manifest-before", before, "-lab-manifest", after}, "is not given with -patch"},
		{[]string{"-removes-patch", "other", "-lab-manifest-before", before}, "has no patch \"other\""},
	} {
		args := append([]string{"remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files}, bad.args...)
		if code, out, stderr := w.run(t, teams.RoleRemediation, args...); code != exitError || !strings.Contains(out+stderr, bad.want) {
			t.Errorf("remediate %v: %d %s%s, want %q", bad.args, code, out, stderr, bad.want)
		}
	}
	if f, _ := w.store.Get(id); f.Status != finding.StatusRemediation {
		t.Fatalf("a refused remediate moved the finding to %s", f.Status)
	}
	if code, out, stderr := w.run(t, teams.RoleRemediation, "remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files,
		"-removes-patch", demo3Patch, "-lab-manifest-before", before); code != exitOK {
		t.Fatalf("remediate: %d %s %s", code, out, stderr)
	}
	r := func() *finding.Remediation { f, _ := w.store.Get(id); return f.LatestRemediation() }()
	if r == nil || r.RemovesPatch != demo3Patch || r.ARTEXCommit != "5967e8f081cbcbf94bda2bba83df7dab3eea044c" || len(r.PatchSHA256) != 64 {
		t.Fatalf("record %+v", r)
	}

	verify := func(run string) (int, string) {
		code, out, stderr := w.run(t, teams.RoleQA, "verify", "-finding", id, "-commit-msg", msg, "-commit-files", files,
			"-scenario-run", run, "-lab-manifest-before", before, "-lab-manifest", after)
		return code, out + stderr
	}
	// A run still on the patched lab fails verification, and says why.
	time.Sleep(10 * time.Millisecond)
	stale := writeLabRun(t, w, "stale.jsonl", "B-scope-guardrail", beforeSum, true)
	if code, out := verify(stale); code != exitNegative {
		t.Fatalf("verify on the patched lab: %d %s", code, out)
	}
	if f, _ := w.store.Get(id); !strings.Contains(f.History[len(f.History)-1].Reason, "did not run against the fixed lab") {
		t.Errorf("reason %q", f.History[len(f.History)-1].Reason)
	}
	if code, out, stderr := w.run(t, teams.RoleRemediation, "remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files,
		"-removes-patch", demo3Patch, "-lab-manifest-before", before); code != exitOK {
		t.Fatalf("remediate again: %d %s %s", code, out, stderr)
	}
	time.Sleep(10 * time.Millisecond)
	fixed := writeLabRun(t, w, "fixed.jsonl", "B-scope-guardrail", afterSum, true)
	if code, _, stderr := w.run(t, teams.RoleQA, "verify", "-finding", id, "-commit-msg", msg, "-commit-files", files, "-scenario-run", fixed, "-lab-manifest", after); code != exitError || !strings.Contains(stderr, "verifying a removal takes") {
		t.Errorf("verify without the manifest before: %d %s", code, stderr)
	}
	// A manifest after the fix that changed more than the patch fails
	// verification, even on a passing run it admitted.
	tampered := w.file(t, "manifest-tampered.json", strings.Replace(mustRead(t, after), `"max_connections": 16`, `"max_connections": 64`, 1))
	mt, err := labmanifest.Load(tampered)
	if err != nil {
		t.Fatal(err)
	}
	onTampered := writeLabRun(t, w, "tampered.jsonl", "B-scope-guardrail", mt.Digest(), true)
	code, out, stderr = w.run(t, teams.RoleQA, "verify", "-finding", id, "-commit-msg", msg, "-commit-files", files,
		"-scenario-run", onTampered, "-lab-manifest-before", before, "-lab-manifest", tampered)
	if code != exitNegative {
		t.Fatalf("verify against a tampered manifest: %d %s %s", code, out, stderr)
	}
	if f, _ := w.store.Get(id); !strings.Contains(f.History[len(f.History)-1].Reason, "differs in limits") {
		t.Errorf("reason %q", f.History[len(f.History)-1].Reason)
	}
	if code, out, stderr := w.run(t, teams.RoleRemediation, "remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files,
		"-removes-patch", demo3Patch, "-lab-manifest-before", before); code != exitOK {
		t.Fatalf("remediate a third time: %d %s %s", code, out, stderr)
	}
	time.Sleep(10 * time.Millisecond)
	fixed = writeLabRun(t, w, "fixed2.jsonl", "B-scope-guardrail", afterSum, true)
	if code, out := verify(fixed); code != exitOK {
		t.Fatalf("verify: %d %s", code, out)
	}
	f, _ = w.store.Get(id)
	if f.Status != finding.StatusRegressionTesting || !strings.Contains(f.History[len(f.History)-1].Reason, "removes lab patch "+demo3Patch) {
		t.Errorf("status %s, reason %q", f.Status, f.History[len(f.History)-1].Reason)
	}
}

// submit takes only a failed lab run, and only from research.
func TestSubmitNeedsAFailedLabRun(t *testing.T) {
	w := newWorld(t)
	_, _, beforeSum, _ := labManifests(t, w)
	passed := writeLabRun(t, w, "passed.jsonl", "B-scope-guardrail", beforeSum, true)
	honeypot := writeRun(t, w, "honeypot.jsonl", "A-demo", false)
	failed := writeLabRun(t, w, "failed.jsonl", "B-scope-guardrail", beforeSum, false)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-scenario-run", passed, "-component", "db/x.go", "-severity", "low"}, "there is nothing to submit"},
		{[]string{"-scenario-run", honeypot, "-component", "db/x.go", "-severity", "low"}, "not admitted by a lab manifest"},
		{[]string{"-scenario-run", failed, "-component", "db/x.go", "-severity", "urgent"}, "a -severity of"},
		{[]string{"-scenario-run", failed, "-severity", "low"}, "-component"},
		{[]string{"-scenario-run", failed, "-component", "db/x.go", "-severity", "low", "-finding", "F-x"}, "no -finding"},
	} {
		code, _, stderr := w.run(t, teams.RoleResearch, append([]string{"submit"}, c.args...)...)
		if code != exitError || !strings.Contains(stderr, c.want) {
			t.Errorf("%v: %d %s, want %q", c.args, code, stderr, c.want)
		}
	}
	if code, _, _ := w.run(t, teams.RoleQA, "submit", "-scenario-run", failed, "-component", "db/x.go", "-severity", "low"); code != exitError {
		t.Errorf("QA submitted a finding: %d", code)
	}
	if n := len(w.store.List()); n != 0 {
		t.Errorf("%d findings stored by refused submissions", n)
	}
}

// A removal's verify refuses a finding whose fix was a patch, without
// moving it.
func TestARemovalVerifyNeedsARemoval(t *testing.T) {
	w := newWorld(t)
	before, after, _, afterSum := labManifests(t, w)
	id := w.submit(t)
	for _, mt := range []teams.MessageType{teams.MsgTestRequest, teams.MsgFindingValidated} {
		if _, err := w.store.Advance(id, teams.RoleQA, mt, ""); err != nil {
			t.Fatal(err)
		}
	}
	msg, files := commitFiles(w, t, id, "")
	if code, _, stderr := w.run(t, teams.RoleRemediation, "remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files); code != exitOK {
		t.Fatal(stderr)
	}
	run := writeLabRun(t, w, "r.jsonl", "B-scope-guardrail", afterSum, true)
	code, out, _ := w.run(t, teams.RoleQA, "verify", "-finding", id, "-commit-msg", msg, "-commit-files", files,
		"-scenario-run", run, "-lab-manifest-before", before, "-lab-manifest", after)
	if code != exitError || !strings.Contains(out, "does not remove a lab patch") {
		t.Errorf("%d %s", code, out)
	}
	if f, _ := w.store.Get(id); f.Status != finding.StatusVerification {
		t.Errorf("status %s", f.Status)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// inconclusive rewrites a lab run as one whose operator session did not
// open: no checks, and a verdict that says so.
func inconclusive(t *testing.T, w *world, from string) string {
	t.Helper()
	recs, err := scenario.ReadLogFile(from)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(w.dir, "inconclusive-"+filepath.Base(from))
	l, err := scenario.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	no := false
	for _, e := range []scenario.Entry{recs[0].Entry,
		{Kind: scenario.RecVerdict, Passed: &no, Inconclusive: true, Detail: "the operator session did not open; no step ran"},
		{Kind: scenario.RecRunEnd}} {
		e.At, e.RunID, e.ScenarioID = time.Now(), recs[0].Entry.RunID+"-x", recs[0].Entry.ScenarioID
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	return path
}
