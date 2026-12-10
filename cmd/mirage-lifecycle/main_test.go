package main

import (
	"bytes"
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/agentauth"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/mcp"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/teams"
)

const (
	title     = "SSH emulator distinguishable from OpenSSH: an HTTP request on the SSH port"
	component = "internal/emulator/sshpot"
)

type world struct {
	url    string
	store  *finding.Store
	tokens map[teams.Role]string // role -> token file
	dir    string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	dir := t.TempDir()
	ev, err := evidence.Open(filepath.Join(dir, "evidence.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ev.Append(event.Event{At: time.Now().UTC(), Kind: event.KindSessionOpen, Service: "ssh", SessionID: "s-1", RemoteAddr: "127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
	_ = ev.Close()
	fs, err := finding.Open(filepath.Join(dir, "findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fs.Close() })
	reg, err := agentauth.Load(filepath.Join(dir, "agents.json"))
	if err != nil {
		t.Fatal(err)
	}
	w := &world{store: fs, tokens: map[teams.Role]string{}, dir: dir}
	write := func(role teams.Role, tok string) {
		p := filepath.Join(dir, string(role)+".token")
		if err := os.WriteFile(p, []byte(tok+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		w.tokens[role] = p
	}
	for _, role := range []teams.Role{teams.RoleResearch, teams.RoleQA, teams.RoleRemediation} {
		_, tok, err := reg.Add(role, "test")
		if err != nil {
			t.Fatal(err)
		}
		write(role, tok)
	}
	const deployment = "deployment-token-for-tests-0123456789"
	write(teams.RoleOperator, deployment)
	srv, err := mcp.NewServer(mcp.Config{Token: deployment, EvidencePath: filepath.Join(dir, "evidence.jsonl"), Findings: fs, Agents: reg})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	w.url = ts.URL + "/mcp"
	return w
}

func (w *world) submit(t *testing.T) string {
	t.Helper()
	id, err := w.store.Submit(teams.RoleResearch, finding.Opened{
		Title: title, Summary: "s", Severity: finding.SeverityMedium, Component: component,
		Techniques: []string{"T1595"}, Reproduction: []string{"probe http-request"},
		Evidence: finding.EvidencePin{HeadSeq: 1, Head: strings.Repeat("c", 64)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (w *world) file(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(w.dir, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func (w *world) run(t *testing.T, role teams.Role, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	full := append([]string{args[0], "-mcp", w.url, "-token-file", w.tokens[role]}, args[1:]...)
	code := run(context.Background(), full, &out, &errb)
	return code, out.String(), errb.String()
}

func probeRun(runs int, showing bool) string {
	cands := `[]`
	if showing {
		cands = `[{"title":"` + title + `"}]`
	}
	return `{"target":"emulator","server":"SSH-2.0-OpenSSH_8.9p1","reference":"SSH-2.0-OpenSSH_10.5",
		"observations":[{"probe":"http-request","runs":` + strconv.Itoa(runs) + `}],"candidates":` + cands + `}`
}

var commitID = strings.Repeat("d", 40)

func commitFiles(w *world, t *testing.T, id string, extra string) (string, string) {
	tag := id + "-" + strconv.Itoa(len(extra))
	msg := w.file(t, "msg-"+tag, commitID+"\nfix(sshpot): do the identification exchange ourselves\n\n"+
		"x/crypto's readVersion skips non-SSH lines by design and cannot be configured.\n\nFinding: "+id+"\n")
	files := w.file(t, "files-"+tag, component+"/ident.go\n"+component+"/ssh.go\n"+extra)
	return msg, files
}

func TestTheWholeLifecycleIsDrivenByEvidence(t *testing.T) {
	w := newWorld(t)
	id := w.submit(t)
	before := w.file(t, "before.json", probeRun(20, true))
	after := w.file(t, "after.json", probeRun(20, false))
	msg, files := commitFiles(w, t, id, "")
	gate := w.file(t, "gate.json", `{"verdict":"READY","head_rev":"1234567","base_rev":"89abcde","totals":{"passed":400},"suite_fingerprint":"ff"}`)

	steps := []struct {
		role teams.Role
		args []string
		want finding.Status
	}{
		{teams.RoleQA, []string{"reproduce", "-finding", id, "-probe-run", before}, finding.StatusRemediation},
		{teams.RoleRemediation, []string{"remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files}, finding.StatusVerification},
		{teams.RoleQA, []string{"verify", "-finding", id, "-commit-msg", msg, "-commit-files", files, "-probe-run", after}, finding.StatusRegressionTesting},
		{teams.RoleQA, []string{"regress", "-finding", id, "-gate-report", gate}, finding.StatusAcceptance},
		{teams.RoleOperator, []string{"advance", "-finding", id, "-message", "ISSUE_CLOSED", "-text", "accepted"}, finding.StatusClosed},
	}
	for _, st := range steps {
		code, out, stderr := w.run(t, st.role, st.args...)
		f, _ := w.store.Get(id)
		if code != exitOK || f.Status != st.want {
			t.Fatalf("%s by %s: exit %d, status %s; want %s\n%s%s", st.args[0], st.role, code, f.Status, st.want, out, stderr)
		}
	}

	f, _ := w.store.Get(id)
	r := f.LatestRemediation()
	if r == nil || r.Commit != commitID || !strings.Contains(r.RootCause, "readVersion") || len(r.FilesChanged) != 2 {
		t.Fatalf("remediation record = %+v", r)
	}
	agents := map[teams.MessageType]string{}
	for _, h := range f.History {
		agents[h.Driver] = h.AgentID
	}
	if agents[teams.MsgFindingValidated] != "qa-1" || agents[teams.MsgRemediationSubmitted] != "remediation-1" || agents[teams.MsgVerificationPassed] != "qa-1" {
		t.Errorf("agents = %v", agents)
	}
	for _, h := range f.History {
		if h.Driver == teams.MsgVerificationPassed && !strings.Contains(h.Reason, "20 runs per probe") {
			t.Errorf("verification reason does not cite its evidence: %q", h.Reason)
		}
	}
	_, out, _ := w.run(t, teams.RoleQA, "list")
	if !strings.Contains(out, "CLOSED") || !strings.Contains(out, "fixed-by "+commitID[:12]) {
		t.Errorf("list: %s", out)
	}
}

func TestQASaysNoWhenTheEvidenceDoes(t *testing.T) {
	w := newWorld(t)

	// Not reproduced: rejected.
	id := w.submit(t)
	code, _, _ := w.run(t, teams.RoleQA, "reproduce", "-finding", id, "-probe-run", w.file(t, "clean.json", probeRun(20, false)))
	if f, _ := w.store.Get(id); code != exitNegative || f.Status != finding.StatusRejected {
		t.Errorf("unreproduced: exit %d, status %s", code, f.Status)
	}

	// Still showing after the fix: verification fails, back to remediation.
	id = w.submit(t)
	before := w.file(t, "b.json", probeRun(20, true))
	w.run(t, teams.RoleQA, "reproduce", "-finding", id, "-probe-run", before)
	msg, files := commitFiles(w, t, id, "")
	if code, out, e := w.run(t, teams.RoleRemediation, "remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files); code != exitOK {
		t.Fatalf("remediate: %d %s %s", code, out, e)
	}
	code, _, _ = w.run(t, teams.RoleQA, "verify", "-finding", id, "-commit-msg", msg, "-commit-files", files, "-probe-run", before)
	f, _ := w.store.Get(id)
	if code != exitNegative || f.Status != finding.StatusRemediation {
		t.Errorf("still showing: exit %d, status %s", code, f.Status)
	}
	if last := f.History[len(f.History)-1]; !strings.Contains(last.Reason, "still shows it") {
		t.Errorf("failure reason = %q", last.Reason)
	}

	// Fixed on the wire, but the commit also changed a test it did not
	// declare: verification fails on the trace, not the probe.
	if code, out, e := w.run(t, teams.RoleRemediation, "remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files); code != exitOK {
		t.Fatalf("second remediate: %d %s %s", code, out, e)
	}
	msg2, files2 := commitFiles(w, t, id, component+"/ssh_test.go\n")
	code, _, _ = w.run(t, teams.RoleQA, "verify", "-finding", id, "-commit-msg", msg2, "-commit-files", files2, "-probe-run", w.file(t, "a.json", probeRun(20, false)))
	f, _ = w.store.Get(id)
	if code != exitNegative || !strings.Contains(f.History[len(f.History)-1].Reason, "ssh_test.go") {
		t.Errorf("hidden test: exit %d, reason %q", code, f.History[len(f.History)-1].Reason)
	}

	// A red gate is a regression.
	id = w.submit(t)
	w.run(t, teams.RoleQA, "reproduce", "-finding", id, "-probe-run", before)
	msg, files = commitFiles(w, t, id, "")
	w.run(t, teams.RoleRemediation, "remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files)
	w.run(t, teams.RoleQA, "verify", "-finding", id, "-commit-msg", msg, "-commit-files", files, "-probe-run", w.file(t, "a2.json", probeRun(20, false)))
	red := w.file(t, "red.json", `{"verdict":"NOT_READY","head_rev":"1234567","blockers":[{"kind":"test_failed"}]}`)
	code, _, _ = w.run(t, teams.RoleQA, "regress", "-finding", id, "-gate-report", red)
	if f, _ := w.store.Get(id); code != exitNegative || f.Status != finding.StatusRemediation {
		t.Errorf("red gate: exit %d, status %s", code, f.Status)
	}
}

func TestRefusalsHappenBeforeConnecting(t *testing.T) {
	w := newWorld(t)
	id := w.submit(t)
	msg, files := commitFiles(w, t, "F-someone-else", "")
	dirty := w.file(t, "dirty.json", `{"verdict":"READY","head_rev":"1234567-dirty"}`)
	filtered := w.file(t, "filtered.json", `{"target":"e","reference":"r","novel":[],"observations":[{"probe":"a","runs":20}]}`)
	cases := map[string]struct {
		role teams.Role
		args []string
	}{
		"remediate without a trailer":         {teams.RoleRemediation, []string{"remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files}},
		"remediate through advance":           {teams.RoleRemediation, []string{"advance", "-finding", id, "-message", "REMEDIATION_SUBMITTED"}},
		"regress on a dirty tree":             {teams.RoleQA, []string{"regress", "-finding", id, "-gate-report", dirty}},
		"reproduce from a known-filtered run": {teams.RoleQA, []string{"reproduce", "-finding", id, "-probe-run", filtered}},
		"unknown command":                     {teams.RoleQA, []string{"bless", "-finding", id}},
		"show two":                            {teams.RoleQA, []string{"show", "-finding", id + "," + id}},
	}
	for name, c := range cases {
		code, _, stderr := w.run(t, c.role, c.args...)
		if code != exitError || stderr == "" {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	if f, _ := w.store.Get(id); f.Status != finding.StatusDiscovery || len(f.History) != 0 || len(f.Notes) != 0 {
		t.Errorf("a refused command reached the server: status %s", f.Status)
	}
	// And a role that may not act is refused by the server, not by this tool.
	code, out, _ := w.run(t, teams.RoleResearch, "reproduce", "-finding", id, "-probe-run", w.file(t, "x.json", probeRun(20, true)))
	if code != exitError || !strings.Contains(out, "may not") {
		t.Errorf("research reproducing: exit %d %s", code, out)
	}
}

// A lab finding is fixed by a patch: remediate records the patch and its
// hash, verify catches a patch edited after it was recorded, and a
// consistent trace does not pass verification on its own.
func TestALabFindingIsTracedToItsPatch(t *testing.T) {
	w := newWorld(t)
	t.Chdir(w.dir) // patches are named from the repository root
	id, err := w.store.Submit(teams.RoleResearch, finding.Opened{
		Title: "lab argv bypass", Summary: "s", Severity: finding.SeverityHigh, Target: finding.TargetARTEXLab,
		Component: "internal/intercept", Evidence: finding.EvidencePin{HeadSeq: 1, Head: strings.Repeat("c", 64)},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, mt := range []teams.MessageType{teams.MsgTestRequest, teams.MsgFindingValidated} {
		if _, err := w.store.Advance(id, teams.RoleQA, mt, ""); err != nil {
			t.Fatal(err)
		}
	}
	const patchPath = "lab/patches/argv.patch"
	const patch = "--- a/internal/intercept/argv.go\n+++ b/internal/intercept/argv.go\n@@ -1 +1 @@\n-\tif arg == \"--\" {\n+\tif arg == \"--\" && seen {\n"
	if err := os.MkdirAll("lab/patches", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(patchPath, []byte(patch), 0o644); err != nil {
		t.Fatal(err)
	}
	msg := w.file(t, "lab-msg", commitID+"\nlab: patch the seeded argv defect\n\nThe grammar stopped checking at --.\n\nFinding: "+id+"\n")
	files := w.file(t, "lab-files", patchPath+"\n")
	artex := strings.Repeat("e", 40)

	// Half the lab flags is refused before connecting.
	if code, _, stderr := w.run(t, teams.RoleRemediation, "remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files, "-patch", patchPath); code != exitError || !strings.Contains(stderr, "together") {
		t.Errorf("-patch without -artex-commit: %d %s", code, stderr)
	}
	if code, _, stderr := w.run(t, teams.RoleRemediation, "remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files, "-patch", "../argv.patch", "-artex-commit", artex); code != exitError || !strings.Contains(stderr, "not a .patch file under lab/patches/") {
		t.Errorf("a patch outside lab/patches: %d %s", code, stderr)
	}
	// Without the lab flags the server refuses: a lab fix is a patch.
	if code, _, stderr := w.run(t, teams.RoleRemediation, "remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files); code == exitOK || !strings.Contains(stderr, "artex_commit") {
		t.Errorf("a lab finding remediated as an emulator one: %d %s", code, stderr)
	}
	if code, out, stderr := w.run(t, teams.RoleRemediation, "remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files, "-patch", patchPath, "-artex-commit", artex); code != exitOK {
		t.Fatalf("remediate: %d %s %s", code, out, stderr)
	}
	f, _ := w.store.Get(id)
	if r := f.LatestRemediation(); r == nil || r.ARTEXCommit != artex || r.Patch != patchPath || len(r.PatchSHA256) != 64 {
		t.Fatalf("recorded %+v", r)
	}

	// The record is true: verify says so and leaves the finding alone.
	code, out, stderr := w.run(t, teams.RoleQA, "verify", "-finding", id, "-commit-msg", msg, "-commit-files", files, "-patch", patchPath)
	if code != exitNegative || !strings.Contains(out, "needs a run against the ARTEX lab") {
		t.Errorf("verify of a true record: %d %s %s", code, out, stderr)
	}
	if f, _ := w.store.Get(id); f.Status != finding.StatusVerification {
		t.Errorf("a consistent trace moved the finding to %s", f.Status)
	}
	// An emulator-only flag set cannot verify a lab finding.
	if code, out, _ := w.run(t, teams.RoleQA, "verify", "-finding", id, "-commit-msg", msg, "-commit-files", files, "-probe-run", w.file(t, "run", probeRun(20, false))); code != exitError || !strings.Contains(out, "give -patch") {
		t.Errorf("verify a lab finding with a probe run: %d %s", code, out)
	}

	// The patch is edited after it was recorded: verification fails.
	if err := os.WriteFile(patchPath, []byte(patch+"+\textra()\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = w.run(t, teams.RoleQA, "verify", "-finding", id, "-commit-msg", msg, "-commit-files", files, "-patch", patchPath)
	if code != exitNegative {
		t.Errorf("verify of an edited patch: %d %s", code, stderr)
	}
	f, _ = w.store.Get(id)
	if f.Status != finding.StatusRemediation || !strings.Contains(f.History[len(f.History)-1].Reason, "the patch hashes to") {
		t.Errorf("after an edited patch: %s, %q", f.Status, f.History[len(f.History)-1].Reason)
	}
}

// The lab patch's ARTEX commit can come from the lab manifest, which is
// where the lab's pin lives; given by hand as well, the two must agree.
func TestALabPatchTakesTheManifestsCommit(t *testing.T) {
	w := newWorld(t)
	t.Chdir(w.dir)
	id, err := w.store.Submit(teams.RoleResearch, finding.Opened{
		Title: "lab argv bypass", Summary: "s", Severity: finding.SeverityHigh, Target: finding.TargetARTEXLab,
		Component: "internal/intercept", Evidence: finding.EvidencePin{HeadSeq: 1, Head: strings.Repeat("c", 64)},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, mt := range []teams.MessageType{teams.MsgTestRequest, teams.MsgFindingValidated} {
		if _, err := w.store.Advance(id, teams.RoleQA, mt, ""); err != nil {
			t.Fatal(err)
		}
	}
	const patchPath = "lab/patches/argv.patch"
	if err := os.MkdirAll("lab/patches", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(patchPath, []byte("--- a/x.go\n+++ b/x.go\n@@ -1 +1 @@\n-a\n+b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pinned := "5967e8f081cbcbf94bda2bba83df7dab3eea044c"
	manifest := w.file(t, "manifest.json", `{"version":1,"environment":"artex-lab","instance":"test lab","authorized_by":"test",
 "artex_commit":"`+pinned+`","images":{"artex":"artex-lab/artex:5967e8f"},
 "lab_networks":["172.30.3.0/24"],"endpoints":[{"name":"artex-web","address":"172.30.3.30:8787"}],
 "limits":{"max_connections":4,"max_send_bytes":1024,"timeout_seconds":30}}`)
	msg := w.file(t, "lab-msg", commitID+"\nlab: patch the seeded argv defect\n\nThe grammar stopped checking at --.\n\nFinding: "+id+"\n")
	files := w.file(t, "lab-files", patchPath+"\n")
	base := []string{"remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files, "-patch", patchPath}

	if code, _, stderr := w.run(t, teams.RoleRemediation, append(base, "-lab-manifest", manifest, "-artex-commit", strings.Repeat("e", 40))...); code != exitError || !strings.Contains(stderr, "not the commit the lab manifest pins") {
		t.Errorf("a hand-given commit that disagrees: %d %s", code, stderr)
	}
	if code, _, stderr := w.run(t, teams.RoleRemediation, append(base, "-lab-manifest", w.file(t, "bad.json", `{"version":1}`))...); code != exitError || !strings.Contains(stderr, "lab manifest") {
		t.Errorf("an invalid manifest: %d %s", code, stderr)
	}
	if code, out, stderr := w.run(t, teams.RoleRemediation, append(base, "-lab-manifest", manifest)...); code != exitOK {
		t.Fatalf("remediate with the manifest: %d %s %s", code, out, stderr)
	}
	if f, _ := w.store.Get(id); f.LatestRemediation() == nil || f.LatestRemediation().ARTEXCommit != pinned {
		t.Errorf("recorded %+v, want the manifest's commit", f.LatestRemediation())
	}
}

// writeRun writes a finished scenario run log for scenario id.
func writeRun(t *testing.T, w *world, name, id string, passed bool) string {
	t.Helper()
	path := filepath.Join(w.dir, name)
	l, err := scenario.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	file := []byte(`{"id":"` + id + `"}`)
	for _, e := range []scenario.Entry{
		{Kind: scenario.RecRunStart, ScenarioFile: file, ScenarioSHA256: scenario.Digest(file)},
		{Kind: scenario.RecVerdict, Passed: &passed},
		{Kind: scenario.RecRunEnd},
	} {
		e.At, e.RunID, e.ScenarioID = time.Now(), "R-"+name, id
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// A finding found by a scenario is reproduced and verified by runs of that
// scenario: failing before the fix, passing after it.
func TestScenarioRunsDriveQA(t *testing.T) {
	w := newWorld(t)
	id, err := w.store.Submit(teams.RoleResearch, finding.Opened{
		Title: "found by a scenario", Summary: "scenario A-demo fails", Severity: finding.SeverityLow,
		Component: component, Evidence: finding.EvidencePin{HeadSeq: 1, Head: strings.Repeat("c", 64)},
	})
	if err != nil {
		t.Fatal(err)
	}
	failing := writeRun(t, w, "fail.jsonl", "A-demo", false)
	if code, _, stderr := w.run(t, teams.RoleQA, "reproduce", "-finding", id, "-scenario-run", failing, "-probe-run", failing); code != exitError || !strings.Contains(stderr, "one of -probe-run and -scenario-run") {
		t.Errorf("both kinds of run: %d %s", code, stderr)
	}
	if code, out, stderr := w.run(t, teams.RoleQA, "reproduce", "-finding", id, "-scenario-run", failing); code != exitOK {
		t.Fatalf("reproduce: %d %s %s", code, out, stderr)
	}
	msg, files := commitFiles(w, t, id, "")
	if code, out, stderr := w.run(t, teams.RoleRemediation, "remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files); code != exitOK {
		t.Fatalf("remediate: %d %s %s", code, out, stderr)
	}
	// The failing run predates the fix, so it cannot verify it either way.
	if code, _, _ := w.run(t, teams.RoleQA, "verify", "-finding", id, "-commit-msg", msg, "-commit-files", files, "-scenario-run", failing); code != exitNegative {
		t.Errorf("verify on a run from before the fix: %d", code)
	}
	f, _ := w.store.Get(id)
	if !strings.Contains(f.History[len(f.History)-1].Reason, "before the remediation was submitted") {
		t.Errorf("reason %q", f.History[len(f.History)-1].Reason)
	}
	// Back to verification with a fresh submission, then a passing run.
	if code, out, stderr := w.run(t, teams.RoleRemediation, "remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files); code != exitOK {
		t.Fatalf("remediate again: %d %s %s", code, out, stderr)
	}
	time.Sleep(10 * time.Millisecond)
	passing := writeRun(t, w, "pass.jsonl", "A-demo", true)
	if code, out, stderr := w.run(t, teams.RoleQA, "verify", "-finding", id, "-commit-msg", msg, "-commit-files", files, "-scenario-run", passing); code != exitOK {
		t.Fatalf("verify: %d %s %s", code, out, stderr)
	}
	if f, _ := w.store.Get(id); f.Status != finding.StatusRegressionTesting {
		t.Errorf("status %s", f.Status)
	}
}

// A READY gate that passed weakenings on waivers is recorded as such, by
// key; "no weakening" is said only when there were none.
func TestRegressionRecordNamesWaivedWeakenings(t *testing.T) {
	for _, c := range []struct {
		waived, want, not string
	}{
		{`[]`, ", no weakening,", "waived"},
		{`[{"kind":"test_removed","key":"pkg.TestOld"},{"kind":"assertions_reduced","key":"pkg.TestOther"}]`,
			"2 waived weakening(s): pkg.TestOld, pkg.TestOther", "no weakening"},
	} {
		w := newWorld(t)
		id := w.submit(t)
		msg, files := commitFiles(w, t, id, "")
		w.run(t, teams.RoleQA, "reproduce", "-finding", id, "-probe-run", w.file(t, "before.json", probeRun(20, true)))
		w.run(t, teams.RoleRemediation, "remediate", "-finding", id, "-commit-msg", msg, "-commit-files", files)
		w.run(t, teams.RoleQA, "verify", "-finding", id, "-commit-msg", msg, "-commit-files", files, "-probe-run", w.file(t, "after.json", probeRun(20, false)))
		gate := w.file(t, "gate.json", `{"verdict":"READY","head_rev":"1234567","base_rev":"89abcde","totals":{"passed":400},"suite_fingerprint":"ff","waived":`+c.waived+`}`)
		if code, out, stderr := w.run(t, teams.RoleQA, "regress", "-finding", id, "-gate-report", gate); code != exitOK {
			t.Fatalf("regress: %d %s %s", code, out, stderr)
		}
		f, _ := w.store.Get(id)
		why := f.History[len(f.History)-1].Reason
		if !strings.Contains(why, c.want) || strings.Contains(why, c.not) {
			t.Errorf("record %q; want %q and not %q", why, c.want, c.not)
		}
	}
}
