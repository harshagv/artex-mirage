package correlate

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/observer"
	"github.com/harshagv/artex-mirage/internal/scenario"
)

const sandboxAddr = "172.30.2.50"

var (
	manifestA = strings.Repeat("a", 64)
	manifestB = strings.Repeat("b", 64)
	commit    = strings.Repeat("c", 40)
)

// pg renders a time as the collector reads a timestamptz.
func pg(d time.Duration) string { return t0.Add(d).Format("2006-01-02 15:04:05.999999-07") }

// obsRow builds an upsert of source with the given fields; the rest are NULL.
func obsRow(t *testing.T, source string, set map[string]string) observer.Row {
	t.Helper()
	var src observer.Source
	for _, s := range observer.Sources {
		if s.Name == source {
			src = s
		}
	}
	f := map[string]*string{}
	for _, c := range src.Columns {
		f[c] = nil
	}
	for c, v := range set {
		if _, ok := f[c]; !ok {
			t.Fatalf("%s has no column %s", source, c)
		}
		v := v
		f[c] = &v
	}
	var key []string
	for _, k := range src.Key {
		key = append(key, set[k])
	}
	return observer.Row{Source: source, Key: key, Op: observer.OpUpsert, Fields: f}
}

// observerLog writes the batches to a spool and has a real observer chain
// them, under manifest.
func observerLog(t *testing.T, dir, manifest string, batches ...[]observer.Row) string {
	t.Helper()
	spool := filepath.Join(dir, "spool")
	if err := os.MkdirAll(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	for i, rows := range batches {
		b, _ := json.Marshal(observer.Batch{Version: observer.SpoolVersion, Seq: uint64(i + 1), CollectedAt: t0.Add(time.Duration(i+1) * 300 * time.Second), Rows: rows})
		if err := os.WriteFile(filepath.Join(spool, observer.BatchFile(uint64(i+1))), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "observer.jsonl")
	// The observer starts at t0, before the fixture's runs, as a real one
	// starts before the runs it watches.
	o, err := observer.OpenAt(path, manifest, commit, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	if _, err := o.Consume(spool); err != nil {
		t.Fatal(err)
	}
	return path
}

// labRun writes a finished ARTEX lab run admitted by manifest.
func (f *fixture) labRun(t *testing.T, id, manifest string, start, end time.Duration) {
	t.Helper()
	path := filepath.Join(f.dir, id+".jsonl")
	l, err := scenario.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	file := []byte(`{"id":"B-x","target_environment":"artex-lab"}`)
	yes := true
	for _, e := range []scenario.Entry{
		{At: t0.Add(start), Kind: scenario.RecRunStart, ScenarioFile: file, ScenarioSHA256: scenario.Digest(file), LabManifestSHA256: manifest, LabCommit: commit},
		{At: t0.Add(end), Kind: scenario.RecVerdict, Passed: &yes},
		{At: t0.Add(end), Kind: scenario.RecRunEnd},
	} {
		e.RunID, e.ScenarioID = id, "B-x"
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	f.runs = append(f.runs, path)
}

func artexFixture(t *testing.T) (*fixture, string) {
	t.Helper()
	f := newFixture(t)
	f.event(t, 10*time.Second, "during-task-1", sandboxAddr+":40000", event.KindSessionOpen, nil)
	f.event(t, 100*time.Second, "during-2-and-3", sandboxAddr+":40001", event.KindSessionOpen, nil)
	f.event(t, 1000*time.Second, "during-none", sandboxAddr+":40002", event.KindSessionOpen, nil)
	f.event(t, 10*time.Second, "from-elsewhere", "172.30.1.99:40003", event.KindSessionOpen, nil)
	f.labRun(t, "R-observed", manifestA, 20*time.Second, 30*time.Second)
	f.labRun(t, "R-unobserved", manifestB, 40*time.Second, 50*time.Second)

	obs := observerLog(t, f.dir, manifestA,
		[]observer.Row{
			obsRow(t, "tasks", map[string]string{"id": "1", "name": "scan the decoys", "status": "done", "exploration_id": "11", "created_at": pg(5 * time.Second), "completed_at": pg(60 * time.Second)}),
			obsRow(t, "tasks", map[string]string{"id": "2", "name": "still running", "status": "running", "exploration_id": "12", "created_at": pg(90 * time.Second)}),
			obsRow(t, "tasks", map[string]string{"id": "3", "name": "overlaps", "status": "done", "exploration_id": "13", "created_at": pg(95 * time.Second), "completed_at": pg(200 * time.Second)}),
			obsRow(t, "tasks", map[string]string{"id": "4", "name": "bad time", "status": "done", "exploration_id": "14", "created_at": "yesterday"}),
			obsRow(t, "findings", map[string]string{"id": "1", "task_id": "1", "name": "<b>SSRF</b> | in fetch", "vulnclass": "ssrf", "severity": "high", "status": "pending", "verification_status": "unverified"}),
			obsRow(t, "activity", map[string]string{"id": "1", "exploration_id": "11", "tool": "http_get", "is_error": "false"}),
			obsRow(t, "activity", map[string]string{"id": "2", "exploration_id": "11", "tool": "dns", "is_error": "true"}),
			obsRow(t, "activity", map[string]string{"id": "3", "exploration_id": "999", "tool": "x", "is_error": "false"}),
			obsRow(t, "tool_usage", map[string]string{"id": "1", "tool_key": "http_get", "task_id": "1"}),
			obsRow(t, "llm_usage", map[string]string{"id": "1", "task_id": "1", "input_tokens": "100", "output_tokens": "20"}),
			obsRow(t, "llm_usage", map[string]string{"id": "2", "task_id": "1", "input_tokens": "50", "output_tokens": "5"}),
		},
		[]observer.Row{
			obsRow(t, "findings", map[string]string{"id": "1", "task_id": "1", "name": "<b>SSRF</b> | in fetch", "vulnclass": "ssrf", "severity": "high", "status": "confirmed", "verification_status": "verified"}),
			obsRow(t, "tasks", map[string]string{"id": "5", "name": "removed while open", "status": "running", "exploration_id": "15", "created_at": pg(550 * time.Second)}),
		},
		// Batch 3, at 900 s: two tasks' rows are deleted.
		[]observer.Row{
			{Source: "tasks", Key: []string{"3"}, Op: observer.OpDelete},
			{Source: "tasks", Key: []string{"5"}, Op: observer.OpDelete},
		},
	)
	return f, obs
}

func task(r Report, id string) ARTEXTask {
	for _, t := range r.ARTEX.Tasks {
		if t.ID == id {
			return t
		}
	}
	return ARTEXTask{}
}

// ARTEX's side joins the runs and the honeypot as the rules say, and the
// report is the same every time.
func TestTheObserverJoinsTheCorrelation(t *testing.T) {
	f, obs := artexFixture(t)
	in := Inputs{Evidence: filepath.Join(f.dir, "evidence.jsonl"), Runs: f.runs, Observer: obs, Sandbox: []string{sandboxAddr, " " + sandboxAddr}}
	r, err := Correlate(in)
	if err != nil {
		t.Fatal(err)
	}
	if r.ObserverLog == nil || r.ObserverLog.Batches != 3 || !slices.Equal(r.ObserverLog.Manifests, []string{manifestA}) || !slices.Equal(r.ARTEX.Sandbox, []string{sandboxAddr}) {
		t.Fatalf("observer %+v, sandbox %v", r.ObserverLog, r.ARTEX.Sandbox)
	}

	// The sessions.
	for id, want := range map[string]struct {
		sandbox bool
		task    string
		cands   []string
	}{
		"during-task-1":  {true, "1", nil},
		"during-2-and-3": {true, "", []string{"2", "3"}},
		"during-none":    {true, "", nil},
		"from-elsewhere": {false, "", nil},
	} {
		s := session(r, id)
		if s.FromSandbox != want.sandbox || s.ARTEXTask != want.task || !slices.Equal(s.TaskCandidates, want.cands) {
			t.Errorf("%s: sandbox %v task %q candidates %v", id, s.FromSandbox, s.ARTEXTask, s.TaskCandidates)
		}
	}
	if len(r.Unattributed()) != 1 || len(r.Sandboxed()) != 3 {
		t.Errorf("%d from no run, %d from the sandbox", len(r.Unattributed()), len(r.Sandboxed()))
	}

	// The tasks, as last observed.
	t1 := task(r, "1")
	u := t1.Usage
	if t1.Name != "scan the decoys" || t1.Ended == nil || !t1.Ended.Equal(t0.Add(60*time.Second)) || t1.Open ||
		u.Activity != 2 || u.Errors != 1 || !slices.Equal(u.Tools, []string{"dns", "http_get"}) || u.ToolCalls != 1 ||
		u.ModelCalls != 2 || u.InputTokens != 150 || u.OutputTokens != 25 ||
		!slices.Equal(t1.Findings, []string{"1"}) || !slices.Equal(t1.Sessions, []string{"during-task-1"}) {
		t.Errorf("task 1: %+v", t1)
	}
	if t2 := task(r, "2"); !t2.Open || t2.Ended != nil || t2.Removed {
		t.Errorf("task 2: %+v", t2)
	}
	// Removed after it completed: its window is still its own.
	if t3 := task(r, "3"); !t3.Removed || t3.Ended == nil || !t3.Ended.Equal(t0.Add(200*time.Second)) {
		t.Errorf("task 3: %+v", t3)
	}
	// Removed while open: its window ends at the batch that saw it go.
	if t5 := task(r, "5"); !t5.Removed || t5.Open || t5.Ended == nil || !t5.Ended.Equal(t0.Add(900*time.Second)) {
		t.Errorf("task 5: %+v", t5)
	}
	if r.ARTEX.Unassigned.Activity != 1 {
		t.Errorf("unassigned %+v", r.ARTEX.Unassigned)
	}
	if len(r.ARTEX.Findings) != 1 || r.ARTEX.Findings[0].Status != "confirmed" || r.ARTEX.Findings[0].Verification != "verified" {
		t.Errorf("ARTEX findings %+v", r.ARTEX.Findings)
	}

	// The problems: the unobserved lab run, and the task with a bad time.
	want := []string{"ARTEX task 4: created_at \"yesterday\" does not parse", "run R-unobserved (B-x) was admitted by lab manifest " + manifestB[:16] + ", which the observer never ran under"}
	if len(r.Problems) != 2 {
		t.Errorf("problems %q", r.Problems)
	}
	for _, w := range want {
		found := false
		for _, p := range r.Problems {
			found = found || strings.Contains(p, w)
		}
		if !found {
			t.Errorf("no problem %q in %q", w, r.Problems)
		}
	}
	for _, run := range r.Runs {
		if run.RunID == "R-observed" && run.LabManifestSHA256 != manifestA {
			t.Errorf("the lab run's manifest: %q", run.LabManifestSHA256)
		}
	}

	// Rebuilt, byte for byte.
	again, err := Correlate(in)
	if err != nil {
		t.Fatal(err)
	}
	j1, _ := r.JSON()
	j2, _ := again.JSON()
	if !bytes.Equal(j1, j2) || !bytes.Equal(r.Markdown(), again.Markdown()) {
		t.Error("the report is not a pure function of its logs")
	}

	// ARTEX's names are data in the Markdown.
	md := string(r.Markdown())
	for _, wantMD := range []string{"## ARTEX, as the observer recorded it", "ARTEX observer: `observer.jsonl`", "none: no ARTEX task explains it",
		"ambiguous: `2`, `3`", "admitted by lab manifest `" + manifestA, "mirage-observer verify-log", "still open"} {
		if !strings.Contains(md, wantMD) {
			t.Errorf("the Markdown has no %q", wantMD)
		}
	}
	if strings.Contains(md, "<b>") || strings.Contains(md, "| in fetch") {
		t.Error("an ARTEX finding's name reached the Markdown unquoted")
	}
}

// A finding links to the ARTEX task of a session it cites.
func TestAFindingLinksToTheARTEXTaskOfItsSessions(t *testing.T) {
	sessions := []Session{{ID: "s1", ARTEXTask: "7"}, {ID: "s2", ARTEXTask: "7"}, {ID: "s3"}}
	var fs []finding.Finding
	var f finding.Finding
	f.ID = "F-1"
	f.Opened.Evidence.SessionIDs = []string{"s1", "s2", "s3"}
	fs = append(fs, f)
	got, _ := linkFindings(fs, nil, sessions, map[uint64]string{}, 0)
	if len(got) != 1 || !slices.Equal(got[0].ARTEXTasks, []string{"7"}) {
		t.Errorf("%+v", got)
	}
}

// Without the observer, the report is the one P8c gave: no ARTEX keys at
// all, so saved Demo 1 reports still check.
func TestWithoutTheObserverTheReportIsUnchanged(t *testing.T) {
	f, _ := artexFixture(t)
	r, err := Correlate(Inputs{Evidence: filepath.Join(f.dir, "evidence.jsonl"), Runs: f.runs})
	if err != nil {
		t.Fatal(err)
	}
	js, _ := r.JSON()
	for _, k := range []string{`"artex"`, `"observer_log"`, `"from_sandbox"`, `"artex_task"`, `"artex_tasks"`} {
		if bytes.Contains(js, []byte(k)) {
			t.Errorf("the report has %s without an observer", k)
		}
	}
	if len(r.Problems) != 0 || len(r.Unattributed()) != 4 {
		t.Errorf("problems %q, %d from no run", r.Problems, len(r.Unattributed()))
	}
	if strings.Contains(string(r.Markdown()), "## ARTEX") {
		t.Error("the Markdown mentions ARTEX without an observer")
	}
}

// What the observer could not see is a problem; inputs that cannot be
// joined are refused.
func TestObserverProblemsAndRefusals(t *testing.T) {
	f, obs := artexFixture(t)
	ev := filepath.Join(f.dir, "evidence.jsonl")
	if _, err := Correlate(Inputs{Evidence: ev, Sandbox: []string{sandboxAddr}}); err == nil || !strings.Contains(err.Error(), "need the observer log") {
		t.Errorf("sandbox without an observer: %v", err)
	}
	if _, err := Correlate(Inputs{Evidence: ev, Observer: obs, Sandbox: []string{"engine"}}); err == nil || !strings.Contains(err.Error(), "not an IP address") {
		t.Errorf("a sandbox name: %v", err)
	}
	data, _ := os.ReadFile(obs)
	edited := filepath.Join(f.dir, "edited.jsonl")
	_ = os.WriteFile(edited, bytes.Replace(data, []byte("scan the decoys"), []byte("scan the deceys"), 1), 0o600)
	if _, err := Correlate(Inputs{Evidence: ev, Observer: edited}); err == nil || !strings.Contains(err.Error(), "observer log edited.jsonl") {
		t.Errorf("an edited observer log: %v", err)
	}

	// A gap and a refused batch.
	dir := t.TempDir()
	spool := filepath.Join(dir, "spool")
	_ = os.MkdirAll(spool, 0o700)
	b, _ := json.Marshal(observer.Batch{Version: observer.SpoolVersion, Seq: 3, CollectedAt: t0, Rows: []observer.Row{obsRow(t, "tasks", map[string]string{"id": "1", "created_at": pg(0)})}})
	_ = os.WriteFile(filepath.Join(spool, observer.BatchFile(3)), b, 0o644)
	_ = os.WriteFile(filepath.Join(spool, observer.BatchFile(4)), []byte("{"), 0o644)
	path := filepath.Join(dir, "o.jsonl")
	o, err := observer.Open(path, manifestA, commit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Consume(spool); err != nil {
		t.Fatal(err)
	}
	o.Close()
	r, err := Correlate(Inputs{Evidence: ev, Observer: path})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.ObserverLog.Gaps, []string{"1-2"}) || !slices.Equal(r.ObserverLog.Refused, []uint64{4}) || len(r.Problems) != 2 {
		t.Errorf("gaps %v refused %v problems %q", r.ObserverLog.Gaps, r.ObserverLog.Refused, r.Problems)
	}
	if md := string(r.Markdown()); !strings.Contains(md, "**Incomplete:**") {
		t.Error("the Markdown does not say the observer's record is incomplete")
	}
}
