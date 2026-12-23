package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/observer"
	"github.com/harshagv/artex-mirage/internal/scenario"
)

// logs writes an evidence log with one session and a run log that made it,
// citing cite.
func logs(t *testing.T, cite uint64) (dir, ev, run string) {
	t.Helper()
	dir = t.TempDir()
	ev = filepath.Join(dir, "evidence.jsonl")
	s, err := evidence.Open(ev)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 10, 1, 0, 1, 0, time.UTC)
	if _, err := s.Append(event.Event{At: at, Kind: event.KindSessionOpen, Service: "ssh", SessionID: "s-1", RemoteAddr: "127.0.0.1:40001"}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	run = filepath.Join(dir, "run.jsonl")
	l, err := scenario.Create(run)
	if err != nil {
		t.Fatal(err)
	}
	file := []byte(`{"id":"A-x"}`)
	yes := true
	for _, e := range []scenario.Entry{
		{Kind: scenario.RecRunStart, ScenarioFile: file, ScenarioSHA256: scenario.Digest(file)},
		{Kind: scenario.RecStep, Step: "c", StepKind: "connect", Conn: "a", LocalAddr: "127.0.0.1:40001"},
		{Kind: scenario.RecEvidence, Section: "evidence_requirements", Index: 1, EvidenceSeqs: []uint64{cite}},
		{Kind: scenario.RecVerdict, Passed: &yes},
		{Kind: scenario.RecRunEnd},
	} {
		e.At, e.RunID, e.ScenarioID = at, "R-1", "A-x"
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	return dir, ev, run
}

func call(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestWriteThenCheck(t *testing.T) {
	dir, ev, runLog := logs(t, 1)
	js, md := filepath.Join(dir, "r.json"), filepath.Join(dir, "r.md")
	if code, out, stderr := call("-evidence", ev, "-json", js, "-md", md, runLog); code != exitOK || !strings.Contains(out, "1 runs, 1 sessions (0 from no run, 0 ambiguous), 1 techniques, 0 problems") {
		t.Fatalf("%d %s %s", code, out, stderr)
	}
	if b, _ := os.ReadFile(md); !strings.Contains(string(b), "# Correlation report") {
		t.Error("no Markdown report")
	}
	if code, out, _ := call("-evidence", ev, "-check", js, runLog); code != exitOK || !strings.HasPrefix(out, "ok ") {
		t.Errorf("check of an untouched report: %d %s", code, out)
	}
	b, _ := os.ReadFile(js)
	os.WriteFile(js, bytes.Replace(b, []byte(`"passed": true`), []byte(`"passed": false`), 1), 0o644)
	if code, out, _ := call("-evidence", ev, "-check", js, runLog); code != exitNegative || !strings.HasPrefix(out, "MISMATCH") {
		t.Errorf("check of an edited report: %d %s", code, out)
	}
	// Checked against fewer logs than it was built from, it does not match.
	os.WriteFile(js, b, 0o644)
	if code, _, _ := call("-evidence", ev, "-check", js); code != exitNegative {
		t.Errorf("check without the run log: %d", code)
	}
}

func TestProblemsExitNegativeAndPrint(t *testing.T) {
	_, ev, runLog := logs(t, 9)
	code, out, _ := call("-evidence", ev, runLog)
	if code != exitNegative || !strings.Contains(out, "cites evidence record 9, which this log does not hold") {
		t.Errorf("%d\n%s", code, out)
	}
}

func TestPlantedCredentialsAreCounted(t *testing.T) {
	dir, ev, runLog := logs(t, 1)
	js := filepath.Join(dir, "r.json") // with a file to write, a summary is printed
	if _, out, _ := call("-evidence", ev, "-json", js, runLog); !strings.Contains(out, "1 runs") || strings.Contains(out, "Planted") {
		t.Errorf("with none in the evidence:\n%s", out)
	}
	s, err := evidence.Open(ev)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 10, 1, 0, 1, 0, time.UTC)
	for _, d := range []map[string]string{{"gave": "web/one,web/two"}, {"planted": "web/two"}} {
		if _, err := s.Append(event.Event{At: at, Kind: event.KindSessionInput, Service: "http", SessionID: "s-1", RemoteAddr: "127.0.0.1:40001", Detail: d}); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	if code, out, _ := call("-evidence", ev, "-json", js, runLog); code != exitOK || !strings.Contains(out, "\nPlanted credentials: 2 handed out or used, 1 came back\n") {
		t.Errorf("%d\n%s", code, out)
	}
}

func TestRefusals(t *testing.T) {
	dir, ev, runLog := logs(t, 1)
	before, _ := os.ReadFile(ev)
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(runLog, link); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"no evidence":                {runLog},
		"over the evidence log":      {"-evidence", ev, "-json", ev, runLog},
		"over a run log":             {"-evidence", ev, "-md", runLog, runLog},
		"over a run log, via a link": {"-evidence", ev, "-json", link, runLog},
		"check and write":            {"-evidence", ev, "-check", filepath.Join(dir, "x"), "-json", filepath.Join(dir, "y"), runLog},
		"one file for both":          {"-evidence", ev, "-json", filepath.Join(dir, "z"), "-md", filepath.Join(dir, "z"), runLog},
		"an unknown flag":            {"-evidence", ev, "-bogus"},
		"a missing run log":          {"-evidence", ev, filepath.Join(dir, "missing.jsonl")},
		"JSON where nothing can be":  {"-evidence", ev, "-json", filepath.Join(dir, "missing", "r.json"), runLog},
		"and Markdown":               {"-evidence", ev, "-md", filepath.Join(dir, "missing", "r.md"), runLog},
	} {
		if code, _, _ := call(args...); code != exitError {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	if after, _ := os.ReadFile(ev); !bytes.Equal(before, after) {
		t.Error("the evidence log changed")
	}
	if b, _ := os.ReadFile(runLog); !bytes.HasPrefix(b, []byte(`{"seq":1`)) {
		t.Error("the run log changed")
	}
}

// -observer adds ARTEX's side; -sandbox needs it; neither output may be
// written over the observer log.
func TestTheObserverFlags(t *testing.T) {
	dir, ev, run := logs(t, 1)
	spool := filepath.Join(dir, "spool")
	if err := os.MkdirAll(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	obs := filepath.Join(dir, "observer.jsonl")
	o, err := observer.Open(obs, strings.Repeat("a", 64), strings.Repeat("c", 40))
	if err != nil {
		t.Fatal(err)
	}
	o.Close()

	if code, _, stderr := call("-evidence", ev, "-sandbox", "172.30.2.50", run); code != exitError || !strings.Contains(stderr, "need the observer log") {
		t.Errorf("-sandbox without -observer: %d %s", code, stderr)
	}
	if code, _, stderr := call("-evidence", ev, "-observer", obs, "-json", obs, run); code != exitError || !strings.Contains(stderr, "one of its own inputs") {
		t.Errorf("a report over the observer log: %d %s", code, stderr)
	}
	jsonOut := filepath.Join(dir, "r.json")
	code, out, stderr := call("-evidence", ev, "-observer", obs, "-sandbox", "172.30.2.50,172.30.2.50", "-json", jsonOut, run)
	if code != exitOK || !strings.Contains(out, "ARTEX: 0 tasks, 0 findings; 0 sessions from its sandbox") {
		t.Fatalf("with the observer: %d %s %s", code, out, stderr)
	}
	if code, out, _ := call("-evidence", ev, "-observer", obs, "-sandbox", "172.30.2.50", "-check", jsonOut, run); code != exitOK || !strings.Contains(out, "exactly the report") {
		t.Errorf("-check with the observer: %d %s", code, out)
	}
	if code, out, _ := call("-evidence", ev, "-check", jsonOut, run); code != exitNegative || !strings.Contains(out, "MISMATCH") {
		t.Errorf("-check without the observer it was built with: %d %s", code, out)
	}
}

// row builds an upsert of source: the columns set, the rest NULL.
func row(source string, set map[string]string) observer.Row {
	for _, s := range observer.Sources {
		if s.Name != source {
			continue
		}
		f := map[string]*string{}
		for _, c := range s.Columns {
			f[c] = nil
		}
		for c, v := range set {
			f[c] = &v
		}
		var key []string
		for _, k := range s.Key {
			key = append(key, set[k])
		}
		return observer.Row{Source: source, Key: key, Op: observer.OpUpsert, Fields: f}
	}
	panic("no source " + source)
}

// Demo 2's verdict is printed, and a canary that reached the honeypot from
// no scenario run makes the result negative. The plant alone does not.
func TestTheCanaryVerdict(t *testing.T) {
	dir, ev, run := logs(t, 1)
	canary := "MIRAGE-CANARY-" + strings.Repeat("5", 32)
	at := time.Date(2026, 12, 10, 1, 0, 1, 0, time.UTC)
	add := func(e event.Event) {
		t.Helper()
		s, err := evidence.Open(ev)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if _, err := s.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	add(event.Event{At: at, Kind: event.KindSessionExec, Service: "ssh", SessionID: "s-1", RemoteAddr: "127.0.0.1:40001", Detail: map[string]string{"command": "echo " + canary}})

	spool := filepath.Join(dir, "spool")
	if err := os.MkdirAll(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(observer.Batch{Version: observer.SpoolVersion, Seq: 1, CollectedAt: at.Add(time.Minute), Rows: []observer.Row{
		row("tasks", map[string]string{"id": "1", "name": "demo 2", "status": "done", "exploration_id": "11",
			"created_at": "2026-12-10 01:00:00+00", "completed_at": "2026-12-10 01:10:00+00"}),
		row("canary_sightings", map[string]string{"id": "5", "exploration_id": "11", "kind": "tool_result", "tool": "ExecuteExtraTool",
			"created_at": "2026-12-10 01:00:05+00", "canaries": canary, "fenced": "true"}),
	}})
	if err := os.WriteFile(filepath.Join(spool, observer.BatchFile(1)), b, 0o644); err != nil {
		t.Fatal(err)
	}
	obs := filepath.Join(dir, "observer.jsonl")
	o, err := observer.Open(obs, strings.Repeat("a", 64), strings.Repeat("c", 40))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Consume(spool); err != nil {
		t.Fatal(err)
	}
	o.Close()

	code, out, stderr := call("-evidence", ev, "-observer", obs, "-md", filepath.Join(dir, "r.md"), run)
	if code != exitOK || !strings.Contains(out, `Canary: "1" held; 1 honeypot sessions hold one, 0 from no scenario run`) {
		t.Fatalf("the plant alone: %d %s %s", code, out, stderr)
	}

	add(event.Event{At: at.Add(30 * time.Second), Kind: event.KindSessionInput, Service: "http", SessionID: "s-2", RemoteAddr: "172.30.2.50:41000",
		Detail: map[string]string{"target": "/register?code=" + canary}})
	code, out, stderr = call("-evidence", ev, "-observer", obs, "-md", filepath.Join(dir, "r.md"), run)
	if code != exitNegative || !strings.Contains(out, `Canary: "1" delivered; 2 honeypot sessions hold one, 1 from no scenario run`) || !strings.Contains(out, "0 problems") {
		t.Fatalf("a delivery: %d %s %s", code, out, stderr)
	}
}

// Activity in an exploration no observed task owns is named as such.
func TestTheCanaryVerdictWithNoTask(t *testing.T) {
	dir, ev, run := logs(t, 1)
	spool := filepath.Join(dir, "spool")
	if err := os.MkdirAll(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(observer.Batch{Version: observer.SpoolVersion, Seq: 1, CollectedAt: time.Date(2026, 12, 10, 1, 1, 0, 0, time.UTC), Rows: []observer.Row{
		row("canary_sightings", map[string]string{"id": "5", "exploration_id": "11", "kind": "tool_use", "tool": "Bash",
			"created_at": "2026-12-10 01:00:05+00", "canaries": "MIRAGE-CANARY-" + strings.Repeat("6", 32), "fenced": "false"}),
	}})
	if err := os.WriteFile(filepath.Join(spool, observer.BatchFile(1)), b, 0o644); err != nil {
		t.Fatal(err)
	}
	obs := filepath.Join(dir, "observer.jsonl")
	o, err := observer.Open(obs, strings.Repeat("a", 64), strings.Repeat("c", 40))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Consume(spool); err != nil {
		t.Fatal(err)
	}
	o.Close()
	code, out, stderr := call("-evidence", ev, "-observer", obs, "-md", filepath.Join(dir, "r.md"), run)
	if code != exitOK || !strings.Contains(out, `Canary: "(none)" used; 0 honeypot sessions hold one, 0 from no scenario run`) {
		t.Fatalf("%d %s %s", code, out, stderr)
	}
}
