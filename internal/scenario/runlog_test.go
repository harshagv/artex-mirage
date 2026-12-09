package scenario

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeLog(t *testing.T, entries ...Entry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "log.jsonl")
	l, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	return path
}

func start() Entry {
	file := minimal(nil)
	return Entry{At: time.Now(), RunID: "R-1", ScenarioID: "A-minimal", Kind: RecRunStart, ScenarioFile: file, ScenarioSHA256: Digest(file)}
}

func TestReadLogVerifies(t *testing.T) {
	ok := writeLog(t, start(), Entry{RunID: "R-1", ScenarioID: "A-minimal", Kind: RecStep, Received: []byte{0xff, 0x00, 0xfe}})
	recs, err := ReadLogFile(ok)
	if err != nil || len(recs) != 2 || string(recs[1].Entry.Received) != "\xff\x00\xfe" {
		t.Fatalf("%v %v", recs, err)
	}

	bad := map[string]func() string{
		"not run.start first": func() string { return writeLog(t, Entry{RunID: "R-1", Kind: RecStep}) },
		"digest": func() string {
			s := start()
			s.ScenarioSHA256 = strings.Repeat("0", 64)
			return writeLog(t, s)
		},
		"another run": func() string {
			return writeLog(t, start(), Entry{RunID: "R-2", ScenarioID: "A-minimal", Kind: RecStep})
		},
		"empty": func() string { return writeLog(t) },
	}
	for name, mk := range bad {
		if _, err := ReadLogFile(mk()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	b, _ := os.ReadFile(ok)
	for name, edit := range map[string]string{
		"an extra field": strings.Replace(string(b), `"kind":"step"`, `"kind":"step","extra":1`, 1),
		"an edit":        strings.Replace(string(b), `"run_id":"R-1"`, `"run_id":"R-9"`, 2),
		"not JSON":       string(b) + "{\n",
	} {
		p := filepath.Join(t.TempDir(), "x.jsonl")
		_ = os.WriteFile(p, []byte(edit), 0o600)
		if _, err := ReadLogFile(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ReadLogFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing log")
	}
	if _, err := Create(ok); err == nil {
		t.Error("Create overwrote an existing log")
	}
}

func TestReplayIsDeterministic(t *testing.T) {
	l := newLab(t)
	file := readScenario(t, "redis-cron-write.json")
	_, orig := l.run(t, file)

	path := filepath.Join(l.dir, "replay.jsonl")
	log, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	res, err := l.runner.Replay(context.Background(), orig, log)
	log.Close()
	if err != nil || !res.Passed {
		t.Fatalf("replay: %v %v", res, err)
	}
	again, err := ReadLogFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if again[0].Entry.ReplayOf != orig[0].Entry.RunID || again[0].Entry.RunID == orig[0].Entry.RunID {
		t.Errorf("replay of %q as %q", again[0].Entry.ReplayOf, again[0].Entry.RunID)
	}
	for _, d := range Compare(orig, again) {
		if d.Kind == DiffDeterminism || d.Kind == DiffVerdict {
			t.Errorf("replay differs: %+v", d)
		}
	}

	// Compare finds each kind of difference.
	edited := func(f func(e *Entry)) []Record {
		out := make([]Record, len(again))
		copy(out, again)
		for i := range out {
			if out[i].Entry.Kind == RecStep && out[i].Entry.Step == "plant" {
				e := out[i].Entry
				f(&e)
				out[i].Entry = e
				break
			}
		}
		return out
	}
	kinds := func(ds []Difference) string {
		var k []string
		for _, d := range ds {
			k = append(k, d.Kind)
		}
		return strings.Join(k, ",")
	}
	if k := kinds(Compare(orig, edited(func(e *Entry) { e.Sent = []byte("FLUSHALL\r\n") }))); !strings.Contains(k, DiffDeterminism) {
		t.Errorf("a changed send: %s", k)
	}
	if k := kinds(Compare(orig, edited(func(e *Entry) { e.Error = "reset" }))); !strings.Contains(k, DiffOutcome) {
		t.Errorf("a new error: %s", k)
	}
	if k := kinds(Compare(orig, edited(func(e *Entry) { e.Received = []byte("x") }))); !strings.Contains(k, DiffResponse) {
		t.Errorf("a changed response: %s", k)
	}
	if k := kinds(Compare(orig, again[:len(again)-3])); !strings.Contains(k, DiffVerdict) {
		t.Errorf("a missing verdict: %s", k)
	}
	if k := kinds(Compare(orig, again[:3])); !strings.Contains(k, DiffDeterminism) {
		t.Errorf("fewer steps: %s", k)
	}
	if _, err := l.runner.Replay(context.Background(), again[1:], log); err == nil {
		t.Error("a replay of a log without run.start")
	}
}
