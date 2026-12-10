package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/correlate"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/observer"
)

const sandbox = "172.30.2.50"

func pgTime(d time.Duration) string { return t0.Add(d).Format("2006-01-02 15:04:05.999999-07") }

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

// observe gives the lab a session from ARTEX's sandbox and an observer log
// in which ARTEX ran one task around it, with a gap and a refused batch.
func (l *lab) observe(t *testing.T) string {
	t.Helper()
	if _, err := l.ev.Append(event.Event{At: t0.Add(10 * time.Second), Service: "http", SessionID: "sb-1", RemoteAddr: sandbox + ":41000", Kind: event.KindSessionOpen}); err != nil {
		t.Fatal(err)
	}
	spool := filepath.Join(l.dir, "spool")
	if err := os.MkdirAll(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(seq uint64, b []byte) {
		if err := os.WriteFile(filepath.Join(spool, observer.BatchFile(seq)), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	batch := func(seq uint64, rows ...observer.Row) {
		b, _ := json.Marshal(observer.Batch{Version: observer.SpoolVersion, Seq: seq, CollectedAt: t0.Add(time.Duration(seq) * time.Minute), Rows: rows})
		write(seq, b)
	}
	batch(1,
		obsRow(t, "tasks", map[string]string{"id": "1", "name": `<img src=x onerror=alert(3)> probe`, "status": "done", "exploration_id": "11", "created_at": pgTime(5 * time.Second), "completed_at": pgTime(60 * time.Second)}),
		obsRow(t, "findings", map[string]string{"id": "1", "task_id": "1", "name": "<b>open</b> admin", "vulnclass": "exposure", "severity": "high", "status": "pending", "verification_status": "unverified"}),
		obsRow(t, "activity", map[string]string{"id": "1", "exploration_id": "11", "tool": "http_get", "is_error": "false"}),
		obsRow(t, "activity", map[string]string{"id": "2", "exploration_id": "11", "tool": "dns", "is_error": "true"}),
		obsRow(t, "tool_usage", map[string]string{"id": "1", "tool_key": "http_get", "task_id": "1"}),
		obsRow(t, "llm_usage", map[string]string{"id": "1", "task_id": "1", "input_tokens": "100", "output_tokens": "20"}),
	)
	// Batch 3 was over the activity cap: the collector says so.
	b3, _ := json.Marshal(observer.Batch{Version: observer.SpoolVersion, Seq: 3, CollectedAt: t0.Add(3 * time.Minute), Overflow: []string{"activity"},
		Rows: []observer.Row{obsRow(t, "tasks", map[string]string{"id": "2", "name": "later", "status": "running", "exploration_id": "12", "created_at": pgTime(500 * time.Second)})}})
	write(3, b3)
	write(4, []byte("{"))
	path := filepath.Join(l.dir, "observer.jsonl")
	o, err := observer.Open(path, strings.Repeat("ab", 32), strings.Repeat("5967e8f0", 5))
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	if _, err := o.Consume(spool); err != nil {
		t.Fatal(err)
	}
	return path
}

func rowsOf(t *testing.T, body, from, to string) []string {
	t.Helper()
	return strings.Split(section(t, body, from, to), "<tr")[2:]
}

func TestTheInvestigationView(t *testing.T) {
	l := newLab(t)
	closed, _ := l.lifecycle(t)
	obs := l.observe(t)
	s, err := New(Config{Evidence: l.evidence, Findings: l.findings, Runs: l.runs, Observer: obs, Sandbox: []string{sandbox}}, netipHost(), nil)
	if err != nil {
		t.Fatal(err)
	}
	res, body := get(t, s, "GET", "/investigation", host)
	if res.StatusCode != 200 {
		t.Fatalf("%d\n%s", res.StatusCode, body)
	}

	tl := rowsOf(t, body, "<h2>Attack scenario timeline", "<h2>ARTEX agent decisions")
	want := map[string]bool{ // what -> marked
		"scenario A-ssh-auth started against the honeypot lab":                                false,
		"scenario A-ssh-auth passed; 1 session(s)":                                            false,
		"ssh session from 127.0.0.1:40001, made by run R-1; 1 login attempt(s), one accepted": false,
		"http session from 203.0.113.9:5555, made by no run: traffic nothing here explains":   true,
		"http session from " + sandbox + ":41000, made by ARTEX task 1":                       false,
		"ARTEX created task &#34;&lt;img src=x onerror=alert(3)&gt; probe&#34;":               false,
		"ARTEX task ended done: 1 tool call(s), 1 model call(s), 1 error(s)":                  false,
		"research (research-1) submitted a finding":                                           false,
		"remediation (remediation-1) submitted fix " + commit('a')[:16]:                       false,
		"qa (qa-1) moved it VERIFICATION → REMEDIATION (VERIFICATION_FAILED)":                 true,
		"qa (qa-1) moved it VERIFICATION → REGRESSION_TESTING (VERIFICATION_PASSED)":          false,
		"observer started under lab manifest abababababababab, ARTEX commit 5967e8f05967e8f0": false,
		"batch 1: 6 row(s)": false,
		"batch 3: 1 row(s); over its cap, not fully read: activity": true,
		"are missing from the spool":                                true,
		"batch refused:":                                            true,
	}
	for w, marked := range want {
		found := false
		for _, r := range tl {
			if strings.Contains(r, w) {
				found = true
				if strings.HasPrefix(r, ` class="alarmrow"`) != marked {
					t.Errorf("%q marked %v, want %v", w, !marked, marked)
				}
			}
		}
		if !found {
			t.Errorf("the timeline has no %q", w)
		}
	}
	// Newest first, across every source.
	var last string
	for i, r := range tl {
		at := strings.SplitN(strings.SplitN(r, "<td>", 2)[1], "</td>", 2)[0]
		if i > 0 && at > last {
			t.Errorf("row %d at %s follows %s", i, at, last)
		}
		last = at
	}

	artex := section(t, body, "<h2>ARTEX agent decisions", "<h2>Security observer events")
	for _, w := range []string{"&lt;img src=x onerror=alert(3)&gt; probe", "<code>http_get</code>", "100 / 20", "&lt;b&gt;open&lt;/b&gt; admin", "exposure", "running (open)"} {
		if !strings.Contains(artex, w) {
			t.Errorf("ARTEX decisions have no %q", w)
		}
	}
	ev := section(t, body, "<h2>Security observer events", "<h2>Evidence correlations")
	for _, w := range []string{"<code>observer.start</code>", "<code>batch</code>", "<code>gap</code>", "<code>refused</code>", "observer.jsonl"} {
		if !strings.Contains(ev, w) {
			t.Errorf("observer events have no %q", w)
		}
	}
	if strings.Contains(ev, "<code>row</code>") {
		t.Error("observer rows are listed as events")
	}

	cases := section(t, body, "<h2>Evidence correlations", "</main>")
	c := section(t, cases, "<code>"+closed+"</code>", "</section>")
	for _, w := range []string{"critical · emulator · CLOSED, since", "Sessions cited: <code>s-1</code>", "Runs: <code>R-1</code> (",
		commit('a')[:16], commit('b')[:16], "verification: <span class=\"bad\">failed</span>", "regression testing: <span class=\"ok\">passed</span>"} {
		if !strings.Contains(c, w) {
			t.Errorf("the case has no %q", w)
		}
	}
	// Fix a has one ruling (failed); fix b has two (passed, passed).
	fa := section(t, c, commit('a')[:16], "</tr>")
	fb := section(t, c, commit('b')[:16], "</tr>")
	if strings.Count(fa, "failed") != 1 || strings.Contains(fa, "passed") || strings.Count(fb, "passed") != 2 || strings.Contains(fb, "failed") {
		t.Errorf("rulings paired wrong:\n%s\n%s", fa, fb)
	}
	for _, raw := range []string{"<img", "<b>open"} {
		if strings.Contains(body, raw) {
			t.Errorf("raw %q on the page", raw)
		}
	}
}

func TestTheInvestigationViewWithoutTheObserver(t *testing.T) {
	l := newLab(t)
	s := l.server(t)
	_, body := get(t, s, "GET", "/investigation", host)
	for _, w := range []string{"Not observed: no observer log was given", "No observer log was given.", "scenario A-ssh-auth passed", "Runs: <code>R-1</code>"} {
		if !strings.Contains(body, w) {
			t.Errorf("no %q", w)
		}
	}
	s2, _ := New(Config{Evidence: l.evidence}, netipHost(), nil)
	if _, body := get(t, s2, "GET", "/investigation", host); !strings.Contains(body, "no finding log was given") {
		t.Error("no finding log is not said")
	}
}

func TestAnEditedObserverLogTakesThePagesDown(t *testing.T) {
	l := newLab(t)
	obs := l.observe(t)
	data, _ := os.ReadFile(obs)
	if err := os.WriteFile(obs, []byte(strings.Replace(string(data), "probe", "prove", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Evidence: l.evidence, Observer: obs, Sandbox: []string{sandbox}}, netipHost(), nil)
	if err != nil {
		t.Fatal(err)
	}
	res, body := get(t, s, "GET", "/investigation", host)
	if res.StatusCode != 500 || !strings.Contains(body, "the observer log observer.jsonl does not verify") {
		t.Errorf("%d\n%s", res.StatusCode, body)
	}
}

func TestTheTimelineIsBounded(t *testing.T) {
	s := &Snapshot{}
	for i := 0; i < maxMoments+10; i++ {
		s.Observer = append(s.Observer, ObserverEvent{Seq: uint64(i), At: t0.Add(time.Duration(i) * time.Second)})
	}
	m := Timeline(s)
	if len(m) != maxMoments || !m[0].At.Equal(t0.Add(time.Duration(maxMoments+9)*time.Second)) {
		t.Errorf("%d moments, first at %v", len(m), m[0].At)
	}
}

func TestMadeByAndRunMoments(t *testing.T) {
	for _, tc := range []struct {
		s     correlate.Session
		want  string
		alarm bool
	}{
		{correlate.Session{Run: "R-1"}, "run R-1", false},
		{correlate.Session{Candidates: []string{"R-1", "R-2"}}, "ambiguous between runs R-1, R-2", true},
		{correlate.Session{ARTEXTask: "7"}, "ARTEX task 7", false},
		{correlate.Session{TaskCandidates: []string{"7", "8"}}, "ambiguous between ARTEX tasks 7, 8", true},
		{correlate.Session{FromSandbox: true}, "ARTEX's sandbox, during no task", true},
		{correlate.Session{}, "no run: traffic nothing here explains", true},
	} {
		if got, alarm := madeBy(tc.s); got != tc.want || alarm != tc.alarm {
			t.Errorf("%+v: %q %v", tc.s, got, alarm)
		}
	}
	s := &Snapshot{Report: correlate.Report{Runs: []correlate.Run{
		{RunID: "R-f", ScenarioID: "B-x", Started: t0, Ended: t0.Add(time.Second), Finished: true, LabManifestSHA256: "ab"},
		{RunID: "R-u", ScenarioID: "A-y", Started: t0.Add(2 * time.Second)},
	}}}
	got := map[string]bool{}
	for _, m := range Timeline(s) {
		got[m.What] = m.Alarm
	}
	want := map[string]bool{"scenario B-x started against the ARTEX lab": false, "scenario B-x failed; 0 session(s)": true, "scenario A-y started against the honeypot lab": false}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("run moments %v", got)
	}
}
