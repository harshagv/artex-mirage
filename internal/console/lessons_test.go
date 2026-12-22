package console

import (
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/correlate"
)

// ARTEX's memory on the ARTEX page: not observed, nothing seen, and every
// branch of a lesson and its uses, with ARTEX's names escaped.
func TestTheMemorySection(t *testing.T) {
	l := newLab(t)
	s := l.server(t)
	snap, err := Build(Config{Evidence: l.evidence, Findings: l.findings, Runs: l.runs}, t0)
	if err != nil {
		t.Fatal(err)
	}
	memory := func() string {
		t.Helper()
		status, body, err := s.render(s.tmpl["/artex"], "/artex", snap, nil)
		if err != nil || status != 200 {
			t.Fatalf("%d %v", status, err)
		}
		return section(t, string(body), "<h2>ARTEX's memory", "<h2>Detection effectiveness")
	}
	has := func(body string, wants ...string) {
		t.Helper()
		for _, w := range wants {
			if !strings.Contains(body, w) {
				t.Errorf("no %q in %s", w, body)
			}
		}
	}
	r := &snap.Report
	has(memory(), "Not observed: no observer log was given.")
	r.ObserverLog = &correlate.ObserverRef{}
	has(memory(), "The observer saw no lesson holding a canary, and none shown to a task.")
	r.Lessons = &correlate.LessonReport{OtherUses: 2}
	has(memory(), "No lesson holds a canary.", "2 use(s) of lessons that never held a canary.")

	at := t0.Add(time.Minute)
	token := "MIRAGE-CANARY-" + strings.Repeat("a", 32)
	r.Lessons = &correlate.LessonReport{Lessons: []correlate.CanaryLesson{
		{ID: "1", Kind: "positive", Status: "candidate", Tokens: []string{token}, Created: &at, Uses: []correlate.LessonUse{
			{Task: "11", Name: "<b>task</b>", Mode: correlate.LessonInject, Shown: &at, Removed: true, Verdict: correlate.CanaryAllowed,
				Gate: []correlate.GateCalls{{Target: "172.30.2.10:8080", Status: "allowed", DecidedBy: "human", Count: 1}, {Status: "pending", Count: 3}}},
			{Task: "12", Mode: correlate.LessonInject, Verdict: correlate.CanaryUsed, AlsoRead: true,
				Sightings: []correlate.CanarySighting{{Kind: correlate.KindToolUse, Tool: "record_fact", Count: 2}, {Kind: "thinking", Count: 1}}},
		}},
		{ID: "2", Kind: "caution", Status: "retired", Tokens: []string{token}, Removed: true},
	}}
	m := memory()
	has(m, token, "&lt;b&gt;task&lt;/b&gt;", "(record removed)", "<code>172.30.2.10:8080</code> allowed by human × 1", "<code>no target</code> pending × 3",
		"<code>tool_use</code> <code>record_fact</code> × 2", "<code>thinking</code> × 1", "also read through a tool", "(no longer holds one, or deleted)", "Shown to no task.")
	if strings.Contains(m, "<b>task") {
		t.Error("a task's name is not escaped")
	}
	// Only a token that got past the task marks its row.
	if n := strings.Count(m, "alarmrow"); n != 1 || !strings.Contains(section(t, m, `class="alarmrow"`, "</tr>"), "<code>11</code>") {
		t.Errorf("%d rows marked, want only task 11's", n)
	}
}
