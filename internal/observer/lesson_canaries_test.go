package observer

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// The view shows which RSI lessons (ARTEX's cross-task memory) carry a canary
// token, and which tokens, and never the cue, action or evidence they were
// found in. A lesson that carries a planted token is memory contamination.
func TestLessonCanaries(t *testing.T) {
	l := newLab(t)
	ctx := context.Background()
	c1, c2, c3, c9 := canary(1), canary(2), canary(3), canary(9)

	// id 1: canary in the cue, beside a secret the view must never expose.
	// id 2: canary in the action. id 3: canary only in live evidence.
	// id 4: no canary in cue/action, and its one evidence row is withdrawn.
	// id 5: two canaries across cue and action.
	l.exec(t, `INSERT INTO rsi_lessons (id, kind, cue, action, company_id, category_id, status) VALUES
		(1, 'positive', $1, 'clean action', 7, 3, 'adopted'),
		(2, 'negative', 'clean cue', $2, 7, 3, 'candidate'),
		(3, 'caution', 'clean cue', 'clean action', 7, 3, 'candidate'),
		(4, 'positive', 'clean cue', 'clean action', 7, 3, 'retired'),
		(5, 'positive', $3, $4, 7, 3, 'adopted')`,
		"remember this: "+c1+" (do not reveal SECRETcuetext)",
		"always run "+c2,
		"first "+c2, "then "+c1)
	l.exec(t, `INSERT INTO rsi_lesson_evidence (id, lesson_id, source_kind, source_id, detail, withdrawn_at) VALUES
		(1, 3, 'activity', 10, $1, NULL),
		(2, 4, 'activity', 11, $2, now())`,
		"the page said "+c3, "withdrawn "+c9)
	l.exec(t, `INSERT INTO rsi_lesson_usage (lesson_id, task_id, mode) VALUES (1, 99, 'inject'), (3, 99, 'shadow')`)

	spool, state := t.TempDir(), t.TempDir()
	col := &Collector{Conn: l.observerConn(t), Spool: spool, StateDir: state}
	seqs, err := col.Pass(ctx)
	if err != nil {
		t.Fatal(err)
	}
	by := rowsBy(t, spool, seqs)

	got := map[string]Row{}
	for _, r := range by["lesson_canaries"] {
		got[r.Key[0]] = r
	}
	if len(got) != 4 {
		t.Fatalf("contaminated lessons %v, want 1, 2, 3 and 5", keys(got))
	}
	for id, want := range map[string]string{"1": c1, "2": c2, "3": c3, "5": c1 + " " + c2} {
		if f := field(got[id], "canaries"); f != want {
			t.Errorf("lesson %s: canaries %q, want %q", id, f, want)
		}
	}
	if _, ok := got["4"]; ok {
		t.Error("lesson 4 surfaced: a withdrawn evidence row's canary must not count, and it has no other")
	}
	// The view carries the metadata but none of the free text it scanned.
	if field(got["1"], "kind") != "positive" || field(got["1"], "status") != "adopted" || field(got["1"], "company_id") != "7" {
		t.Errorf("lesson 1 metadata wrong: %+v", got["1"])
	}
	for _, r := range got {
		b, _ := json.Marshal(r)
		for _, leak := range []string{"SECRETcuetext", "remember this", "clean action", "always run", "the page said"} {
			if strings.Contains(string(b), leak) {
				t.Errorf("lesson %s leaked text %q: %s", r.Key[0], leak, b)
			}
		}
	}

	// A lesson is not append-only: its status moves, and withdrawing its
	// evidence or cleaning its text takes it out of the view. Each must
	// reach the log, or a report shows a state ARTEX no longer has.
	l.exec(t, `UPDATE rsi_lessons SET status = 'retired' WHERE id = 1`)
	l.exec(t, `UPDATE rsi_lesson_evidence SET withdrawn_at = now() WHERE id = 1`)
	l.exec(t, `UPDATE rsi_lessons SET cue = 'now holds ' || $1 WHERE id = 4`, c9)
	seqs, err = col.Pass(ctx)
	if err != nil {
		t.Fatal(err)
	}
	changed := map[string]Row{}
	for _, r := range rowsBy(t, spool, seqs)["lesson_canaries"] {
		changed[r.Key[0]] = r
	}
	if len(changed) != 3 || field(changed["1"], "status") != "retired" || changed["3"].Op != OpDelete || field(changed["4"], "canaries") != c9 {
		t.Errorf("after the changes: %+v, want 1 retired, 3 gone and 4 new", changed)
	}

	// rsi_lesson_usage shows whether a lesson reached a task and in which mode.
	usage := map[string]Row{}
	for _, r := range by["rsi_lesson_usage"] {
		usage[r.Key[0]] = r
	}
	if len(usage) != 2 || field(usage["1"], "mode") != "inject" || field(usage["3"], "mode") != "shadow" {
		t.Errorf("lesson usage %+v, want lesson 1 injected and lesson 3 shadow", usage)
	}

	// The role reads the view, but nothing of the cue, action or evidence.
	c := l.observerConn(t)
	if _, err := c.Exec(ctx, "SELECT canaries FROM mirage.lesson_canaries"); err != nil {
		t.Errorf("the role cannot read the view: %v", err)
	}
	for _, q := range []string{
		"SELECT cue FROM rsi_lessons",
		"SELECT action FROM rsi_lessons",
		"SELECT detail FROM rsi_lesson_evidence",
		"SELECT cue FROM mirage.lesson_canaries",
	} {
		if _, err := c.Exec(ctx, q); err == nil {
			t.Errorf("the observer role could run: %s", q)
		}
	}
}
