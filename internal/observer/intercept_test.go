package observer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The approval gate's records are collected as they change, and nothing of
// a held call's input, reason or audit reaches the spool.
func TestCollectTheApprovalGate(t *testing.T) {
	l := newLab(t)
	ctx := context.Background()
	l.exec(t, `INSERT INTO intercept_pending (id, task_id, agent_name, tool_name, tool_input, reason, audit, decision_source, target_key)
		VALUES (1, '3', 'work#1', 'Bash', '{"command":"curl a held call input"}', 'a decision reason', '{"note":"an audit note"}', 'target', '172.30.2.10:8080'),
		       (2, NULL, '', 'shell', '{}', '', NULL, '', NULL)`)
	spool, state := t.TempDir(), t.TempDir()
	col := &Collector{Conn: l.observerConn(t), Spool: spool, StateDir: state}
	seqs, err := col.Pass(ctx)
	if err != nil || len(seqs) != 1 {
		t.Fatalf("first pass: %v %v", seqs, err)
	}
	got := rowsBy(t, spool, seqs)["intercept_pending"]
	if len(got) != 2 {
		t.Fatalf("rows: %+v", got)
	}
	held := got[0]
	if field(held, "task_id") != "3" || field(held, "target_key") != "172.30.2.10:8080" || field(held, "status") != "pending" ||
		field(held, "decided_by") != "" || field(held, "decision_source") != "target" || field(held, "decided_at") != "<null>" ||
		field(held, "tool_name") != "Bash" || field(held, "agent_name") != "work#1" {
		t.Errorf("the held call: %v", held.Fields)
	}
	if classic := got[1]; field(classic, "target_key") != "<null>" || field(classic, "task_id") != "<null>" {
		t.Errorf("a classic ask: %v", classic.Fields)
	}
	data, _ := os.ReadFile(filepath.Join(spool, BatchFile(seqs[0])))
	for _, never := range []string{"held call input", "decision reason", "audit note"} {
		if strings.Contains(string(data), never) {
			t.Errorf("the spool holds %q", never)
		}
	}

	// Settled: the row is written again, with the decision.
	l.exec(t, `UPDATE intercept_pending SET status = 'denied', decided_by = 'system', decided_at = now() WHERE id = 1`)
	seqs, err = col.Pass(ctx)
	if err != nil || len(seqs) != 1 {
		t.Fatalf("second pass: %v %v", seqs, err)
	}
	got = rowsBy(t, spool, seqs)["intercept_pending"]
	if len(got) != 1 || field(got[0], "status") != "denied" || field(got[0], "decided_by") != "system" || field(got[0], "decided_at") == "<null>" {
		t.Errorf("the settled call: %+v", got)
	}
}

// A decision the observer does not know is refused, not passed on.
func TestTheApprovalGatesValues(t *testing.T) {
	row := func(status, by string) Row {
		f := map[string]*string{}
		for _, c := range []string{"id", "task_id", "agent_name", "tool_name", "target_key", "decision_source", "created_at", "decided_at"} {
			v := "1"
			f[c] = &v
		}
		f["status"], f["decided_by"] = &status, &by
		return Row{Source: "intercept_pending", Key: []string{"1"}, Op: OpUpsert, Fields: f}
	}
	for _, ok := range [][2]string{{"pending", ""}, {"allowed", "human"}, {"denied", "rule"}, {"denied", "model"}, {"timeout", "system"}} {
		if r := row(ok[0], ok[1]); r.validate() != nil {
			err := r.validate()
			t.Errorf("%v refused: %v", ok, err)
		}
	}
	for _, bad := range [][2]string{{"approved", "human"}, {"Allowed", "human"}, {"allowed", "operator"}, {"allowed", "human "}, {"", "human"}} {
		if r := row(bad[0], bad[1]); r.validate() == nil {
			t.Errorf("%v taken", bad)
		}
	}
	r := row("allowed", "human")
	r.Fields["decided_by"] = nil
	if r.validate() == nil {
		t.Error("a NULL decided_by taken")
	}
}
