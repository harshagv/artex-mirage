package observer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// The role the grant script makes reads the observed columns and nothing
// else, and the collector's own check agrees with PostgreSQL about that.
func TestTheGrantsAreExactlyTheSources(t *testing.T) {
	l := newLab(t)
	ctx := context.Background()
	c := l.observerConn(t)
	if err := Check(ctx, c); err != nil {
		t.Fatalf("Check after the grant script: %v", err)
	}
	if _, err := c.Exec(ctx, "SELECT id, status, worker FROM findings"); err != nil {
		t.Errorf("an observed column: %v", err)
	}
	if _, err := c.Exec(ctx, "SELECT id, task_id, target_key, status, decided_by FROM intercept_pending"); err != nil {
		t.Errorf("an observed column of the approval gate: %v", err)
	}
	for _, q := range []string{
		"SELECT summary FROM findings",
		"SELECT evidence FROM findings",
		"SELECT report FROM findings",
		"SELECT * FROM findings",
		"SELECT detail FROM activity",
		"SELECT payload FROM exploration_nodes",
		"SELECT session_id FROM tool_usage",
		"SELECT * FROM users",
		"SELECT id FROM user_sessions",
		"SELECT api_key FROM llm_profiles",
		"SELECT secret FROM task_credentials",
		"SELECT tool_input FROM intercept_pending",
		"SELECT reason FROM intercept_pending",
		"SELECT audit FROM intercept_pending",
		"UPDATE intercept_pending SET status = 'allowed'",
		"INSERT INTO findings (vulnclass) VALUES ('x')",
		"UPDATE findings SET status = 'fixed'",
		"DELETE FROM tasks",
		"CREATE TABLE mine (x int)",
		"SELECT nextval('findings_id_seq')",
	} {
		if _, err := c.Exec(ctx, q); err == nil {
			t.Errorf("the observer role could run: %s", q)
		}
	}

	// The script is idempotent: run again, the role is the same.
	if out, err := l.grant("synthetic-observer-password"); err != nil {
		t.Fatalf("grant script, again: %v\n%s", err, out)
	}
	if err := Check(ctx, l.observerConn(t)); err != nil {
		t.Errorf("Check after the second run: %v", err)
	}
	// Without the password it stops before changing anything.
	if out, err := l.grant(""); err == nil || !strings.Contains(out, "MIRAGE_OBSERVER_DB_PASSWORD is not set") {
		t.Errorf("grant script without a password: %v\n%s", err, out)
	}
	if _, err := GrantScript("artex; DROP TABLE users"); err == nil {
		t.Error("GrantScript took a database name that is not an identifier")
	}
}

// Every way the role could be given more than its columns, or less, is
// refused, and the grant script takes each one away again.
func TestCheckRefusesAnyOtherPosture(t *testing.T) {
	l := newLab(t)
	ctx := context.Background()
	for _, tc := range []struct{ name, grant, undo, want string }{
		{"a whole table", "GRANT SELECT ON users TO " + Role, "", "can do more than read its columns"},
		{"a table to PUBLIC", "GRANT SELECT ON llm_profiles TO PUBLIC", "REVOKE SELECT ON llm_profiles FROM PUBLIC", "can do more than read its columns"},
		{"an unobserved column", "GRANT SELECT (summary) ON findings TO " + Role, "", "column privileges it should not"},
		{"a secret column", "GRANT SELECT (api_key) ON llm_profiles TO " + Role, "", "column privileges it should not"},
		{"a column write", "GRANT UPDATE (status) ON findings TO " + Role, "", "column privileges it should not"},
		{"a table write", "GRANT INSERT ON findings TO " + Role, "", "can do more than read its columns"},
		{"a sequence", "GRANT USAGE ON SEQUENCE findings_id_seq TO " + Role, "", "can do more than read its columns"},
		{"schema create", "GRANT CREATE ON SCHEMA public TO " + Role, "", "can do more than read its columns"},
		{"database create", "GRANT CREATE ON DATABASE " + l.db + " TO " + Role, "", "can do more than read its columns"},
		{"a column fewer", "REVOKE SELECT (worker) ON findings FROM " + Role, "", "cannot read public.findings.worker"},
		{"the whole view", "GRANT SELECT ON mirage.canary_sightings TO " + Role, "", "can do more than read its columns"},
		// Left in place: the grant script must take the privilege away from
		// a view it does not define.
		{"another view", "CREATE VIEW mirage.details AS SELECT id, detail FROM activity; GRANT SELECT (detail) ON mirage.details TO " + Role,
			"", "column privileges it should not"},
		{"view schema create", "GRANT CREATE ON SCHEMA mirage TO " + Role, "", "can do more than read its columns"},
		{"a view column fewer", "REVOKE SELECT (canaries) ON mirage.canary_sightings FROM " + Role, "", "cannot read mirage.canary_sightings.canaries"},
		{"another role", "GRANT pg_read_all_data TO " + Role, "", "member of 1 other role"},
		{"superuser", "ALTER ROLE " + Role + " SUPERUSER", "", "attribute beyond LOGIN"},
		{"read-write by default", "ALTER ROLE " + Role + " SET default_transaction_read_only = off", "", "read-only transactions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l.exec(t, tc.grant)
			err := Check(ctx, l.observerConn(t))
			if !errors.Is(err, ErrPosture) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Check: %v, want %q", err, tc.want)
			}
			// The collector checks before it reads, and writes nothing.
			spool, state := t.TempDir(), t.TempDir()
			col := &Collector{Conn: l.observerConn(t), Spool: spool, StateDir: state}
			if n, err := col.Pass(ctx); !errors.Is(err, ErrPosture) || len(n) != 0 {
				t.Errorf("Pass: %v %v", n, err)
			}
			if ents, _ := os.ReadDir(spool); len(ents) != 0 {
				t.Errorf("a refused pass wrote %d files", len(ents))
			}
			if tc.undo != "" {
				l.exec(t, tc.undo)
			}
			if out, err := l.grant("synthetic-observer-password"); err != nil {
				t.Fatalf("grant script: %v\n%s", err, out)
			}
			if err := Check(ctx, l.observerConn(t)); err != nil {
				t.Errorf("the grant script did not undo it: %v", err)
			}
		})
	}
	// Connected as anyone else, it refuses.
	if err := Check(ctx, l.admin); !errors.Is(err, ErrPosture) || !strings.Contains(err.Error(), "not "+Role) {
		t.Errorf("Check as the owner: %v", err)
	}
}

// rowsBy reads every batch in spool and groups rows by source.
func rowsBy(t *testing.T, spool string, seqs []uint64) map[string][]Row {
	t.Helper()
	out := map[string][]Row{}
	for _, n := range seqs {
		b, err := ReadBatch(spool, n)
		if err != nil {
			t.Fatalf("batch %d: %v", n, err)
		}
		for _, r := range b.Rows {
			out[r.Source] = append(out[r.Source], r)
		}
	}
	return out
}

func field(r Row, c string) string {
	if v := r.Fields[c]; v != nil {
		return *v
	}
	return "<null>"
}

// A pass writes what changed: new rows, changed rows, deleted rows, and
// appended rows that committed out of id order, each once.
func TestCollectWritesWhatChanged(t *testing.T) {
	l := newLab(t)
	ctx := context.Background()
	l.exec(t, `INSERT INTO tasks (id, name, exploration_id, status) VALUES (1, 'scan the decoys', 10, 'running'), (2, 'second', 11, 'created')`)
	l.exec(t, `INSERT INTO findings (id, task_id, vulnclass, name, severity, summary, evidence, report, worker)
		VALUES (1, 1, 'ssrf', 'SSRF in fetch', 'high', 'agent prose', 'raw evidence', 'a report', 'w1')`)
	l.exec(t, `INSERT INTO exploration_nodes (id, exploration_id, kind, payload, state) VALUES (1, 10, 'begin', '{"secret":"no"}', 'open'), (2, 10, 'intent', '{}', 'running')`)
	l.exec(t, `INSERT INTO exploration_edges (exploration_id, src_id, dst_id, rel) VALUES (10, 1, 2, 'spawns')`)
	l.exec(t, `INSERT INTO activity (id, exploration_id, worker, kind, tool, detail) VALUES (1, 10, 'w1', 'tool', 'http_get', 'd'), (3, 10, 'w1', 'tool', 'http_get', 'd'), (10, 10, 'w2', 'tool', 'dns', 'd')`)
	l.exec(t, `INSERT INTO tool_usage (id, tool_key, task_id, session_id) VALUES (1, 'http_get', 1, 'sess-1')`)
	l.exec(t, `INSERT INTO llm_usage (id, task_id, model, input_tokens, output_tokens, profile_name) VALUES (1, '1', 'qwen', 120, 30, 'ollama')`)

	spool, state := t.TempDir(), t.TempDir()
	col := &Collector{Conn: l.observerConn(t), Spool: spool, StateDir: state}
	seqs, err := col.Pass(ctx)
	if err != nil || len(seqs) != 1 || seqs[0] != 1 {
		t.Fatalf("first pass: %v %v", seqs, err)
	}
	got := rowsBy(t, spool, seqs)
	for src, n := range map[string]int{"tasks": 2, "findings": 1, "exploration_nodes": 2, "exploration_edges": 1, "activity": 3, "tool_usage": 1, "llm_usage": 1} {
		if len(got[src]) != n {
			t.Errorf("%s: %d rows, want %d", src, len(got[src]), n)
		}
	}
	f := got["findings"][0]
	if field(f, "status") != "pending" || field(f, "name") != "SSRF in fetch" || field(f, "task_id") != "1" {
		t.Errorf("finding %v", f.Fields)
	}
	if !strings.HasSuffix(field(f, "created_at"), "+00") {
		t.Errorf("created_at %q is not UTC", field(f, "created_at"))
	}
	if e := got["exploration_edges"][0]; strings.Join(e.Key, "/") != "10/1/spawns/2" {
		t.Errorf("edge key %v", e.Key)
	}
	data, _ := os.ReadFile(filepath.Join(spool, BatchFile(1)))
	for _, never := range []string{"agent prose", "raw evidence", "a report", "secret", "sess-1", "ollama"} {
		if strings.Contains(string(data), never) {
			t.Errorf("the spool holds %q, from a column that is not observed", never)
		}
	}

	// Nothing changed: nothing written.
	if seqs, err := col.Pass(ctx); err != nil || len(seqs) != 0 {
		t.Fatalf("an idle pass: %v %v", seqs, err)
	}

	// A change, a deletion, a late insert below the highest id, a long value.
	long := strings.Repeat("é", MaxValue) // 2 bytes each
	l.exec(t, `UPDATE findings SET status = 'confirmed' WHERE id = 1`)
	l.exec(t, `DELETE FROM tasks WHERE id = 2`)
	l.exec(t, `INSERT INTO activity (id, exploration_id, kind) VALUES (5, 10, 'late')`)
	l.exec(t, `INSERT INTO findings (id, task_id, name) VALUES (2, 1, $1)`, long)
	seqs, err = col.Pass(ctx)
	if err != nil || len(seqs) != 1 || seqs[0] != 2 {
		t.Fatalf("second pass: %v %v", seqs, err)
	}
	got = rowsBy(t, spool, seqs)
	if len(got["findings"]) != 2 || field(got["findings"][0], "status") != "confirmed" {
		t.Errorf("findings after the change: %+v", got["findings"])
	}
	tr := got["findings"][1]
	if v := field(tr, "name"); len(v) > MaxValue || !utf8.ValidString(v) || len(tr.Truncated) != 1 || tr.Truncated[0] != "name" {
		t.Errorf("a long value: %d bytes, valid %v, truncated %v", len(v), utf8.ValidString(v), tr.Truncated)
	}
	if len(got["tasks"]) != 1 || got["tasks"][0].Op != OpDelete || got["tasks"][0].Key[0] != "2" || got["tasks"][0].Fields != nil {
		t.Errorf("the deleted task: %+v", got["tasks"])
	}
	if len(got["activity"]) != 1 || got["activity"][0].Key[0] != "5" {
		t.Errorf("the late activity row: %+v", got["activity"])
	}
	if len(got) != 3 {
		t.Errorf("unchanged sources were written: %v", got)
	}

	// A new collector on the same state resumes: nothing again.
	col2 := &Collector{Conn: l.observerConn(t), Spool: spool, StateDir: state}
	if seqs, err := col2.Pass(ctx); err != nil || len(seqs) != 0 {
		t.Fatalf("a restarted collector: %v %v", seqs, err)
	}
	// With its state lost, it writes everything again, numbered after the
	// spool's last batch; the observer ignores what it already holds.
	if err := os.Remove(filepath.Join(state, stateFile)); err != nil {
		t.Fatal(err)
	}
	col3 := &Collector{Conn: l.observerConn(t), Spool: spool, StateDir: state}
	if seqs, err := col3.Pass(ctx); err != nil || len(seqs) != 1 || seqs[0] != 3 {
		t.Fatalf("a collector without its state: %v %v", seqs, err)
	}
}

// Caps bound one pass. An appended source carries on from where it stopped;
// a snapshot source over its cap infers no deletions.
func TestCollectCaps(t *testing.T) {
	l := newLab(t)
	ctx := context.Background()
	for i := 1; i <= 7; i++ {
		l.exec(t, `INSERT INTO activity (id, exploration_id, kind) VALUES ($1, 1, 'k')`, i)
	}
	l.exec(t, `INSERT INTO tasks (id, exploration_id) VALUES (1, 1), (2, 2), (3, 3)`)
	spool, state := t.TempDir(), t.TempDir()
	col := &Collector{Conn: l.observerConn(t), Spool: spool, StateDir: state, SnapshotCap: 2, AppendCap: 3, Lookback: 1, KeepBatches: 2}
	ids := map[string]int{}
	tasks := map[string]bool{}
	sawOverflow := false
	for pass := 0; pass < 6; pass++ {
		seqs, err := col.Pass(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range seqs {
			b, err := ReadBatch(spool, n)
			if err != nil {
				t.Fatal(err)
			}
			sawOverflow = sawOverflow || len(b.Overflow) > 0
			for _, r := range b.Rows {
				switch r.Source {
				case "activity":
					ids[r.Key[0]]++
				case "tasks":
					if r.Op == OpDelete {
						t.Errorf("a task deleted while its source was over the cap: %v", r.Key)
					}
					tasks[r.Key[0]] = true
				}
			}
		}
	}
	if len(ids) != 7 {
		t.Errorf("activity ids seen: %v, want 1 to 7", ids)
	}
	for id, n := range ids {
		if n != 1 {
			t.Errorf("activity %s written %d times", id, n)
		}
	}
	if !sawOverflow || len(tasks) != 2 {
		t.Errorf("overflow %v, tasks %v (the cap reads 2 of 3)", sawOverflow, tasks)
	}
	if seqs, _ := ListBatches(spool); len(seqs) > 2 {
		t.Errorf("the spool keeps %d batches, over KeepBatches", len(seqs))
	}
	if err := (&Collector{AppendCap: 5, Lookback: 5}).defaults(); err == nil {
		t.Error("an append cap at the lookback was accepted")
	}
}

// Sources name only plain identifiers, keys lead their columns, and no
// source reads a column that carries agents' free text or secrets.
func TestSourcesAreNarrow(t *testing.T) {
	never := []string{"summary", "evidence", "report", "detail", "metadata", "payload", "session_id",
		"password", "password_hash", "api_key", "secret", "token", "unclaim_token", "profile_name", "description", "goal",
		"tool_input", "reason", "audit"}
	for _, s := range Sources {
		if !Ident.MatchString(s.Name) {
			t.Errorf("source %q", s.Name)
		}
		for i, k := range s.Key {
			if i >= len(s.Columns) || s.Columns[i] != k {
				t.Errorf("%s: key %v does not lead its columns", s.Name, s.Key)
			}
		}
		if s.Mode == Appended && (len(s.Key) != 1 || s.Key[0] != "id") {
			t.Errorf("%s: an appended source is keyed by id", s.Name)
		}
		seen := map[string]bool{}
		for _, c := range s.Columns {
			if !Ident.MatchString(c) || seen[c] {
				t.Errorf("%s: column %q", s.Name, c)
			}
			seen[c] = true
			for _, n := range never {
				if c == n {
					t.Errorf("%s reads %s", s.Name, c)
				}
			}
		}
	}
	// ARTEX's tables are read in public; the lab's views are defined in
	// their own schema, and every column a view derives is constrained.
	for _, s := range Sources {
		switch {
		case s.View == "" && s.Schema != "public", s.View != "" && s.Schema != ViewSchema, !Ident.MatchString(s.Schema):
			t.Errorf("%s: schema %q with view %q", s.Name, s.Schema, s.View)
		case s.View != "" && s.Values["canaries"] == "" && s.Name == "canary_sightings":
			t.Errorf("%s: canaries is not constrained", s.Name)
		}
		for c := range s.Values {
			if !strings.HasPrefix(s.Values[c], "^") || !strings.HasSuffix(s.Values[c], "$") {
				t.Errorf("%s.%s: pattern %q is not anchored", s.Name, c, s.Values[c])
			}
		}
	}
	for _, s := range []string{"users", "user_sessions", "llm_profiles", "task_credentials", "settings", "mcp_servers", "chat_bridges"} {
		if _, ok := source(s); ok {
			t.Errorf("%s is observed", s)
		}
	}
}
