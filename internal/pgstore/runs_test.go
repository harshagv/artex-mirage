package pgstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/harshagv/artex-mirage/internal/correlate"
	"github.com/harshagv/artex-mirage/internal/labtest"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/scope"
)

// scenarioRuns runs Category A scenarios against a fresh in-process lab and
// returns the lab's evidence log and the run logs.
func scenarioRuns(t *testing.T, names ...string) (string, []string) {
	t.Helper()
	l, err := labtest.Start(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	runner := &scenario.Runner{Scope: l.Scope, Dialer: scope.NewDialer(l.Scope, 2*time.Second), EvidencePath: l.Evidence, EvidenceWait: 2 * time.Second}
	var paths []string
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join("../../scenarios/category-a", n+".json"))
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(l.Dir, n+".jsonl")
		log, err := scenario.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		res, err := runner.Run(context.Background(), b, log)
		log.Close()
		if err != nil || !res.Passed {
			t.Fatalf("%s: %v %v", n, res.Criteria, err)
		}
		paths = append(paths, p)
	}
	return l.Evidence, paths
}

func migrated(t *testing.T) (*pgx.Conn, string) {
	t.Helper()
	db, url := freshDB(t)
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	return db, url
}

func TestRunLogsReplicateAndAnswerInSQL(t *testing.T) {
	db, _ := migrated(t)
	ev, runs := scenarioRuns(t, "ssh-auth", "redis-cron-write")
	if _, err := Sync(ctx, db, Evidence, ev); err != nil {
		t.Fatal(err)
	}
	res, err := SyncRuns(ctx, db, runs)
	if err != nil {
		t.Fatal(err)
	}
	if res.Runs != 2 || res.New != 2 || res.Inserted == 0 {
		t.Errorf("sync: %+v", res)
	}
	v, err := VerifyRuns(ctx, db, runs)
	if err != nil || v.Runs != 2 || v.Records != res.Inserted || v.Files != 2 || v.Lagging != 0 || len(v.NoFile) != 0 {
		t.Fatalf("verify: %+v %v", v, err)
	}
	// Syncing again changes nothing.
	if again, err := SyncRuns(ctx, db, runs); err != nil || again.Inserted != 0 || again.New != 0 {
		t.Errorf("a second sync: %+v %v", again, err)
	}

	sums, err := Runs(ctx, db)
	if err != nil || len(sums) != 2 {
		t.Fatalf("runs: %+v %v", sums, err)
	}
	for _, s := range sums {
		if !s.Finished || !s.Passed || !strings.Contains(string(s.Criteria), `"no_forbidden_behaviour": true`) && !strings.Contains(string(s.Criteria), `"no_forbidden_behaviour":true`) {
			t.Errorf("summary %+v criteria %s", s, s.Criteria)
		}
	}

	// The citations view joins each run's cited evidence to the evidence
	// table, and agrees with the correlation about whose sessions they are.
	rep, err := correlate.Correlate(correlate.Inputs{Evidence: ev, Runs: runs})
	if err != nil || len(rep.Problems) != 0 {
		t.Fatalf("correlate: %v %v", rep.Problems, err)
	}
	rows, err := db.Query(ctx, `SELECT run_id, evidence_seq, cited_session, head_matches FROM scenario_run_citations ORDER BY run_id, evidence_seq`)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for rows.Next() {
		var (
			run     string
			seq     int64
			session *string
			matches bool
		)
		if err := rows.Scan(&run, &seq, &session, &matches); err != nil {
			t.Fatal(err)
		}
		n++
		if session == nil || !matches {
			t.Errorf("run %s cites %d: session %v, head matches %v", run, seq, session, matches)
			continue
		}
		for _, r := range rep.Runs {
			if r.RunID == run && !slices.Contains(r.Sessions, *session) {
				t.Errorf("SQL puts record %d of run %s in session %s; the correlation gives the run %v", seq, run, *session, r.Sessions)
			}
		}
	}
	rows.Close()
	cited := 0
	for _, r := range rep.Runs {
		cited += len(r.CitedSeqs)
	}
	if n == 0 || n < cited {
		t.Errorf("%d citation rows for %d distinct cited records", n, cited)
	}
}

// A run's citations checked against a replica of a different evidence log
// do not match, and the view says so.
func TestCitationsAgainstAnotherEvidenceLogDoNotMatch(t *testing.T) {
	db, _ := migrated(t)
	evA, _ := scenarioRuns(t, "http-recon")
	_, runsB := scenarioRuns(t, "ssh-auth")
	if _, err := Sync(ctx, db, Evidence, evA); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncRuns(ctx, db, runsB); err != nil {
		t.Fatal(err)
	}
	var bad int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM scenario_run_citations WHERE NOT head_matches`).Scan(&bad); err != nil || bad == 0 {
		t.Errorf("rows with a mismatched head: %d, %v", bad, err)
	}
}

func TestRunSyncIsIncrementalAndAllOrNothing(t *testing.T) {
	db, _ := migrated(t)
	_, runs := scenarioRuns(t, "ssh-auth", "sql-injection")
	full, _ := os.ReadFile(runs[0])
	lines := strings.SplitAfter(string(full), "\n")
	partial := filepath.Join(t.TempDir(), "partial.jsonl")
	os.WriteFile(partial, []byte(strings.Join(lines[:5], "")), 0o600)

	if r, err := SyncRuns(ctx, db, []string{partial}); err != nil || r.Inserted != 5 {
		t.Fatalf("partial: %+v %v", r, err)
	}
	if v, err := VerifyRuns(ctx, db, []string{runs[0]}); err != nil || v.Lagging != 1 {
		t.Errorf("verify against the full log: %+v %v", v, err)
	}
	// A good log and a tampered one: nothing is written.
	other, _ := os.ReadFile(runs[1])
	tampered := filepath.Join(t.TempDir(), "tampered.jsonl")
	os.WriteFile(tampered, []byte(strings.Replace(string(other), `"kind":"step"`, `"kind":"stop"`, 1)), 0o600)
	if _, err := SyncRuns(ctx, db, []string{runs[0], tampered}); !errors.Is(err, ErrBroken) {
		t.Errorf("a tampered log: %v; want ErrBroken", err)
	}
	if v, _ := VerifyRuns(ctx, db, nil); v.Records != 5 || v.Runs != 1 {
		t.Errorf("the refused sync wrote: %+v", v)
	}
	if r, err := SyncRuns(ctx, db, runs); err != nil || r.New != 1 || r.Inserted != uint64(len(lines)-1-5)+countLines(other) {
		t.Errorf("completing: %+v %v", r, err)
	}
	if _, err := SyncRuns(ctx, db, []string{runs[0], runs[0]}); err == nil || !strings.Contains(err.Error(), "is in both") {
		t.Errorf("the same run twice: %v", err)
	}
	// Shorter than the database: truncated or replaced.
	if _, err := SyncRuns(ctx, db, []string{partial}); !errors.Is(err, ErrDiverged) {
		t.Errorf("a shorter file: %v; want ErrDiverged", err)
	}
	if _, err := VerifyRuns(ctx, db, []string{partial}); !errors.Is(err, ErrDiverged) {
		t.Errorf("verify against a shorter file: %v; want ErrDiverged", err)
	}
	// NoFile names runs held without a file to compare.
	if v, err := VerifyRuns(ctx, db, runs[:1]); err != nil || len(v.NoFile) != 1 {
		t.Errorf("no file for one run: %+v %v", v, err)
	}
}

func countLines(b []byte) uint64 {
	return uint64(strings.Count(strings.TrimSpace(string(b)), "\n") + 1)
}

// The same run ID with another history: the file's record at the
// database's head differs.
func TestSyncRunsRefusesADivergedRun(t *testing.T) {
	db, _ := migrated(t)
	write := func(detail string) string {
		p := filepath.Join(t.TempDir(), "r.jsonl")
		l, err := scenario.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		file := []byte(`{"id":"A-x"}`)
		at := time.Date(2026, 12, 10, 1, 0, 0, 0, time.UTC)
		for _, e := range []scenario.Entry{
			{Kind: scenario.RecRunStart, ScenarioFile: file, ScenarioSHA256: scenario.Digest(file)},
			{Kind: scenario.RecStep, Step: "s", StepKind: "connect", Detail: detail},
			{Kind: scenario.RecRunEnd},
		} {
			e.At, e.RunID, e.ScenarioID = at, "R-same", "A-x"
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		l.Close()
		return p
	}
	a, b := write("one"), write("two")
	if _, err := SyncRuns(ctx, db, []string{a}); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncRuns(ctx, db, []string{b}); !errors.Is(err, ErrDiverged) {
		t.Errorf("another history under the same run ID: %v; want ErrDiverged", err)
	}
	if _, err := VerifyRuns(ctx, db, []string{b}); !errors.Is(err, ErrDiverged) {
		t.Errorf("verify: %v; want ErrDiverged", err)
	}
	// A sync is all or nothing: a new run synced together with the diverged
	// one is not written either.
	_, fresh := scenarioRuns(t, "ssh-auth")
	if _, err := SyncRuns(ctx, db, []string{fresh[0], b}); !errors.Is(err, ErrDiverged) {
		t.Fatalf("a new run beside a diverged one: %v", err)
	}
	if v, _ := VerifyRuns(ctx, db, nil); v.Runs != 1 {
		t.Errorf("the refused sync wrote %d runs", v.Runs)
	}
}

// A run with a verdict but no run.end did not finish, in SQL as in the
// correlation.
func TestARunCutBeforeItsEndIsUnfinished(t *testing.T) {
	db, _ := migrated(t)
	_, runs := scenarioRuns(t, "ssh-auth")
	b, _ := os.ReadFile(runs[0])
	lines := strings.SplitAfter(strings.TrimSpace(string(b)), "\n")
	if !strings.Contains(lines[len(lines)-2], `"kind":"verdict"`) {
		t.Fatalf("the second-last record is not the verdict: %s", lines[len(lines)-2])
	}
	cut := filepath.Join(t.TempDir(), "cut.jsonl")
	os.WriteFile(cut, []byte(strings.Join(lines[:len(lines)-1], "")), 0o600)
	if _, err := SyncRuns(ctx, db, []string{cut}); err != nil {
		t.Fatal(err)
	}
	sums, err := Runs(ctx, db)
	if err != nil || len(sums) != 1 || sums[0].Finished || !sums[0].Passed {
		t.Errorf("a run cut before run.end: %+v %v", sums, err)
	}
	if _, err := SyncRuns(ctx, db, runs); err != nil {
		t.Fatal(err)
	}
	if sums, _ := Runs(ctx, db); len(sums) != 1 || !sums[0].Finished {
		t.Errorf("after the rest is synced: %+v", sums)
	}
}

func TestTheDatabaseRefusesToRewriteARun(t *testing.T) {
	db, _ := migrated(t)
	_, runs := scenarioRuns(t, "ssh-auth")
	if _, err := SyncRuns(ctx, db, runs); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`UPDATE scenario_run_records SET section = '' WHERE seq = 2`,
		`DELETE FROM scenario_run_records WHERE seq = 2`,
		`TRUNCATE scenario_run_records`,
	} {
		if _, err := db.Exec(ctx, stmt); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s: %v; want refused as append-only", stmt, err)
		}
	}
	var run, head string
	var last int64
	if err := db.QueryRow(ctx, `SELECT run_id, seq, hash FROM scenario_run_records ORDER BY seq DESC LIMIT 1`).Scan(&run, &last, &head); err != nil {
		t.Fatal(err)
	}
	ins := `INSERT INTO scenario_run_records (run_id, seq, prev_hash, hash, at, kind, scenario_id, step, section, record)
	        VALUES ($1, $2, $3, $4, now(), $5, 'A-x', '', '', '{}')`
	e := strings.Repeat("e", 64)
	for name, args := range map[string][]any{
		"a gap":                       {run, last + 2, head, e, "step"},
		"a broken link":               {run, last + 1, strings.Repeat("d", 64), e, "step"},
		"a replayed seq":              {run, int64(2), head, e, "step"},
		"a new run not at run.start":  {"R-new", int64(1), strings.Repeat("0", 64), e, "step"},
		"a new run not at record one": {"R-new", int64(2), strings.Repeat("0", 64), e, "run.start"},
		"an empty run ID":             {"", int64(1), strings.Repeat("0", 64), e, "run.start"},
	} {
		if _, err := db.Exec(ctx, ins, args...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A second run's chain is its own: record 1 after genesis is accepted
	// beside the first run's records.
	if _, err := db.Exec(ctx, ins, "R-new", int64(1), strings.Repeat("0", 64), e, "run.start"); err != nil {
		t.Errorf("a second run's first record: %v", err)
	}
	// ...and then verification, from the records, refuses it: '{}' is not
	// that run's record.
	if _, err := VerifyRuns(ctx, db, nil); !errors.Is(err, ErrBroken) {
		t.Errorf("a hand-made row: %v; want ErrBroken", err)
	}
}

// With the triggers off -- a superuser can -- the chain check still catches
// an edited record, an edited column, a deleted record, and records moved
// to another run.
func TestVerifyRunsCatchesWhatTheTriggersCannot(t *testing.T) {
	for name, edit := range map[string]string{
		"the record":      `UPDATE scenario_run_records SET record = replace(record::text, '"at":"2', '"at":"1')::json WHERE seq = 2 AND record::text LIKE '%"at":"2%'`,
		"a column":        `UPDATE scenario_run_records SET step = 'other' WHERE seq = 2`,
		"a deleted row":   `DELETE FROM scenario_run_records WHERE seq = 2`,
		"a moved row":     `UPDATE scenario_run_records SET run_id = 'R-elsewhere' WHERE seq > 1`,
		"a renamed run":   `UPDATE scenario_run_records SET run_id = 'R-elsewhere'`,
		"the scenario ID": `UPDATE scenario_run_records SET scenario_id = 'A-other' WHERE seq = 3`,
		"the hash column": `UPDATE scenario_run_records SET prev_hash = repeat('f', 64) WHERE seq = 3`,
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			db, _ := migrated(t)
			_, runs := scenarioRuns(t, "ssh-auth")
			if _, err := SyncRuns(ctx, db, runs); err != nil {
				t.Fatal(err)
			}
			for _, s := range []string{`ALTER TABLE scenario_run_records DISABLE TRIGGER USER`, edit, `ALTER TABLE scenario_run_records ENABLE TRIGGER USER`} {
				tag, err := db.Exec(ctx, s)
				if err != nil {
					t.Fatalf("%s: %v", s, err)
				}
				// An edit that matches nothing proves nothing.
				if s == edit && tag.RowsAffected() == 0 {
					t.Fatalf("the edit changed no row: %s", s)
				}
			}
			if _, err := VerifyRuns(ctx, db, nil); !errors.Is(err, ErrBroken) {
				t.Fatalf("%s: %v; want ErrBroken", name, err)
			}
			if _, err := Runs(ctx, db); !errors.Is(err, ErrBroken) {
				t.Errorf("Runs summarised a broken history: %v", err)
			}
		})
	}
}

// A version-2 database is brought to version 3: the run table and views
// appear, nothing in the older tables changes.
func TestMigrateUpgradesAVersion2Database(t *testing.T) {
	db, _ := freshDB(t)
	v2, err := os.ReadFile("testdata/schema-v2.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, string(v2)); err != nil {
		t.Fatalf("schema v2: %v", err)
	}
	evPath, fPath := logs(t, t.TempDir(), 0)
	syncBoth(t, db, evPath, fPath)
	if _, err := db.Exec(ctx, `SELECT 1 FROM scenario_run_records`); err == nil {
		t.Fatal("the version-2 fixture already has the run table")
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatalf("a second migrate: %v", err)
	}
	var versions string
	if err := db.QueryRow(ctx, `SELECT string_agg(version::text, ',' ORDER BY version) FROM mirage_schema`).Scan(&versions); err != nil || versions != "1,2,3,4" {
		t.Errorf("mirage_schema = %q %v", versions, err)
	}
	for _, k := range []Kind{Evidence, Findings} {
		if _, err := Verify(ctx, db, k, map[Kind]string{Evidence: evPath, Findings: fPath}[k]); err != nil {
			t.Errorf("verify %s after the upgrade: %v", k, err)
		}
	}
	_, runs := scenarioRuns(t, "ssh-auth")
	if _, err := SyncRuns(ctx, db, runs); err != nil {
		t.Errorf("sync runs after the upgrade: %v", err)
	}
}

func TestRunRolesHaveLeastPrivilege(t *testing.T) {
	db, url := migrated(t)
	name := strings.Fields(url[strings.LastIndex(url, "dbname=")+7:])[0]
	writer, reader := "rw_"+name, "rr_"+name
	for _, r := range []string{writer, reader} {
		if _, err := db.Exec(ctx, "CREATE ROLE "+r+" LOGIN"); err != nil {
			t.Fatal(err)
		}
	}
	if err := Grant(ctx, db, writer, reader); err != nil {
		t.Fatal(err)
	}
	as := func(role string) *pgx.Conn {
		c, err := Connect(ctx, strings.Replace(url, "user=mirage", "user="+role, 1))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close(ctx) })
		return c
	}
	_, runs := scenarioRuns(t, "ssh-auth")
	if _, err := SyncRuns(ctx, as(reader), runs); pgCode(err) != "42501" {
		t.Errorf("reader sync: %v; want permission denied", err)
	}
	w := as(writer)
	if _, err := SyncRuns(ctx, w, runs); err != nil {
		t.Fatalf("writer sync: %v", err)
	}
	if _, err := w.Exec(ctx, `UPDATE scenario_run_records SET step = 'x'`); pgCode(err) != "42501" {
		t.Errorf("writer UPDATE: %v; want permission denied", err)
	}
	r := as(reader)
	if sums, err := Runs(ctx, r); err != nil || len(sums) != 1 {
		t.Errorf("reader runs: %v %v", sums, err)
	}
	var n int
	if err := r.QueryRow(ctx, `SELECT count(*) FROM scenario_run_citations`).Scan(&n); err != nil {
		t.Errorf("reader citations: %v", err)
	}
	_ = fmt.Sprint(n)
}
