package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/harshagv/artex-mirage/internal/scenario"
)

// Scenario run logs differ from the other two logs in one way that shapes
// all of this: there are many of them, each its own chain from record 1. So
// the table holds a chain per run, keyed (run_id, seq), and every check the
// other logs get is made per run.
//
// Verification reuses the run log's own verifier. The stored records of a
// run, in order, are the run log's lines, so scenario.ReadLog checks them
// exactly as it checks the file: every hash and link, that the first record
// is a run.start whose scenario file has the digest beside it, and that
// every record belongs to that one run.

const runsTable = "scenario_run_records"

// runColumns are the columns extracted from each run record, after run_id,
// seq, prev_hash and hash.
var runColumns = []string{"at", "kind", "scenario_id", "step", "section"}

// maxRunLog bounds a run log read into memory. The runner's own budgets cap
// what a run can send and receive at 1 MiB, so a real log is far smaller.
const maxRunLog = 64 << 20

// runLog is one run log, verified, with its lines kept verbatim.
type runLog struct {
	path  string
	runID string
	recs  []scenario.Record
	lines []string
}

func readRunLog(path string) (runLog, error) {
	f, err := os.Open(path)
	if err != nil {
		return runLog{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRunLog+1))
	if err != nil {
		return runLog{}, fmt.Errorf("%s: %w", path, err)
	}
	if len(b) > maxRunLog {
		return runLog{}, fmt.Errorf("%s: larger than %d bytes", path, maxRunLog)
	}
	return parseRunLog(path, string(b))
}

// parseRunLog verifies a run log's text and pairs each record with its
// line.
func parseRunLog(name, text string) (runLog, error) {
	recs, err := scenario.ReadLog(strings.NewReader(text))
	if err != nil {
		return runLog{}, fmt.Errorf("%w: %s: %v", ErrBroken, name, err)
	}
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) != len(recs) {
		return runLog{}, fmt.Errorf("%w: %s: %d lines, %d records", ErrBroken, name, len(lines), len(recs))
	}
	return runLog{path: name, runID: recs[0].Entry.RunID, recs: recs, lines: lines}, nil
}

func runCols(r scenario.Record) []any {
	e := r.Entry
	return []any{e.At, e.Kind, e.ScenarioID, e.Step, e.Section}
}

// RunsSyncResult says what a sync of run logs did.
type RunsSyncResult struct {
	Runs     int    // run logs given
	New      int    // runs the database did not hold before
	Inserted uint64 // records inserted, across all runs
}

// SyncRuns copies run logs into the database. Every file is verified first.
// For a run the database already holds, its newest record must be the
// file's record at that position, or the sync is refused as diverged. All
// files are synced in one transaction: a sync is all or nothing.
func SyncRuns(ctx context.Context, db *pgx.Conn, paths []string) (RunsSyncResult, error) {
	res := RunsSyncResult{Runs: len(paths)}
	var logs []runLog
	seen := map[string]string{}
	for _, p := range paths {
		l, err := readRunLog(p)
		if err != nil {
			return res, err
		}
		if prior, dup := seen[l.runID]; dup {
			return res, fmt.Errorf("run %s is in both %s and %s", l.runID, prior, p)
		}
		seen[l.runID] = p
		logs = append(logs, l)
	}

	tx, err := db.Begin(ctx)
	if err != nil {
		return res, err
	}
	defer tx.Rollback(ctx)
	// As for the other logs: one sync at a time, without needing a table
	// lock the writer role is denied.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", "artex-mirage sync "+runsTable); err != nil {
		return res, err
	}

	cols := append([]string{"run_id", "seq", "prev_hash", "hash"}, runColumns...)
	cols = append(cols, "record")
	ph := make([]string, len(cols))
	for i := range ph {
		ph[i] = fmt.Sprintf("$%d", i+1)
	}
	insert := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", runsTable, strings.Join(cols, ", "), strings.Join(ph, ", "))

	for _, l := range logs {
		var (
			dbSeq  uint64
			dbHash string
		)
		err := tx.QueryRow(ctx, "SELECT seq, hash FROM "+runsTable+" WHERE run_id = $1 ORDER BY seq DESC LIMIT 1", l.runID).Scan(&dbSeq, &dbHash)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return res, err
		}
		switch {
		case dbSeq > uint64(len(l.recs)):
			return res, fmt.Errorf("%w: run %s: the database holds %d records and %s %d; the file was truncated or replaced", ErrDiverged, l.runID, dbSeq, l.path, len(l.recs))
		case dbSeq > 0 && l.recs[dbSeq-1].Hash != dbHash:
			return res, fmt.Errorf("%w: run %s record %d is %s in the database and %s in %s", ErrDiverged, l.runID, dbSeq, dbHash, l.recs[dbSeq-1].Hash, l.path)
		}
		if dbSeq == 0 {
			res.New++
		}
		for i := dbSeq; i < uint64(len(l.recs)); i++ {
			r := l.recs[i]
			args := append([]any{l.runID, int64(r.Seq), r.PrevHash, r.Hash}, runCols(r)...)
			args = append(args, l.lines[i])
			if _, err := tx.Exec(ctx, insert, args...); err != nil {
				return res, fmt.Errorf("insert run %s record %d: %w", l.runID, r.Seq, err)
			}
			res.Inserted++
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return res, err
	}
	return res, nil
}

// RunsVerifyResult says what a verification of the run records checked.
type RunsVerifyResult struct {
	Runs    int    // runs in the database
	Records uint64 // records across them
	// With files:
	Files   int      // run logs compared
	Lagging int      // of those, runs the database holds only part of, or none of
	NoFile  []string // runs in the database for which no file was given
}

// VerifyRuns recomputes every run's chain from the database alone, with the
// run log's own verifier, and compares every extracted column with the
// record it came from. With files, each file's run in the database must be a
// prefix of the file.
func VerifyRuns(ctx context.Context, db *pgx.Conn, paths []string) (RunsVerifyResult, error) {
	var res RunsVerifyResult
	q := fmt.Sprintf("SELECT run_id, seq, prev_hash, hash, %s, record::text FROM %s ORDER BY run_id, seq", strings.Join(runColumns, ", "), runsTable)
	rs, err := db.Query(ctx, q)
	if err != nil {
		return res, err
	}
	type stored struct {
		vals []any
		line string
	}
	byRun := map[string][]stored{}
	var order []string
	for rs.Next() {
		vals, err := rs.Values()
		if err != nil {
			rs.Close()
			return res, err
		}
		id := vals[0].(string)
		if _, ok := byRun[id]; !ok {
			order = append(order, id)
		}
		line, _ := vals[len(vals)-1].(string)
		byRun[id] = append(byRun[id], stored{vals: vals, line: line})
	}
	rs.Close()
	if err := rs.Err(); err != nil {
		return res, err
	}

	heads := map[string]string{}
	for _, id := range order {
		rows := byRun[id]
		lines := make([]string, len(rows))
		for i, r := range rows {
			lines[i] = r.line
		}
		l, err := parseRunLog("run "+id+" in the database", strings.Join(lines, "\n"))
		if err != nil {
			return res, err
		}
		if l.runID != id {
			return res, fmt.Errorf("%w: rows filed under run %s hold the records of run %s", ErrBroken, id, l.runID)
		}
		for i, r := range rows {
			rec := l.recs[i]
			if uint64(r.vals[1].(int64)) != rec.Seq || r.vals[2].(string) != rec.PrevHash || r.vals[3].(string) != rec.Hash {
				return res, fmt.Errorf("%w: run %s row %d's seq/prev_hash/hash columns disagree with its record", ErrBroken, id, r.vals[1])
			}
			for j, c := range runCols(rec) {
				if !sameColumn(r.vals[4+j], c) {
					return res, fmt.Errorf("%w: run %s record %d's %s column is %v, but its record says %v", ErrBroken, id, rec.Seq, runColumns[j], r.vals[4+j], c)
				}
			}
		}
		res.Runs++
		res.Records += uint64(len(rows))
		heads[id] = l.recs[len(l.recs)-1].Hash
	}

	if len(paths) == 0 {
		return res, nil
	}
	given := map[string]bool{}
	for _, p := range paths {
		l, err := readRunLog(p)
		if err != nil {
			return res, err
		}
		if given[l.runID] {
			return res, fmt.Errorf("run %s is given twice", l.runID)
		}
		given[l.runID] = true
		res.Files++
		n := uint64(len(byRun[l.runID]))
		switch {
		case n > uint64(len(l.recs)):
			return res, fmt.Errorf("%w: run %s: the database holds %d records and %s %d", ErrDiverged, l.runID, n, p, len(l.recs))
		case n > 0 && l.recs[n-1].Hash != heads[l.runID]:
			return res, fmt.Errorf("%w: run %s record %d is %s in the database and %s in %s", ErrDiverged, l.runID, n, heads[l.runID], l.recs[n-1].Hash, p)
		case n < uint64(len(l.recs)):
			res.Lagging++
		}
	}
	for _, id := range order {
		if !given[id] {
			res.NoFile = append(res.NoFile, id)
		}
	}
	sort.Strings(res.NoFile)
	return res, nil
}

// RunSummary is one row of the scenario_runs view.
type RunSummary struct {
	RunID      string          `json:"run_id"`
	ScenarioID string          `json:"scenario_id"`
	Records    int64           `json:"records"`
	Finished   bool            `json:"finished"`
	Passed     bool            `json:"passed"`
	Criteria   json.RawMessage `json:"criteria,omitempty"`
}

// Runs lists the runs the database holds, from the scenario_runs view,
// oldest first. It verifies the run records first: a summary of a history
// that does not verify is not worth reading.
func Runs(ctx context.Context, db *pgx.Conn) ([]RunSummary, error) {
	if _, err := VerifyRuns(ctx, db, nil); err != nil {
		return nil, err
	}
	rs, err := db.Query(ctx, `SELECT run_id, scenario_id, records, finished, passed, COALESCE(criteria::text, '')
		FROM scenario_runs ORDER BY started_at, run_id`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []RunSummary
	for rs.Next() {
		var (
			s        RunSummary
			criteria string
		)
		if err := rs.Scan(&s.RunID, &s.ScenarioID, &s.Records, &s.Finished, &s.Passed, &criteria); err != nil {
			return nil, err
		}
		if criteria != "" {
			s.Criteria = json.RawMessage(criteria)
		}
		out = append(out, s)
	}
	return out, rs.Err()
}
