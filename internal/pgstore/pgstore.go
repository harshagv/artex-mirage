// Package pgstore replicates the evidence and finding logs, and since P8d
// the scenario run logs (runs.go), into PostgreSQL.
//
// The ARTEX brief asks for PostgreSQL persistence. P1b deliberately used
// hash-chained append-only files instead, because the property the lifecycle
// needs -- nobody can rewrite a finding's history -- comes from the chain, not
// the storage engine. P6 adds PostgreSQL without giving that up:
//
//   - The files stay the record. The database is a replica, synced from them,
//     so a database that is lost, restored from an old backup or tampered with
//     is detected against the files rather than trusted over them.
//   - Each row carries its record verbatim, so the chain can be recomputed
//     from the database alone (Verify).
//   - The schema refuses UPDATE, DELETE and TRUNCATE, and refuses an insert
//     that does not extend the chain by exactly one record (schema.sql).
//
// What PostgreSQL adds is what the files lack: SQL over the history, several
// readers at once, and views that answer "what is the status of every
// finding" and "which commit fixed what" without a program.
package pgstore

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/harshagv/artex-mirage/internal/chainlog"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/scope"
)

//go:embed schema.sql
var schemaSQL string

// SchemaVersion is the version schema.sql records.
const SchemaVersion = 3

// URLEnv names the environment variable holding the connection URL. It is
// read from the environment, never from a flag: a URL can carry a password,
// and argv is visible to every user of the host.
const URLEnv = "MIRAGE_PG_URL"

// ErrDiverged means the database and the file disagree about history that
// both hold.
var ErrDiverged = errors.New("database and file have diverged")

// ErrBroken means a chain does not verify: a record was edited, removed,
// reordered or inserted, in the database or in the file.
var ErrBroken = errors.New("chain does not verify")

// Connect opens a connection. The host must be a Unix socket directory or an
// IP literal in a private range: a hostname is resolved by someone else's
// server, and the replica holds every captured credential.
func Connect(ctx context.Context, url string) (*pgx.Conn, error) {
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", URLEnv, err)
	}
	hosts := []string{cfg.Host}
	for _, fb := range cfg.Fallbacks {
		hosts = append(hosts, fb.Host)
	}
	for _, h := range hosts {
		if strings.HasPrefix(h, "/") {
			continue // a Unix socket directory: local by construction
		}
		addr, err := netip.ParseAddr(h)
		if err != nil {
			return nil, fmt.Errorf("%s: host %q is not an IP address or a socket directory; a hostname is resolved by someone else's server", URLEnv, h)
		}
		if err := scope.Reachable(addr.Unmap()); err != nil {
			return nil, fmt.Errorf("%s: %w", URLEnv, err)
		}
	}
	private := scope.PrivateDialContext(10 * time.Second)
	cfg.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		if network == "unix" {
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		}
		return private(ctx, network, address)
	}
	// pgx resolves every host through LookupFunc, IP literals included.
	// Literals pass through unchanged; a name is never looked up.
	cfg.LookupFunc = func(_ context.Context, host string) ([]string, error) {
		if _, err := netip.ParseAddr(host); err == nil {
			return []string{host}, nil
		}
		return nil, fmt.Errorf("name lookup of %q refused: connect by IP address or socket", host)
	}
	return pgx.ConnectConfig(ctx, cfg)
}

// Migrate applies the schema. It is idempotent.
func Migrate(ctx context.Context, db *pgx.Conn) error {
	if _, err := db.Exec(ctx, schemaSQL); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	var v int
	if err := db.QueryRow(ctx, `SELECT max(version) FROM mirage_schema`).Scan(&v); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	if v != SchemaVersion {
		return fmt.Errorf("migrate: schema version %d, want %d", v, SchemaVersion)
	}
	return nil
}

// Grant gives writer INSERT and SELECT, and reader SELECT, on the replica.
// Neither gets UPDATE, DELETE or TRUNCATE; the triggers refuse those to the
// owner too.
func Grant(ctx context.Context, db *pgx.Conn, writer, reader string) error {
	for _, t := range []string{"evidence_records", "finding_records", runsTable} {
		tbl := pgx.Identifier{t}.Sanitize()
		stmts := []string{}
		if writer != "" {
			stmts = append(stmts, fmt.Sprintf("GRANT SELECT, INSERT ON %s TO %s", tbl, pgx.Identifier{writer}.Sanitize()))
		}
		if reader != "" {
			stmts = append(stmts, fmt.Sprintf("GRANT SELECT ON %s TO %s", tbl, pgx.Identifier{reader}.Sanitize()))
		}
		for _, s := range stmts {
			if _, err := db.Exec(ctx, s); err != nil {
				return fmt.Errorf("grant: %w", err)
			}
		}
	}
	if reader != "" {
		for _, v := range []string{"finding_status", "finding_remediations", "scenario_runs", "scenario_run_citations", "mirage_schema"} {
			if _, err := db.Exec(ctx, fmt.Sprintf("GRANT SELECT ON %s TO %s", pgx.Identifier{v}.Sanitize(), pgx.Identifier{reader}.Sanitize())); err != nil {
				return fmt.Errorf("grant: %w", err)
			}
		}
	}
	return nil
}

// Kind selects which log a call is about.
type Kind int

const (
	Evidence Kind = iota
	Findings
)

func (k Kind) table() string {
	if k == Evidence {
		return "evidence_records"
	}
	return "finding_records"
}

func (k Kind) String() string {
	if k == Evidence {
		return "evidence"
	}
	return "findings"
}

// row is one record, decoded, with its line kept verbatim.
type row struct {
	seq            uint64
	prevHash, hash string
	line           string
	cols           []any // the extracted columns after seq, prev_hash, hash
}

var columns = map[Kind][]string{
	Evidence: {"at", "kind", "service", "session_id", "remote_addr"},
	Findings: {"at", "kind", "finding_id", "actor", "agent_id", "driver", "from_status", "to_status"},
}

// decode parses one line and checks it against its predecessor. The hash is
// recomputed from the decoded payload exactly as the file's own verifier
// does, so a record that passes here passes there.
func decode(k Kind, line string, wantSeq uint64, wantPrev string) (row, error) {
	var (
		r       row
		payload any
	)
	switch k {
	case Evidence:
		var rec evidence.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return r, fmt.Errorf("%w: record %d: malformed JSON: %v", ErrBroken, wantSeq, err)
		}
		r = row{seq: rec.Seq, prevHash: rec.PrevHash, hash: rec.Hash, line: line,
			cols: []any{rec.Event.At, string(rec.Event.Kind), rec.Event.Service, rec.Event.SessionID, rec.Event.RemoteAddr}}
		payload = rec.Event
	case Findings:
		var rec finding.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return r, fmt.Errorf("%w: record %d: malformed JSON: %v", ErrBroken, wantSeq, err)
		}
		e := rec.Entry
		r = row{seq: rec.Seq, prevHash: rec.PrevHash, hash: rec.Hash, line: line,
			cols: []any{e.At, string(e.Kind), e.FindingID, string(e.Actor), e.AgentID, string(e.Driver), string(e.From), string(e.To)}}
		payload = e
	}
	if r.seq != wantSeq {
		return r, fmt.Errorf("%w: record %d is numbered %d: records are missing or reordered", ErrBroken, wantSeq, r.seq)
	}
	if r.prevHash != wantPrev {
		return r, fmt.Errorf("%w: record %d chains to %s, but its predecessor hashes to %s", ErrBroken, r.seq, r.prevHash, wantPrev)
	}
	want, err := chainlog.Hash(r.seq, r.prevHash, payload)
	if err != nil {
		return r, fmt.Errorf("record %d: %w", r.seq, err)
	}
	if r.hash != want {
		return r, fmt.Errorf("%w: record %d: hash %s does not match its contents (want %s)", ErrBroken, r.seq, r.hash, want)
	}
	return r, nil
}

// readFile verifies a log file and returns its records. A missing file is an
// empty log, as it is for the stores.
func readFile(k Kind, path string) ([]row, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	var (
		out  []row
		prev = chainlog.GenesisHash
	)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		r, err := decode(k, line, uint64(len(out))+1, prev)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, r)
		prev = r.hash
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return out, nil
}

// SyncResult says what a sync did.
type SyncResult struct {
	Kind     Kind
	Before   uint64 // records in the database before
	Inserted uint64
	Head     string
}

// Sync copies the records the database does not have yet. It verifies the
// whole file first, refuses if the database's newest record is not the
// file's record at that position (history diverged), and inserts the rest in
// one transaction, so a sync is all or nothing.
func Sync(ctx context.Context, db *pgx.Conn, k Kind, path string) (SyncResult, error) {
	res := SyncResult{Kind: k}
	rows, err := readFile(k, path)
	if err != nil {
		return res, err
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return res, err
	}
	defer tx.Rollback(ctx)

	// One sync at a time per table, released at commit or rollback. An
	// advisory lock needs no table privilege; LOCK TABLE in any mode strong
	// enough would need UPDATE, DELETE or TRUNCATE, which the writer role is
	// deliberately denied. Readers are not blocked.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", "artex-mirage sync "+k.table()); err != nil {
		return res, err
	}
	var (
		dbSeq  uint64
		dbHash string
	)
	err = tx.QueryRow(ctx, fmt.Sprintf("SELECT seq, hash FROM %s ORDER BY seq DESC LIMIT 1", k.table())).Scan(&dbSeq, &dbHash)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return res, err
	}
	res.Before = dbSeq
	switch {
	case dbSeq > uint64(len(rows)):
		return res, fmt.Errorf("%w: the %s table holds %d records and the file %d; the file was truncated or replaced", ErrDiverged, k, dbSeq, len(rows))
	case dbSeq > 0 && rows[dbSeq-1].hash != dbHash:
		return res, fmt.Errorf("%w: %s record %d is %s in the database and %s in the file", ErrDiverged, k, dbSeq, dbHash, rows[dbSeq-1].hash)
	}

	cols := append([]string{"seq", "prev_hash", "hash"}, columns[k]...)
	cols = append(cols, "record")
	ph := make([]string, len(cols))
	for i := range ph {
		ph[i] = fmt.Sprintf("$%d", i+1)
	}
	insert := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", k.table(), strings.Join(cols, ", "), strings.Join(ph, ", "))
	// One statement per record, in order: the chain trigger checks each
	// against the row before it.
	for _, r := range rows[dbSeq:] {
		args := append([]any{int64(r.seq), r.prevHash, r.hash}, r.cols...)
		args = append(args, r.line)
		if _, err := tx.Exec(ctx, insert, args...); err != nil {
			return res, fmt.Errorf("insert %s record %d: %w", k, r.seq, err)
		}
		res.Inserted++
	}
	if err := tx.Commit(ctx); err != nil {
		return res, err
	}
	res.Head = dbHash
	if len(rows) > 0 {
		res.Head = rows[len(rows)-1].hash
	}
	return res, nil
}

// VerifyResult says what a verification checked.
type VerifyResult struct {
	Kind    Kind
	Records uint64
	Head    string
	// FileRecords is set when a file was compared.
	FileRecords uint64
}

// Verify recomputes the chain from the database alone: every stored record
// is re-hashed, every link checked, and every extracted column compared with
// the record it was extracted from, so editing a query column without the
// record is caught as surely as editing the record. With a file, the
// database must also be a prefix of it.
func Verify(ctx context.Context, db *pgx.Conn, k Kind, path string) (VerifyResult, error) {
	res := VerifyResult{Kind: k}
	cols := strings.Join(columns[k], ", ")
	q := fmt.Sprintf("SELECT seq, prev_hash, hash, %s, record::text FROM %s ORDER BY seq", cols, k.table())
	rs, err := db.Query(ctx, q)
	if err != nil {
		return res, err
	}
	defer rs.Close()
	prev := chainlog.GenesisHash
	for rs.Next() {
		vals, err := rs.Values()
		if err != nil {
			return res, err
		}
		line, _ := vals[len(vals)-1].(string)
		want := res.Records + 1
		r, err := decode(k, line, want, prev)
		if err != nil {
			return res, fmt.Errorf("%s table: %w", k, err)
		}
		if got := uint64(vals[0].(int64)); got != r.seq || vals[1].(string) != r.prevHash || vals[2].(string) != r.hash {
			return res, fmt.Errorf("%w: %s table: row %d's seq/prev_hash/hash columns disagree with its record", ErrBroken, k, got)
		}
		for i, c := range r.cols {
			if !sameColumn(vals[3+i], c) {
				return res, fmt.Errorf("%w: %s table: record %d's %s column is %v, but its record says %v", ErrBroken, k, r.seq, columns[k][i], vals[3+i], c)
			}
		}
		res.Records, prev = r.seq, r.hash
	}
	if err := rs.Err(); err != nil {
		return res, err
	}
	res.Head = prev
	if path == "" {
		return res, nil
	}
	fileRows, err := readFile(k, path)
	if err != nil {
		return res, err
	}
	res.FileRecords = uint64(len(fileRows))
	switch {
	case res.Records > res.FileRecords:
		return res, fmt.Errorf("%w: the %s table holds %d records and the file %d", ErrDiverged, k, res.Records, res.FileRecords)
	case res.Records > 0 && fileRows[res.Records-1].hash != res.Head:
		return res, fmt.Errorf("%w: %s record %d is %s in the database and %s in the file", ErrDiverged, k, res.Records, res.Head, fileRows[res.Records-1].hash)
	}
	return res, nil
}

func sameColumn(db, rec any) bool {
	if t, ok := rec.(time.Time); ok {
		d, ok := db.(time.Time)
		// timestamptz keeps microseconds; the record may hold nanoseconds.
		return ok && d.Equal(t.Truncate(time.Microsecond))
	}
	return db == rec
}
