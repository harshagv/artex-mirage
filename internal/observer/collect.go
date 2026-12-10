package observer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/harshagv/artex-mirage/internal/chainlog"
)

// ErrPosture is wrapped by every refusal of Check: the role can do more,
// or less, than the sources need. The collector stops on it, where it
// retries a lost connection.
var ErrPosture = errors.New("observer role")

func posture(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrPosture}, a...)...)
}

// Check refuses a connection whose role can do more than read the observed
// columns. It runs before every pass, so a grant added while the collector
// runs stops it at the next one. The role must be Role and must:
//   - have no attribute beyond LOGIN (superuser, createrole, createdb,
//     replication, bypassrls), and belong to no other role;
//   - default to read-only transactions;
//   - hold no privilege on any whole table, view or sequence, and no
//     CREATE on any schema or on the database;
//   - hold SELECT on exactly the observed columns, and no other column
//     privilege: one more column is as much a refusal as one fewer, which
//     would mean ARTEX's schema is not the one the sources were written for.
func Check(ctx context.Context, conn *pgx.Conn) error {
	var user string
	var elevated bool
	if err := conn.QueryRow(ctx, `SELECT current_user::text,
		rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls
		FROM pg_roles WHERE rolname = current_user`).Scan(&user, &elevated); err != nil {
		return fmt.Errorf("observer role: %w", err)
	}
	if user != Role {
		return posture("connected as %q, not %s", user, Role)
	}
	if elevated {
		return posture("%s has an attribute beyond LOGIN", Role)
	}
	var n int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_auth_members m
		JOIN pg_roles r ON r.oid = m.member WHERE r.rolname = current_user`).Scan(&n); err != nil {
		return fmt.Errorf("observer role: %w", err)
	}
	if n != 0 {
		return posture("%s is a member of %d other role(s)", Role, n)
	}
	var ro string
	if err := conn.QueryRow(ctx, `SELECT current_setting('default_transaction_read_only')`).Scan(&ro); err != nil {
		return fmt.Errorf("observer role: %w", err)
	}
	if ro != "on" {
		return posture("%s does not default to read-only transactions", Role)
	}

	extra, err := strings1(ctx, conn, `
		SELECT n.nspname || '.' || c.relname || ' ' || p
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) AS p
		WHERE c.relkind IN ('r','v','m','p','f')
		  AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg\_toast%'
		  AND has_table_privilege(c.oid, p)
		UNION ALL
		SELECT n.nspname || '.' || c.relname || ' ' || p
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		CROSS JOIN unnest(ARRAY['USAGE','SELECT','UPDATE']) AS p
		WHERE c.relkind = 'S' AND n.nspname NOT IN ('pg_catalog','information_schema')
		  AND has_sequence_privilege(c.oid, p)
		UNION ALL
		SELECT 'schema ' || nspname || ' CREATE' FROM pg_namespace
		WHERE nspname NOT LIKE 'pg\_%' AND nspname <> 'information_schema'
		  AND has_schema_privilege(oid, 'CREATE')
		UNION ALL
		SELECT 'database CREATE' WHERE has_database_privilege(current_database(), 'CREATE')
		ORDER BY 1`)
	if err != nil {
		return err
	}
	if len(extra) > 0 {
		return posture("%s can do more than read its columns: %s", Role, limitList(extra))
	}

	cols, err := strings1(ctx, conn, `
		SELECT n.nspname || '.' || c.relname || '.' || a.attname || ' ' || p
		FROM pg_attribute a
		JOIN pg_class c ON c.oid = a.attrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) AS p
		WHERE c.relkind IN ('r','v','m','p','f')
		  AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg\_toast%'
		  AND a.attnum > 0 AND NOT a.attisdropped
		  AND has_column_privilege(c.oid, a.attnum, p)
		ORDER BY 1`)
	if err != nil {
		return err
	}
	want := observed()
	var more []string
	for _, c := range cols {
		name, priv, _ := strings.Cut(c, " ")
		col, ok := strings.CutPrefix(name, "public.")
		if priv != "SELECT" || !ok || !want[col] {
			more = append(more, c)
			continue
		}
		delete(want, col)
	}
	if len(more) > 0 {
		return posture("%s holds column privileges it should not: %s", Role, limitList(more))
	}
	if len(want) > 0 {
		var missing []string
		for c := range want {
			missing = append(missing, c)
		}
		sort.Strings(missing)
		return posture("%s cannot read %s: the grants, or ARTEX's schema, are not what the sources expect", Role, limitList(missing))
	}
	return nil
}

func strings1(ctx context.Context, conn *pgx.Conn, q string) ([]string, error) {
	rows, err := conn.Query(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("observer role check: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("observer role check: %w", err)
	}
	return out, nil
}

func limitList(s []string) string {
	if len(s) > 8 {
		return strings.Join(s[:8], ", ") + fmt.Sprintf(" and %d more", len(s)-8)
	}
	return strings.Join(s, ", ")
}

// Collector defaults.
const (
	DefaultSnapshotCap = 10000
	DefaultAppendCap   = 2000
	DefaultLookback    = 512
	DefaultKeepBatches = 5000
)

// Collector reads the sources and writes what changed to the spool.
type Collector struct {
	Conn     *pgx.Conn
	Spool    string // the batches, which the observer reads
	StateDir string // the collector's own state; not the observer's

	SnapshotCap int   // rows read from a snapshot source per pass
	AppendCap   int   // rows read from an appended source per pass; above Lookback
	Lookback    int64 // ids below the highest seen that are read again
	KeepBatches int   // batches kept in the spool
	Now         func() time.Time

	st *state
}

type state struct {
	Version   int                          `json:"version"`
	Seq       uint64                       `json:"seq"`
	Watermark map[string]int64             `json:"watermark"`
	Recent    map[string][]int64           `json:"recent"`
	Hashes    map[string]map[string]string `json:"hashes"`
}

const stateFile = "state.json"

func (c *Collector) defaults() error {
	if c.SnapshotCap == 0 {
		c.SnapshotCap = DefaultSnapshotCap
	}
	if c.AppendCap == 0 {
		c.AppendCap = DefaultAppendCap
	}
	if c.Lookback == 0 {
		c.Lookback = DefaultLookback
	}
	if c.KeepBatches == 0 {
		c.KeepBatches = DefaultKeepBatches
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if int64(c.AppendCap) <= c.Lookback {
		return fmt.Errorf("append cap %d must exceed the lookback %d, or a pass may read nothing new", c.AppendCap, c.Lookback)
	}
	return nil
}

// load reads the collector's state. The next batch number is above both
// the state's and every batch already in the spool: a batch written before
// a crash, whose state was not saved, keeps its number, and its rows are
// written again (the observer ignores a row it already holds).
func (c *Collector) load() error {
	st := &state{Version: 1, Watermark: map[string]int64{}, Recent: map[string][]int64{}, Hashes: map[string]map[string]string{}}
	data, err := os.ReadFile(filepath.Join(c.StateDir, stateFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	default:
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(st); err != nil || st.Version != 1 {
			return fmt.Errorf("collector state %s does not parse: %v", stateFile, err)
		}
	}
	seqs, err := ListBatches(c.Spool)
	if err != nil {
		return err
	}
	if len(seqs) > 0 && seqs[len(seqs)-1] > st.Seq {
		st.Seq = seqs[len(seqs)-1]
	}
	c.st = st.clone() // clone also replaces a null map with an empty one
	return nil
}

// Pass checks the role, reads every source in one read-only snapshot, and
// writes what changed since the last pass. It returns the batches written;
// none if nothing changed.
func (c *Collector) Pass(ctx context.Context) ([]uint64, error) {
	if err := c.defaults(); err != nil {
		return nil, err
	}
	if c.st == nil {
		if err := c.load(); err != nil {
			return nil, err
		}
	}
	if err := Check(ctx, c.Conn); err != nil {
		return nil, err
	}
	tx, err := c.Conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx) // read-only: there is nothing to commit
	// Values are read as text; these make that text the same on every pass.
	for _, set := range []string{`SET LOCAL TIME ZONE 'UTC'`, `SET LOCAL DateStyle = 'ISO, YMD'`, `SET LOCAL IntervalStyle = 'iso_8601'`} {
		if _, err := tx.Exec(ctx, set); err != nil {
			return nil, err
		}
	}
	next := c.st.clone()
	var rows []Row
	var overflow []string
	for _, s := range Sources {
		var got []Row
		var over bool
		var err error
		if s.Mode == Appended {
			got, over, err = c.appended(ctx, tx, s, next)
		} else {
			got, over, err = c.snapshot(ctx, tx, s, next)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.Name, err)
		}
		rows = append(rows, got...)
		if over {
			overflow = append(overflow, s.Name)
		}
	}
	if len(rows) == 0 && len(overflow) == 0 {
		return nil, nil
	}
	at := c.Now().UTC()
	var written []uint64
	for _, b := range split(rows) {
		next.Seq++
		batch := &Batch{Version: SpoolVersion, Seq: next.Seq, CollectedAt: at, Rows: b}
		if len(written) == 0 {
			batch.Overflow = overflow
		}
		if err := writeBatch(c.Spool, batch); err != nil {
			return written, err
		}
		written = append(written, next.Seq)
	}
	data, err := json.Marshal(next)
	if err != nil {
		return written, err
	}
	if err := writeAtomic(c.StateDir, stateFile, data, 0o600); err != nil {
		return written, err
	}
	c.st = next
	return written, c.prune()
}

// split cuts rows into batches within MaxBatchRows and MaxBatchBytes. A pass
// with only overflow is one empty-rowed batch.
func split(rows []Row) [][]Row {
	const budget = MaxBatchBytes - 64<<10 // the batch's own fields
	var out [][]Row
	var cur []Row
	size := 0
	for _, r := range rows {
		b, _ := json.Marshal(r)
		if len(cur) > 0 && (len(cur) == MaxBatchRows || size+len(b)+1 > budget) {
			out = append(out, cur)
			cur, size = nil, 0
		}
		cur = append(cur, r)
		size += len(b) + 1
	}
	if len(cur) > 0 || len(out) == 0 {
		out = append(out, cur)
	}
	return out
}

// prune removes all but the newest KeepBatches batches. The observer keeps
// what it has read; one that falls this far behind records a gap.
func (c *Collector) prune() error {
	seqs, err := ListBatches(c.Spool)
	if err != nil {
		return err
	}
	for len(seqs) > c.KeepBatches {
		if err := os.Remove(filepath.Join(c.Spool, BatchFile(seqs[0]))); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		seqs = seqs[1:]
	}
	return nil
}

func (s *state) clone() *state {
	n := &state{Version: s.Version, Seq: s.Seq, Watermark: map[string]int64{}, Recent: map[string][]int64{}, Hashes: map[string]map[string]string{}}
	for k, v := range s.Watermark {
		n.Watermark[k] = v
	}
	for k, v := range s.Recent {
		n.Recent[k] = append([]int64(nil), v...)
	}
	for k, v := range s.Hashes {
		m := make(map[string]string, len(v))
		for kk, vv := range v {
			m[kk] = vv
		}
		n.Hashes[k] = m
	}
	return n
}

func selectList(s Source) string {
	cols := make([]string, len(s.Columns))
	for i, c := range s.Columns {
		cols[i] = c + "::text"
	}
	return strings.Join(cols, ", ")
}

// scan reads one result row into a Row of s.
func scan(rows pgx.Rows, s Source) (Row, error) {
	vals := make([]*string, len(s.Columns))
	ptrs := make([]any, len(vals))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		return Row{}, err
	}
	r := Row{Source: s.Name, Op: OpUpsert, Fields: make(map[string]*string, len(vals))}
	for i, c := range s.Columns {
		v := vals[i]
		if v != nil {
			t, _ := chainlog.RoundTripSafe(*v)
			if len(t) > MaxValue {
				t = cut(t, MaxValue)
				r.Truncated = append(r.Truncated, c)
			}
			v = &t
		}
		r.Fields[c] = v
	}
	for _, k := range s.Key {
		v := r.Fields[k]
		if v == nil || *v == "" || len(*v) > maxKeyValue {
			return Row{}, fmt.Errorf("key column %s is empty or too long", k)
		}
		r.Key = append(r.Key, *v)
	}
	return r, nil
}

// cut shortens s to at most n bytes, at a UTF-8 boundary.
func cut(s string, n int) string {
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func (c *Collector) appended(ctx context.Context, tx pgx.Tx, s Source, st *state) ([]Row, bool, error) {
	from := st.Watermark[s.Name] - c.Lookback
	if from < 0 {
		from = 0
	}
	q := fmt.Sprintf(`SELECT %s FROM public.%s WHERE id > $1 ORDER BY id LIMIT %d`, selectList(s), s.Name, c.AppendCap+1)
	rows, err := tx.Query(ctx, q, from)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	recent := make(map[int64]bool, len(st.Recent[s.Name]))
	for _, id := range st.Recent[s.Name] {
		recent[id] = true
	}
	var out []Row
	n := 0
	over := false
	for rows.Next() {
		if n++; n > c.AppendCap {
			over = true
			break
		}
		r, err := scan(rows, s)
		if err != nil {
			return nil, false, err
		}
		id, err := strconv.ParseInt(r.Key[0], 10, 64)
		if err != nil {
			return nil, false, fmt.Errorf("id %q: %w", r.Key[0], err)
		}
		if recent[id] {
			continue
		}
		recent[id] = true
		out = append(out, r)
		if id > st.Watermark[s.Name] {
			st.Watermark[s.Name] = id
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	var keep []int64
	for id := range recent {
		if id > st.Watermark[s.Name]-c.Lookback {
			keep = append(keep, id)
		}
	}
	sort.Slice(keep, func(i, j int) bool { return keep[i] < keep[j] })
	st.Recent[s.Name] = keep
	return out, over, nil
}

func (c *Collector) snapshot(ctx context.Context, tx pgx.Tx, s Source, st *state) ([]Row, bool, error) {
	q := fmt.Sprintf(`SELECT %s FROM public.%s ORDER BY %s LIMIT %d`, selectList(s), s.Name, strings.Join(s.Key, ", "), c.SnapshotCap+1)
	rows, err := tx.Query(ctx, q)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	old := st.Hashes[s.Name]
	seen := make(map[string]string, len(old))
	var out []Row
	n := 0
	over := false
	for rows.Next() {
		if n++; n > c.SnapshotCap {
			over = true
			break
		}
		r, err := scan(rows, s)
		if err != nil {
			return nil, false, err
		}
		k, d := keyString(s.Name, r.Key), FieldsDigest(r.Fields)
		seen[k] = d
		if old[k] != d {
			out = append(out, r)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if over {
		// Rows past the cap were not read: none can be called deleted.
		for k, d := range old {
			if _, ok := seen[k]; !ok {
				seen[k] = d
			}
		}
	} else {
		var gone []string
		for k := range old {
			if _, ok := seen[k]; !ok {
				gone = append(gone, k)
			}
		}
		sort.Strings(gone)
		for _, k := range gone {
			var parts []string
			if err := json.Unmarshal([]byte(k), &parts); err != nil || len(parts) != len(s.Key)+1 {
				return nil, false, fmt.Errorf("collector state holds a malformed key")
			}
			out = append(out, Row{Source: s.Name, Key: parts[1:], Op: OpDelete})
		}
	}
	st.Hashes[s.Name] = seen
	return out, over, nil
}
