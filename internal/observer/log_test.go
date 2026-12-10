package observer

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/chainlog"
)

var (
	testManifest = strings.Repeat("a", 64)
	testCommit   = strings.Repeat("b", 40)
)

func sp(s string) *string { return &s }

// findingRow is a valid upsert of finding id with the given status.
func findingRow(id, status string) Row {
	f := map[string]*string{}
	for _, c := range Sources[1].Columns {
		f[c] = sp("x")
	}
	f["id"], f["status"], f["node_id"] = sp(id), sp(status), nil
	return Row{Source: "findings", Key: []string{id}, Op: OpUpsert, Fields: f}
}

func putBatch(t *testing.T, dir string, seq uint64, rows ...Row) {
	t.Helper()
	if err := writeBatch(dir, &Batch{Version: SpoolVersion, Seq: seq, CollectedAt: time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC), Rows: rows}); err != nil {
		t.Fatal(err)
	}
}

func putRaw(t *testing.T, dir string, seq uint64, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, BatchFile(seq)), []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func kinds(t *testing.T, path string) []string {
	t.Helper()
	recs, err := ReadLogFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range recs {
		k := r.Entry.Kind
		if k == KindRow {
			k += ":" + r.Entry.Source + "/" + strings.Join(r.Entry.Key, "/") + ":" + r.Entry.Op
		}
		out = append(out, k)
	}
	return out
}

// The observer records each change once, in batch order, after the last
// batch it read, and resumes there when reopened.
func TestTheObserverChainsTheSpool(t *testing.T) {
	spool, dir := t.TempDir(), t.TempDir()
	logPath := filepath.Join(dir, "observer.jsonl")
	if _, err := Open(logPath, "short", testCommit); err == nil {
		t.Error("Open without a manifest digest")
	}
	o, err := Open(logPath, testManifest, testCommit)
	if err != nil {
		t.Fatal(err)
	}
	putBatch(t, spool, 1, findingRow("1", "pending"), findingRow("2", "pending"))
	putBatch(t, spool, 2, findingRow("1", "pending"), findingRow("1", "confirmed"))                                                             // one repeat, one change
	putBatch(t, spool, 3, Row{Source: "findings", Key: []string{"2"}, Op: OpDelete}, Row{Source: "findings", Key: []string{"9"}, Op: OpDelete}) // 9 was never seen
	// Files that are not batches are not read.
	putRaw(t, spool, 0, "{}")
	_ = os.WriteFile(filepath.Join(spool, "state.json"), []byte("{}"), 0o600)
	_ = os.WriteFile(filepath.Join(spool, ".tmp-batch-x"), []byte("partial"), 0o600)

	if n, err := o.Consume(spool); err != nil || n != 7 {
		t.Fatalf("Consume: %d %v", n, err)
	}
	want := []string{KindStart, "row:findings/1:upsert", "row:findings/2:upsert", KindBatch, "row:findings/1:upsert", KindBatch, "row:findings/2:delete", KindBatch}
	if got := kinds(t, logPath); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("log:\n got %v\nwant %v", got, want)
	}
	if n, err := o.Consume(spool); err != nil || n != 0 {
		t.Errorf("a second read of the same spool: %d %v", n, err)
	}
	o.Close()

	// Reopened, it resumes after batch 3: a batch written again with the
	// same rows adds only its batch record.
	o, err = Open(logPath, testManifest, testCommit)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	putBatch(t, spool, 4, findingRow("1", "confirmed"))
	if n, err := o.Consume(spool); err != nil || n != 1 {
		t.Errorf("after reopening: %d %v", n, err)
	}
	recs, _ := ReadLogFile(logPath)
	last := recs[len(recs)-1].Entry
	if last.Kind != KindBatch || last.BatchSeq != 4 || last.Rows != 0 || recs[len(recs)-2].Entry.Kind != KindStart {
		t.Errorf("after reopening: %+v", last)
	}
	if r := recs[1].Entry; r.CollectedAt == nil || !r.CollectedAt.Equal(time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)) || r.FieldsSHA256 != FieldsDigest(r.Fields) {
		t.Errorf("row record %+v", r)
	}
}

// A batch that does not validate is recorded as refused, with none of its
// rows; batches never seen are recorded as a gap.
func TestTheObserverRefusesBadBatches(t *testing.T) {
	good := findingRow("1", "pending")
	mut := func(f func(r *Row)) Row {
		r := findingRow("1", "pending")
		f(&r)
		return r
	}
	batchJSON := func(seq uint64, rows ...Row) string {
		b, _ := json.Marshal(Batch{Version: SpoolVersion, Seq: seq, CollectedAt: time.Now().UTC(), Rows: rows})
		return string(b)
	}
	cases := []struct {
		name, data, want string
	}{
		{"unknown source", batchJSON(1, mut(func(r *Row) { r.Source = "users" })), "unknown source"},
		{"an unobserved field", batchJSON(1, mut(func(r *Row) { r.Fields["summary"] = sp("s") })), "fields, want"},
		{"a field swapped for an unobserved one", batchJSON(1, mut(func(r *Row) { delete(r.Fields, "worker"); r.Fields["report"] = sp("s") })), `no field "worker"`},
		{"a missing field", batchJSON(1, mut(func(r *Row) { delete(r.Fields, "worker") })), "fields, want"},
		{"a key that is not its field", batchJSON(1, mut(func(r *Row) { r.Key = []string{"2"} })), "does not match its field"},
		{"a key of the wrong length", batchJSON(1, mut(func(r *Row) { r.Key = []string{"1", "2"} })), "key has 2 values"},
		{"an empty key", batchJSON(1, mut(func(r *Row) { r.Key = []string{""}; r.Fields["id"] = sp("") })), "key value is empty"},
		{"an unknown op", batchJSON(1, mut(func(r *Row) { r.Op = "drop" })), `op "drop"`},
		{"a delete with fields", batchJSON(1, mut(func(r *Row) { r.Op = OpDelete })), "a delete carries fields"},
		{"a long value", batchJSON(1, mut(func(r *Row) { r.Fields["name"] = sp(strings.Repeat("n", MaxValue+1)) })), "too long or not UTF-8"},
		{"truncated names a stranger", batchJSON(1, mut(func(r *Row) { r.Truncated = []string{"summary"} })), "truncated names"},
		{"another batch's number", batchJSON(2, good), "says it is batch 2"},
		{"no rows", batchJSON(1), "empty"},
		{"another version", strings.Replace(batchJSON(1, good), `"version":1`, `"version":2`, 1), "version 2"},
		{"an unknown field", strings.Replace(batchJSON(1, good), `"version":1`, `"version":1,"note":"x"`, 1), "unknown field"},
		{"two values", batchJSON(1, good) + batchJSON(1, good), "more than one JSON value"},
		{"not JSON", "{", "unexpected EOF"},
		{"overflow of a stranger", strings.Replace(batchJSON(1, good), `"rows"`, `"overflow":["users"],"rows"`, 1), "unknown source"},
		{"no time", func() string {
			b, _ := json.Marshal(Batch{Version: SpoolVersion, Seq: 1, Rows: []Row{good}})
			return string(b)
		}(), "no collected_at"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spool, dir := t.TempDir(), t.TempDir()
			logPath := filepath.Join(dir, "o.jsonl")
			o, err := Open(logPath, testManifest, testCommit)
			if err != nil {
				t.Fatal(err)
			}
			defer o.Close()
			putRaw(t, spool, 1, tc.data)
			if _, err := o.Consume(spool); err != nil {
				t.Fatal(err)
			}
			recs, err := ReadLogFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			if len(recs) != 2 || recs[1].Entry.Kind != KindRefused || !strings.Contains(recs[1].Entry.Detail, tc.want) {
				t.Errorf("got %d records, last %+v; want refused with %q", len(recs), recs[len(recs)-1].Entry, tc.want)
			}
		})
	}

	spool, dir := t.TempDir(), t.TempDir()
	logPath := filepath.Join(dir, "o.jsonl")
	o, err := Open(logPath, testManifest, testCommit)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	// A link, and a file over the size limit, are not read.
	putBatch(t, spool, 1, good)
	if err := os.Rename(filepath.Join(spool, BatchFile(1)), filepath.Join(dir, "elsewhere.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "elsewhere.json"), filepath.Join(spool, BatchFile(1))); err != nil {
		t.Fatal(err)
	}
	putRaw(t, spool, 2, `{"pad":"`+strings.Repeat("p", MaxBatchBytes)+`"}`)
	// Batches 3 and 4 never arrive.
	putBatch(t, spool, 5, good)
	if _, err := o.Consume(spool); err != nil {
		t.Fatal(err)
	}
	got := kinds(t, logPath)
	want := []string{KindStart, KindRefused, KindRefused, KindGap, "row:findings/1:upsert", KindBatch}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("got %v\nwant %v", got, want)
	}
	recs, _ := ReadLogFile(logPath)
	if !strings.Contains(recs[1].Entry.Detail, "not a regular file") || !strings.Contains(recs[2].Entry.Detail, "over") ||
		recs[3].Entry.GapFrom != 3 || recs[3].Entry.GapTo != 4 {
		t.Errorf("records %+v %+v %+v", recs[1].Entry, recs[2].Entry, recs[3].Entry)
	}
}

// The log verifies whole or not at all, and a reopened log that does not
// verify is not written to.
func TestTheObserverLogIsTamperEvident(t *testing.T) {
	spool, dir := t.TempDir(), t.TempDir()
	logPath := filepath.Join(dir, "o.jsonl")
	o, err := Open(logPath, testManifest, testCommit)
	if err != nil {
		t.Fatal(err)
	}
	putBatch(t, spool, 1, findingRow("1", "pending"), findingRow("2", "fixed"))
	if _, err := o.Consume(spool); err != nil {
		t.Fatal(err)
	}
	o.Close()
	orig, _ := os.ReadFile(logPath)
	lines := strings.Split(strings.TrimSpace(string(orig)), "\n")

	// forge writes entries as a chain that verifies: only their content is
	// wrong.
	forge := func(es ...Entry) string {
		var out strings.Builder
		prev := chainlog.GenesisHash
		for i, e := range es {
			h, _ := chainlog.Hash(uint64(i+1), prev, e)
			b, _ := json.Marshal(Record{Seq: uint64(i + 1), PrevHash: prev, Hash: h, Entry: e})
			out.Write(append(b, '\n'))
			prev = h
		}
		return out.String()
	}
	start := Entry{Kind: KindStart, LabManifestSHA256: testManifest, LabCommit: testCommit, SourcesSHA256: SourcesDigest()}
	row := findingRow("1", "pending")
	for _, tc := range []struct{ name, data, want string }{
		{"an edited value", strings.Replace(string(orig), `"fixed"`, `"false_positive"`, 1), "hash does not match"},
		{"a removed record", strings.Join(append(append([]string{}, lines[:1]...), lines[2:]...), "\n") + "\n", "chain is broken"},
		{"swapped records", strings.Join([]string{lines[0], lines[2], lines[1], lines[3]}, "\n") + "\n", "chain is broken"},
		{"an unknown field", strings.Replace(string(orig), `"kind"`, `"note":"x","kind"`, 1), "unknown field"},
		{"no start", forge(Entry{Kind: KindBatch, BatchSeq: 1}), "not observer.start"},
		{"a start without its manifest", forge(Entry{Kind: KindStart}), "does not name the lab manifest"},
		{"an unknown kind", forge(Entry{Kind: "note"}), "not observer.start"},
		{"a forged digest", forge(start, Entry{Kind: KindRow, BatchSeq: 1, CollectedAt: &time.Time{}, Source: row.Source, Key: row.Key, Op: row.Op, Fields: row.Fields, FieldsSHA256: strings.Repeat("0", 64)}), "fields digest does not match"},
		{"a row with an unobserved field", forge(start, func() Entry {
			r := findingRow("1", "pending")
			delete(r.Fields, "worker")
			r.Fields["report"] = sp("the report")
			return Entry{Kind: KindRow, BatchSeq: 1, CollectedAt: &time.Time{}, Source: r.Source, Key: r.Key, Op: r.Op, Fields: r.Fields, FieldsSHA256: FieldsDigest(r.Fields)}
		}()), `no field "worker"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "o.jsonl")
			if err := os.WriteFile(p, []byte(tc.data), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadLogFile(p); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("ReadLogFile: %v, want %q", err, tc.want)
			}
			before, _ := os.ReadFile(p)
			if _, err := Open(p, testManifest, testCommit); err == nil {
				t.Error("Open accepted it")
			}
			if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
				t.Error("Open wrote to a log that does not verify")
			}
		})
	}

	// Entries are checked by kind, not only by hash.
	for _, e := range []Entry{
		{Kind: KindRow, Source: row.Source, Key: row.Key, Op: row.Op, Fields: row.Fields, FieldsSHA256: FieldsDigest(row.Fields)}, // no batch
		{Kind: KindRow, BatchSeq: 1, CollectedAt: &time.Time{}, Source: row.Source, Key: row.Key, Op: row.Op, Fields: row.Fields}, // no digest
		{Kind: KindRow, BatchSeq: 1, CollectedAt: &time.Time{}, Source: "findings", Key: []string{"1"}, Op: OpDelete, FieldsSHA256: strings.Repeat("0", 64)},
		{Kind: KindBatch},
		{Kind: KindRefused},
		{Kind: KindGap, GapFrom: 3, GapTo: 2},
	} {
		if err := checkEntry(e, false); err == nil {
			t.Errorf("checkEntry accepted %+v", e)
		}
	}
	if _, err := ReadLog(strings.NewReader("")); err == nil {
		t.Error("an empty log verified")
	}
}
