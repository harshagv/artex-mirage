package observer

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/chainlog"
)

// Record kinds in the observer log.
const (
	// KindStart opens each run of the observer: the lab manifest and the
	// sources it observes under.
	KindStart = "observer.start"
	// KindRow is one change to one observed row.
	KindRow = "row"
	// KindBatch follows a batch's rows: the batch was read whole. It is
	// what a restarted observer resumes after.
	KindBatch = "batch"
	// KindGap records batches the observer never saw: the collector pruned
	// them first, or they were removed.
	KindGap = "gap"
	// KindRefused records a batch that did not validate; none of its rows
	// are recorded.
	KindRefused = "refused"
)

// Entry is one observer log record's content.
type Entry struct {
	At   time.Time `json:"at"`
	Kind string    `json:"kind"`

	LabManifestSHA256 string `json:"lab_manifest_sha256,omitempty"`
	LabCommit         string `json:"lab_commit,omitempty"`
	SourcesSHA256     string `json:"sources_sha256,omitempty"`

	BatchSeq    uint64     `json:"batch_seq,omitempty"`
	CollectedAt *time.Time `json:"collected_at,omitempty"` // the collector's clock, as it said

	Source       string             `json:"source,omitempty"`
	Key          []string           `json:"key,omitempty"`
	Op           string             `json:"op,omitempty"`
	Fields       map[string]*string `json:"fields,omitempty"`
	Truncated    []string           `json:"truncated,omitempty"`
	FieldsSHA256 string             `json:"fields_sha256,omitempty"`

	Rows     int      `json:"rows,omitempty"`
	Overflow []string `json:"overflow,omitempty"`

	GapFrom uint64 `json:"gap_from,omitempty"`
	GapTo   uint64 `json:"gap_to,omitempty"`

	Detail string `json:"detail,omitempty"`
}

// Record is one line of the observer log.
type Record struct {
	Seq      uint64 `json:"seq"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
	Entry    Entry  `json:"entry"`
}

// SourcesDigest is the SHA-256 of Sources, as JSON: what was observed.
func SourcesDigest() string {
	b, _ := json.Marshal(Sources)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Observer appends to the observer log. Only the observer process writes
// it; it reads nothing but the spool.
type Observer struct {
	f    *os.File
	w    *bufio.Writer
	seq  uint64
	prev string

	last   uint64            // the last batch read
	hashes map[string]string // each live row's fields digest
	Now    func() time.Time
}

var (
	hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hex40 = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Open opens the observer log at path, creating it if it does not exist. An
// existing log is verified whole first, and the observer resumes after the
// last batch it read. Each Open appends an observer.start naming the lab
// manifest (its digest and the ARTEX commit it pins).
func Open(path, manifestSHA256, commit string) (*Observer, error) {
	return OpenAt(path, manifestSHA256, commit, time.Now)
}

// OpenAt is Open with the observer's clock, which dates its records from
// the observer.start on.
func OpenAt(path, manifestSHA256, commit string, now func() time.Time) (*Observer, error) {
	if !hex64.MatchString(manifestSHA256) || !hex40.MatchString(commit) {
		return nil, errors.New("observer: a lab manifest digest and ARTEX commit are required")
	}
	if now == nil {
		return nil, errors.New("observer: a clock is required")
	}
	o := &Observer{prev: chainlog.GenesisHash, hashes: map[string]string{}, Now: now}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("observer log: %w", err)
	}
	recs, err := readLog(f, true)
	if err != nil {
		f.Close()
		return nil, err
	}
	for _, r := range recs {
		o.apply(r.Entry)
		o.seq, o.prev = r.Seq, r.Hash
	}
	o.f, o.w = f, bufio.NewWriter(f)
	if err := o.append(Entry{Kind: KindStart, LabManifestSHA256: manifestSHA256, LabCommit: commit, SourcesSHA256: SourcesDigest()}); err != nil {
		f.Close()
		return nil, err
	}
	return o, nil
}

// apply updates the observer's view with one entry, when writing it and when
// reading the log back on Open.
func (o *Observer) apply(e Entry) {
	switch e.Kind {
	case KindRow:
		k := keyString(e.Source, e.Key)
		if e.Op == OpDelete {
			delete(o.hashes, k)
		} else {
			o.hashes[k] = e.FieldsSHA256
		}
	case KindBatch, KindRefused:
		if e.BatchSeq > o.last {
			o.last = e.BatchSeq
		}
	case KindGap:
		if e.GapTo > o.last {
			o.last = e.GapTo
		}
	}
}

func (o *Observer) append(e Entry) error {
	e.At = o.Now().UTC()
	e.Detail, _ = chainlog.RoundTripSafe(e.Detail)
	seq := o.seq + 1
	h, err := chainlog.Hash(seq, o.prev, e)
	if err != nil {
		return err
	}
	b, err := json.Marshal(Record{Seq: seq, PrevHash: o.prev, Hash: h, Entry: e})
	if err != nil {
		return err
	}
	if _, err := o.w.Write(append(b, '\n')); err != nil {
		return err
	}
	if err := o.w.Flush(); err != nil {
		return err
	}
	if err := o.f.Sync(); err != nil {
		return err
	}
	o.seq, o.prev = seq, h
	o.apply(e)
	return nil
}

// Head is the last record's sequence number and hash.
func (o *Observer) Head() (uint64, string) { return o.seq, o.prev }

// Close closes the log.
func (o *Observer) Close() error { return o.f.Close() }

// Consume reads every batch in the spool after the last one read, in order,
// and records it. A batch that does not validate is recorded as refused and
// none of its rows are; a missing run of batches is recorded as a gap. A row
// identical to the one already recorded for its key is not recorded again,
// so a batch written twice by the collector adds nothing. It returns the
// number of records appended.
func (o *Observer) Consume(spool string) (int, error) {
	seqs, err := ListBatches(spool)
	if err != nil {
		return 0, fmt.Errorf("spool: %w", err)
	}
	start := o.seq
	for _, n := range seqs {
		if n <= o.last {
			continue
		}
		b, err := ReadBatch(spool, n)
		if errors.Is(err, os.ErrNotExist) {
			continue // pruned since it was listed: the next batch records the gap
		}
		if n > o.last+1 {
			if err := o.append(Entry{Kind: KindGap, GapFrom: o.last + 1, GapTo: n - 1}); err != nil {
				return int(o.seq - start), err
			}
		}
		if err != nil {
			if err := o.append(Entry{Kind: KindRefused, BatchSeq: n, Detail: err.Error()}); err != nil {
				return int(o.seq - start), err
			}
			continue
		}
		at := b.CollectedAt.UTC()
		rows := 0
		for _, r := range b.Rows {
			e := Entry{Kind: KindRow, BatchSeq: n, CollectedAt: &at, Source: r.Source, Key: r.Key, Op: r.Op}
			k := keyString(r.Source, r.Key)
			if r.Op == OpDelete {
				if _, ok := o.hashes[k]; !ok {
					continue
				}
			} else {
				e.Fields, e.Truncated, e.FieldsSHA256 = r.Fields, r.Truncated, FieldsDigest(r.Fields)
				if o.hashes[k] == e.FieldsSHA256 {
					continue
				}
			}
			if err := o.append(e); err != nil {
				return int(o.seq - start), err
			}
			rows++
		}
		if err := o.append(Entry{Kind: KindBatch, BatchSeq: n, CollectedAt: &at, Rows: rows, Overflow: b.Overflow}); err != nil {
			return int(o.seq - start), err
		}
	}
	return int(o.seq - start), nil
}

const maxLogLine = 16 << 20

// ReadLog reads and verifies an observer log: each record's hash and the
// chain, that it starts with observer.start, and that every record is a
// known kind with the fields that kind needs.
func ReadLog(r io.Reader) ([]Record, error) { return readLog(r, false) }

// ReadLogFile reads and verifies the observer log at path.
func ReadLogFile(path string) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadLog(f)
}

func readLog(r io.Reader, emptyOK bool) ([]Record, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLogLine)
	var out []Record
	prev := chainlog.GenesisHash
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		want := uint64(len(out) + 1)
		var rec Record
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil {
			return nil, fmt.Errorf("observer log record %d: %w", want, err)
		}
		if rec.Seq != want || rec.PrevHash != prev {
			return nil, fmt.Errorf("observer log record %d: the chain is broken", want)
		}
		h, err := chainlog.Hash(rec.Seq, rec.PrevHash, rec.Entry)
		if err != nil {
			return nil, err
		}
		if h != rec.Hash {
			return nil, fmt.Errorf("observer log record %d: its hash does not match its content", want)
		}
		if err := checkEntry(rec.Entry, want == 1); err != nil {
			return nil, fmt.Errorf("observer log record %d: %w", want, err)
		}
		prev = rec.Hash
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("observer log: %w", err)
	}
	if len(out) == 0 && !emptyOK {
		return nil, errors.New("observer log: empty")
	}
	return out, nil
}

func checkEntry(e Entry, first bool) error {
	if first && e.Kind != KindStart {
		return errors.New("the first record is not observer.start")
	}
	switch e.Kind {
	case KindStart:
		if !hex64.MatchString(e.LabManifestSHA256) || !hex40.MatchString(e.LabCommit) || !hex64.MatchString(e.SourcesSHA256) {
			return errors.New("observer.start does not name the lab manifest, commit and sources")
		}
	case KindRow:
		r := Row{Source: e.Source, Key: e.Key, Op: e.Op, Fields: e.Fields, Truncated: e.Truncated}
		if err := r.validate(); err != nil {
			return err
		}
		if e.BatchSeq == 0 || e.CollectedAt == nil {
			return errors.New("a row does not name its batch")
		}
		if (e.Op == OpUpsert) != (e.FieldsSHA256 != "") || (e.Op == OpUpsert && FieldsDigest(e.Fields) != e.FieldsSHA256) {
			return errors.New("a row's fields digest does not match its fields")
		}
	case KindBatch, KindRefused:
		if e.BatchSeq == 0 {
			return fmt.Errorf("%s does not name its batch", e.Kind)
		}
	case KindGap:
		if e.GapFrom == 0 || e.GapTo < e.GapFrom {
			return errors.New("a gap with no range")
		}
	default:
		return fmt.Errorf("unknown kind %q", e.Kind)
	}
	return nil
}
