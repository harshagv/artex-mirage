package observer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"time"
	"unicode/utf8"
)

// The spool is the only thing that crosses from B to C. The collector writes
// it; the observer reads it as untrusted input, because the values in it are
// ARTEX's, and ARTEX is under test.

const (
	// SpoolVersion is the batch format.
	SpoolVersion = 1
	// MaxBatchBytes bounds one batch file.
	MaxBatchBytes = 8 << 20
	// MaxBatchRows bounds the rows in one batch; a pass with more writes
	// several batches.
	MaxBatchRows = 4000
	// MaxValue bounds one observed value, in bytes. Longer values are cut
	// at a UTF-8 boundary and the column is listed in the row's truncated.
	MaxValue = 1024
	// maxKeyValue bounds one key value.
	maxKeyValue = 256
)

// Ops.
const (
	OpUpsert = "upsert"
	OpDelete = "delete"
)

// Batch is one spool file.
type Batch struct {
	Version     int       `json:"version"`
	Seq         uint64    `json:"seq"`
	CollectedAt time.Time `json:"collected_at"`
	Rows        []Row     `json:"rows"`
	// Overflow names sources that had more rows than one pass reads. For a
	// snapshot source, no deletion was inferred in that pass.
	Overflow []string `json:"overflow,omitempty"`
}

// Row is one observed change.
type Row struct {
	Source    string             `json:"source"`
	Key       []string           `json:"key"`
	Op        string             `json:"op"`
	Fields    map[string]*string `json:"fields,omitempty"` // every observed column; nil is SQL NULL
	Truncated []string           `json:"truncated,omitempty"`
}

// FieldsDigest is the SHA-256 of a row's fields, as JSON. A map of strings
// encodes deterministically (encoding/json sorts the keys).
func FieldsDigest(f map[string]*string) string {
	b, _ := json.Marshal(f) // a map[string]*string always marshals
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// keyString is a row's key as one string, for maps.
func keyString(source string, key []string) string {
	b, _ := json.Marshal(append([]string{source}, key...))
	return string(b)
}

var batchName = regexp.MustCompile(`^batch-([0-9]{20})\.json$`)

// BatchFile is a batch's file name.
func BatchFile(seq uint64) string { return fmt.Sprintf("batch-%020d.json", seq) }

// ListBatches returns the batch sequence numbers in dir, ascending. Other
// names are ignored.
func ListBatches(dir string) ([]uint64, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []uint64
	for _, e := range ents {
		m := batchName.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		n, err := strconv.ParseUint(m[1], 10, 64)
		if err != nil || n == 0 {
			continue
		}
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// ReadBatch reads and validates batch seq from dir. The file must be a
// regular file, not a link, within MaxBatchBytes, and a valid batch with
// that sequence number.
func ReadBatch(dir string, seq uint64) (*Batch, error) {
	path := filepath.Join(dir, BatchFile(seq))
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", fi.Name())
	}
	if fi.Size() > MaxBatchBytes {
		return nil, fmt.Errorf("%s is %d bytes, over %d", fi.Name(), fi.Size(), MaxBatchBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxBatchBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxBatchBytes {
		return nil, fmt.Errorf("%s grew past %d bytes while read", fi.Name(), MaxBatchBytes)
	}
	return ParseBatch(data, seq)
}

// ParseBatch decodes and validates one batch, which must have sequence
// number seq.
func ParseBatch(data []byte, seq uint64) (*Batch, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var b Batch
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("batch %d: %w", seq, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("batch %d: more than one JSON value", seq)
	}
	if err := b.validate(seq); err != nil {
		return nil, fmt.Errorf("batch %d: %w", seq, err)
	}
	return &b, nil
}

func (b *Batch) validate(seq uint64) error {
	switch {
	case b.Version != SpoolVersion:
		return fmt.Errorf("version %d, want %d", b.Version, SpoolVersion)
	case b.Seq != seq:
		return fmt.Errorf("says it is batch %d", b.Seq)
	case b.CollectedAt.IsZero():
		return errors.New("no collected_at")
	case len(b.Rows) > MaxBatchRows:
		return fmt.Errorf("%d rows, over %d", len(b.Rows), MaxBatchRows)
	case len(b.Rows) == 0 && len(b.Overflow) == 0:
		return errors.New("empty")
	}
	for _, name := range b.Overflow {
		if _, ok := source(name); !ok {
			return fmt.Errorf("overflow names unknown source %q", name)
		}
	}
	for i, r := range b.Rows {
		if err := r.validate(); err != nil {
			return fmt.Errorf("row %d: %w", i+1, err)
		}
	}
	return nil
}

func (r *Row) validate() error {
	s, ok := source(r.Source)
	if !ok {
		return fmt.Errorf("unknown source %q", r.Source)
	}
	if len(r.Key) != len(s.Key) {
		return fmt.Errorf("%s: key has %d values, want %d", s.Name, len(r.Key), len(s.Key))
	}
	for _, k := range r.Key {
		if k == "" || len(k) > maxKeyValue || !utf8.ValidString(k) {
			return fmt.Errorf("%s: a key value is empty, too long or not UTF-8", s.Name)
		}
	}
	switch r.Op {
	case OpDelete:
		if r.Fields != nil || r.Truncated != nil {
			return fmt.Errorf("%s: a delete carries fields", s.Name)
		}
		return nil
	case OpUpsert:
	default:
		return fmt.Errorf("%s: op %q", s.Name, r.Op)
	}
	if len(r.Fields) != len(s.Columns) {
		return fmt.Errorf("%s: %d fields, want %d", s.Name, len(r.Fields), len(s.Columns))
	}
	cols := make(map[string]bool, len(s.Columns))
	for _, c := range s.Columns {
		cols[c] = true
		if _, ok := r.Fields[c]; !ok {
			return fmt.Errorf("%s: no field %q", s.Name, c)
		}
	}
	// With as many fields as columns and every column present, there is no
	// other field.
	for c, v := range r.Fields {
		if v != nil && (len(*v) > MaxValue || !utf8.ValidString(*v)) {
			return fmt.Errorf("%s: field %q is too long or not UTF-8", s.Name, c)
		}
		if re := values[s.Name][c]; re != nil && (v == nil || !re.MatchString(*v)) {
			return fmt.Errorf("%s: field %q is not what the source allows", s.Name, c)
		}
	}
	for i, k := range s.Key {
		if v := r.Fields[k]; v == nil || *v != r.Key[i] {
			return fmt.Errorf("%s: key %q does not match its field", s.Name, k)
		}
	}
	seen := make(map[string]bool, len(r.Truncated))
	for _, c := range r.Truncated {
		if !cols[c] || seen[c] {
			return fmt.Errorf("%s: truncated names %q", s.Name, c)
		}
		seen[c] = true
	}
	return nil
}

// writeBatch writes b into dir atomically: a temporary file, synced, then
// renamed into place, then the directory synced.
func writeBatch(dir string, b *Batch) error {
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	if len(data) > MaxBatchBytes {
		return fmt.Errorf("batch %d would be %d bytes, over %d", b.Seq, len(data), MaxBatchBytes)
	}
	return writeAtomic(dir, BatchFile(b.Seq), data, 0o644)
}

func writeAtomic(dir, name string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(dir, ".tmp-"+name+"-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // a no-op once renamed
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
