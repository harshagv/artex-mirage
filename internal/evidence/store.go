// Package evidence is an append-only, hash-chained event log.
//
// Honeypot evidence is only worth as much as its integrity. Anyone who reaches
// the host can edit a plain log file, and nothing in the file would show it.
// A hash chain does not prevent that -- it makes it detectable: each record
// commits to its predecessor, so removing or altering one record breaks every
// link after it, and Verify reports where.
//
// What this does not claim: the chain is not a defence against an attacker who
// rewrites the whole file from the tampered point onward, because the head
// hash lives in the same file. Detecting that needs the head published
// somewhere the honeypot cannot write. The seam is documented rather than
// papered over; see docs/ARCHITECTURE.md.
package evidence

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/harshagv/artex-mirage/internal/chainlog"
	"github.com/harshagv/artex-mirage/internal/event"
)

// GenesisHash is the predecessor of the first record.
const GenesisHash = chainlog.GenesisHash

// Record is one line of the log: an event plus its position in the chain.
type Record struct {
	Seq      uint64      `json:"seq"`
	PrevHash string      `json:"prev_hash"`
	Hash     string      `json:"hash"`
	Event    event.Event `json:"event"`
}

// chainHash commits to the record's position and its event. Any change to
// either produces a different hash.
//
// The event is hashed as its JSON encoding. encoding/json sorts map keys, and
// Detail is map[string]string, so the encoding is deterministic for a given
// event -- which is why Detail is not map[string]any.
//
// The hashing itself lives in internal/chainlog, so the finding log and this
// log cannot drift apart on what a valid chain means. The byte layout is
// unchanged: logs written before that move still verify.
func chainHash(seq uint64, prevHash string, ev event.Event) (string, error) {
	return chainlog.Hash(seq, prevHash, ev)
}

// Store appends records to a file. Safe for concurrent use.
//
// Records are written one at a time, under mu, and flushed together: while
// one flush runs, the records written meanwhile wait for the next, and share
// it. Every service of the honeypot appends here, and with a flush for each
// record a client could time how busy the others were
// (docs/P4-RESEARCH.md).
type Store struct {
	// flush is held for one flush at a time. It is taken before mu, never
	// while holding it, so records can be written while the disk works.
	flush sync.Mutex

	mu      sync.Mutex
	f       file
	written mark   // the last record in the file
	durable mark   // the last one known to be on the disk
	undone  uint64 // how often written went back to durable
	why     error  // why it last did
	broken  error  // set for good when the file could not be put right
}

// file is what the store needs of *os.File, opened to append.
type file interface {
	io.WriteCloser
	Sync() error
	Truncate(size int64) error
}

// mark is a place in the log: after a record, and at what size of the file.
type mark struct {
	seq  uint64
	hash string
	size int64
}

// Open opens or creates the log at path and recovers the chain head by
// replaying what is already there. Opening a log whose chain is already broken
// fails: appending to it would bury the break under valid-looking records.
func Open(path string) (*Store, error) {
	if existing, err := os.Open(path); err == nil {
		defer existing.Close()
		seq, last, vErr := verify(existing)
		if vErr != nil {
			return nil, fmt.Errorf("refusing to append to %s: %w", path, vErr)
		}
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		fi, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, err
		}
		at := mark{seq, last, fi.Size()}
		return &Store{f: f, written: at, durable: at}, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	at := mark{0, GenesisHash, 0}
	return &Store{f: f, written: at, durable: at}, nil
}

// rawSuffix marks the base64 companion of a detail value whose original bytes
// could not survive JSON encoding.
const rawSuffix = "_raw_b64"

// preserveRawBytes keeps evidence lossless.
//
// Detail values come straight off a socket, so they are arbitrary bytes, not
// text. encoding/json silently replaces every invalid UTF-8 byte with U+FFFD,
// which means a binary payload or a non-UTF-8 command line would be recorded
// as a row of replacement characters -- corrupted by the very component whose
// job is to preserve it, with a valid hash over the corrupted version.
//
// Rather than reject or mangle it, the exact bytes are kept alongside in a
// "<key>_raw_b64" entry. The chain hashes the result, so the preserved bytes
// are covered by the same integrity guarantee as everything else.
//
// The event is copied: callers reuse their Detail maps, and an emulator is not
// expecting the evidence log to edit them.
func preserveRawBytes(ev event.Event) event.Event {
	var needs bool
	for _, v := range ev.Detail {
		if !utf8.ValidString(v) {
			needs = true
			break
		}
	}
	if !needs {
		return ev
	}

	detail := make(map[string]string, len(ev.Detail)+1)
	for k, v := range ev.Detail {
		if utf8.ValidString(v) || strings.HasSuffix(k, rawSuffix) {
			detail[k] = v
			continue
		}
		// The sanitised form is stored, not the raw bytes. This matters for
		// the chain, not only for tidiness: the hash is taken over
		// json(event), and json replaces invalid bytes on the way out. Were
		// the raw bytes left in the struct, the value hashed on write and the
		// value read back would differ, and every such record would verify as
		// tampered. Storing the sanitised string makes the record round-trip
		// stable by construction; the exact bytes live in the base64 copy.
		detail[k], _ = chainlog.RoundTripSafe(v)
		detail[k+rawSuffix] = base64.StdEncoding.EncodeToString([]byte(v))
	}
	ev.Detail = detail
	return ev
}

// Append writes one event and returns the record as stored.
//
// The record is flushed with Sync before Append returns. A honeypot that
// buffers evidence loses exactly the records that matter when the process is
// killed, which is a plausible end to an interesting session.
//
// An error means the record is not in the log. A disk that is full or fails
// leaves the log at its last good record, and the next Append continues from
// there: it must not chain to a record that is not on the disk, or follow
// half a line, because no later record would then verify.
func (s *Store) Append(ev event.Event) (Record, error) {
	rec, undone, err := s.write(ev)
	if err != nil {
		return Record{}, err
	}
	if err := s.settle(rec.Seq, undone); err != nil {
		return Record{}, fmt.Errorf("sync record: %w", err)
	}
	return rec, nil
}

// write puts the next record in the file, not yet flushed. It also returns
// how often the log had been undone, by which settle knows the record from a
// later one with the same number.
func (s *Store) write(ev event.Event) (Record, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken != nil {
		return Record{}, 0, s.broken
	}

	rec := Record{Seq: s.written.seq + 1, PrevHash: s.written.hash, Event: preserveRawBytes(ev)}
	hash, err := chainHash(rec.Seq, rec.PrevHash, rec.Event)
	if err != nil {
		return Record{}, 0, err
	}
	rec.Hash = hash

	line, err := json.Marshal(rec)
	if err != nil {
		return Record{}, 0, fmt.Errorf("marshal record: %w", err)
	}
	line = append(line, '\n')
	if _, err := s.f.Write(line); err != nil {
		// Part of the line may be there. The records before it are whole.
		s.cut(s.written)
		return Record{}, 0, fmt.Errorf("write record: %w", err)
	}
	s.written = mark{rec.Seq, rec.Hash, s.written.size + int64(len(line))}
	return rec, s.undone, nil
}

// settle returns once record seq is on the disk, or is known not to be.
func (s *Store) settle(seq, undone uint64) error {
	s.flush.Lock()
	defer s.flush.Unlock()

	s.mu.Lock()
	switch {
	case s.undone != undone:
		defer s.mu.Unlock()
		return s.why
	case s.durable.seq >= seq:
		s.mu.Unlock()
		return nil // the last flush took it along
	}
	upTo := s.written
	s.mu.Unlock()

	err := s.f.Sync()

	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.durable = upTo
		return nil
	}
	s.undo(err)
	return err
}

// undo takes the log back to its last good record after a failed flush.
// Nobody can say then which bytes reached the disk, and a second flush may
// report success without them, so every record since goes, those written
// during the flush included. The caller holds mu.
func (s *Store) undo(why error) {
	s.cut(s.durable)
	s.undone++
	s.why = why
}

// cut takes the file back to a mark. The caller holds mu.
func (s *Store) cut(to mark) {
	if err := s.f.Truncate(to.size); err != nil {
		s.broken = fmt.Errorf("the log could not be taken back to record %d after a failed write, so nothing more is added to it: %w", to.seq, err)
	}
	s.written = to
}

// Head reports the number of records on the disk and the chain head there. A
// record still being flushed is not counted: a head that is published must
// not name one that a power cut could take back.
func (s *Store) Head() (uint64, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.durable.seq, s.durable.hash
}

// Close flushes the records that still wait for it, and closes the file.
func (s *Store) Close() error {
	s.flush.Lock()
	defer s.flush.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken == nil && s.written != s.durable {
		if err := s.f.Sync(); err != nil {
			s.undo(err)
			return errors.Join(fmt.Errorf("sync the last records: %w", err), s.f.Close())
		}
		s.durable = s.written
	}
	return s.f.Close()
}

// HeadOf reports the number of records in a log and its chain head, without
// opening the log for writing.
//
// It verifies on the way through, because reporting a head from a log whose
// chain is already broken would hand the caller a pin that looks
// authoritative and is not. A log that does not exist yet has the genesis
// head and no records, which is a legitimate state to pin against.
func HeadOf(path string) (uint64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, GenesisHash, nil
		}
		return 0, "", err
	}
	defer f.Close()

	seq, head, err := verify(f)
	if err != nil {
		return seq, "", err
	}
	return seq, head, nil
}

// VerifyFile walks the log at path and returns the number of records verified.
func VerifyFile(path string) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n, _, err := verify(f)
	return n, err
}

// verify checks sequence continuity and every hash link, returning the record
// count and the chain head.
func verify(r io.Reader) (uint64, string, error) {
	return verifyEach(r, nil)
}

// ReadVerified walks the log once, verifying every record, and calls fn
// for each record only after it has verified. It returns the record count
// and the chain head. A reader that needs both the records and proof they
// are the logged ones should use this rather than HeadOf then Scan, which
// read the file twice and so cannot tell whether it changed in between.
func ReadVerified(path string, fn func(Record) error) (uint64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	return verifyEach(f, fn)
}

func verifyEach(r io.Reader, fn func(Record) error) (uint64, string, error) {
	sc := bufio.NewScanner(r)
	// Evidence lines hold attacker-supplied strings and can be long.
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)

	var (
		count uint64
		prev  = GenesisHash
	)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return count, prev, fmt.Errorf("record %d: malformed JSON: %w", count+1, err)
		}
		if rec.Seq != count+1 {
			return count, prev, fmt.Errorf("record %d: sequence is %d, want %d", count+1, rec.Seq, count+1)
		}
		if rec.PrevHash != prev {
			return count, prev, fmt.Errorf("record %d: prev_hash %s does not chain to %s", rec.Seq, rec.PrevHash, prev)
		}
		want, err := chainHash(rec.Seq, rec.PrevHash, rec.Event)
		if err != nil {
			return count, prev, fmt.Errorf("record %d: %w", rec.Seq, err)
		}
		if rec.Hash != want {
			return count, prev, fmt.Errorf("record %d: hash %s does not match its contents (want %s)", rec.Seq, rec.Hash, want)
		}
		count = rec.Seq
		prev = rec.Hash
		if fn != nil {
			if err := fn(rec); err != nil {
				return count, prev, err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return count, prev, fmt.Errorf("read log: %w", err)
	}
	return count, prev, nil
}
