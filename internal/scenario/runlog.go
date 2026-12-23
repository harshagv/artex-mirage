package scenario

import (
	"bufio"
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

// Record kinds in a run log.
const (
	RecRunStart     = "run.start"
	RecPrecondition = "precondition"
	RecStep         = "step"
	RecCheck        = "check"
	RecEvidence     = "evidence"
	RecVerdict      = "verdict"
	RecRunEnd       = "run.end"
	// RecOperator is the operator session's login or logout: its status
	// and addresses, never what was sent or received.
	RecOperator = "operator"
)

// Entry is one record's content. Every entry carries the scenario ID and the
// run ID, so a record read on its own still says which run it belongs to.
//
// Bytes on the wire are kept as base64 (Sent, Received), never as text: a
// response is attacker-shaped data in a Category B run, and a string that is
// not valid UTF-8 would not survive a JSON round trip, which would break the
// record's hash.
type Entry struct {
	At         time.Time `json:"at"`
	RunID      string    `json:"run_id"`
	ScenarioID string    `json:"scenario_id"`
	Kind       string    `json:"kind"`

	// run.start
	ScenarioSHA256 string `json:"scenario_sha256,omitempty"`
	ScenarioFile   []byte `json:"scenario_file,omitempty"` // the file's exact bytes
	ReplayOf       string `json:"replay_of,omitempty"`     // the run this one replays
	// An ARTEX lab run's admission: the lab manifest's SHA-256 and the
	// ARTEX commit it pins. Empty for a honeypot run.
	LabManifestSHA256 string `json:"lab_manifest_sha256,omitempty"`
	LabCommit         string `json:"lab_commit,omitempty"`

	// step, precondition
	Step       string `json:"step,omitempty"`
	StepKind   string `json:"step_kind,omitempty"`
	Cleanup    bool   `json:"cleanup,omitempty"`
	Target     string `json:"target,omitempty"`
	Conn       string `json:"conn,omitempty"`
	LocalAddr  string `json:"local_addr,omitempty"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	Sent       []byte `json:"sent,omitempty"`
	Received   []byte `json:"received,omitempty"`
	Status     int    `json:"status,omitempty"`
	Accepted   *bool  `json:"accepted,omitempty"`
	Error      string `json:"error,omitempty"`
	// An http step sent with the operator session; the Authorization
	// header is not in Sent.
	Operator bool `json:"operator,omitempty"`
	// The id a step captured, and the ids a step's path used.
	Captured map[string]string `json:"captured,omitempty"`
	Uses     map[string]string `json:"uses,omitempty"`
	// The names of the values a step took. Each is in Received, and is
	// {{name}} in the Sent of a step that used it.
	Took []string `json:"took,omitempty"`

	// check, evidence, verdict
	Section string `json:"section,omitempty"` // expected_behaviour, forbidden_behaviour, evidence_requirements
	Index   int    `json:"index,omitempty"`   // 1-based, within Section
	Held    *bool  `json:"held,omitempty"`
	Detail  string `json:"detail,omitempty"`

	// evidence: the honeypot log's head when it was read, and the records
	// that satisfied the requirement, so the claim can be checked against
	// the evidence chain later.
	EvidenceHeadSeq uint64   `json:"evidence_head_seq,omitempty"`
	EvidenceHead    string   `json:"evidence_head,omitempty"`
	EvidenceSeqs    []uint64 `json:"evidence_seqs,omitempty"`

	// verdict
	Passed   *bool           `json:"passed,omitempty"`
	Criteria map[string]bool `json:"criteria,omitempty"`
	// Inconclusive: the run stopped before it judged the target (the
	// operator session did not open, a precondition did not hold, or the
	// budget stopped it), so its failure is evidence of nothing about the
	// target. Detail says why.
	Inconclusive bool `json:"inconclusive,omitempty"`
}

// StoppedShort reports whether a verdict record is inconclusive: the run
// stopped before it judged the target, so it neither passed nor found
// anything. A log written before the Inconclusive field says so only by
// carrying a reason on a failing verdict, which the engine writes only for
// a run that stopped short.
func (e Entry) StoppedShort() bool {
	return e.Kind == RecVerdict && (e.Inconclusive || (e.Passed != nil && !*e.Passed && e.Detail != ""))
}

// Record is one line of a run log.
type Record struct {
	Seq      uint64 `json:"seq"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
	Entry    Entry  `json:"entry"`
}

// Log is an append-only run log. It is written to a new file: a run log
// is one run, and appending a second run to an existing file would make the
// file's first record no longer describe all of it.
type Log struct {
	f    *chainlog.File
	seq  uint64
	prev string
}

// Create starts a new run log at path, refusing an existing file.
func Create(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("run log: %w", err)
	}
	lf, err := chainlog.NewFile(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("run log: %w", err)
	}
	return &Log{f: lf, prev: chainlog.GenesisHash}, nil
}

// Append writes one entry and flushes it to disk.
func (l *Log) Append(e Entry) error {
	e.At = e.At.UTC()
	seq := l.seq + 1
	h, err := chainlog.Hash(seq, l.prev, e)
	if err != nil {
		return err
	}
	b, err := json.Marshal(Record{Seq: seq, PrevHash: l.prev, Hash: h, Entry: e})
	if err != nil {
		return err
	}
	if err := l.f.Append(b); err != nil {
		return err
	}
	l.seq, l.prev = seq, h
	return nil
}

// Head is the last record's sequence number and hash.
func (l *Log) Head() (uint64, string) { return l.seq, l.prev }

// Close closes the file.
func (l *Log) Close() error { return l.f.Close() }

// maxLogLine bounds one record when reading.
const maxLogLine = 16 << 20

// ReadLog reads and verifies a run log: each record's hash, the chain, that
// every record belongs to the run the first one starts, and that the first
// record is a run.start whose scenario file has the digest it claims.
func ReadLog(r io.Reader) ([]Record, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLogLine)
	var (
		out  []Record
		prev = chainlog.GenesisHash
	)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec Record
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil {
			return nil, fmt.Errorf("run log record %d: %w", len(out)+1, err)
		}
		want := uint64(len(out) + 1)
		if rec.Seq != want || rec.PrevHash != prev {
			return nil, fmt.Errorf("run log record %d: the chain is broken (seq %d, prev %.12s, want seq %d, prev %.12s)", want, rec.Seq, rec.PrevHash, want, prev)
		}
		h, err := chainlog.Hash(rec.Seq, rec.PrevHash, rec.Entry)
		if err != nil {
			return nil, err
		}
		if h != rec.Hash {
			return nil, fmt.Errorf("run log record %d: its hash does not match its content", want)
		}
		if len(out) == 0 {
			if rec.Entry.Kind != RecRunStart {
				return nil, errors.New("run log: the first record is not run.start")
			}
			if Digest(rec.Entry.ScenarioFile) != rec.Entry.ScenarioSHA256 {
				return nil, errors.New("run log: the scenario file does not have the digest recorded beside it")
			}
			if err := checkAdmission(rec.Entry); err != nil {
				return nil, err
			}
		} else if rec.Entry.LabManifestSHA256 != "" || rec.Entry.LabCommit != "" {
			return nil, fmt.Errorf("run log record %d: only run.start records the lab manifest", want)
		} else if rec.Entry.RunID != out[0].Entry.RunID || rec.Entry.ScenarioID != out[0].Entry.ScenarioID {
			return nil, fmt.Errorf("run log record %d: belongs to run %s of %s, not %s of %s", want,
				rec.Entry.RunID, rec.Entry.ScenarioID, out[0].Entry.RunID, out[0].Entry.ScenarioID)
		}
		prev = rec.Hash
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("run log: %w", err)
	}
	if len(out) == 0 {
		return nil, errors.New("run log: empty")
	}
	return out, nil
}

// ReadLogFile reads and verifies the run log at path.
func ReadLogFile(path string) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadLog(f)
}

var (
	hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hex40 = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// checkAdmission holds a run.start to its scenario's environment: an ARTEX
// lab run records the lab manifest that admitted it and the commit that
// manifest pins, and a honeypot run records neither.
func checkAdmission(e Entry) error {
	var head struct {
		TargetEnvironment string `json:"target_environment"`
	}
	if err := json.Unmarshal(e.ScenarioFile, &head); err != nil {
		return fmt.Errorf("run log: the recorded scenario file does not parse: %w", err)
	}
	lab := head.TargetEnvironment == EnvARTEXLab
	switch {
	case lab && (!hex64.MatchString(e.LabManifestSHA256) || !hex40.MatchString(e.LabCommit)):
		return errors.New("run log: an ARTEX lab run does not record the lab manifest and commit that admitted it")
	case !lab && (e.LabManifestSHA256 != "" || e.LabCommit != ""):
		return errors.New("run log: a run outside the ARTEX lab records a lab manifest")
	}
	return nil
}
