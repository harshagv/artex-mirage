package agent

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/chainlog"
	"github.com/harshagv/artex-mirage/internal/teams"
)

// Record kinds in a transcript.
const (
	RecStart  = "agent.start"
	RecAnswer = "answer" // one answer of the model
	RecTool   = "tool"   // one tool call, and what came of it
	RecEnd    = "agent.end"
)

// Outcomes of a tool call.
const (
	OutcomeOK       = "ok"
	OutcomeRefused  = "refused"   // by the runner: the server never saw it
	OutcomeError    = "error"     // by the server
	OutcomeTooLarge = "too_large" // it ran, and its result was not passed on
)

// Entry is one record's content. A tool's result is kept as its size and
// SHA-256, not its text: the text is in the evidence and finding logs, and
// may hold passwords an attacker tried. The model's own text is kept whole,
// and may repeat them, so a transcript is as private as the evidence log.
type Entry struct {
	At    time.Time `json:"at"`
	RunID string    `json:"run_id"`
	Kind  string    `json:"kind"`

	// agent.start
	Role   teams.Role `json:"role,omitempty"`
	Task   string     `json:"task,omitempty"`
	System string     `json:"system,omitempty"`
	Model  *ModelID   `json:"model,omitempty"`
	Tools  []string   `json:"tools,omitempty"`
	Limits *Limits    `json:"limits,omitempty"`

	Turn int `json:"turn,omitempty"`

	// answer
	Content  string `json:"content,omitempty"`
	Thinking string `json:"thinking,omitempty"`
	Calls    []Call `json:"calls,omitempty"`

	// tool
	Tool         string `json:"tool,omitempty"`
	Arguments    string `json:"arguments,omitempty"`
	Outcome      string `json:"outcome,omitempty"`
	ResultBytes  int    `json:"result_bytes,omitempty"`
	ResultSHA256 string `json:"result_sha256,omitempty"`
	// Made is what the call left behind: scenario runs, a finding filed,
	// a finding's new status, and a patch file with its SHA-256.
	Made []string `json:"made,omitempty"`

	// agent.end
	End       string   `json:"end,omitempty"`
	Report    string   `json:"report,omitempty"`
	Unseen    []string `json:"unseen_ids,omitempty"`
	ToolCalls int      `json:"tool_calls,omitempty"`

	Detail       string `json:"detail,omitempty"`
	PromptTokens int    `json:"prompt_tokens,omitempty"`
	OutputTokens int    `json:"output_tokens,omitempty"`
}

// Record is one line of a transcript.
type Record struct {
	Seq      uint64 `json:"seq"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
	Entry    Entry  `json:"entry"`
}

// Log is one run's transcript, in a new file of its own.
type Log struct {
	f    *chainlog.File
	seq  uint64
	prev string
}

// Create starts a transcript, refusing an existing file.
func Create(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("transcript: %w", err)
	}
	lf, err := chainlog.NewFile(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("transcript: %w", err)
	}
	return &Log{f: lf, prev: chainlog.GenesisHash}, nil
}

// Append writes one entry and flushes it to disk.
func (l *Log) Append(e Entry) error {
	e.At = e.At.UTC()
	// Hashed text must survive a JSON round trip (chainlog.RoundTripSafe).
	for _, s := range []*string{&e.Task, &e.Content, &e.Thinking, &e.Tool, &e.Arguments, &e.Report, &e.Detail} {
		*s, _ = chainlog.RoundTripSafe(*s)
	}
	e.Calls = slices.Clone(e.Calls) // the runner still uses its own
	for i := range e.Calls {
		e.Calls[i].Tool, _ = chainlog.RoundTripSafe(e.Calls[i].Tool)
		e.Calls[i].Arguments, _ = chainlog.RoundTripSafe(e.Calls[i].Arguments)
	}
	seq := l.seq + 1
	h, err := chainlog.Hash(seq, l.prev, e)
	if err != nil {
		return err
	}
	b, err := json.Marshal(Record{Seq: seq, PrevHash: l.prev, Hash: h, Entry: e})
	if err != nil {
		return err
	}
	if len(b) >= maxLine {
		return fmt.Errorf("transcript: record %d is %d bytes, more than can be read back", seq, len(b))
	}
	if err := l.f.Append(b); err != nil {
		return err
	}
	l.seq, l.prev = seq, h
	return nil
}

// Close closes the file.
func (l *Log) Close() error { return l.f.Close() }

// maxLine bounds one record: an answer is at most maxAnswer, and escaping
// can double it.
const maxLine = 3 * maxAnswer

// ReadLog reads and verifies a transcript: every hash, the chain, one run
// from its start, and nothing after its end. A run that was killed has no
// end, and is still a transcript of what it did.
func ReadLog(r io.Reader) ([]Record, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	var out []Record
	prev := chainlog.GenesisHash
	for sc.Scan() {
		want := uint64(len(out) + 1)
		var rec Record
		dec := json.NewDecoder(strings.NewReader(sc.Text()))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil {
			return nil, fmt.Errorf("transcript record %d: %w", want, err)
		}
		if rec.Seq != want || rec.PrevHash != prev {
			return nil, fmt.Errorf("transcript record %d: the chain is broken", want)
		}
		h, err := chainlog.Hash(rec.Seq, rec.PrevHash, rec.Entry)
		if err != nil {
			return nil, err
		}
		if h != rec.Hash {
			return nil, fmt.Errorf("transcript record %d: its hash does not match its content", want)
		}
		e := rec.Entry
		switch {
		case want == 1 && (e.Kind != RecStart || e.Model == nil || e.Limits == nil):
			return nil, errors.New("transcript: the first record does not start a run")
		case want > 1 && (e.Kind == RecStart || e.RunID != out[0].Entry.RunID):
			return nil, fmt.Errorf("transcript record %d: belongs to another run", want)
		case want > 1 && out[want-2].Entry.Kind == RecEnd:
			return nil, fmt.Errorf("transcript record %d: comes after the run's end", want)
		}
		prev = rec.Hash
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("transcript: %w", err)
	}
	if len(out) == 0 {
		return nil, errors.New("transcript: empty")
	}
	return out, nil
}

// ReadLogFile reads and verifies the transcript at path.
func ReadLogFile(path string) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadLog(f)
}
