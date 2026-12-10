package finding

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/harshagv/artex-mirage/internal/chainlog"
	"github.com/harshagv/artex-mirage/internal/teams"
)

// Kind is what an entry in the finding log records.
type Kind string

const (
	KindOpened     Kind = "finding.opened"
	KindTransition Kind = "finding.transition"
	KindNote       Kind = "finding.note"
)

// Entry is one line of the finding log.
//
// The log is append-only and chained for the same reason the evidence log is:
// a finding's history is the audit trail of the improvement loop, and a
// mutable status field would let an agent rewrite its own past. Current state
// is folded from the entries rather than stored, so there is no second copy to
// disagree with them.
type Entry struct {
	Kind      Kind       `json:"kind"`
	At        time.Time  `json:"at"`
	FindingID string     `json:"finding_id"`
	Actor     teams.Role `json:"actor"`

	// AgentID names the credential that acted, when one did. The role says
	// which team; this says which agent inside it, which is the question an
	// incident actually asks. It is empty for an in-process caller, such as
	// the emulator, because there is no agent to name.
	//
	// omitempty keeps records written before per-agent credentials hashing
	// exactly as they did, so an older log still verifies.
	AgentID string `json:"agent_id,omitempty"`

	Driver teams.MessageType `json:"driver"`
	From   Status            `json:"from,omitempty"`
	To     Status            `json:"to,omitempty"`
	Opened *Opened           `json:"opened,omitempty"`
	Text   string            `json:"text,omitempty"`

	// Remediation is set on a REMEDIATION_SUBMITTED transition.
	Remediation *Remediation `json:"remediation,omitempty"`

	// Sanitised records that some text in this entry was not valid UTF-8 and
	// was replaced. The exact bytes are not lost: they are in the evidence
	// log, under the finding's pin, where the store keeps a base64 copy.
	Sanitised bool `json:"sanitised,omitempty"`
}

// Record is an entry plus its position in the chain.
type Record struct {
	Seq      uint64 `json:"seq"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
	Entry    Entry  `json:"entry"`
}

// Store is an append-only, hash-chained finding log.
//
// It is the only writer in this service. Note what it cannot do: there is no
// method that touches the evidence log, emulator source or a test file. The
// spec's "Do not modify Team 1's tests to bypass failures" holds here because
// the writer has no way to express it, which is a stronger guarantee than a
// reviewed intention.
type Store struct {
	mu       sync.Mutex
	f        *os.File
	path     string
	seq      uint64
	lastHash string

	// state is the folded current state, kept in step with the log under the
	// same lock so a reader never sees a half-applied transition.
	state map[string]*Finding
}

// Open opens or creates the finding log, refusing a broken chain for the same
// reason the evidence store does: appending would bury the break under
// valid-looking links.
func Open(path string) (*Store, error) {
	if existing, err := os.Open(path); err == nil {
		defer existing.Close()
		if _, _, err := verify(existing); err != nil {
			return nil, fmt.Errorf("refusing to append to %s: %w", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}

	s := &Store{f: f, path: path, lastHash: chainlog.GenesisHash, state: map[string]*Finding{}}
	if err := s.replay(); err != nil {
		f.Close()
		return nil, err
	}
	return s, nil
}

// Load reads a finding log, verifying its chain, and returns every finding
// in it, folded, with the chain head. It never opens the log for writing,
// so a reader -- a report, a correlation -- cannot append to it or create
// it. A missing log is an error here, unlike for Open: a reader asked to
// read something that is not there should say so.
func Load(path string) ([]Finding, uint64, string, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, 0, "", err
	}
	s := &Store{path: path, lastHash: chainlog.GenesisHash, state: map[string]*Finding{}}
	if err := s.replay(); err != nil {
		return nil, 0, "", err
	}
	return s.List(), s.seq, s.lastHash, nil
}

// replay folds the log into current state and recovers the chain position.
func (s *Store) replay() error {
	recs, err := readAll(s.path)
	if err != nil {
		return err
	}
	for _, rec := range recs {
		if err := s.apply(rec.Entry); err != nil {
			return fmt.Errorf("replaying record %d: %w", rec.Seq, err)
		}
		s.seq = rec.Seq
		s.lastHash = rec.Hash
	}
	return nil
}

// apply folds one entry into state. It assumes the entry was validated when
// it was written; a replay that fails here means the log disagrees with the
// current rules, which is worth refusing rather than papering over.
func (s *Store) apply(e Entry) error {
	switch e.Kind {
	case KindOpened:
		if e.Opened == nil {
			return errors.New("finding.opened entry carries no description")
		}
		if _, exists := s.state[e.FindingID]; exists {
			return fmt.Errorf("finding %s opened twice", e.FindingID)
		}
		s.state[e.FindingID] = &Finding{
			ID:               e.FindingID,
			Status:           StatusDiscovery,
			SubmittedBy:      e.Actor,
			SubmittedByAgent: e.AgentID,
			CreatedAt:        e.At,
			UpdatedAt:        e.At,
			Opened:           *e.Opened,
			Target:           e.Opened.TargetOf(),
		}
	case KindTransition:
		f, ok := s.state[e.FindingID]
		if !ok {
			return fmt.Errorf("transition for unknown finding %s", e.FindingID)
		}
		f.Status = e.To
		f.UpdatedAt = e.At
		f.History = append(f.History, Transition{
			At: e.At, From: e.From, To: e.To, Actor: e.Actor, AgentID: e.AgentID,
			Driver: e.Driver, Reason: e.Text, Remediation: e.Remediation.clone(),
		})
	case KindNote:
		f, ok := s.state[e.FindingID]
		if !ok {
			return fmt.Errorf("note for unknown finding %s", e.FindingID)
		}
		f.UpdatedAt = e.At
		f.Notes = append(f.Notes, Note{At: e.At, Actor: e.Actor, AgentID: e.AgentID, Driver: e.Driver, Text: e.Text})
	default:
		return fmt.Errorf("unknown entry kind %q", e.Kind)
	}
	return nil
}

// Submit opens a new finding. Only a role permitted to emit FINDING_SUBMITTED
// may do so.
// Actor is who is acting: a role, and the agent credential it authenticated
// with when it has one.
//
// Two entry points exist for a reason worth stating. The plain Submit and
// Advance take a bare role and are what an in-process caller uses -- the
// emulator has no agent identity and inventing one would put a fiction in the
// audit trail. SubmitBy and AdvanceBy take an Actor and are what the MCP layer
// uses, where the role was established by a credential and the agent behind it
// is known.
type Actor struct {
	Role    teams.Role
	AgentID string
}

// Submit records a new finding from an in-process caller.
func (s *Store) Submit(actor teams.Role, o Opened) (string, error) {
	return s.SubmitBy(Actor{Role: actor}, o)
}

// SubmitBy records a new finding, naming the agent that submitted it.
func (s *Store) SubmitBy(by Actor, o Opened) (string, error) {
	actor := by.Role
	if !teams.MayEmit(actor, teams.MsgFindingSubmitted) {
		return "", fmt.Errorf("%w: %s may not submit findings (permitted: %s)",
			ErrNotPermitted, actor, joinRoles(teams.Emitters(teams.MsgFindingSubmitted)))
	}
	if strings.TrimSpace(o.Title) == "" {
		return "", errors.New("a finding needs a title")
	}
	if !ValidSeverity(o.Severity) {
		return "", fmt.Errorf("severity %q is not one of info, low, medium, high, critical", o.Severity)
	}
	if o.Target != "" && !ValidTarget(o.Target) {
		return "", fmt.Errorf("target %q is not one of emulator, artex-lab", o.Target)
	}
	if err := o.Evidence.Valid(); err != nil {
		return "", err
	}

	id, err := newID()
	if err != nil {
		return "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return id, s.appendLocked(Entry{
		Kind: KindOpened, At: time.Now().UTC(), FindingID: id,
		Actor: actor, AgentID: by.AgentID,
		Driver: teams.MsgFindingSubmitted, To: StatusDiscovery,
		Opened: &o,
	})
}

// Advance applies a message to a finding: a transition, or a note when the
// message is informational.
func (s *Store) Advance(id string, actor teams.Role, mt teams.MessageType, text string) (Status, error) {
	return s.AdvanceBy(id, Actor{Role: actor}, mt, text)
}

// AdvanceBy applies a message to a finding, naming the agent that sent it.
func (s *Store) AdvanceBy(id string, by Actor, mt teams.MessageType, text string) (Status, error) {
	actor := by.Role

	s.mu.Lock()
	defer s.mu.Unlock()

	f, ok := s.state[id]
	if !ok {
		return "", fmt.Errorf("no finding %q", id)
	}
	if mt == teams.MsgRemediationSubmitted {
		return "", fmt.Errorf("finding %s: %w", id, ErrRemediationRequired)
	}
	to, err := Next(f.Status, actor, mt)
	if err != nil {
		return "", fmt.Errorf("finding %s: %w", id, err)
	}

	now := time.Now().UTC()
	if IsInformational(mt) {
		return f.Status, s.appendLocked(Entry{
			Kind: KindNote, At: now, FindingID: id,
			Actor: actor, AgentID: by.AgentID, Driver: mt, Text: text,
		})
	}
	from := f.Status
	return to, s.appendLocked(Entry{
		Kind: KindTransition, At: now, FindingID: id,
		Actor: actor, AgentID: by.AgentID, Driver: mt,
		From: from, To: to, Text: text,
	})
}

// Remediate applies REMEDIATION_SUBMITTED with the record of what was done.
// The role check comes first, so a role that may not remediate learns that,
// not what a valid record would have looked like.
func (s *Store) Remediate(id string, by Actor, r Remediation, text string) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	f, ok := s.state[id]
	if !ok {
		return "", fmt.Errorf("no finding %q", id)
	}
	to, err := Next(f.Status, by.Role, teams.MsgRemediationSubmitted)
	if err != nil {
		return "", fmt.Errorf("finding %s: %w", id, err)
	}
	if err := r.ValidateFor(f.Opened.TargetOf(), f.Opened.Component); err != nil {
		return "", fmt.Errorf("finding %s: %w", id, err)
	}
	return to, s.appendLocked(Entry{
		Kind: KindTransition, At: time.Now().UTC(), FindingID: id,
		Actor: by.Role, AgentID: by.AgentID, Driver: teams.MsgRemediationSubmitted,
		From: f.Status, To: to, Text: text, Remediation: r.clone(),
	})
}

// appendLocked writes one entry and folds it in. The caller holds s.mu.
//
// State is folded only after the record is on disk and fsynced, so a write
// that fails leaves in-memory state matching the log rather than ahead of it.
func (s *Store) appendLocked(e Entry) error {
	rec := Record{Seq: s.seq + 1, PrevHash: s.lastHash, Entry: sanitiseEntry(e)}
	hash, err := chainlog.Hash(rec.Seq, rec.PrevHash, rec.Entry)
	if err != nil {
		return err
	}
	rec.Hash = hash

	line, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal record: %w", err)
	}
	if _, err := s.f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("write record: %w", err)
	}
	if err := s.f.Sync(); err != nil {
		return fmt.Errorf("sync record: %w", err)
	}

	// The sanitised entry is folded, not the caller's: in-memory state must
	// match what the log holds, or Get would return text the chain does not
	// cover.
	if err := s.apply(rec.Entry); err != nil {
		return fmt.Errorf("record %d is on disk but could not be applied: %w", rec.Seq, err)
	}
	s.seq = rec.Seq
	s.lastHash = rec.Hash
	return nil
}

// sanitiseEntry makes an entry safe to hash.
//
// Findings quote the honeypot's recorded traffic -- a reproduction step is an
// attacker's own command line, relayed by an agent. Those bytes are arbitrary,
// and chainlog.Hash is only round-trip stable for valid UTF-8: a record
// holding invalid bytes fails its own verification when read back, and Open
// then refuses the whole log. That turns one byte an attacker chose into a
// permanent denial of service on the finding log, reachable from the
// honeypot's socket.
//
// So every free-text field is made round-trip safe before hashing, and the
// entry records that it happened. Nothing is lost: the verbatim bytes are in
// the evidence log under this finding's pin, which is where a reader should
// look for them anyway.
func sanitiseEntry(e Entry) Entry {
	var changed bool
	fix := func(v string) string {
		out, did := chainlog.RoundTripSafe(v)
		changed = changed || did
		return out
	}
	fixAll := func(in []string) []string {
		if in == nil {
			return nil
		}
		out := make([]string, len(in))
		for i, v := range in {
			out[i] = fix(v)
		}
		return out
	}

	e.Text = fix(e.Text)
	e.FindingID = fix(e.FindingID)
	// An agent id comes from the operator's registry rather than from an
	// attacker, so this is belt and braces. It is here anyway because the
	// invariant worth holding is "no string in a record can break the chain",
	// not "no string we currently expect to be dangerous can".
	e.AgentID = fix(e.AgentID)
	if e.Opened != nil {
		// Copied, so a caller's struct is not edited underneath it.
		o := *e.Opened
		o.Title = fix(o.Title)
		o.Summary = fix(o.Summary)
		o.Component = fix(o.Component)
		o.Techniques = fixAll(o.Techniques)
		o.Reproduction = fixAll(o.Reproduction)
		o.Evidence.SessionIDs = fixAll(o.Evidence.SessionIDs)
		o.Evidence.Head = fix(o.Evidence.Head)
		e.Opened = &o
	}
	if e.Remediation != nil {
		r := *e.Remediation
		r.Commit = fix(r.Commit)
		r.FilesChanged = fixAll(r.FilesChanged)
		r.RootCause = fix(r.RootCause)
		r.Approach = fix(r.Approach)
		e.Remediation = &r
	}
	e.Sanitised = e.Sanitised || changed
	return e
}

// Get returns a copy of one finding.
func (s *Store) Get(id string) (Finding, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.state[id]
	if !ok {
		return Finding{}, false
	}
	return f.clone(), true
}

// List returns copies of every finding, most recently updated first.
func (s *Store) List() []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Finding, 0, len(s.state))
	for _, f := range s.state {
		out = append(out, f.clone())
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].UpdatedAt.After(out[j].UpdatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// clone deep-copies the slices so a caller cannot reach back into the store's
// state through a returned Finding.
func (f *Finding) clone() Finding {
	out := *f
	out.History = append([]Transition(nil), f.History...)
	for i := range out.History {
		out.History[i].Remediation = out.History[i].Remediation.clone()
	}
	out.Notes = append([]Note(nil), f.Notes...)
	out.Opened.Techniques = append([]string(nil), f.Opened.Techniques...)
	out.Opened.Reproduction = append([]string(nil), f.Opened.Reproduction...)
	out.Opened.Evidence.SessionIDs = append([]string(nil), f.Opened.Evidence.SessionIDs...)
	return out
}

// Head reports the number of records written and the current chain head.
func (s *Store) Head() (uint64, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seq, s.lastHash
}

// Close closes the log.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}

// VerifyFile checks a finding log's chain and reports how many records
// verified before any break.
func VerifyFile(path string) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n, _, err := verify(f)
	return n, err
}

// readAll reads and verifies the log, returning its records.
func readAll(path string) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var out []Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	prev := chainlog.GenesisHash
	var seq uint64
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return nil, fmt.Errorf("record %d: malformed JSON: %w", seq+1, err)
		}
		if err := checkRecord(rec, seq+1, prev); err != nil {
			return nil, err
		}
		seq, prev = rec.Seq, rec.Hash
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read log: %w", err)
	}
	return out, nil
}

// verify walks the chain without building state.
func verify(f *os.File) (uint64, string, error) {
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	prev := chainlog.GenesisHash
	var seq uint64
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return seq, prev, fmt.Errorf("record %d: malformed JSON: %w", seq+1, err)
		}
		if err := checkRecord(rec, seq+1, prev); err != nil {
			return seq, prev, err
		}
		seq, prev = rec.Seq, rec.Hash
	}
	if err := sc.Err(); err != nil {
		return seq, prev, fmt.Errorf("read log: %w", err)
	}
	return seq, prev, nil
}

func checkRecord(rec Record, wantSeq uint64, wantPrev string) error {
	if rec.Seq != wantSeq {
		return fmt.Errorf("record %d is numbered %d: records are missing or reordered", wantSeq, rec.Seq)
	}
	if rec.PrevHash != wantPrev {
		return fmt.Errorf("record %d chains to %s but its predecessor hashes to %s", rec.Seq, rec.PrevHash, wantPrev)
	}
	want, err := chainlog.Hash(rec.Seq, rec.PrevHash, rec.Entry)
	if err != nil {
		return err
	}
	if rec.Hash != want {
		return fmt.Errorf("record %d: hash %s does not match its contents (want %s)", rec.Seq, rec.Hash, want)
	}
	return nil
}

// newID returns a short, unguessable finding id. Unguessable matters a little:
// ids appear in messages between agents, and a predictable id invites a
// message aimed at a finding the sender has not been told about.
func newID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate finding id: %w", err)
	}
	return "F-" + base64.RawURLEncoding.EncodeToString(b[:]), nil
}
