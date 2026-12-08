package evidence

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/event"
)

// Session summarises one connection's records.
//
// Every string field that came from a client -- RemoteAddr, Users, Commands --
// is attacker-controlled. Nothing here sanitises it, because sanitising would
// destroy the evidence. Callers that forward it anywhere a reader might act on
// it are responsible for framing it as data; see internal/mcp/untrusted.go.
type Session struct {
	ID            string    `json:"id"`
	Service       string    `json:"service"`
	RemoteAddr    string    `json:"remote_addr"`
	FirstSeq      uint64    `json:"first_seq"`
	LastSeq       uint64    `json:"last_seq"`
	StartedAt     time.Time `json:"started_at"`
	EndedAt       time.Time `json:"ended_at"`
	Events        int       `json:"events"`
	AuthAttempts  int       `json:"auth_attempts"`
	Authenticated bool      `json:"authenticated"`
	Users         []string  `json:"users,omitempty"`
	Commands      []string  `json:"commands,omitempty"`
	Closed        bool      `json:"closed"`
}

// Scan walks the log and calls fn for each record in order. It stops at the
// first malformed line, returning how many records were read, because a log
// that stops parsing mid-way is a tampering signal rather than a nuisance.
func Scan(path string, fn func(Record) error) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)

	var n uint64
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return n, fmt.Errorf("record %d: malformed JSON: %w", n+1, err)
		}
		n = rec.Seq
		if err := fn(rec); err != nil {
			return n, err
		}
	}
	if err := sc.Err(); err != nil {
		return n, fmt.Errorf("read log: %w", err)
	}
	return n, nil
}

// Sessions groups the log into session summaries, most recent first.
//
// Records with no session id -- a connection refused at the concurrency limit,
// for instance -- are grouped under the empty id so they are not lost.
func Sessions(path string) ([]Session, error) {
	byID := map[string]*Session{}

	_, err := Scan(path, func(rec Record) error {
		ev := rec.Event
		s, ok := byID[ev.SessionID]
		if !ok {
			s = &Session{
				ID:         ev.SessionID,
				Service:    ev.Service,
				RemoteAddr: ev.RemoteAddr,
				FirstSeq:   rec.Seq,
				StartedAt:  ev.At,
			}
			byID[ev.SessionID] = s
		}
		s.LastSeq = rec.Seq
		s.EndedAt = ev.At
		s.Events++
		if s.RemoteAddr == "" {
			s.RemoteAddr = ev.RemoteAddr
		}

		switch ev.Kind {
		case event.KindAuthAttempt:
			s.AuthAttempts++
			if ev.Detail["accepted"] == "true" {
				s.Authenticated = true
			}
			if u := ev.Detail["user"]; u != "" {
				s.Users = appendUnique(s.Users, u, 32)
			}
		case event.KindSessionExec:
			if c := ev.Detail["command"]; c != "" {
				s.Commands = appendUnique(s.Commands, c, 64)
			}
		case event.KindSessionInput:
			if l := ev.Detail["line"]; l != "" {
				s.Commands = appendUnique(s.Commands, l, 64)
			}
		case event.KindSessionClose:
			s.Closed = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	out := make([]Session, 0, len(byID))
	for _, s := range byID {
		out = append(out, *s)
	}
	// Most recent first, with the sequence as a stable tiebreak.
	sort.Slice(out, func(i, j int) bool {
		if !out[i].EndedAt.Equal(out[j].EndedAt) {
			return out[i].EndedAt.After(out[j].EndedAt)
		}
		return out[i].LastSeq > out[j].LastSeq
	})
	return out, nil
}

// SessionEvents returns the records belonging to one session id.
func SessionEvents(path, sessionID string, limit int) ([]Record, error) {
	var out []Record
	_, err := Scan(path, func(rec Record) error {
		if rec.Event.SessionID != sessionID {
			return nil
		}
		if limit > 0 && len(out) >= limit {
			return nil
		}
		out = append(out, rec)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// appendUnique keeps a bounded, de-duplicated list. The cap matters: a client
// can send unlimited distinct commands, and an unbounded slice here would let
// it drive this process's memory from the far end of a socket.
func appendUnique(list []string, v string, max int) []string {
	for _, existing := range list {
		if existing == v {
			return list
		}
	}
	if len(list) >= max {
		return list
	}
	return append(list, v)
}

// ExportHead writes the current chain head to path, so the head lives
// somewhere other than the log it describes.
//
// This is what closes the gap documented in docs/ARCHITECTURE.md: the chain
// alone cannot detect a rewrite from the tamper point onward, because the head
// hash sits in the same file an attacker is editing. A head copied off-host --
// or merely to a file with different ownership -- turns that rewrite into a
// mismatch somebody can see.
func (s *Store) ExportHead(path string) error {
	seq, head := s.Head()
	doc := struct {
		Seq        uint64    `json:"seq"`
		Head       string    `json:"head"`
		ExportedAt time.Time `json:"exported_at"`
	}{seq, head, time.Now().UTC()}

	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(body, '\n'), 0o600)
}

// CheckHead verifies a log against a previously exported head. A log that
// verifies internally but disagrees with an exported head has been rewritten.
func CheckHead(logPath, headPath string) error {
	body, err := os.ReadFile(headPath)
	if err != nil {
		return err
	}
	var doc struct {
		Seq  uint64 `json:"seq"`
		Head string `json:"head"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("parse exported head: %w", err)
	}

	// Sequence 0 is the genesis case: the head was exported before any record
	// existed, so there is no record to look up and the expected head is the
	// genesis hash. Treating it like any other sequence raised a tamper alarm
	// on every freshly started honeypot -- and an integrity check that cries
	// wolf is worse than none, because an operator learns to dismiss it.
	if doc.Seq == 0 {
		if doc.Head != GenesisHash {
			return fmt.Errorf("exported head claims record 0 with hash %s, but an empty log's head is the genesis hash: the head file is not one this tool wrote", doc.Head)
		}
		var n uint64
		if _, err := Scan(logPath, func(Record) error { n++; return nil }); err != nil {
			return err
		}
		if n != 0 {
			// Not tampering: the head file is simply stale. Say which, so the
			// operator is not sent looking for an intruder.
			return fmt.Errorf("exported head is from before the first record, but the log now holds %d: re-export the head (it is stale, which is not the same as tampered)", n)
		}
		return nil
	}

	var (
		seqAt uint64
		found bool
		hash  string
	)
	if _, err := Scan(logPath, func(rec Record) error {
		if rec.Seq == doc.Seq {
			seqAt, hash, found = rec.Seq, rec.Hash, true
		}
		return nil
	}); err != nil {
		return err
	}

	if !found || seqAt != doc.Seq {
		return fmt.Errorf("exported head is at record %d, which the log no longer contains: the log has been truncated or rewritten", doc.Seq)
	}
	if hash != doc.Head {
		return fmt.Errorf("record %d hashes to %s but the exported head says %s: the log has been rewritten from at or before that point", doc.Seq, hash, doc.Head)
	}
	return nil
}
