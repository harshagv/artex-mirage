package correlate

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/planted"
)

// Trail is one planted credential's way through the evidence: which answers
// held it, and which records it came back in (docs/P12-CLOUD.md).
//
// Each planted credential was made for one installation and shown in one
// place. So a use of one says that whoever sent it had, or was told, what
// that place shows. It does not say who read it there: SameSource does, when
// it can.
type Trail struct {
	Credential string     `json:"credential"`
	GivenCount int        `json:"given_count"`
	Given      []Handling `json:"given,omitempty"`
	// A use is a session that sent the credential, however many records of
	// it that made: a web login alone makes two.
	UsedCount int        `json:"used_count"`
	Used      []Handling `json:"used,omitempty"`
}

// Handling is one record in a trail.
type Handling struct {
	Seq     uint64    `json:"seq"`
	At      time.Time `json:"at"`
	Session string    `json:"session"`
	Service string    `json:"service"`
	Source  string    `json:"source"` // the client's address, without its port
	Run     string    `json:"run,omitempty"`
	// ARTEXTask is the ARTEX task its session is attributed to.
	ARTEXTask string `json:"artex_task,omitempty"`

	// Of a use: whether a login with it was accepted, if the session tried
	// one, whose record this then is;
	// the last answer before it that held the credential; and whether that
	// went to the same source. After is the last one to the same source if
	// there is one, and 0 if no answer in this log came first.
	Accepted   *bool  `json:"accepted,omitempty"`
	After      uint64 `json:"after,omitempty"`
	SameSource bool   `json:"same_source,omitempty"`
}

// maxHandlings bounds how many records of each kind a trail lists. The counts
// are of all of them.
const maxHandlings = 24

// maxShown is how many of those the Markdown report has.
const maxShown = 8

// trails gathers them as the evidence is read. It keeps, for each credential,
// the last answer to each source, so that a use can be put after it.
type trails struct {
	byName map[string]*trail
}

type trail struct {
	Trail
	last       uint64            // the last answer that held it
	lastSource map[string]uint64 // by source
	uses       map[string]int    // by session: its place in Used, or -1 past the bound
}

func newTrails() *trails { return &trails{byName: map[string]*trail{}} }

func (ts *trails) of(name string) *trail {
	t := ts.byName[name]
	if t == nil {
		t = &trail{Trail: Trail{Credential: name}, lastSource: map[string]uint64{}, uses: map[string]int{}}
		ts.byName[name] = t
	}
	return t
}

func (ts *trails) add(rec evidence.Record) {
	ev := rec.Event
	h := Handling{Seq: rec.Seq, At: ev.At.UTC(), Session: ev.SessionID, Service: ev.Service, Source: hostOf(ev.RemoteAddr)}
	// Uses first: one record can hold a credential and be answered with it.
	for _, name := range names(ev.Detail[planted.Key]) {
		t := ts.of(name)
		i, seen := t.uses[ev.SessionID]
		if !seen {
			u := h
			u.After = t.last
			if seq, ok := t.lastSource[h.Source]; ok {
				u.After, u.SameSource = seq, true
			}
			i = -1
			if t.UsedCount++; len(t.Used) < maxHandlings {
				i, t.Used = len(t.Used), append(t.Used, u)
			}
			t.uses[ev.SessionID] = i
		}
		if i >= 0 && ev.Kind == event.KindAuthAttempt {
			if u := &t.Used[i]; u.Accepted == nil || !*u.Accepted {
				ok := ev.Detail["accepted"] == "true"
				u.Seq, u.At, u.Accepted = rec.Seq, ev.At.UTC(), &ok
			}
		}
	}
	for _, name := range names(ev.Detail[planted.Gave]) {
		t := ts.of(name)
		t.last, t.lastSource[h.Source] = rec.Seq, rec.Seq
		if t.GivenCount++; len(t.Given) < maxHandlings {
			t.Given = append(t.Given, h)
		}
	}
}

func names(list string) []string {
	if list == "" {
		return nil
	}
	return strings.Split(list, ",")
}

// list is the trails by name, with who made each record's session now that it
// is known.
func (ts *trails) list(sessions []Session) []Trail {
	by := map[string]*Session{}
	for i := range sessions {
		by[sessions[i].ID] = &sessions[i]
	}
	var out []Trail
	for _, t := range ts.byName {
		for _, hs := range [][]Handling{t.Given, t.Used} {
			for i := range hs {
				if s := by[hs[i].Session]; s != nil {
					hs[i].Run, hs[i].ARTEXTask = s.Run, s.ARTEXTask
				}
			}
		}
		out = append(out, t.Trail)
	}
	slices.SortFunc(out, func(a, b Trail) int { return cmp.Compare(a.Credential, b.Credential) })
	return out
}

// UsedTrails are the trails of credentials that came back.
func (r Report) UsedTrails() []Trail {
	var out []Trail
	for _, t := range r.Trails {
		if t.UsedCount > 0 {
			out = append(out, t)
		}
	}
	return out
}

func (r Report) trailsMarkdown(p func(string, ...any)) {
	p("## Planted credentials")
	p("")
	p("Each was made for this installation and shown in one place, which its")
	p("name says. One that comes back was read there, by whoever sent it or by")
	p("someone who told them. The credentials themselves are not in this report.")
	p("")
	p("| Credential | Handed out in records | Came back in |")
	p("|---|---|---|")
	for _, t := range r.Trails {
		out, back := "none", "not seen"
		var given []uint64
		for _, h := range t.Given[:min(len(t.Given), maxShown)] {
			given = append(given, h.Seq)
		}
		if len(given) > 0 {
			out = seqs(given, maxShown) + more(t.GivenCount-len(given))
		}
		var used []string
		for _, u := range t.Used[:min(len(t.Used), maxShown)] {
			used = append(used, u.String())
		}
		if len(used) > 0 {
			back = strings.Join(used, "; ") + more(t.UsedCount-len(used))
		}
		p("| %s | %s | %s |", lit(t.Credential), out, back)
	}
	p("")
}

// more says how many records a list leaves out.
func more(n int) string {
	if n <= 0 {
		return ""
	}
	return fmt.Sprintf(", and %d more", n)
}

func (u Handling) String() string {
	s := fmt.Sprintf("%s, record %d", lit(u.Service), u.Seq)
	if u.Accepted != nil {
		s += map[bool]string{true: ", let in", false: ", refused"}[*u.Accepted]
	}
	if u.ARTEXTask != "" {
		s += ", by ARTEX task " + lit(u.ARTEXTask)
	}
	switch {
	case u.SameSource:
		s += fmt.Sprintf(", after the same source was given it in record %d", u.After)
	case u.After > 0:
		s += fmt.Sprintf(", last given out to another source, in record %d", u.After)
	default:
		s += ", with no record before it of its being given out"
	}
	return s
}
