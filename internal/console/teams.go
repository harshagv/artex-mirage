package console

import (
	"sort"
	"time"
	"unicode/utf8"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/teams"
)

// maxHistory bounds the agent execution history, and each team's section.
const maxHistory = 300

// maxText bounds a note or root cause on a page; the finding log has it all.
const maxText = 600

// Action is one thing a team did to a finding: submitting it, moving it
// through the lifecycle, or recording a note against it.
type Action struct {
	At          time.Time
	Finding     string
	Title       string
	Role        teams.Role
	Agent       string
	Driver      teams.MessageType
	From, To    finding.Status // From is empty for a submission
	Note        bool
	Text        string
	Remediation *finding.Remediation
}

// Submission reports whether the action opened the finding.
func (a Action) Submission() bool { return !a.Note && a.From == "" }

func clipText(s string) string {
	if len(s) <= maxText {
		return s
	}
	cut := maxText
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + " …"
}

// Actions lists every action in the finding log, newest first. Actions on
// one finding at the same moment are newest first too, by their order in
// its history; between findings, ties go by finding ID.
func Actions(fs []finding.Finding) []Action {
	var out []Action

	for _, f := range fs {
		base := Action{Finding: f.ID, Title: f.Opened.Title}
		a := base
		a.At, a.Role, a.Agent, a.Driver, a.To = f.CreatedAt.UTC(), f.SubmittedBy, f.SubmittedByAgent, teams.MsgFindingSubmitted, finding.StatusDiscovery
		out = append(out, a)
		for _, h := range f.History {
			a := base
			a.At, a.Role, a.Agent, a.Driver, a.From, a.To, a.Text, a.Remediation = h.At.UTC(), h.Actor, h.AgentID, h.Driver, h.From, h.To, clipText(h.Reason), h.Remediation
			if a.Remediation != nil {
				r := *a.Remediation
				r.RootCause, r.Approach = clipText(r.RootCause), clipText(r.Approach)
				a.Remediation = &r
			}
			out = append(out, a)
		}
		for _, n := range f.Notes {
			a := base
			a.At, a.Role, a.Agent, a.Driver, a.Note, a.Text = n.At.UTC(), n.Actor, n.AgentID, n.Driver, true, clipText(n.Text)
			out = append(out, a)
		}
	}
	// out is in each finding's own order; keep that order as the tiebreak.
	order := make([]int, len(out))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := out[order[i]], out[order[j]]
		switch {
		case !a.At.Equal(b.At):
			return a.At.After(b.At)
		case a.Finding != b.Finding:
			return a.Finding < b.Finding
		}
		return order[i] > order[j]
	})
	sorted := make([]Action, len(out))
	for i, k := range order {
		sorted[i] = out[k]
	}
	return sorted
}

// Owners are the roles whose message moves a finding on from s: the teams
// it is waiting for. It is read from the lifecycle itself (finding.Next), so
// it cannot drift from what the store will accept.
func Owners(s finding.Status) []teams.Role {
	var out []teams.Role
	for _, r := range teams.AllRoles {
		for _, mt := range teams.AllMessageTypes {
			// A note is accepted in any open state but moves nothing, so
			// sending one is not what the finding waits for.
			if _, err := finding.Next(s, r, mt); err == nil && !finding.IsInformational(mt) {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

// Task is an open finding and the team it is waiting for.
type Task struct {
	ID, Title string
	Severity  finding.Severity
	Target    finding.Target
	Status    finding.Status
	Owners    []string
	Since     time.Time // when it reached its status
	LastBy    string    // the last role and agent to act on it
}

// Ownership lists the open findings, longest waiting first.
func Ownership(fs []finding.Finding) []Task {
	var out []Task
	for _, f := range fs {
		if finding.Terminal(f.Status) {
			continue
		}
		t := Task{ID: f.ID, Title: f.Opened.Title, Severity: f.Opened.Severity, Target: f.Target, Status: f.Status, Since: f.CreatedAt.UTC(),
			LastBy: who(f.SubmittedBy, f.SubmittedByAgent)}
		if n := len(f.History); n > 0 {
			t.Since, t.LastBy = f.History[n-1].At.UTC(), who(f.History[n-1].Actor, f.History[n-1].AgentID)
		}
		for _, r := range Owners(f.Status) {
			t.Owners = append(t.Owners, roleLabel(r))
		}
		out = append(out, t)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Since.Before(out[j].Since) })
	return out
}

func who(r teams.Role, agent string) string {
	if agent == "" {
		return string(r)
	}
	return string(r) + " (" + agent + ")"
}

func roleLabel(r teams.Role) string {
	if l := teamLabel[r]; l != "" {
		return l
	}
	return string(r)
}

// Verification is one ruling on a fix: verification of the fix itself, or
// the regression testing after it.
type Verification struct {
	At             time.Time
	Finding, Title string
	Agent          string
	Stage          string // "verification" or "regression testing"
	Passed         bool
	Driver         teams.MessageType
	Commit         string // the remediation under test
	ARTEXCommit    string
}

// Verifications lists every ruling, newest first. A ruling is any
// transition out of VERIFICATION or REGRESSION_TESTING; it passed unless it
// sent the finding back to remediation.
func Verifications(fs []finding.Finding) []Verification {
	var out []Verification
	for _, f := range fs {
		var fix *finding.Remediation
		for _, h := range f.History {
			if h.Remediation != nil {
				fix = h.Remediation
			}
			var stage string
			switch h.From {
			case finding.StatusVerification:
				stage = "verification"
			case finding.StatusRegressionTesting:
				stage = "regression testing"
			default:
				continue
			}
			v := Verification{At: h.At.UTC(), Finding: f.ID, Title: f.Opened.Title, Agent: who(h.Actor, h.AgentID), Stage: stage,
				Passed: h.To != finding.StatusRemediation, Driver: h.Driver}
			if fix != nil {
				v.Commit, v.ARTEXCommit = fix.Commit, fix.ARTEXCommit
			}
			out = append(out, v)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out
}

// ByRole is the actions of one role, newest first, at most maxHistory.
func (s *Snapshot) ByRole(role string) []Action {
	var out []Action
	for _, a := range s.Actions {
		if string(a.Role) == role {
			out = append(out, a)
			if len(out) == maxHistory {
				break
			}
		}
	}
	return out
}

// History is the latest maxHistory actions.
func (s *Snapshot) History() []Action {
	if len(s.Actions) > maxHistory {
		return s.Actions[:maxHistory]
	}
	return s.Actions
}
