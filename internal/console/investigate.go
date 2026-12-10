package console

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/correlate"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/observer"
)

// maxMoments bounds the cross-system timeline.
const maxMoments = 400

// Source names where a moment on the timeline came from.
const (
	SrcScenario = "scenario"
	SrcHoneypot = "honeypot"
	SrcTeam     = "team"
	SrcObserver = "observer"
	SrcARTEX    = "ARTEX"
)

// Moment is one entry on the cross-system timeline. What is built here, in
// words, around values that came from logs; the template escapes all of it.
type Moment struct {
	At     time.Time
	Source string
	What   string
	Ref    string // the run, session, finding, task or batch it is about
	Alarm  bool   // a failure, a refusal, a gap, traffic no run explains
}

// ObserverEvent is one record of the observer log other than a row: the
// observer's own account of what it collected, and what it refused.
type ObserverEvent struct {
	Seq   uint64
	At    time.Time
	Kind  string
	What  string
	Alarm bool
}

// Fix is one remediation of a finding and the rulings made on it.
type Fix struct {
	At          time.Time
	Agent       string
	Commit      string
	ARTEXCommit string
	Files       int
	Rulings     []Verification // oldest first
}

// Case is one finding as an investigation sees it: what the correlation
// joined it to, and how it was remediated.
type Case struct {
	correlate.Finding
	Fixes  []Fix
	Closed time.Time // when it reached CLOSED or REJECTED; zero if open
}

// observerEvents reads the observer log's own events.
func observerEvents(recs []observer.Record) []ObserverEvent {
	var out []ObserverEvent
	for _, r := range recs {
		e := r.Entry
		ev := ObserverEvent{Seq: r.Seq, At: e.At.UTC(), Kind: e.Kind}
		switch e.Kind {
		case observer.KindStart:
			ev.What = fmt.Sprintf("observer started under lab manifest %s, ARTEX commit %s", short16(e.LabManifestSHA256), short16(e.LabCommit))
		case observer.KindBatch:
			ev.What = fmt.Sprintf("batch %d: %d row(s)", e.BatchSeq, e.Rows)
			if len(e.Overflow) > 0 {
				ev.What += "; over its cap, not fully read: " + strings.Join(e.Overflow, ", ")
				ev.Alarm = true
			}
		case observer.KindGap:
			ev.What, ev.Alarm = fmt.Sprintf("batches %d to %d are missing from the spool", e.GapFrom, e.GapTo), true
		case observer.KindRefused:
			ev.What, ev.Alarm = "batch refused: "+clipText(e.Detail), true
		default:
			continue // rows: ARTEX's records, shown as its tasks and findings
		}
		out = append(out, ev)
	}
	return out
}

func short16(s string) string {
	if len(s) > 16 {
		return s[:16]
	}
	return s
}

// madeBy says, in words, what the correlation says caused a session.
func madeBy(s correlate.Session) (string, bool) {
	switch {
	case s.Run != "":
		return "run " + s.Run, false
	case len(s.Candidates) > 0:
		return "ambiguous between runs " + strings.Join(s.Candidates, ", "), true
	case s.ARTEXTask != "":
		return "ARTEX task " + s.ARTEXTask, false
	case len(s.TaskCandidates) > 0:
		return "ambiguous between ARTEX tasks " + strings.Join(s.TaskCandidates, ", "), true
	case s.FromSandbox:
		return "ARTEX's sandbox, during no task", true
	}
	return "no run: traffic nothing here explains", true
}

// Timeline merges every source, newest first, at most maxMoments.
func Timeline(s *Snapshot) []Moment {
	var out []Moment
	add := func(m Moment) { m.At = m.At.UTC(); out = append(out, m) }
	r := &s.Report
	for _, run := range r.Runs {
		target := "honeypot lab"
		if run.LabManifestSHA256 != "" {
			target = "ARTEX lab"
		}
		add(Moment{At: run.Started, Source: SrcScenario, Ref: run.RunID, What: fmt.Sprintf("scenario %s started against the %s", run.ScenarioID, target)})
		switch {
		case !run.Finished:
			// No end: it was stopped, or is still running.
		case run.Passed:
			add(Moment{At: run.Ended, Source: SrcScenario, Ref: run.RunID, What: fmt.Sprintf("scenario %s passed; %d session(s)", run.ScenarioID, len(run.Sessions))})
		default:
			add(Moment{At: run.Ended, Source: SrcScenario, Ref: run.RunID, What: fmt.Sprintf("scenario %s failed; %d session(s)", run.ScenarioID, len(run.Sessions)), Alarm: true})
		}
	}
	for _, ss := range r.Sessions {
		by, alarm := madeBy(ss)
		what := fmt.Sprintf("%s session from %s, made by %s", ss.Service, ss.RemoteAddr, by)
		if ss.AuthAttempts > 0 {
			what += fmt.Sprintf("; %d login attempt(s), ", ss.AuthAttempts)
			if ss.Authenticated {
				what += "one accepted"
			} else {
				what += "all refused"
			}
		}
		add(Moment{At: ss.Started, Source: SrcHoneypot, Ref: ss.ID, What: what, Alarm: alarm})
	}
	for _, a := range s.Actions {
		m := Moment{At: a.At, Source: SrcTeam, Ref: a.Finding}
		actor := who(a.Role, a.Agent)
		switch {
		case a.Note:
			m.What = fmt.Sprintf("%s noted %s", actor, a.Driver)
		case a.Submission():
			m.What = fmt.Sprintf("%s submitted a finding", actor)
		case a.Remediation != nil:
			m.What = fmt.Sprintf("%s submitted fix %s", actor, short16(a.Remediation.Commit))
		default:
			m.What = fmt.Sprintf("%s moved it %s → %s (%s)", actor, a.From, a.To, a.Driver)
			m.Alarm = (a.From == finding.StatusVerification || a.From == finding.StatusRegressionTesting) && a.To == finding.StatusRemediation
		}
		add(m)
	}
	for _, e := range s.Observer {
		add(Moment{At: e.At, Source: SrcObserver, Ref: fmt.Sprintf("record %d", e.Seq), What: e.What, Alarm: e.Alarm})
	}
	if r.ARTEX != nil {
		for _, t := range r.ARTEX.Tasks {
			add(Moment{At: t.Created, Source: SrcARTEX, Ref: "task " + t.ID, What: fmt.Sprintf("ARTEX created task %q", t.Name)})
			if t.Ended != nil {
				add(Moment{At: *t.Ended, Source: SrcARTEX, Ref: "task " + t.ID,
					What: fmt.Sprintf("ARTEX task ended %s: %d tool call(s), %d model call(s), %d error(s)", t.Status, t.Usage.ToolCalls, t.Usage.ModelCalls, t.Usage.Errors)})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	if len(out) > maxMoments {
		out = out[:maxMoments]
	}
	return out
}

// fixesOf is a finding's remediations, each with the rulings made on it:
// every transition out of VERIFICATION or REGRESSION_TESTING belongs to the
// latest fix before it, and passed unless it sent the finding back to
// remediation. It also says when the finding was closed or rejected.
func fixesOf(f finding.Finding) ([]Fix, time.Time) {
	var fixes []Fix
	var closed time.Time
	for _, h := range f.History {
		if h.Remediation != nil {
			fixes = append(fixes, Fix{At: h.At.UTC(), Agent: who(h.Actor, h.AgentID), Commit: h.Remediation.Commit,
				ARTEXCommit: h.Remediation.ARTEXCommit, Files: len(h.Remediation.FilesChanged)})
		}
		var stage string
		switch h.From {
		case finding.StatusVerification:
			stage = "verification"
		case finding.StatusRegressionTesting:
			stage = "regression testing"
		}
		if stage != "" && len(fixes) > 0 {
			fx := &fixes[len(fixes)-1]
			fx.Rulings = append(fx.Rulings, Verification{At: h.At.UTC(), Finding: f.ID, Title: f.Opened.Title, Agent: who(h.Actor, h.AgentID), Stage: stage,
				Passed: h.To != finding.StatusRemediation, Driver: h.Driver, Commit: fx.Commit, ARTEXCommit: fx.ARTEXCommit})
		}
		if finding.Terminal(h.To) {
			closed = h.At.UTC()
		}
	}
	return fixes, closed
}

// Cases joins each correlated finding to its remediation history.
func Cases(s *Snapshot) []Case {
	byID := map[string]finding.Finding{}
	for _, f := range s.Findings {
		byID[f.ID] = f
	}
	var out []Case
	for _, cf := range s.Report.Findings {
		c := Case{Finding: cf}
		c.Fixes, c.Closed = fixesOf(byID[cf.ID])
		out = append(out, c)
	}
	return out
}
