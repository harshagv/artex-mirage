// Package correlate joins what the platform recorded about one attack:
// scenario runs (what was sent), honeypot sessions (what the emulators saw),
// ATT&CK techniques (what that looks like), and findings (what was concluded).
//
// # How things are joined
//
//   - A session belongs to a run when the session's remote address is one of
//     the run's own local addresses, and the session started inside the
//     run's time window, widened by Slack. Ports are reused, so the address
//     alone is not enough, and the window alone is not either.
//   - A run whose connections from that address all went to other services is
//     ruled out. Runs that follow each other closely can be given the same
//     port, and the slack makes their windows overlap.
//   - A session that matches more than one run is ambiguous and attributed to
//     none of them. Guessing would put one run's evidence under another.
//   - A session that matches no run is traffic from somewhere else. In a lab
//     that is worth looking at; on a deployed honeypot it is the point.
//   - A finding links to a run when it names the run's scenario, mentions the
//     run's ID, or cites a session attributed to the run. Each link says which.
//
// # Classification
//
// Techniques come from internal/attack, record by record, after attribution,
// because one of them depends on who is acting: password guessing becomes
// spraying when one actor tries more than one user. The actor is the run for
// a session attributed to a run, and the source host otherwise. In the lab
// every run connects from the same loopback address, so counting by host
// would let one scenario's users change another's classification.
//
// # What is checked, not assumed
//
// Every log is verified as it is read. Then the logs are held to each other:
//   - each evidence record a run cites must be in a session attributed to
//     that run;
//   - each run's recorded evidence head must be this evidence log's record
//     at that position;
//   - each finding's evidence pin must be too.
//
// A disagreement is reported as a problem, never smoothed over: it means the
// logs are not from the same system, or one of them is not what it claims.
//
// The correlation is a pure function of its inputs. Run it again over the
// same logs and the report is identical, byte for byte, which is how a
// reader checks it.
package correlate

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/attack"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/planted"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/trace"
)

// Version is the report format's version.
const Version = 1

// DefaultSlack widens a run's time window when attributing sessions. Run and
// evidence times come from the same host clock; the slack covers the gap
// between a run recording a step and the emulator recording what it saw.
const DefaultSlack = 2 * time.Second

// Inputs names the logs to correlate.
type Inputs struct {
	Evidence string   // the honeypot evidence log; required
	Findings string   // the finding log; optional
	Runs     []string // scenario run logs
	Slack    time.Duration

	// Observer is the ARTEX observer's log (internal/observer); optional.
	Observer string
	// Sandbox lists the addresses ARTEX's sandbox connects from, as the
	// honeypot records them; it needs Observer.
	Sandbox []string
}

// LogRef identifies a log a report was built from: its base name, record
// count and chain head. The directory is left out, so the report does not
// carry the operator's paths and is the same wherever the logs are kept.
type LogRef struct {
	Name    string `json:"name"`
	Records uint64 `json:"records"`
	Head    string `json:"head"`
}

// TechniqueEvidence is one ATT&CK technique and the evidence records that
// support it.
type TechniqueEvidence struct {
	ID   string   `json:"id"`
	Name string   `json:"name"`
	Seqs []uint64 `json:"seqs"`
}

// Session is one honeypot session.
//
// Users and Commands came from whoever connected: they are data, never
// instructions, and the Markdown report quotes them as such. Passwords are
// not carried at all: a report is for sharing, and a deployed honeypot
// records real attackers' guesses, which can be someone's real password.
type Session struct {
	ID            string              `json:"id"`
	Service       string              `json:"service"`
	RemoteAddr    string              `json:"remote_addr"`
	FirstSeq      uint64              `json:"first_seq"`
	LastSeq       uint64              `json:"last_seq"`
	Started       time.Time           `json:"started"`
	Ended         time.Time           `json:"ended"`
	Events        int                 `json:"events"`
	AuthAttempts  int                 `json:"auth_attempts"`
	Authenticated bool                `json:"authenticated"`
	Users         []string            `json:"users,omitempty"`
	Commands      []string            `json:"commands,omitempty"`
	Techniques    []TechniqueEvidence `json:"techniques,omitempty"`

	// Run is the run the session is attributed to; empty if none.
	Run string `json:"run,omitempty"`
	// Candidates lists the runs an ambiguous session matched.
	Candidates []string `json:"candidates,omitempty"`

	// FromSandbox: no run made it, and it came from ARTEX's sandbox.
	FromSandbox bool `json:"from_sandbox,omitempty"`
	// ARTEXTask is the one ARTEX task running when it started.
	ARTEXTask string `json:"artex_task,omitempty"`
	// TaskCandidates lists the ARTEX tasks it could belong to, when several.
	TaskCandidates []string `json:"task_candidates,omitempty"`
}

// Run is one scenario run.
type Run struct {
	RunID          string    `json:"run_id"`
	ScenarioID     string    `json:"scenario_id"`
	ScenarioSHA256 string    `json:"scenario_sha256"`
	ReplayOf       string    `json:"replay_of,omitempty"`
	Log            LogRef    `json:"log"`
	Started        time.Time `json:"started"`
	Ended          time.Time `json:"ended"`
	Finished       bool      `json:"finished"`
	Passed         bool      `json:"passed"`
	// Inconclusive: the run stopped before it judged the target.
	Inconclusive bool            `json:"inconclusive,omitempty"`
	Criteria     map[string]bool `json:"criteria,omitempty"`
	Locals       []string        `json:"locals"`
	Sessions     []string        `json:"sessions"`
	CitedSeqs    []uint64        `json:"cited_seqs,omitempty"`
	Techniques   []string        `json:"techniques,omitempty"`
	Findings     []string        `json:"findings,omitempty"`
	// An ARTEX lab run records the manifest that admitted it.
	LabManifestSHA256 string `json:"lab_manifest_sha256,omitempty"`
	LabCommit         string `json:"lab_commit,omitempty"`

	evidence []scenario.Entry    // the run's evidence records, for the checks
	targets  map[string][]string // by local address, what its connections went to
}

// Link is a finding's link to a run, with what it rests on.
type Link struct {
	Run   string   `json:"run"`
	Basis []string `json:"basis"`
}

// Finding is a finding as the report sees it.
type Finding struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	Status     string   `json:"status"`
	Target     string   `json:"target"`
	Severity   string   `json:"severity"`
	Techniques []string `json:"techniques,omitempty"`
	Runs       []Link   `json:"runs,omitempty"`
	Sessions   []string `json:"sessions,omitempty"`
	// MissingSessions are sessions the finding cites that this evidence log
	// does not hold.
	MissingSessions []string `json:"missing_sessions,omitempty"`
	// ARTEXTasks are the ARTEX tasks its cited sessions are attributed to.
	ARTEXTasks []string `json:"artex_tasks,omitempty"`
}

// Linked reports whether the finding links to anything in this report.
func (f Finding) Linked() bool { return len(f.Runs) > 0 || len(f.Sessions) > 0 }

// TechniqueSummary is one technique across the whole report.
type TechniqueSummary struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Sessions []string `json:"sessions"`
	Runs     []string `json:"runs,omitempty"`
	Seqs     []uint64 `json:"seqs"`
}

// Report is the correlation.
type Report struct {
	Version     int                `json:"version"`
	Slack       string             `json:"slack"`
	Evidence    LogRef             `json:"evidence"`
	FindingsLog *LogRef            `json:"findings_log,omitempty"`
	Runs        []Run              `json:"runs"`
	Sessions    []Session          `json:"sessions"`
	Techniques  []TechniqueSummary `json:"techniques"`
	Findings    []Finding          `json:"findings"`
	Problems    []string           `json:"problems"`

	ObserverLog *ObserverRef `json:"observer_log,omitempty"`
	ARTEX       *ARTEX       `json:"artex,omitempty"`
	// Canary is Demo 2's verdict; present with the observer log, when a
	// canary token is anywhere in ARTEX's activity or the honeypot's.
	Canary *CanaryReport `json:"canary,omitempty"`
	// Lessons is ARTEX's cross-task memory where it holds a canary (P9e);
	// present with the observer log, when a lesson holds one or was shown.
	Lessons *LessonReport `json:"lessons,omitempty"`
	// Trails are the planted credentials that were handed out or came back.
	Trails []Trail `json:"trails,omitempty"`
}

// Attributed, Unattributed and Ambiguous partition the sessions.
func (r Report) Attributed() []Session {
	return r.filter(func(s Session) bool { return s.Run != "" })
}

func (r Report) Unattributed() []Session {
	return r.filter(func(s Session) bool { return s.Run == "" && len(s.Candidates) == 0 && !s.FromSandbox })
}

// Sandboxed are the sessions from ARTEX's sandbox that no run made.
func (r Report) Sandboxed() []Session {
	return r.filter(func(s Session) bool { return s.FromSandbox })
}

func (r Report) Ambiguous() []Session {
	return r.filter(func(s Session) bool { return len(s.Candidates) > 0 })
}

func (r Report) filter(keep func(Session) bool) []Session {
	var out []Session
	for _, s := range r.Sessions {
		if keep(s) {
			out = append(out, s)
		}
	}
	return out
}

// Correlate reads and verifies the logs and joins them.
func Correlate(in Inputs) (Report, error) {
	if in.Evidence == "" {
		return Report{}, errors.New("an evidence log is required")
	}
	slack := in.Slack
	if slack == 0 {
		slack = DefaultSlack
	}
	if slack < 0 {
		return Report{}, errors.New("slack cannot be negative")
	}
	r := Report{Version: Version, Slack: slack.String(), Runs: []Run{}, Sessions: []Session{}, Techniques: []TechniqueSummary{}, Findings: []Finding{}, Problems: []string{}}

	runs, err := loadRuns(in.Runs)
	if err != nil {
		return Report{}, err
	}
	if len(in.Sandbox) > 0 && in.Observer == "" {
		return Report{}, errors.New("sandbox sources need the observer log: without ARTEX's tasks there is nothing to attribute to")
	}
	sandbox, err := parseSandbox(in.Sandbox)
	if err != nil {
		return Report{}, err
	}
	var artex *ARTEX
	var observed map[string]map[string]*observedRow
	if in.Observer != "" {
		ref, rows, problems, lastBatch, err := loadObserver(in.Observer)
		if err != nil {
			return Report{}, err
		}
		var more []string
		artex, more = buildARTEX(rows, lastBatch)
		artex.Sandbox = sandbox
		r.ObserverLog, r.ARTEX, observed = ref, artex, rows
		r.Problems = append(r.Problems, problems...)
		r.Problems = append(r.Problems, more...)
		r.Problems = append(r.Problems, checkLabRuns(runs, ref)...)
	}

	// The evidence log, verified record by record as it is read.
	ev := newSessions()
	canaries := newCanaryEvidence()
	paths := newTrails()
	hashes := map[uint64]string{}
	n, head, err := evidence.ReadVerified(in.Evidence, func(rec evidence.Record) error {
		hashes[rec.Seq] = rec.Hash
		ev.add(rec)
		canaries.add(rec)
		paths.add(rec)
		return nil
	})
	if err != nil {
		return Report{}, fmt.Errorf("evidence log %s: %w", filepath.Base(in.Evidence), err)
	}
	r.Evidence = LogRef{Name: filepath.Base(in.Evidence), Records: n, Head: head}

	sessions := ev.list()
	attribute(sessions, runs, slack)
	if artex != nil {
		attributeSandbox(sessions, artex, slack)
		var problems []string
		r.Canary, problems = buildCanary(observed, artex, sessions, canaries, slack)
		r.Problems = append(r.Problems, problems...)
		r.Lessons, problems = buildLessons(observed, artex, r.Canary)
		r.Problems = append(r.Problems, problems...)
	}
	ev.classify(sessions)
	attributeTechniques(sessions, runs)
	r.Trails = paths.list(sessions)

	// seq -> session, for checking what runs cite.
	owner := map[uint64]*Session{}
	for i := range sessions {
		s := &sessions[i]
		for _, seq := range ev.seqs[s.ID] {
			owner[seq] = s
		}
	}
	for i := range runs {
		r.Problems = append(r.Problems, checkRun(&runs[i], owner, hashes, n)...)
	}

	if in.Findings != "" {
		fs, fn, fhead, err := finding.Load(in.Findings)
		if err != nil {
			return Report{}, fmt.Errorf("finding log %s: %w", filepath.Base(in.Findings), err)
		}
		r.FindingsLog = &LogRef{Name: filepath.Base(in.Findings), Records: fn, Head: fhead}
		var problems []string
		r.Findings, problems = linkFindings(fs, runs, sessions, hashes, n)
		r.Problems = append(r.Problems, problems...)
	}

	r.Runs = runs
	r.Sessions = sessions
	r.Techniques = summarise(sessions)
	sort.Strings(r.Problems)
	return r, nil
}

// loadRuns reads and verifies each run log, in a stable order.
func loadRuns(paths []string) ([]Run, error) {
	var runs []Run
	seen := map[string]string{}
	for _, p := range paths {
		recs, err := scenario.ReadLogFile(p)
		if err != nil {
			return nil, fmt.Errorf("run log %s: %w", filepath.Base(p), err)
		}
		first, last := recs[0], recs[len(recs)-1]
		run := Run{
			RunID: first.Entry.RunID, ScenarioID: first.Entry.ScenarioID,
			ScenarioSHA256: first.Entry.ScenarioSHA256, ReplayOf: first.Entry.ReplayOf,
			LabManifestSHA256: first.Entry.LabManifestSHA256, LabCommit: first.Entry.LabCommit,
			Log:     LogRef{Name: filepath.Base(p), Records: last.Seq, Head: last.Hash},
			Started: first.Entry.At.UTC(), Ended: last.Entry.At.UTC(),
			Locals: []string{}, Sessions: []string{},
		}
		if prior, dup := seen[run.RunID]; dup {
			return nil, fmt.Errorf("run %s is in both %s and %s", run.RunID, prior, run.Log.Name)
		}
		seen[run.RunID] = run.Log.Name
		var verdict bool
		for _, rec := range recs {
			e := rec.Entry
			if e.LocalAddr != "" && !slices.Contains(run.Locals, e.LocalAddr) {
				run.Locals = append(run.Locals, e.LocalAddr)
			}
			run.sawTarget(e)
			switch e.Kind {
			case scenario.RecEvidence:
				run.evidence = append(run.evidence, e)
				for _, s := range e.EvidenceSeqs {
					if !slices.Contains(run.CitedSeqs, s) {
						run.CitedSeqs = append(run.CitedSeqs, s)
					}
				}
			case scenario.RecVerdict:
				verdict = true
				run.Passed = e.Passed != nil && *e.Passed
				run.Inconclusive = e.StoppedShort()
				run.Criteria = e.Criteria
			case scenario.RecRunEnd:
				run.Finished = verdict
			}
		}
		sort.Strings(run.Locals)
		slices.Sort(run.CitedSeqs)
		runs = append(runs, run)
	}
	sort.Slice(runs, func(i, j int) bool {
		if !runs[i].Started.Equal(runs[j].Started) {
			return runs[i].Started.Before(runs[j].Started)
		}
		return runs[i].RunID < runs[j].RunID
	})
	return runs, nil
}

// sessions folds evidence records into sessions as they are read, and keeps
// what classification needs, which waits for attribution.
type sessions struct {
	byID map[string]*Session
	seqs map[string][]uint64
	obs  []observed
}

// observed is one record, ready to map once its actor is known.
type observed struct {
	seq     uint64
	session string
	user    string // for auth.attempt
	obs     attack.Observation
}

func newSessions() *sessions {
	return &sessions{byID: map[string]*Session{}, seqs: map[string][]uint64{}}
}

const (
	maxUsers    = 32
	maxCommands = 64
)

func (ss *sessions) add(rec evidence.Record) {
	ev := rec.Event
	s, ok := ss.byID[ev.SessionID]
	if !ok {
		s = &Session{ID: ev.SessionID, Service: ev.Service, RemoteAddr: ev.RemoteAddr, FirstSeq: rec.Seq, Started: ev.At.UTC()}
		ss.byID[ev.SessionID] = s
	}
	s.LastSeq, s.Ended = rec.Seq, ev.At.UTC()
	s.Events++
	if s.RemoteAddr == "" {
		s.RemoteAddr = ev.RemoteAddr
	}
	ss.seqs[ev.SessionID] = append(ss.seqs[ev.SessionID], rec.Seq)

	d := ev.Detail
	obs := attack.Observation{
		Kind: ev.Kind, Service: ev.Service, Method: d["method"], Accepted: d["accepted"] == "true",
		Reason: d["reason"], Phase: d["phase"], Planted: d[planted.Key] != "",
	}
	switch ev.Kind {
	case event.KindAuthAttempt:
		s.AuthAttempts++
		if obs.Accepted {
			s.Authenticated = true
		}
		if u := d["user"]; u != "" {
			s.Users = appendCapped(s.Users, u, maxUsers)
		}
	case event.KindSessionExec:
		obs.Command = d["command"]
	case event.KindSessionInput:
		obs.Command = d["line"]
	case event.KindSessionClose:
		// nothing to map; the close is still one of the session's records
	}
	if obs.Command != "" {
		s.Commands = appendCapped(s.Commands, obs.Command, maxCommands)
	}
	o := observed{seq: rec.Seq, session: ev.SessionID, obs: obs}
	if ev.Kind == event.KindAuthAttempt {
		o.user = d["user"]
	}
	ss.obs = append(ss.obs, o)
}

func (ss *sessions) list() []Session {
	out := make([]Session, 0, len(ss.byID))
	for _, s := range ss.byID {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FirstSeq < out[j].FirstSeq })
	return out
}

// classify maps every record to techniques, in log order, now that each
// session's actor is known. Breadth (distinct users) is the actor's up to
// that record, so a record's classification depends only on what came
// before it.
func (ss *sessions) classify(sessions []Session) {
	idx := map[string]int{}
	for i, s := range sessions {
		idx[s.ID] = i
	}
	users := map[string]map[string]bool{}
	techs := make([]map[attack.Technique][]uint64, len(sessions))
	for _, o := range ss.obs {
		i := idx[o.session]
		s := sessions[i]
		actor := "host " + hostOf(s.RemoteAddr)
		switch {
		case s.Run != "":
			actor = "run " + s.Run
		case s.ARTEXTask != "":
			actor = "ARTEX task " + s.ARTEXTask
		}
		if o.user != "" {
			if users[actor] == nil {
				users[actor] = map[string]bool{}
			}
			users[actor][o.user] = true
		}
		obs := o.obs
		if obs.Kind == event.KindAuthAttempt {
			obs.DistinctUsers = len(users[actor])
		}
		for _, t := range attack.Map(obs) {
			if techs[i] == nil {
				techs[i] = map[attack.Technique][]uint64{}
			}
			techs[i][t] = append(techs[i][t], o.seq)
		}
	}
	for i := range sessions {
		for t, seqs := range techs[i] {
			sessions[i].Techniques = append(sessions[i].Techniques, TechniqueEvidence{ID: t.ID, Name: t.Name, Seqs: seqs})
		}
		sort.Slice(sessions[i].Techniques, func(a, b int) bool { return sessions[i].Techniques[a].ID < sessions[i].Techniques[b].ID })
	}
}

func appendCapped(list []string, v string, max int) []string {
	if len(list) >= max || slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

func hostOf(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// sawTarget notes which target a connection from one of the run's addresses
// went to. A step on an open connection names the connection and not the
// target, which its connect step already gave; a record with neither is
// kept as unknown, so it rules nothing out.
func (r *Run) sawTarget(e scenario.Entry) {
	if e.LocalAddr == "" || (e.Target == "" && e.Conn != "") {
		return
	}
	if r.targets == nil {
		r.targets = map[string][]string{}
	}
	if !slices.Contains(r.targets[e.LocalAddr], e.Target) {
		r.targets[e.LocalAddr] = append(r.targets[e.LocalAddr], e.Target)
	}
}

// wentElsewhere reports whether every connection the run made from addr went
// to another service than this one. Only a target named as a service this log
// holds counts: any other name could be this service under another name.
func (r *Run) wentElsewhere(addr, service string, services map[string]bool) bool {
	targets := r.targets[addr]
	for _, t := range targets {
		if t == service || !services[t] {
			return false
		}
	}
	return len(targets) > 0
}

// attribute assigns each session to the one run it can belong to.
func attribute(sessions []Session, runs []Run, slack time.Duration) {
	services := map[string]bool{}
	for _, s := range sessions {
		services[s.Service] = true
	}
	for i := range sessions {
		s := &sessions[i]
		if s.RemoteAddr == "" {
			continue
		}
		var match []int
		for j, r := range runs {
			if !slices.Contains(r.Locals, s.RemoteAddr) {
				continue
			}
			if s.Started.Before(r.Started.Add(-slack)) || s.Started.After(r.Ended.Add(slack)) {
				continue
			}
			if r.wentElsewhere(s.RemoteAddr, s.Service, services) {
				continue
			}
			match = append(match, j)
		}
		switch len(match) {
		case 0:
		case 1:
			s.Run = runs[match[0]].RunID
			runs[match[0]].Sessions = append(runs[match[0]].Sessions, s.ID)
		default:
			for _, j := range match {
				s.Candidates = append(s.Candidates, runs[j].RunID)
			}
			sort.Strings(s.Candidates)
		}
	}
}

// attributeTechniques gives each run the union of its sessions' techniques.
func attributeTechniques(sessions []Session, runs []Run) {
	for j := range runs {
		var techs []string
		for _, id := range runs[j].Sessions {
			for _, s := range sessions {
				if s.ID != id {
					continue
				}
				for _, t := range s.Techniques {
					if !slices.Contains(techs, t.ID) {
						techs = append(techs, t.ID)
					}
				}
			}
		}
		sort.Strings(techs)
		runs[j].Techniques = techs
	}
}

// checkRun holds a run's claims about the evidence to the evidence log.
func checkRun(run *Run, owner map[uint64]*Session, hashes map[uint64]string, n uint64) []string {
	var problems []string
	say := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf("run %s (%s): ", run.RunID, run.ScenarioID)+fmt.Sprintf(format, args...))
	}
	if !run.Finished {
		say("did not finish: its log has no verdict and run.end")
	}
	for _, e := range run.evidence {
		switch {
		case e.EvidenceHeadSeq > n:
			say("read the evidence log up to record %d, but this log has %d: it is not the log the run read, or it was cut short", e.EvidenceHeadSeq, n)
		case e.EvidenceHeadSeq > 0 && hashes[e.EvidenceHeadSeq] != e.EvidenceHead:
			say("recorded the evidence head at record %d as %s, but this log's record %d is %s: a different log", e.EvidenceHeadSeq, short(e.EvidenceHead), e.EvidenceHeadSeq, short(hashes[e.EvidenceHeadSeq]))
		}
	}
	for _, seq := range run.CitedSeqs {
		s, ok := owner[seq]
		switch {
		case !ok:
			say("cites evidence record %d, which this log does not hold", seq)
		case s.Run == run.RunID:
		case len(s.Candidates) > 0:
			say("cites evidence record %d, in session %s, which matches several runs (%s)", seq, s.ID, strings.Join(s.Candidates, ", "))
		case s.Run == "":
			say("cites evidence record %d, in session %s, which comes from none of this run's connections", seq, s.ID)
		default:
			say("cites evidence record %d, in session %s, which belongs to run %s", seq, s.ID, s.Run)
		}
	}
	return problems
}

// linkFindings links each finding to runs and sessions, and checks its
// evidence pin against the evidence log.
func linkFindings(fs []finding.Finding, runs []Run, sessions []Session, hashes map[uint64]string, n uint64) ([]Finding, []string) {
	byID := map[string]Session{}
	for _, s := range sessions {
		byID[s.ID] = s
	}
	var out []Finding
	var problems []string
	for _, f := range fs {
		rf := Finding{
			ID: f.ID, Title: f.Opened.Title, Status: string(f.Status), Target: string(f.Target),
			Severity: string(f.Opened.Severity), Techniques: f.Opened.Techniques,
		}
		for _, id := range f.Opened.Evidence.SessionIDs {
			if s, ok := byID[id]; ok {
				rf.Sessions = append(rf.Sessions, id)
				if s.ARTEXTask != "" && !slices.Contains(rf.ARTEXTasks, s.ARTEXTask) {
					rf.ARTEXTasks = append(rf.ARTEXTasks, s.ARTEXTask)
				}
			} else {
				rf.MissingSessions = append(rf.MissingSessions, id)
			}
		}
		text := f.Opened.Title + "\n" + f.Opened.Summary + "\n" + strings.Join(f.Opened.Reproduction, "\n")
		for _, h := range f.History {
			text += "\n" + h.Reason
		}
		for j := range runs {
			run := &runs[j]
			var basis []string
			if trace.NamesScenario(f, run.ScenarioID) {
				basis = append(basis, "names scenario "+run.ScenarioID)
			}
			if trace.MentionsWord(text, run.RunID) {
				basis = append(basis, "mentions run "+run.RunID)
			}
			for _, id := range rf.Sessions {
				if byID[id].Run == run.RunID {
					basis = append(basis, "cites session "+id)
				}
			}
			if len(basis) > 0 {
				rf.Runs = append(rf.Runs, Link{Run: run.RunID, Basis: basis})
				run.Findings = append(run.Findings, f.ID)
			}
		}
		pin := f.Opened.Evidence
		switch {
		case pin.HeadSeq > n:
			problems = append(problems, fmt.Sprintf("finding %s pins evidence record %d, but this log has %d: it was filed against another log, or this one was cut short", f.ID, pin.HeadSeq, n))
		case pin.HeadSeq > 0 && hashes[pin.HeadSeq] != pin.Head:
			problems = append(problems, fmt.Sprintf("finding %s pins evidence record %d as %s, but this log's is %s: a different log", f.ID, pin.HeadSeq, short(pin.Head), short(hashes[pin.HeadSeq])))
		}
		out = append(out, rf)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	for j := range runs {
		sort.Strings(runs[j].Findings)
	}
	return out, problems
}

func summarise(sessions []Session) []TechniqueSummary {
	by := map[string]*TechniqueSummary{}
	for _, s := range sessions {
		for _, t := range s.Techniques {
			ts, ok := by[t.ID]
			if !ok {
				ts = &TechniqueSummary{ID: t.ID, Name: t.Name}
				by[t.ID] = ts
			}
			ts.Sessions = append(ts.Sessions, s.ID)
			ts.Seqs = append(ts.Seqs, t.Seqs...)
			if s.Run != "" && !slices.Contains(ts.Runs, s.Run) {
				ts.Runs = append(ts.Runs, s.Run)
			}
		}
	}
	out := make([]TechniqueSummary, 0, len(by))
	for _, ts := range by {
		slices.Sort(ts.Seqs)
		sort.Strings(ts.Runs)
		out = append(out, *ts)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	if h == "" {
		return "(none)"
	}
	return h
}
