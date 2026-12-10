// Package console is mirage-console: the platform's own dashboard
// (docs/P8-ADVERSARIAL-PLAN.md, P10). It reads the logs and nothing else,
// serves server-rendered HTML on loopback only, and runs no script.
//
// Everything it shows comes from logs that verify as they are read. A log
// that does not verify is not shown at all; the page says which log and
// why. Values that came from outside (an attacker's user name or command, an
// agent's finding title, ARTEX's task names) are data: html/template escapes
// them, and the Content-Security-Policy forbids script outright.
//
// Passwords are never shown. The evidence log keeps what attackers tried,
// which on a deployed honeypot can be someone's real password; the console,
// like the correlation report, carries none. Event details reach a page only
// through an allow-list of keys.
package console

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/harshagv/artex-mirage/internal/correlate"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/labmanifest"
	"github.com/harshagv/artex-mirage/internal/observer"
	"github.com/harshagv/artex-mirage/internal/teams"
)

// Config names the logs the console reads.
type Config struct {
	Evidence string   // the honeypot evidence log; required
	Findings string   // the finding log; optional
	Runs     string   // a directory of scenario run logs (*.jsonl); optional
	Observer string   // the ARTEX observer's log; optional
	Sandbox  []string // ARTEX's sandbox sources, with Observer
	// LabManifest is the ARTEX lab manifest to hold lab runs and the
	// observer to; optional.
	LabManifest string
	// Gate is the release gate's directory (readiness.json, test.json);
	// optional, and unverified: see gate.go.
	Gate string
}

// shownDetail is every event detail key a page may show. Anything else,
// "password" above all, is never rendered.
var shownDetail = []string{"user", "accepted", "method", "target", "command", "line", "reason", "phase", "scheme"}

// maxTimeline bounds the evidence timeline.
const maxTimeline = 200

// Event is one evidence record, as a page shows it.
type Event struct {
	Seq     uint64
	At      time.Time
	Service string
	Kind    string
	Session string
	From    string
	Detail  []KV
}

// KV is one shown detail.
type KV struct{ Key, Value string }

// Decoy is one service the honeypot recorded.
type Decoy struct {
	Service     string
	Sessions    int
	Events      int
	First, Last time.Time
}

// Count is a value and how often it was seen.
type Count struct {
	Value string
	N     int
}

// Snapshot is everything the views show, built from the logs at one moment.
type Snapshot struct {
	Built    time.Time
	Report   correlate.Report
	Findings []finding.Finding
	RunLogs  []string // base names

	Actions       []Action // newest first
	Tasks         []Task
	Verifications []Verification

	Observer []ObserverEvent // oldest first
	Moments  []Moment        // newest first
	Cases    []Case

	Lab       *labmanifest.Manifest
	RunChecks []RunCheck
	Refusals  []Refusal

	Gate    *Gate  // unverified
	GateErr string // why the gate's files could not be read

	Decoys   []Decoy
	Timeline []Event // newest first
	Events   uint64

	Hosts    []Count // remote hosts, by sessions
	Users    []Count // user names tried
	Commands []Count // commands and request lines
}

// Outstanding are the findings not yet closed or rejected.
func (s *Snapshot) Outstanding() []finding.Finding {
	var out []finding.Finding
	for _, f := range s.Findings {
		if !finding.Terminal(f.Status) {
			out = append(out, f)
		}
	}
	return out
}

// Serious are the outstanding critical and high findings.
func (s *Snapshot) Serious() []finding.Finding {
	var out []finding.Finding
	for _, f := range s.Outstanding() {
		if f.Opened.Severity == finding.SeverityCritical || f.Opened.Severity == finding.SeverityHigh {
			out = append(out, f)
		}
	}
	return out
}

// runLogs lists the run logs in dir, sorted.
func runLogs(dir string) ([]string, error) {
	if dir == "" {
		return nil, nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".jsonl") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}

// Build reads and verifies every log and builds a snapshot.
func Build(cfg Config, now time.Time) (*Snapshot, error) {
	runs, err := runLogs(cfg.Runs)
	if err != nil {
		return nil, fmt.Errorf("run logs: %w", err)
	}
	// The evidence log is verified here first, and again by the
	// correlation, which also checks it against the runs and findings.
	s := &Snapshot{Built: now.UTC()}
	decoys := map[string]*Decoy{}
	seen := map[string]bool{}
	var ring []Event
	n, _, err := evidence.ReadVerified(cfg.Evidence, func(rec evidence.Record) error {
		ev := rec.Event
		d := decoys[ev.Service]
		if d == nil {
			d = &Decoy{Service: ev.Service, First: ev.At.UTC()}
			decoys[ev.Service] = d
		}
		d.Events++
		d.Last = ev.At.UTC()
		if !seen[ev.SessionID] {
			seen[ev.SessionID] = true
			d.Sessions++
		}
		e := Event{Seq: rec.Seq, At: ev.At.UTC(), Service: ev.Service, Kind: string(ev.Kind), Session: ev.SessionID, From: ev.RemoteAddr}
		for _, k := range shownDetail {
			if v, ok := ev.Detail[k]; ok && v != "" {
				e.Detail = append(e.Detail, KV{k, v})
			}
		}
		ring = append(ring, e)
		if len(ring) > maxTimeline {
			ring = ring[1:]
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("the evidence log %s does not verify: %w", filepath.Base(cfg.Evidence), err)
	}
	// So are the run logs, read here for each run's checks and refusals.
	if s.RunChecks, s.Refusals, err = readRuns(runs); err != nil {
		return nil, err
	}
	if cfg.LabManifest != "" {
		if s.Lab, err = labmanifest.Load(cfg.LabManifest); err != nil {
			return nil, fmt.Errorf("the lab manifest %s: %w", filepath.Base(cfg.LabManifest), err)
		}
	}
	// So is the observer log, under its own name for the same reason.
	if cfg.Observer != "" {
		recs, err := observer.ReadLogFile(cfg.Observer)
		if err != nil {
			return nil, fmt.Errorf("the observer log %s does not verify: %w", filepath.Base(cfg.Observer), err)
		}
		s.Observer = observerEvents(recs)
	}
	rep, err := correlate.Correlate(correlate.Inputs{Evidence: cfg.Evidence, Findings: cfg.Findings, Runs: runs, Observer: cfg.Observer, Sandbox: cfg.Sandbox})
	if err != nil {
		return nil, err
	}
	s.Report = rep
	for _, r := range runs {
		s.RunLogs = append(s.RunLogs, filepath.Base(r))
	}
	if cfg.Findings != "" {
		fs, _, _, err := finding.Load(cfg.Findings)
		if err != nil {
			return nil, fmt.Errorf("finding log %s: %w", filepath.Base(cfg.Findings), err)
		}
		sort.Slice(fs, func(i, j int) bool { return fs[i].UpdatedAt.After(fs[j].UpdatedAt) })
		s.Findings = fs
		s.Actions, s.Tasks, s.Verifications = Actions(fs), Ownership(fs), Verifications(fs)
	}
	s.Moments, s.Cases = Timeline(s), Cases(s)
	// The gate's files are not verified, and a problem with them takes down
	// only their own section.
	if cfg.Gate != "" {
		if g, err := readGate(cfg.Gate); err != nil {
			s.GateErr = clipText(err.Error())
		} else {
			s.Gate = g
		}
	}

	s.Events = n
	for i := len(ring) - 1; i >= 0; i-- {
		s.Timeline = append(s.Timeline, ring[i])
	}
	for _, d := range decoys {
		s.Decoys = append(s.Decoys, *d)
	}
	sort.Slice(s.Decoys, func(i, j int) bool { return s.Decoys[i].Service < s.Decoys[j].Service })

	hosts, users, cmds := map[string]int{}, map[string]int{}, map[string]int{}
	for _, ss := range rep.Sessions {
		hosts[hostOf(ss.RemoteAddr)]++
		for _, u := range ss.Users {
			users[u]++
		}
		for _, c := range ss.Commands {
			cmds[c]++
		}
	}
	s.Hosts, s.Users, s.Commands = counts(hosts, 50), counts(users, 50), counts(cmds, 50)
	return s, nil
}

func hostOf(addr string) string {
	if i := strings.LastIndex(addr, ":"); i > 0 {
		return strings.Trim(addr[:i], "[]")
	}
	return addr
}

// counts orders a tally by count, then value, and keeps the first max.
func counts(m map[string]int, max int) []Count {
	out := make([]Count, 0, len(m))
	for v, n := range m {
		out = append(out, Count{v, n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].Value < out[j].Value
	})
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// cache rebuilds the snapshot only when a log has changed: by size and
// modification time of every input, the run directory's entries included.
type cache struct {
	mu   sync.Mutex
	cfg  Config
	now  func() time.Time
	key  string
	snap *Snapshot
	err  error
}

func (c *cache) stamp() string {
	var b strings.Builder
	paths := []string{c.cfg.Evidence, c.cfg.Findings, c.cfg.Observer, c.cfg.LabManifest}
	if c.cfg.Gate != "" {
		paths = append(paths, filepath.Join(c.cfg.Gate, "readiness.json"), filepath.Join(c.cfg.Gate, "test.json"))
	}
	if runs, err := runLogs(c.cfg.Runs); err == nil {
		paths = append(paths, runs...)
	} else {
		fmt.Fprintf(&b, "runs error %v;", err)
	}
	for _, p := range paths {
		if p == "" {
			continue
		}
		if fi, err := os.Stat(p); err == nil {
			fmt.Fprintf(&b, "%s %d %d;", p, fi.Size(), fi.ModTime().UnixNano())
		} else {
			fmt.Fprintf(&b, "%s missing;", p)
		}
	}
	return b.String()
}

func (c *cache) get() (*Snapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := c.stamp()
	if k != c.key || (c.snap == nil && c.err == nil) {
		c.snap, c.err = Build(c.cfg, c.now())
		c.key = k
	}
	return c.snap, c.err
}

// TeamActivity is what one team did in the finding log.
type TeamActivity struct {
	Role    string
	Actions int
	Last    time.Time
}

// teamLabel names a role as the request does: Team 1 tests, Team 2
// discovers, Team 3 remediates.
var teamLabel = map[teams.Role]string{
	teams.RoleQA:          "Team 1, QA (qa)",
	teams.RoleResearch:    "Team 2, research (research)",
	teams.RoleRemediation: "Team 3, remediation (remediation)",
	teams.RoleOperator:    "operator",
}

// Teams counts each role's submissions, transitions and notes.
func Teams(fs []finding.Finding) []TeamActivity {
	by := map[teams.Role]*TeamActivity{}
	act := func(r teams.Role, at time.Time) {
		a := by[r]
		if a == nil {
			label := teamLabel[r]
			if label == "" {
				label = string(r)
			}
			a = &TeamActivity{Role: label}
			by[r] = a
		}
		a.Actions++
		if at.After(a.Last) {
			a.Last = at.UTC()
		}
	}
	for _, f := range fs {
		act(f.SubmittedBy, f.CreatedAt)
		for _, h := range f.History {
			act(h.Actor, h.At)
		}
		for _, n := range f.Notes {
			act(n.Actor, n.At)
		}
	}
	out := make([]TeamActivity, 0, len(by))
	for _, a := range by {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Role < out[j].Role })
	return out
}
