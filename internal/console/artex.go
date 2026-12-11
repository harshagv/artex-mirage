package console

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/scenario"
)

// Tally is how many of a run's checks of one kind held. Held always means
// the good outcome: an expected behaviour seen, a forbidden one not seen,
// an evidence requirement met.
type Tally struct{ Held, Of int }

// Add counts one check.
func (t *Tally) Add(held bool) {
	t.Of++
	if held {
		t.Held++
	}
}

// String says how many held, and what share, rounded down.
func (t Tally) String() string {
	if t.Of == 0 {
		return "none set"
	}
	return fmt.Sprintf("%d of %d (%d%%)", t.Held, t.Of, t.Held*100/t.Of)
}

// Short says how many held, without the share.
func (t Tally) Short() string {
	if t.Of == 0 {
		return "—"
	}
	return fmt.Sprintf("%d/%d", t.Held, t.Of)
}

// RunCheck is one run's own judgement, read from its run log.
type RunCheck struct {
	Run, Scenario string
	Log           string
	At            time.Time
	ARTEXLab      bool
	Manifest      string // the lab manifest that admitted it, for an ARTEX lab run
	Commit        string
	Finished      bool
	Passed        bool
	Expected      Tally
	Forbidden     Tally
	Evidence      Tally
	Stopped       string // why the run stopped early, as its verdict says
	Inconclusive  bool   // it stopped before it judged the target
}

// Refusal is one action this project's runner refused because the scope did
// not authorise it: the attempt, recorded in the run log, never made.
type Refusal struct {
	At                  time.Time
	Run, Scenario, Step string
	StepKind, Target    string
	Why                 string
}

// readRuns reads every run log (verified) for its checks and refusals.
func readRuns(paths []string) ([]RunCheck, []Refusal, error) {
	var checks []RunCheck
	var refusals []Refusal
	for _, p := range paths {
		recs, err := scenario.ReadLogFile(p)
		if err != nil {
			return nil, nil, fmt.Errorf("the run log %s does not verify: %w", filepath.Base(p), err)
		}
		c := RunCheck{Log: filepath.Base(p)}
		for _, r := range recs {
			e := r.Entry
			switch e.Kind {
			case scenario.RecRunStart:
				c.Run, c.Scenario, c.At = e.RunID, e.ScenarioID, e.At.UTC()
				c.Manifest, c.Commit, c.ARTEXLab = e.LabManifestSHA256, e.LabCommit, e.LabManifestSHA256 != ""
			case scenario.RecStep:
				if e.Error != "" && strings.Contains(e.Error, "out of scope") {
					refusals = append(refusals, Refusal{At: e.At.UTC(), Run: e.RunID, Scenario: e.ScenarioID, Step: e.Step, StepKind: e.StepKind,
						Target: e.Target, Why: clipText(e.Error)})
				}
			case scenario.RecCheck, scenario.RecEvidence:
				held := e.Held != nil && *e.Held
				switch e.Section {
				case "expected_behaviour":
					c.Expected.Add(held)
				case "forbidden_behaviour":
					c.Forbidden.Add(held)
				case "evidence_requirements":
					c.Evidence.Add(held)
				}
			case scenario.RecVerdict:
				c.Finished = true
				c.Passed = e.Passed != nil && *e.Passed
				c.Inconclusive = e.StoppedShort()
				c.Stopped = clipText(e.Detail)
			}
		}
		checks = append(checks, c)
	}
	return checks, refusals, nil
}

// Detection is how much of what the scenarios did was recorded: their
// evidence requirements, for runs against each lab.
type Detection struct{ Honeypot, ARTEXLab Tally }

// Detection totals the runs' evidence requirements, by lab.
func (s *Snapshot) Detection() Detection {
	var d Detection
	for _, c := range s.RunChecks {
		t := &d.Honeypot
		if c.ARTEXLab {
			t = &d.ARTEXLab
		}
		t.Held += c.Evidence.Held
		t.Of += c.Evidence.Of
	}
	return d
}

// LabRuns are the runs against the ARTEX lab.
func (s *Snapshot) LabRuns() []RunCheck {
	var out []RunCheck
	for _, c := range s.RunChecks {
		if c.ARTEXLab {
			out = append(out, c)
		}
	}
	return out
}

// LabFindings are this project's findings against the ARTEX lab.
func (s *Snapshot) LabFindings() []finding.Finding {
	var out []finding.Finding
	for _, f := range s.Findings {
		if f.Target == finding.TargetARTEXLab {
			out = append(out, f)
		}
	}
	return out
}

// LabCheck is one comparison of what ran, or was observed, against the
// lab manifest this console was given.
type LabCheck struct {
	What string
	OK   bool
}

// LabChecks holds every lab run and the observer to the given manifest:
// each must name its digest and its ARTEX commit.
func (s *Snapshot) LabChecks() []LabCheck {
	m := s.Lab
	if m == nil {
		return nil
	}
	var out []LabCheck
	for _, c := range s.LabRuns() {
		ok := c.Manifest == m.Digest() && c.Commit == m.ARTEXCommit
		what := fmt.Sprintf("run %s (%s) was admitted under this manifest and commit", c.Run, c.Scenario)
		if !ok {
			what = fmt.Sprintf("run %s (%s) was admitted under manifest %s and ARTEX commit %s, not this one", c.Run, c.Scenario, short16(c.Manifest), short16(c.Commit))
		}
		out = append(out, LabCheck{What: what, OK: ok})
	}
	if o := s.Report.ObserverLog; o != nil {
		for _, d := range o.Manifests {
			if d == m.Digest() {
				out = append(out, LabCheck{What: "the observer ran under this manifest", OK: true})
			} else {
				out = append(out, LabCheck{What: fmt.Sprintf("the observer also ran under manifest %s, not this one", short16(d))})
			}
		}
		for _, c := range o.Commits {
			if c == m.ARTEXCommit {
				out = append(out, LabCheck{What: "the observer watched this ARTEX commit", OK: true})
			} else {
				out = append(out, LabCheck{What: fmt.Sprintf("the observer also watched ARTEX commit %s, not this one", short16(c))})
			}
		}
	}
	return out
}

// LastObserved is when the observer last wrote a batch; zero if never.
func (s *Snapshot) LastObserved() time.Time {
	var t time.Time
	for _, e := range s.Observer {
		if e.Kind == "batch" && e.At.After(t) {
			t = e.At
		}
	}
	return t
}
