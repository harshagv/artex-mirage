package trace

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/teams"
)

// Behaviour is QA's evidence of how the target behaves: a probe run (P4)
// or a scenario run (P8b). Either answers the two questions QA rules on.
type Behaviour interface {
	Reproduced(f finding.Finding) (bool, string)
	Fixed(f finding.Finding) (bool, string)
}

var _ Behaviour = ProbeRun{}
var _ Behaviour = ScenarioRun{}

// ScenarioRun is a completed scenario run, read from its verified run log.
type ScenarioRun struct {
	ScenarioID string
	RunID      string
	ReplayOf   string
	Started    time.Time
	Passed     bool
	Criteria   map[string]bool
	// LabManifestSHA256 is the lab manifest that admitted an ARTEX lab run,
	// and LabCommit the ARTEX commit it pins; empty for a honeypot run.
	LabManifestSHA256 string
	LabCommit         string
	// NotHeld are the checks that did not hold, as "section index: why",
	// in the log's order, and Head is the log's last hash.
	NotHeld []string
	Head    string
}

// LoadScenarioRun reads a run log, verifying its chain, and refuses a run
// that did not finish: a verdict from half a run is no verdict. It also
// refuses an inconclusive run, one that stopped before judging the target:
// its failure says nothing about the target, so it can neither show a
// finding nor reproduce one, and it never passes.
func LoadScenarioRun(path string) (ScenarioRun, error) {
	recs, err := scenario.ReadLogFile(path)
	if err != nil {
		return ScenarioRun{}, err
	}
	first := recs[0].Entry
	r := ScenarioRun{ScenarioID: first.ScenarioID, RunID: first.RunID, ReplayOf: first.ReplayOf, Started: first.At,
		LabManifestSHA256: first.LabManifestSHA256, LabCommit: first.LabCommit, Head: recs[len(recs)-1].Hash}
	var verdict, end bool
	var inconclusive string
	for _, rec := range recs {
		switch rec.Entry.Kind {
		case scenario.RecVerdict:
			if rec.Entry.Passed == nil {
				return ScenarioRun{}, fmt.Errorf("%s: a verdict with no outcome", path)
			}
			verdict, r.Passed, r.Criteria = true, *rec.Entry.Passed, rec.Entry.Criteria
			// Logs from before the field have the reason alone; the engine
			// writes a verdict detail only when the run stopped short.
			if e := rec.Entry; e.Inconclusive || (!*e.Passed && e.Detail != "") {
				inconclusive = e.Detail
				if inconclusive == "" {
					inconclusive = "the verdict says so"
				}
			}
		case scenario.RecRunEnd:
			end = true
		case scenario.RecCheck:
			if e := rec.Entry; e.Held != nil && !*e.Held {
				r.NotHeld = append(r.NotHeld, fmt.Sprintf("%s %d: %s", e.Section, e.Index, e.Detail))
			}
		}
	}
	if !verdict || !end {
		return ScenarioRun{}, fmt.Errorf("%s: run %s did not finish (no verdict or no run.end)", path, r.RunID)
	}
	if inconclusive != "" {
		return ScenarioRun{}, fmt.Errorf("%s: run %s is inconclusive (%s): it did not judge the target, so it is no evidence about any finding", path, r.RunID, inconclusive)
	}
	return r, nil
}

// names reports whether the finding names this run's scenario, as a whole
// word in its title, summary or reproduction steps. A scenario run is
// evidence about the finding only if the finding says which scenario shows
// it; otherwise any passing scenario would "verify" any fix.
func (r ScenarioRun) names(f finding.Finding) bool {
	return NamesScenario(f, r.ScenarioID)
}

// NamesScenario reports whether a finding names a scenario ID as a whole
// word in its title, summary or reproduction steps: "A-ssh" is not named
// by a finding that names "A-ssh-auth".
func NamesScenario(f finding.Finding, id string) bool {
	if id == "" {
		return false
	}
	text := f.Opened.Title + "\n" + f.Opened.Summary + "\n" + strings.Join(f.Opened.Reproduction, "\n")
	return MentionsWord(text, id)
}

// MentionsWord reports whether text contains word, bounded by the start or
// end of text or by a character that cannot be part of an ID.
func MentionsWord(text, word string) bool {
	if word == "" {
		return false
	}
	re := regexp.MustCompile(`(^|[^A-Za-z0-9-])` + regexp.QuoteMeta(word) + `($|[^A-Za-z0-9-])`)
	return re.MatchString(text)
}

// Reproduced: the run of the named scenario failed.
func (r ScenarioRun) Reproduced(f finding.Finding) (bool, string) {
	if !r.names(f) {
		return false, fmt.Sprintf("not reproduced: the finding does not name scenario %s, so run %s says nothing about it", r.ScenarioID, r.RunID)
	}
	if r.Passed {
		return false, fmt.Sprintf("not reproduced: scenario %s passed in an independent run, %s", r.ScenarioID, r.RunID)
	}
	return true, fmt.Sprintf("reproduced: scenario %s failed in an independent run, %s (criteria %v)", r.ScenarioID, r.RunID, r.Criteria)
}

// Fixed: the run of the named scenario passed, and it started after the
// latest remediation was submitted, so it ran against the fix and not
// before it.
func (r ScenarioRun) Fixed(f finding.Finding) (bool, string) {
	if !r.names(f) {
		return false, fmt.Sprintf("the finding does not name scenario %s, so run %s says nothing about its fix", r.ScenarioID, r.RunID)
	}
	at, err := remediatedAt(f)
	if err != nil {
		return false, err.Error()
	}
	if !r.Started.After(at) {
		return false, fmt.Sprintf("run %s started %s, before the remediation was submitted at %s: it cannot have judged the fix",
			r.RunID, r.Started.Format(time.RFC3339), at.Format(time.RFC3339))
	}
	if !r.Passed {
		return false, fmt.Sprintf("scenario %s still fails after the fix, in run %s (criteria %v)", r.ScenarioID, r.RunID, r.Criteria)
	}
	return true, fmt.Sprintf("scenario %s passes after the fix, in run %s", r.ScenarioID, r.RunID)
}

func remediatedAt(f finding.Finding) (time.Time, error) {
	for i := len(f.History) - 1; i >= 0; i-- {
		if f.History[i].Driver == teams.MsgRemediationSubmitted {
			return f.History[i].At, nil
		}
	}
	return time.Time{}, errors.New("the finding has no remediation to verify")
}
