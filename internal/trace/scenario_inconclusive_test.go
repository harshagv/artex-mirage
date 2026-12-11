package trace

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/scenario"
)

// A run that stopped before judging the target is no evidence: the loader
// refuses it, whether its verdict says so in the field or, in a log from
// before the field, only in its reason.
func TestAnInconclusiveRunIsNoEvidence(t *testing.T) {
	no, yes := false, true
	for _, c := range []struct {
		name    string
		verdict scenario.Entry
		refused bool
	}{
		{"marked", scenario.Entry{Passed: &no, Inconclusive: true, Detail: "the operator session did not open; no step ran"}, true},
		{"marked without a reason", scenario.Entry{Passed: &no, Inconclusive: true}, true},
		{"older log, reason only", scenario.Entry{Passed: &no, Detail: "a precondition did not hold; no step ran"}, true},
		{"a failure that judged the target", scenario.Entry{Passed: &no}, false},
		{"a pass with a note", scenario.Entry{Passed: &yes, Detail: "a note"}, false},
	} {
		path := filepath.Join(t.TempDir(), "run.jsonl")
		l, err := scenario.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		file := []byte(`{"id":"B-x"}`)
		v := c.verdict
		v.Kind = scenario.RecVerdict
		for _, e := range []scenario.Entry{{Kind: scenario.RecRunStart, ScenarioFile: file, ScenarioSHA256: scenario.Digest(file)}, v, {Kind: scenario.RecRunEnd}} {
			e.At, e.RunID, e.ScenarioID = time.Now(), "R-1", "B-x"
			if err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		l.Close()
		_, err = LoadScenarioRun(path)
		if c.refused != (err != nil) || (c.refused && !strings.Contains(err.Error(), "is inconclusive")) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
