package scenario

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
)

// Difference kinds, from most to least serious.
const (
	// DiffDeterminism: the replay sent something the original did not. The
	// runner promises the same file sends the same bytes; this is a bug in
	// the harness, never in the target.
	DiffDeterminism = "determinism"
	// DiffVerdict: the target behaved differently enough to change the
	// verdict or one of its criteria.
	DiffVerdict = "verdict"
	// DiffOutcome: an HTTP status or an SSH authentication result differs.
	DiffOutcome = "outcome"
	// DiffResponse: the bytes received differ. Expected for anything that
	// carries a time, a nonce or a session id.
	DiffResponse = "response"
)

// Difference is one way a replay differs from the run it replays.
type Difference struct {
	Kind   string
	Step   string
	Detail string
}

// Replay runs the scenario recorded in an original run log again, writing a
// new log that names the original. The scenario is taken from the log
// itself, whose chain and digest ReadLog verified, so a replay runs exactly
// what was run, not whatever the file says today. Compare the two logs to
// see what changed.
func (r *Runner) Replay(ctx context.Context, original []Record, log *Log) (Result, error) {
	if len(original) == 0 || original[0].Entry.Kind != RecRunStart {
		return Result{}, errors.New("replay: the original log does not start with run.start")
	}
	file := original[0].Entry.ScenarioFile
	sc, err := Parse(file)
	if err != nil {
		return Result{}, fmt.Errorf("replay: the recorded scenario no longer loads: %w", err)
	}
	return r.run(ctx, sc, file, log, original[0].Entry.RunID)
}

// Compare lists how a replay's records differ from the original's.
func Compare(original, replay []Record) []Difference {
	steps := func(recs []Record) ([]Entry, *Entry) {
		var out []Entry
		var verdict *Entry
		for i := range recs {
			switch recs[i].Entry.Kind {
			case RecStep:
				out = append(out, recs[i].Entry)
			case RecVerdict:
				verdict = &recs[i].Entry
			}
		}
		return out, verdict
	}
	a, av := steps(original)
	b, bv := steps(replay)
	var diffs []Difference
	if len(a) != len(b) {
		diffs = append(diffs, Difference{DiffDeterminism, "", fmt.Sprintf("the original ran %d steps, the replay %d", len(a), len(b))})
	}
	for i := 0; i < min(len(a), len(b)); i++ {
		x, y := a[i], b[i]
		if x.Step != y.Step || x.StepKind != y.StepKind || !bytes.Equal(x.Sent, y.Sent) {
			diffs = append(diffs, Difference{DiffDeterminism, x.Step, fmt.Sprintf("step %d sent %d bytes as %s/%s in the original and %d as %s/%s in the replay",
				i+1, len(x.Sent), x.Step, x.StepKind, len(y.Sent), y.Step, y.StepKind)})
			continue
		}
		if x.Status != y.Status || !sameBool(x.Accepted, y.Accepted) || (x.Error == "") != (y.Error == "") {
			diffs = append(diffs, Difference{DiffOutcome, x.Step, fmt.Sprintf("status %d/%d, accepted %v/%v, error %q/%q",
				x.Status, y.Status, deref(x.Accepted), deref(y.Accepted), x.Error, y.Error)})
		}
		if !bytes.Equal(x.Received, y.Received) {
			diffs = append(diffs, Difference{DiffResponse, x.Step, fmt.Sprintf("received %d bytes in the original, %d in the replay", len(x.Received), len(y.Received))})
		}
	}
	switch {
	case av == nil || bv == nil:
		diffs = append(diffs, Difference{DiffVerdict, "", "a log has no verdict"})
	case !sameBool(av.Passed, bv.Passed) || !maps.Equal(av.Criteria, bv.Criteria):
		diffs = append(diffs, Difference{DiffVerdict, "", fmt.Sprintf("passed %v %v in the original, %v %v in the replay",
			deref(av.Passed), av.Criteria, deref(bv.Passed), bv.Criteria)})
	}
	return diffs
}

func sameBool(a, b *bool) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

func deref(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}
