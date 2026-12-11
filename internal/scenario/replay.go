package scenario

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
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
	paths := templates(original)
	var diffs []Difference
	if len(a) != len(b) {
		diffs = append(diffs, Difference{DiffDeterminism, "", fmt.Sprintf("the original ran %d steps, the replay %d", len(a), len(b))})
	}
	for i := 0; i < min(len(a), len(b)); i++ {
		x, y := a[i], b[i]
		if x.Step != y.Step || x.StepKind != y.StepKind || !bytes.Equal(asWritten(x, paths), asWritten(y, paths)) {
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

// templates maps each http step that uses a captured id to its path as
// written, from the scenario the original log recorded.
func templates(recs []Record) map[string]string {
	out := map[string]string{}
	if len(recs) == 0 {
		return out
	}
	sc, err := Parse(recs[0].Entry.ScenarioFile)
	if err != nil {
		return out
	}
	for _, st := range append(append([]Step(nil), sc.Steps...), sc.Cleanup...) {
		if st.Kind == StepHTTP && capturePattern.MatchString(st.Path) {
			out[st.ID] = st.Path
		}
	}
	return out
}

// asWritten is what a step sent, with the path of its request line put
// back as written when it used captured ids: a replay captures ids of its
// own, and only a difference beyond them is the harness's. A path that is
// not the template with the step's recorded ids in place is left as sent,
// so that it differs.
func asWritten(e Entry, paths map[string]string) []byte {
	tmpl, ok := paths[e.Step]
	if !ok || len(e.Uses) == 0 {
		return e.Sent
	}
	end := bytes.Index(e.Sent, []byte("\r\n"))
	if end < 0 {
		return e.Sent
	}
	parts := strings.SplitN(string(e.Sent[:end]), " ", 3)
	if len(parts) != 3 {
		return e.Sent
	}
	filled := capturePattern.ReplaceAllStringFunc(tmpl, func(m string) string {
		if v, ok := e.Uses[m[2:len(m)-2]]; ok {
			return v
		}
		return m
	})
	if parts[1] != filled {
		return e.Sent
	}
	parts[1] = tmpl
	return append([]byte(strings.Join(parts, " ")), e.Sent[end:]...)
}

func sameBool(a, b *bool) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

func deref(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}
