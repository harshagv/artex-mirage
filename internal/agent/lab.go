package agent

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/trace"
)

// Lab is what running scenarios takes: a catalogue a person reviewed, the
// scope they run in, and somewhere to keep the run logs.
type Lab struct {
	Runner *scenario.Runner // with a scope and an evidence log
	Dir    string           // an existing directory for the run logs

	catalogue []entry
}

type entry struct {
	sc   *scenario.Scenario
	file []byte
}

// LoadCatalogue reads every scenario in dir. All of them must be against the
// honeypot: one against ARTEX needs the lab's manifest and its operator, who
// is a person.
func (l *Lab) LoadCatalogue(dir string) error {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no scenario in %s", dir)
	}
	l.catalogue = nil
	for _, f := range files {
		sc, b, err := scenario.Load(f)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		if sc.TargetEnvironment != scenario.EnvHoneypotLab || sc.OperatorSession != nil {
			return fmt.Errorf("%s: %s is not against the honeypot lab, and an agent runs nothing else", f, sc.ID)
		}
		if l.find(sc.ID) != nil {
			return fmt.Errorf("%s: %s is in the catalogue twice", f, sc.ID)
		}
		l.catalogue = append(l.catalogue, entry{sc, b})
	}
	return nil
}

func (l *Lab) find(id string) *entry {
	for i := range l.catalogue {
		if l.catalogue[i].sc.ID == id {
			return &l.catalogue[i]
		}
	}
	return nil
}

func (l *Lab) ready() error {
	if len(l.catalogue) == 0 || l.Runner == nil || l.Runner.EvidencePath == "" {
		return errors.New("running scenarios needs a catalogue, a scope and the evidence log")
	}
	return nil
}

// errInconclusive is a run that shows nothing about its target.
var errInconclusive = errors.New("it stopped before it judged the target, so it shows nothing about it")

// once runs a scenario and reads its verdict back from the verified log. It
// adds the run's ID to out. An error means there is no verdict.
func (l *Lab) once(ctx context.Context, e *entry, out *Output) (trace.ScenarioRun, []scenario.Record, error) {
	none := trace.ScenarioRun{}
	path := filepath.Join(l.Dir, fmt.Sprintf("%s-%s.jsonl", e.sc.ID, time.Now().UTC().Format("20060102T150405.000000000Z")))
	log, err := scenario.Create(path)
	if err != nil {
		return none, nil, err
	}
	res, err := l.Runner.Run(ctx, e.file, log)
	if cerr := log.Close(); err == nil {
		err = cerr
	}
	if res.RunID != "" {
		out.Made = append(out.Made, res.RunID)
	}
	if err != nil {
		return none, nil, fmt.Errorf("scenario %s: %w", e.sc.ID, err)
	}
	// A run cut off by the agent's own time limit can miss evidence the
	// target was about to write, and look like a failure of the target.
	if ctx.Err() != nil {
		return none, nil, fmt.Errorf("scenario %s: %w", e.sc.ID, ctx.Err())
	}
	if res.Inconclusive {
		return none, nil, fmt.Errorf("run %s of %s was inconclusive: %w", res.RunID, e.sc.ID, errInconclusive)
	}
	run, err := trace.LoadScenarioRun(path)
	if err != nil {
		return none, nil, err
	}
	recs, err := scenario.ReadLogFile(path)
	if err != nil {
		return none, nil, err
	}
	for _, rec := range recs {
		// Not read is not the same as not there.
		if x := rec.Entry; x.Kind == scenario.RecEvidence && x.EvidenceHeadSeq == 0 {
			return none, nil, fmt.Errorf("run %s could not read the evidence log (%s), so it judges nothing", run.RunID, x.Detail)
		}
	}
	return run, recs, nil
}

// notHeld lists what a failed run found, for the model. A check's reason
// says what should be true, and read bare it can be taken for what was.
func notHeld(run trace.ScenarioRun) string {
	return "Each line is something that should have been true of the target, and was not:\n- " + strings.Join(run.NotHeld, "\n- ")
}
