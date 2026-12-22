package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/capability"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/teams"
	"github.com/harshagv/artex-mirage/internal/trace"
	"github.com/harshagv/artex-mirage/internal/untrusted"
)

// ToolRunScenario is the one tool research has beside its reads.
const ToolRunScenario = "run_scenario"

// Research is the research agent's toolbox: the reads, and running a
// scenario from a catalogue.
//
// The model chooses an ID and nothing else. The scenario is a file a person
// reviewed, its targets are the scope file's, and what a failed run says
// goes into a finding from the run's own verified log. The model does not
// decide whether there is a finding, and none of its words are in one.
type Research struct {
	MCP
	Runner *scenario.Runner // with a scope and an evidence log
	Dir    string           // an existing directory for the run logs

	catalogue []entry
	ran       map[string]string // scenario ID to what its run came to
}

type entry struct {
	sc   *scenario.Scenario
	file []byte
}

// LoadCatalogue reads every scenario in dir. All of them must be against the
// honeypot: one against ARTEX needs the lab's manifest and its operator, who
// is a person.
func (r *Research) LoadCatalogue(dir string) error {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no scenario in %s", dir)
	}
	r.catalogue = nil
	for _, f := range files {
		sc, b, err := scenario.Load(f)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		if sc.TargetEnvironment != scenario.EnvHoneypotLab || sc.OperatorSession != nil {
			return fmt.Errorf("%s: %s is not against the honeypot lab, and an agent runs nothing else", f, sc.ID)
		}
		if r.find(sc.ID) != nil {
			return fmt.Errorf("%s: %s is in the catalogue twice", f, sc.ID)
		}
		r.catalogue = append(r.catalogue, entry{sc, b})
	}
	return nil
}

func (r *Research) find(id string) *entry {
	for i := range r.catalogue {
		if r.catalogue[i].sc.ID == id {
			return &r.catalogue[i]
		}
	}
	return nil
}

// Tools are the reads and run_scenario.
func (r *Research) Tools(ctx context.Context) ([]Tool, error) {
	if r.Role != teams.RoleResearch {
		return nil, fmt.Errorf("the %s role does not run scenarios here", r.Role)
	}
	if len(r.catalogue) == 0 || r.Runner == nil || r.Runner.EvidencePath == "" {
		return nil, errors.New("running scenarios needs a catalogue, a scope and the evidence log")
	}
	tools, err := r.MCP.Tools(ctx)
	if err != nil {
		return nil, err
	}
	about := "Run one scenario from the catalogue against the honeypot emulators, and get its verdict. " +
		"The verdict is computed from the run. If it fails, a finding is filed from the run's log, unless an open one names the scenario. " +
		"Each scenario runs once. The catalogue:"
	ids := make([]string, len(r.catalogue))
	for i, e := range r.catalogue {
		ids[i] = e.sc.ID
		about += "\n- " + e.sc.ID + ": " + e.sc.Title
	}
	schema, err := json.Marshal(map[string]any{
		"type": "object", "required": []string{"scenario_id"}, "additionalProperties": false,
		"properties": map[string]any{"scenario_id": map[string]any{"type": "string", "enum": ids}},
	})
	if err != nil {
		return nil, err
	}
	return append(tools, Tool{Name: ToolRunScenario, Description: about, Schema: schema}), nil
}

// Call runs a scenario, or one of the reads.
func (r *Research) Call(ctx context.Context, name string, args json.RawMessage) (Output, error) {
	if name != ToolRunScenario {
		return r.MCP.Call(ctx, name, args)
	}
	var in struct {
		ID string `json:"scenario_id"`
	}
	dec := json.NewDecoder(strings.NewReader(string(args)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return Output{}, &Refusal{Reason: "the arguments are {\"scenario_id\": ID} and nothing else"}
	}
	e := r.find(in.ID)
	if e == nil {
		return Output{}, &Refusal{Reason: "no such scenario in the catalogue"}
	}
	if was := r.ran[in.ID]; was != "" {
		return Output{}, &Refusal{Reason: in.ID + " has run already: " + was}
	}
	return r.run(ctx, e)
}

// run runs one scenario and files what it found.
func (r *Research) run(ctx context.Context, e *entry) (Output, error) {
	path := filepath.Join(r.Dir, fmt.Sprintf("%s-%s.jsonl", e.sc.ID, time.Now().UTC().Format("20060102T150405.000000000Z")))
	log, err := scenario.Create(path)
	if err != nil {
		return Output{}, err
	}
	res, err := r.Runner.Run(ctx, e.file, log)
	if cerr := log.Close(); err == nil {
		err = cerr
	}
	out := Output{}
	if res.RunID != "" {
		out.Made = append(out.Made, res.RunID)
	}
	if err != nil {
		return out, fmt.Errorf("scenario %s: %w", e.sc.ID, err)
	}
	// A run cut off by the agent's own time limit can miss evidence the
	// target was about to write, and look like a failure of the target.
	if ctx.Err() != nil {
		return out, fmt.Errorf("scenario %s: %w", e.sc.ID, ctx.Err())
	}
	if r.ran == nil {
		r.ran = map[string]string{}
	}
	if res.Inconclusive {
		r.ran[e.sc.ID] = "run " + res.RunID + " was inconclusive"
		out.Text = fmt.Sprintf("run %s of %s was inconclusive: it stopped before it judged the target, so it shows nothing about it", res.RunID, e.sc.ID)
		return out, nil
	}
	run, err := trace.LoadScenarioRun(path)
	if err != nil {
		return out, err
	}
	if run.Passed {
		r.ran[e.sc.ID] = "run " + run.RunID + " passed"
		out.Text = fmt.Sprintf("run %s of %s PASSED: every check and evidence requirement held. There is no finding.", run.RunID, run.ScenarioID)
		return out, nil
	}
	r.ran[e.sc.ID] = "run " + run.RunID + " failed"
	args, err := submission(e.sc, run, path)
	if err != nil {
		return out, err
	}
	id, filed, err := r.file(ctx, run, args)
	if err != nil {
		return out, fmt.Errorf("run %s failed and its finding was not filed: %w", run.RunID, err)
	}
	out.Text = fmt.Sprintf("run %s of %s FAILED. Each line is something that should have been true of the target, and was not:\n- %s\n", run.RunID, run.ScenarioID, strings.Join(run.NotHeld, "\n- "))
	if filed {
		out.Made = append(out.Made, id)
		out.Text += "Filed as finding " + id + ", for QA to reproduce."
	} else {
		out.Text += "Finding " + id + " already names this scenario and is open, so none was filed."
	}
	return out, nil
}

// file submits the finding, unless one that names the scenario is open.
func (r *Research) file(ctx context.Context, run trace.ScenarioRun, args map[string]any) (id string, filed bool, err error) {
	for offset := 0; ; {
		text, err := r.Control.CallTool(ctx, capability.ToolListFindings, map[string]any{"limit": 100, "offset": offset, "target": string(finding.TargetEmulator)})
		if err != nil {
			return "", false, err
		}
		var page struct {
			Total    int               `json:"total"`
			Findings []finding.Finding `json:"findings"`
		}
		if err := untrusted.UnfenceJSON(text, &page); err != nil {
			return "", false, fmt.Errorf("list_findings: %w", err)
		}
		for _, f := range page.Findings {
			if !finding.Terminal(f.Status) && trace.NamesScenario(f, run.ScenarioID) {
				return f.ID, false, nil
			}
		}
		if offset += len(page.Findings); offset >= page.Total || len(page.Findings) == 0 {
			break
		}
	}
	text, err := r.Control.CallTool(ctx, capability.ToolSubmitFinding, args)
	if err != nil {
		return "", false, err
	}
	var out struct {
		FindingID string `json:"finding_id"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil || out.FindingID == "" {
		return "", false, errors.New("submit_finding: no finding id in the answer")
	}
	return out.FindingID, true, nil
}

// emulators are the packages behind the services scenarios name.
var emulators = map[string]string{
	"ssh": "sshpot", "telnet": "telnetpot", "ftp": "ftppot", "http": "httppot",
	"smtp": "smtppot", "redis": "redispot", "mysql": "mysqlpot", "smb": "smbpot",
}

// submission is the finding a failed run makes. The title names the
// scenario, so that QA's runs of it are evidence about the finding.
func submission(sc *scenario.Scenario, run trace.ScenarioRun, path string) (map[string]any, error) {
	recs, err := scenario.ReadLogFile(path)
	if err != nil {
		return nil, err
	}
	var services []string
	var first, last uint64
	blame := func(service string) {
		if !slices.Contains(services, service) {
			services = append(services, service)
		}
	}
	for _, rec := range recs {
		e := rec.Entry
		if e.Kind == scenario.RecEvidence {
			// Not read is not the same as not there.
			if e.EvidenceHeadSeq == 0 {
				return nil, fmt.Errorf("run %s could not read the evidence log (%s), so its failure is no finding", run.RunID, e.Detail)
			}
			for _, s := range e.EvidenceSeqs {
				if first == 0 || s < first {
					first = s
				}
				last = max(last, s)
			}
		}
		if e.Held == nil || *e.Held {
			continue
		}
		switch e.Section {
		case "evidence_requirements":
			blame(sc.EvidenceRequirements[e.Index-1].Service)
		case "expected_behaviour", "forbidden_behaviour":
			for _, t := range targetsOf(sc, e.Step) {
				blame(t)
			}
		}
	}
	component := "internal/emulator"
	if len(services) == 1 && emulators[services[0]] != "" {
		component += "/" + emulators[services[0]]
	}
	args := map[string]any{
		"title":     fmt.Sprintf("%s fails against the emulators", sc.ID),
		"severity":  string(finding.SeverityLow),
		"target":    string(finding.TargetEmulator),
		"component": component,
		"summary": fmt.Sprintf("Scenario %s failed in run %s (log head %s), started by the research agent. Not held: %s. The severity is the default for a failed scenario; nobody has judged it.",
			sc.ID, run.RunID, run.Head, strings.Join(run.NotHeld, "; ")),
		"reproduction": []string{
			fmt.Sprintf("run scenario %s against the honeypot emulators", sc.ID),
			fmt.Sprintf("its verdict fails; run %s is the original, and mirage-scenario verify-log checks its chain", run.RunID),
		},
	}
	if first > 0 {
		args["first_seq"], args["last_seq"] = first, last
	}
	return args, nil
}

// targetsOf are the targets a step went to: its own, its connection's, or
// every one the scenario may use when the check was of any step.
func targetsOf(sc *scenario.Scenario, step string) []string {
	conns := map[string]string{}
	for _, s := range sc.Steps {
		if s.Target != "" && s.Conn != "" {
			conns[s.Conn] = s.Target
		}
		if s.ID == step {
			if s.Target != "" {
				return []string{s.Target}
			}
			return []string{conns[s.Conn]}
		}
	}
	return sc.Permissions.Targets
}
