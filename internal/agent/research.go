package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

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
	Lab

	ran map[string]string // scenario ID to what its run came to
}

// Tools are the reads and run_scenario.
func (r *Research) Tools(ctx context.Context) ([]Tool, error) {
	if r.Role != teams.RoleResearch {
		return nil, fmt.Errorf("the %s role does not run scenarios here", r.Role)
	}
	if err := r.ready(); err != nil {
		return nil, err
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
	out := Output{}
	run, recs, err := r.once(ctx, e, &out)
	if r.ran == nil {
		r.ran = map[string]string{}
	}
	if errors.Is(err, errInconclusive) {
		r.ran[e.sc.ID] = err.Error()
		out.Text = err.Error()
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if run.Passed {
		r.ran[e.sc.ID] = "run " + run.RunID + " passed"
		out.Text = fmt.Sprintf("run %s of %s PASSED: every check and evidence requirement held. There is no finding.", run.RunID, run.ScenarioID)
		return out, nil
	}
	r.ran[e.sc.ID] = "run " + run.RunID + " failed"
	id, filed, err := r.file(ctx, run, submission(e.sc, run, recs))
	if err != nil {
		return out, fmt.Errorf("run %s failed and its finding was not filed: %w", run.RunID, err)
	}
	out.Text = fmt.Sprintf("run %s of %s FAILED. %s\n", run.RunID, run.ScenarioID, notHeld(run))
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
	"kubernetes": "k8spot", "docker": "dockerpot", "metadata": "imdspot",
}

// submission is the finding a failed run makes. The title names the
// scenario, so that QA's runs of it are evidence about the finding.
func submission(sc *scenario.Scenario, run trace.ScenarioRun, recs []scenario.Record) map[string]any {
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
	return args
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
