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
	"github.com/harshagv/artex-mirage/internal/mcpclient"
	"github.com/harshagv/artex-mirage/internal/readiness"
	"github.com/harshagv/artex-mirage/internal/teams"
	"github.com/harshagv/artex-mirage/internal/trace"
	"github.com/harshagv/artex-mirage/internal/untrusted"
)

// ToolCheckFinding is the one tool QA has beside its reads.
const ToolCheckFinding = "check_finding"

// checkRuns is how often a scenario must pass before QA says the target is
// fine. A rejected finding is closed for good, and an emulator that fails
// now and then passes now and then too, so one pass proves little. One
// failure is enough the other way.
const checkRuns = 3

// QA is the QA agent's toolbox: the reads, and checking a finding.
//
// The model chooses which finding and nothing else. The finding's own stage
// decides what the check is, and the verdict is computed: from scenario runs
// made here, the fix's commit and the release gate's report, by the rules
// mirage-lifecycle applies for a person.
type QA struct {
	MCP
	Lab

	// What a check of a fix needs, from the person who starts the agent.
	// Nil: such a check is refused.
	Commit *trace.Commit     // make trace-commit's record of the fix
	Gate   *readiness.Report // the release gate's report on the fixed code

	checked map[string]string // finding ID and stage to what the check came to
}

// Tools are the reads and check_finding.
func (q *QA) Tools(ctx context.Context) ([]Tool, error) {
	if q.Role != teams.RoleQA {
		return nil, fmt.Errorf("the %s role does not check findings", q.Role)
	}
	if err := q.ready(); err != nil {
		return nil, err
	}
	tools, err := q.MCP.Tools(ctx)
	if err != nil {
		return nil, err
	}
	schema, err := json.Marshal(map[string]any{
		"type": "object", "required": []string{"finding_id"}, "additionalProperties": false,
		"properties": map[string]any{"finding_id": map[string]any{"type": "string"}},
	})
	if err != nil {
		return nil, err
	}
	return append(tools, Tool{Name: ToolCheckFinding, Schema: schema, Description: fmt.Sprintf(
		"Check one emulator finding, and move it by the result. The finding's status decides the check. "+
			"DISCOVERY or REPRODUCTION: the scenario its title names is run up to %d times; one failure validates it, and only %d passes reject it, which is final. "+
			"VERIFICATION: the fix's commit is held to its record and the scenario must pass %d times. "+
			"REGRESSION_TESTING: the release gate's report decides. "+
			"The verdict is computed from those, and you cannot set it. Each finding is checked once per status.", checkRuns, checkRuns, checkRuns)}), nil
}

// Call checks a finding, or makes one of the reads.
func (q *QA) Call(ctx context.Context, name string, args json.RawMessage) (Output, error) {
	if name != ToolCheckFinding {
		return q.MCP.Call(ctx, name, args)
	}
	var in struct {
		ID string `json:"finding_id"`
	}
	dec := json.NewDecoder(strings.NewReader(string(args)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || in.ID == "" {
		return Output{}, &Refusal{Reason: "the arguments are {\"finding_id\": ID} and nothing else"}
	}
	text, err := q.Control.CallTool(ctx, capability.ToolGetFinding, map[string]any{"finding_id": in.ID})
	var te *mcpclient.ToolError
	if errors.As(err, &te) {
		return Output{}, &Refusal{Reason: te.Message}
	}
	if err != nil {
		return Output{}, err
	}
	var got struct {
		Finding finding.Finding `json:"finding"`
	}
	if err := untrusted.UnfenceJSON(text, &got); err != nil {
		return Output{}, fmt.Errorf("get_finding: %w", err)
	}
	f := got.Finding
	if f.Target != finding.TargetEmulator {
		return Output{}, &Refusal{Reason: "a finding against " + string(f.Target) + " is checked by a person, with the lab's operator"}
	}
	key := f.ID + " in " + string(f.Status)
	if was := q.checked[key]; was != "" {
		return Output{}, &Refusal{Reason: key + " was checked already: " + was}
	}

	out := Output{}
	var moves []move
	switch f.Status {
	case finding.StatusDiscovery, finding.StatusReproduction:
		moves, err = q.reproduce(ctx, f, &out)
	case finding.StatusVerification:
		moves, err = q.verify(ctx, f, &out)
	case finding.StatusRegressionTesting:
		moves, err = q.regress(f)
	default:
		return Output{}, &Refusal{Reason: "a finding in " + string(f.Status) + " is not waiting for QA"}
	}
	var no *Refusal
	if errors.As(err, &no) {
		return out, no
	}
	if q.checked == nil {
		q.checked = map[string]string{}
	}
	if errors.Is(err, errInconclusive) {
		q.checked[key] = "no verdict"
		out.Text = err.Error() + ". The finding stays in " + string(f.Status) + "."
		return out, nil
	}
	if err != nil {
		return out, err
	}
	for _, m := range moves {
		status, err := q.advance(ctx, f.ID, m)
		if err != nil {
			return out, fmt.Errorf("%s was not recorded: %w", m.message, err)
		}
		out.Made = append(out.Made, f.ID+" "+status)
		out.Text += fmt.Sprintf("%s: %s. The finding is now in %s.\n", m.message, m.why, status)
	}
	q.checked[key] = string(moves[len(moves)-1].message)
	return out, nil
}

// move is a message to send about a finding, and the evidence for it.
type move struct {
	message teams.MessageType
	why     string
}

func (q *QA) advance(ctx context.Context, id string, m move) (string, error) {
	text, err := q.Control.CallTool(ctx, capability.ToolAdvanceFinding, map[string]any{"finding_id": id, "message": string(m.message), "text": m.why})
	if err != nil {
		return "", err
	}
	var res struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(text), &res); err != nil || res.Status == "" {
		return "", errors.New("advance_finding: no status in the answer")
	}
	return res.Status, nil
}

// scenarioOf is the one scenario in the catalogue the finding's title names.
// The title says what the finding is about. A summary can mention a scenario
// that does not show the defect, and that scenario passing would reject a
// real finding for good.
func (q *QA) scenarioOf(f finding.Finding) (*entry, error) {
	var found *entry
	for i := range q.catalogue {
		if e := &q.catalogue[i]; trace.MentionsWord(f.Opened.Title, e.sc.ID) {
			if found != nil {
				return nil, &Refusal{Reason: fmt.Sprintf("the finding's title names both %s and %s, so a person must say which shows it", found.sc.ID, e.sc.ID)}
			}
			found = e
		}
	}
	if found == nil {
		return nil, &Refusal{Reason: "the finding's title names no scenario in the catalogue, so a person must check it"}
	}
	return found, nil
}

// rerun runs the finding's scenario until it fails, at most checkRuns times.
func (q *QA) rerun(ctx context.Context, f finding.Finding, out *Output) ([]trace.ScenarioRun, error) {
	e, err := q.scenarioOf(f)
	if err != nil {
		return nil, err
	}
	var runs []trace.ScenarioRun
	for range checkRuns {
		run, _, err := q.once(ctx, e, out)
		if err != nil {
			return nil, err
		}
		runs = append(runs, run)
		if !run.Passed {
			break
		}
	}
	return runs, nil
}

func (q *QA) reproduce(ctx context.Context, f finding.Finding, out *Output) ([]move, error) {
	runs, err := q.rerun(ctx, f, out)
	if err != nil {
		return nil, err
	}
	var moves []move
	if f.Status == finding.StatusDiscovery {
		moves = append(moves, move{teams.MsgTestRequest, "picked up for independent reproduction"})
	}
	last := runs[len(runs)-1]
	if ok, why := last.Reproduced(f); ok {
		return append(moves, move{teams.MsgFindingValidated, why + "; not held: " + strings.Join(last.NotHeld, "; ")}), nil
	}
	return append(moves, move{teams.MsgTestResult, fmt.Sprintf("not reproduced: scenario %s passed in %d independent runs, %s", last.ScenarioID, len(runs), idsOf(runs))}), nil
}

func (q *QA) verify(ctx context.Context, f finding.Finding, out *Output) ([]move, error) {
	r := f.LatestRemediation()
	if r == nil {
		return nil, fmt.Errorf("finding %s is in VERIFICATION with no remediation record", f.ID)
	}
	// Another commit's record says nothing about this fix, and failing the
	// fix for it would blame it for the wrong file on the command line.
	if q.Commit == nil || q.Commit.ID != r.Commit {
		return nil, &Refusal{Reason: "a person must give this agent the record of commit " + r.Commit + " (make trace-commit) before the fix can be checked"}
	}
	problems := trace.Check(f, *q.Commit)
	runs, err := q.rerun(ctx, f, out)
	if err != nil {
		return nil, err
	}
	for _, run := range runs {
		if ok, why := run.Fixed(f); !ok {
			problems = append(problems, why)
		}
	}
	if len(problems) > 0 {
		return []move{{teams.MsgVerificationFailed, strings.Join(problems, "; ")}}, nil
	}
	return []move{{teams.MsgVerificationPassed, fmt.Sprintf("commit %s matches its record and names this finding; scenario %s passes after the fix in %d runs, %s",
		q.Commit.ID, runs[0].ScenarioID, len(runs), idsOf(runs))}}, nil
}

func (q *QA) regress(f finding.Finding) ([]move, error) {
	if q.Gate == nil {
		return nil, &Refusal{Reason: "a person must give this agent the release gate's report on the fixed code (make qa)"}
	}
	for _, h := range slices.Backward(f.History) {
		if h.Remediation != nil {
			if !q.Gate.GeneratedAt.After(h.At) {
				return nil, &Refusal{Reason: "the release gate's report is older than the fix, so it judged other code; a person must run make qa again"}
			}
			break
		}
	}
	clean, why, err := trace.GateRuling(*q.Gate)
	if err != nil {
		return nil, err
	}
	if clean {
		return []move{{teams.MsgTestResult, why}}, nil
	}
	return []move{{teams.MsgRegressionDetected, why}}, nil
}

func idsOf(runs []trace.ScenarioRun) string {
	ids := make([]string, len(runs))
	for i, r := range runs {
		ids[i] = r.RunID
	}
	return strings.Join(ids, ", ")
}
