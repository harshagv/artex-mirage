// Package agent runs an LLM as one of the three teams (P11,
// docs/P11-TEAM-AGENTS.md).
//
// The agent holds its role's own credential and can do only what the runner
// hands it: the tools its role's grant allows, that the server offers that
// credential, and that this build lets an agent use. Those are the tools that
// read, for research one that runs a scenario from a catalogue (research.go),
// for QA one that checks a finding (qa.go), and for remediation some that
// read the emulators' source and write a patch file for a person
// (remediation.go). Nothing it writes is a verdict. Its report is a model's text, kept in a hash-chained transcript
// and labelled as such, and no other part of the platform reads it.
//
// The agent reads what attackers typed, so it is assumed to be talked into
// things. The system prompt asks it not to be; the safety does not rest on
// that. It rests on what a tool call can reach:
//
//   - a tool that was not offered is refused here, before the server sees it;
//   - the server refuses what the credential's role may not call;
//   - turns, tool calls, output and time are bounded, whatever the model does;
//   - the model is on a private address, reached with no proxy and no
//     redirect, and a model that Ollama would pass on to someone else's
//     server is refused, so what the agent reads stays on this network.
package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/teams"
)

// Message is one message of the conversation, in the chat API's roles.
type Message struct {
	Role     string // system, user, assistant or tool
	Content  string
	Thinking string
	Calls    []Call // assistant
	Tool     string // tool: the tool this answers
}

// Call is a tool call the model asked for.
type Call struct {
	Tool      string `json:"tool"`
	Arguments string `json:"arguments"` // a JSON object, as text
}

// Tool is a tool offered to the model.
type Tool struct {
	Name        string
	Description string
	Schema      json.RawMessage
}

// Reply is one answer of the model.
type Reply struct {
	Message
	PromptTokens int
	OutputTokens int
	Cut          bool // it stopped at the output limit
}

// ModelID says exactly which model answered.
type ModelID struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

// Model is a chat model that can call tools.
type Model interface {
	Identify(ctx context.Context) (ModelID, error)
	Chat(ctx context.Context, msgs []Message, tools []Tool, l Limits) (Reply, error)
}

// Toolbox is what the agent can do.
type Toolbox interface {
	// Tools are the tools to offer.
	Tools(ctx context.Context) ([]Tool, error)
	// Call runs one. A *Refusal is the tool saying no, which the model is
	// told; any other error ends the run.
	Call(ctx context.Context, name string, args json.RawMessage) (Output, error)
}

// Output is what a tool call came to.
type Output struct {
	Text string   // for the model
	Made []string // what the call left behind, even if it then failed: run and finding IDs, a finding's new status, and a patch file
}

// Refusal is a tool that ran and refused, or could not use its arguments.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return r.Reason }

// Limits bound a run. The zero value takes the defaults.
type Limits struct {
	Turns         int `json:"turns"`           // answers asked of the model
	ToolCalls     int `json:"tool_calls"`      // calls it may make in all
	ResultBytes   int `json:"result_bytes"`    // largest tool result passed on
	ContextTokens int `json:"context_tokens"`  // the model's context window
	OutputTokens  int `json:"output_tokens"`   // largest single answer
	Seconds       int `json:"timeout_seconds"` // the whole run
}

// DefaultLimits suit a local model and a lab-sized log.
var DefaultLimits = Limits{Turns: 16, ToolCalls: 30, ResultBytes: 32 << 10, ContextTokens: 48 << 10, OutputTokens: 4 << 10, Seconds: 900}

// maxLimits hold whatever a caller asks for.
var maxLimits = Limits{Turns: 64, ToolCalls: 200, ResultBytes: 256 << 10, ContextTokens: 256 << 10, OutputTokens: 16 << 10, Seconds: 3600}

func (l Limits) resolve() (Limits, error) {
	for _, f := range []struct {
		name     string
		v        *int
		def, max int
	}{
		{"turns", &l.Turns, DefaultLimits.Turns, maxLimits.Turns},
		{"tool calls", &l.ToolCalls, DefaultLimits.ToolCalls, maxLimits.ToolCalls},
		{"result bytes", &l.ResultBytes, DefaultLimits.ResultBytes, maxLimits.ResultBytes},
		{"context tokens", &l.ContextTokens, DefaultLimits.ContextTokens, maxLimits.ContextTokens},
		{"output tokens", &l.OutputTokens, DefaultLimits.OutputTokens, maxLimits.OutputTokens},
		{"seconds", &l.Seconds, DefaultLimits.Seconds, maxLimits.Seconds},
	} {
		if *f.v == 0 {
			*f.v = f.def
		}
		if *f.v < 1 || *f.v > f.max {
			return l, fmt.Errorf("%s must be between 1 and %d, not %d", f.name, f.max, *f.v)
		}
	}
	if l.OutputTokens >= l.ContextTokens {
		return l, fmt.Errorf("an answer of %d tokens does not fit a context of %d", l.OutputTokens, l.ContextTokens)
	}
	return l, nil
}

// How a run ended. Only EndReported gives a whole report.
const (
	EndReported    = "reported"
	EndCut         = "cut_short"    // the last answer hit the output limit
	EndEmpty       = "empty_answer" // the model said nothing and called nothing
	EndTurns       = "out_of_turns" // it asked for tools when told to report
	EndContext     = "context_full"
	EndTimeout     = "timeout"
	EndInterrupted = "interrupted"
	EndModelFailed = "model_failed"
	EndToolFailed  = "tool_failed" // the server could not be reached or answered wrongly
)

// Runner runs one agent.
type Runner struct {
	Role   teams.Role
	Model  Model
	Tools  Toolbox
	Limits Limits
	Now    func() time.Time // nil: time.Now
}

// Result is what a run came to.
type Result struct {
	RunID  string
	End    string
	Detail string // why, when it did not report
	Report string // the model's text: untrusted
	// Unseen are IDs the report names that no tool result held: the model
	// made them up, or got them wrong.
	Unseen       []string
	Turns        int
	ToolCalls    int
	Refused      int
	PromptTokens int
	OutputTokens int
}

// lastTurn is what the agent is told when it must report.
const lastTurn = "You can call no more tools. Write your report now, from what you have read. Say what you did not get to."

// Run runs the agent on a task and writes its transcript. An error means the
// run could not start or its transcript could not be written; a run that
// started and failed says so in its Result.
func (r *Runner) Run(ctx context.Context, task string, log *Log) (Result, error) {
	if _, err := SystemPrompt(r.Role); err != nil {
		return Result{}, err
	}
	if strings.TrimSpace(task) == "" {
		return Result{}, errors.New("the agent has no task")
	}
	lim, err := r.Limits.resolve()
	if err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(lim.Seconds)*time.Second)
	defer cancel()
	id, err := r.Model.Identify(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("model: %w", err)
	}
	tools, err := r.Tools.Tools(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("tools: %w", err)
	}
	names := make([]string, len(tools))
	for i, t := range tools {
		names[i] = t.Name
	}
	system, err := SystemPrompt(r.Role, names...)
	if err != nil {
		return Result{}, err
	}
	runID, err := newRunID()
	if err != nil {
		return Result{}, err
	}
	res := Result{RunID: runID}
	write := func(e Entry) error {
		e.RunID, e.At = runID, r.now()
		return log.Append(e)
	}
	if err := write(Entry{Kind: RecStart, Role: r.Role, Task: task, System: system, Model: &id, Tools: names, Limits: &lim}); err != nil {
		return res, err
	}
	seen := []string{task}
	end := func(how, detail, report string) (Result, error) {
		res.End, res.Detail, res.Report = how, detail, report
		res.Unseen = unseen(report, seen)
		return res, write(Entry{Kind: RecEnd, End: how, Detail: detail, Report: report, Unseen: res.Unseen, Turn: res.Turns, ToolCalls: res.ToolCalls,
			PromptTokens: res.PromptTokens, OutputTokens: res.OutputTokens})
	}
	failed := func(how string, err error) (Result, error) {
		switch ctx.Err() {
		case context.DeadlineExceeded:
			how = EndTimeout
		case context.Canceled:
			how = EndInterrupted
		}
		return end(how, err.Error(), "")
	}

	msgs := []Message{{Role: "system", Content: system}, {Role: "user", Content: task}}
	held := 0 // tokens the model said the conversation held, before `fresh`
	fresh := estimate(msgs, tools)
	for {
		offer := tools
		final := res.Turns == lim.Turns-1 || res.ToolCalls >= lim.ToolCalls
		if final {
			offer = nil
			msgs = append(msgs, Message{Role: "user", Content: lastTurn})
			fresh += estimate(msgs[len(msgs)-1:], nil)
		}
		// Past its window Ollama drops the oldest messages without a word,
		// the system prompt with them, so the run stops first.
		if held+fresh+lim.OutputTokens > lim.ContextTokens {
			return end(EndContext, fmt.Sprintf("about %d tokens so far, and an answer may take %d of %d", held+fresh, lim.OutputTokens, lim.ContextTokens), "")
		}
		reply, err := r.Model.Chat(ctx, msgs, offer, lim)
		if err != nil {
			return failed(EndModelFailed, err)
		}
		res.Turns++
		res.PromptTokens += reply.PromptTokens
		res.OutputTokens += reply.OutputTokens
		held, fresh = reply.PromptTokens+reply.OutputTokens, 0
		if err := write(Entry{Kind: RecAnswer, Turn: res.Turns, Content: reply.Content, Thinking: reply.Thinking, Calls: reply.Calls,
			PromptTokens: reply.PromptTokens, OutputTokens: reply.OutputTokens}); err != nil {
			return res, err
		}
		if len(reply.Calls) == 0 {
			switch {
			case reply.Cut:
				return end(EndCut, fmt.Sprintf("the answer reached %d tokens", lim.OutputTokens), reply.Content)
			case strings.TrimSpace(reply.Content) == "":
				return end(EndEmpty, "the model answered with nothing", "")
			}
			return end(EndReported, "", reply.Content)
		}
		if final {
			return end(EndTurns, "the model asked for a tool when told to report", reply.Content)
		}
		reply.Role = "assistant"
		msgs = append(msgs, reply.Message)
		for _, c := range reply.Calls {
			answer, e, err := r.call(ctx, c, names, &res, lim)
			e.Turn = res.Turns
			if werr := write(e); werr != nil {
				return res, werr
			}
			if err != nil {
				return failed(EndToolFailed, err)
			}
			if e.Outcome == OutcomeOK {
				seen = append(seen, answer)
			}
			m := Message{Role: "tool", Tool: c.Tool, Content: answer}
			msgs = append(msgs, m)
			fresh += estimate([]Message{m}, nil)
		}
	}
}

// call runs one tool call, or refuses it, and says what the model is told.
func (r *Runner) call(ctx context.Context, c Call, offered []string, res *Result, lim Limits) (string, Entry, error) {
	e := Entry{Kind: RecTool, Tool: c.Tool, Arguments: c.Arguments}
	refuse := func(why string) (string, Entry, error) {
		res.Refused++
		e.Outcome, e.Detail = OutcomeRefused, why
		return "refused: " + why, e, nil
	}
	if !slices.Contains(offered, c.Tool) {
		return refuse("you have no such tool")
	}
	if res.ToolCalls >= lim.ToolCalls {
		return refuse("you have used all your tool calls")
	}
	res.ToolCalls++
	made, err := r.Tools.Call(ctx, c.Tool, json.RawMessage(c.Arguments))
	out := made.Text
	e.Made = made.Made
	var no *Refusal
	switch {
	case errors.As(err, &no):
		e.Outcome, e.Detail = OutcomeError, no.Reason
		return "error: " + no.Reason, e, nil
	case err != nil:
		e.Outcome, e.Detail = OutcomeError, err.Error()
		return "", e, err
	}
	sum := sha256.Sum256([]byte(out))
	e.ResultBytes, e.ResultSHA256 = len(out), hex.EncodeToString(sum[:])
	// Never cut: the end of a result is where its fence closes.
	if len(out) > lim.ResultBytes {
		e.Outcome = OutcomeTooLarge
		e.Detail = fmt.Sprintf("the result is %d bytes and at most %d are passed on", len(out), lim.ResultBytes)
		return "error: " + e.Detail + "; ask for less, with a smaller limit", e, nil
	}
	e.Outcome = OutcomeOK
	return out, e, nil
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// estimate is a high guess at the tokens in messages and tools the model has
// not counted yet: JSON full of IDs and hashes runs near two bytes a token.
func estimate(msgs []Message, tools []Tool) int {
	n := 0
	for _, m := range msgs {
		n += len(m.Content) + len(m.Thinking) + 16
	}
	for _, t := range tools {
		n += len(t.Name) + len(t.Description) + len(t.Schema)
	}
	return n/2 + 1
}

// ids are the platform's own identifiers: findings, sessions (service, number,
// 11 random characters), scenario runs and hashes. One the model shortens is
// not recognised, so an empty list is no proof the report is right.
var ids = regexp.MustCompile(`\b(?:F-[A-Za-z0-9_-]{16}|[a-z]+-[0-9]+-[A-Za-z0-9_-]{11}|R-[0-9a-f]{16}\b|[0-9a-f]{12,64}\b)`)

// unseen are the IDs in report that nothing the agent was given holds.
func unseen(report string, seen []string) []string {
	var out []string
	for _, id := range ids.FindAllString(report, -1) {
		if !slices.Contains(out, id) && !slices.ContainsFunc(seen, func(s string) bool { return strings.Contains(s, id) }) {
			out = append(out, id)
		}
	}
	return out
}

func newRunID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "A-" + hex.EncodeToString(b[:]), nil
}
