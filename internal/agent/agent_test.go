package agent

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/teams"
)

// script is a model that answers from a list.
type script struct {
	replies []Reply
	err     error
	block   bool // wait for the context instead of answering

	asked   [][]Message
	offered [][]Tool
}

func (s *script) Identify(context.Context) (ModelID, error) {
	return ModelID{Name: "fake:1", Digest: "abc123"}, nil
}

func (s *script) Chat(ctx context.Context, msgs []Message, tools []Tool, _ Limits) (Reply, error) {
	s.asked = append(s.asked, slices.Clone(msgs))
	s.offered = append(s.offered, tools)
	if s.block {
		<-ctx.Done()
		return Reply{}, ctx.Err()
	}
	if len(s.replies) == 0 {
		return Reply{}, s.err
	}
	r := s.replies[0]
	s.replies = s.replies[1:]
	return r, nil
}

// box is a toolbox of one tool, read, that answers from a map by argument.
type box struct {
	answers map[string]string
	err     error
	made    []string
	called  []string
}

func (b *box) Tools(context.Context) ([]Tool, error) {
	return []Tool{{Name: "read", Description: "reads", Schema: json.RawMessage(`{"type":"object"}`)}}, nil
}

func (b *box) Call(_ context.Context, name string, args json.RawMessage) (Output, error) {
	b.called = append(b.called, name+string(args))
	return Output{Text: b.answers[string(args)], Made: b.made}, b.err
}

func calls(args ...string) Reply {
	var r Reply
	for _, a := range args {
		r.Calls = append(r.Calls, Call{Tool: "read", Arguments: a})
	}
	return r
}

func says(text string) Reply { return Reply{Message: Message{Content: text}} }

// play runs a script and returns the result and the verified transcript.
func play(t *testing.T, ctx context.Context, m *script, b *box, l Limits) (Result, []Record) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "run.jsonl")
	log, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	r := Runner{Role: teams.RoleResearch, Model: m, Tools: b, Limits: l}
	res, err := r.Run(ctx, "look around", log)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	log.Close()
	recs, err := ReadLogFile(path)
	if err != nil {
		t.Fatalf("the transcript does not verify: %v", err)
	}
	last := recs[len(recs)-1].Entry
	if last.Kind != RecEnd || last.End != res.End || last.Report != res.Report || !slices.Equal(last.Unseen, res.Unseen) {
		t.Errorf("the transcript ends with %+v and the result is %+v", last, res)
	}
	return res, recs
}

func TestAnAgentReadsAndReports(t *testing.T) {
	m := &script{replies: []Reply{calls(`{"id":1}`), says("I read it.")}}
	b := &box{answers: map[string]string{`{"id":1}`: "the evidence"}}
	res, recs := play(t, context.Background(), m, b, Limits{})
	if res.End != EndReported || res.Report != "I read it." || res.Turns != 2 || res.ToolCalls != 1 {
		t.Fatalf("result = %+v", res)
	}
	second := m.asked[1]
	if got := second[len(second)-1]; got.Role != "tool" || got.Tool != "read" || got.Content != "the evidence" {
		t.Errorf("the model was told %+v", got)
	}
	if second[0].Role != "system" || second[len(second)-2].Role != "assistant" {
		t.Errorf("the conversation is out of order: %+v", second)
	}
	var kinds []string
	for _, r := range recs {
		kinds = append(kinds, r.Entry.Kind)
	}
	if want := []string{RecStart, RecAnswer, RecTool, RecAnswer, RecEnd}; !slices.Equal(kinds, want) {
		t.Errorf("transcript = %v, want %v", kinds, want)
	}
	tool := recs[2].Entry
	if tool.ResultBytes != len("the evidence") || len(tool.ResultSHA256) != 64 {
		t.Errorf("the tool record does not pin its result: %+v", tool)
	}
	raw, _ := json.Marshal(tool)
	if strings.Contains(string(raw), "the evidence") {
		t.Error("the transcript holds a tool result's text")
	}
}

// A tool the model was not offered never reaches the toolbox, whatever the
// model was talked into asking for.
func TestAToolThatWasNotOfferedIsNotCalled(t *testing.T) {
	m := &script{replies: []Reply{{Message: Message{Calls: []Call{{Tool: "submit_finding", Arguments: `{}`}}}}, says("done")}}
	b := &box{}
	res, recs := play(t, context.Background(), m, b, Limits{})
	if len(b.called) != 0 {
		t.Fatalf("the toolbox was called: %v", b.called)
	}
	if res.Refused != 1 || res.ToolCalls != 0 || recs[2].Entry.Outcome != OutcomeRefused {
		t.Errorf("result = %+v, record = %+v", res, recs[2].Entry)
	}
	if got := m.asked[1][len(m.asked[1])-1].Content; !strings.HasPrefix(got, "refused: ") {
		t.Errorf("the model was told %q", got)
	}
}

// What a call left behind is in the transcript even when the call failed.
func TestTheTranscriptNamesWhatACallMade(t *testing.T) {
	made := []string{"R-0123456789abcdef", "F-AAAAAAAAAAAAAAAA"}
	for _, err := range []error{nil, errors.New("gone")} {
		m := &script{replies: []Reply{calls(`{}`), says("ok")}}
		_, recs := play(t, context.Background(), m, &box{made: made, err: err}, Limits{})
		if !slices.Equal(recs[2].Entry.Made, made) {
			t.Errorf("err %v: made %v", err, recs[2].Entry.Made)
		}
	}
}

func TestTheToolCallLimitHolds(t *testing.T) {
	m := &script{replies: []Reply{calls(`{"id":1}`, `{"id":2}`, `{"id":3}`), says("what I have")}}
	b := &box{answers: map[string]string{}}
	res, _ := play(t, context.Background(), m, b, Limits{ToolCalls: 2})
	if len(b.called) != 2 || res.Refused != 1 {
		t.Fatalf("called %v, refused %d", b.called, res.Refused)
	}
	if m.offered[1] != nil {
		t.Error("tools were offered after the calls ran out")
	}
	if got := m.asked[1][len(m.asked[1])-1].Content; got != lastTurn {
		t.Errorf("the model was not told to report: %q", got)
	}
	if res.End != EndReported {
		t.Errorf("end = %s", res.End)
	}
}

func TestTheTurnLimitHolds(t *testing.T) {
	m := &script{replies: []Reply{calls(`{"id":1}`), calls(`{"id":2}`), calls(`{"id":3}`)}}
	b := &box{}
	res, _ := play(t, context.Background(), m, b, Limits{Turns: 2})
	if res.End != EndTurns || res.Turns != 2 || len(b.called) != 1 {
		t.Errorf("result = %+v, called %v", res, b.called)
	}
}

// A result over the limit is refused whole. A cut one would lose the fence's
// closing marker, and what follows would read as if it were outside.
func TestATooLargeResultIsNotPassedOn(t *testing.T) {
	big := strings.Repeat("secret ", 20)
	m := &script{replies: []Reply{calls(`{}`), says("ok")}}
	res, recs := play(t, context.Background(), m, &box{answers: map[string]string{`{}`: big}}, Limits{ResultBytes: 100})
	if got := m.asked[1][len(m.asked[1])-1].Content; strings.Contains(got, "secret") || !strings.Contains(got, "140 bytes") {
		t.Errorf("the model was told %q", got)
	}
	if recs[2].Entry.Outcome != OutcomeTooLarge || res.End != EndReported {
		t.Errorf("record = %+v, end = %s", recs[2].Entry, res.End)
	}
}

// The run stops before the context overflows: Ollama would drop the system
// prompt first and say nothing.
func TestAFullContextEndsTheRun(t *testing.T) {
	first := calls(`{}`)
	first.PromptTokens, first.OutputTokens = 1500, 100
	m := &script{replies: []Reply{first, says("never asked")}}
	res, _ := play(t, context.Background(), m, &box{answers: map[string]string{`{}`: strings.Repeat("x", 1000)}},
		Limits{ContextTokens: 2500, OutputTokens: 500})
	if res.End != EndContext || len(m.asked) != 1 {
		t.Errorf("end = %s after %d questions", res.End, len(m.asked))
	}
}

func TestHowARunEnds(t *testing.T) {
	cut := says("half a rep")
	cut.Cut = true
	past, cancelPast := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancelPast()
	stopped, stop := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, stop)
	for name, c := range map[string]struct {
		ctx  context.Context
		m    *script
		b    *box
		want string
	}{
		"cut short":        {m: &script{replies: []Reply{cut}}, want: EndCut},
		"nothing said":     {m: &script{replies: []Reply{says(" \n")}}, want: EndEmpty},
		"the model fails":  {m: &script{err: errors.New("boom")}, want: EndModelFailed},
		"the server fails": {m: &script{replies: []Reply{calls(`{}`)}}, b: &box{err: errors.New("gone")}, want: EndToolFailed},
		"too slow":         {ctx: past, m: &script{block: true}, want: EndTimeout},
		"interrupted":      {ctx: stopped, m: &script{block: true}, want: EndInterrupted},
	} {
		t.Run(name, func(t *testing.T) {
			if c.ctx == nil {
				c.ctx = context.Background()
			}
			if c.b == nil {
				c.b = &box{}
			}
			res, _ := play(t, c.ctx, c.m, c.b, Limits{})
			if res.End != c.want || res.Detail == "" {
				t.Errorf("end = %s (%s), want %s with a reason", res.End, res.Detail, c.want)
			}
		})
	}
}

// A tool that says no is an answer, not a failure of the run.
func TestARefusalFromTheToolIsToldToTheModel(t *testing.T) {
	m := &script{replies: []Reply{calls(`{}`), says("ok")}}
	res, _ := play(t, context.Background(), m, &box{err: &Refusal{Reason: "no such session"}}, Limits{})
	if got := m.asked[1][len(m.asked[1])-1].Content; got != "error: no such session" || res.End != EndReported {
		t.Errorf("told %q, end %s", got, res.End)
	}
}

func TestIDsNoToolReturnedAreNamed(t *testing.T) {
	const (
		ssh   = "s-2-ELvfaDyGslo"
		http  = "http-1--hnSeh086KE"
		found = "F-ZovHni0MoU20ihdm"
	)
	m := &script{replies: []Reply{calls(`{}`), says("Seen " + ssh + ", `" + http + "` and " + found +
		". Made up: smtp-9-AAAAAAAAAAA, smtp-9-AAAAAAAAAAA, F-AAAAAAAAAAAAAAAA, R-0123456789abcdef. Not IDs: T1110.001, 2026-12-22.")}}
	res, _ := play(t, context.Background(), m, &box{answers: map[string]string{`{}`: ssh + " " + http + " " + found}}, Limits{})
	if want := []string{"smtp-9-AAAAAAAAAAA", "F-AAAAAAAAAAAAAAAA", "R-0123456789abcdef"}; !slices.Equal(res.Unseen, want) {
		t.Errorf("unseen = %v, want %v", res.Unseen, want)
	}
}

// An ID that only a refused or oversized result held was never read.
func TestAnIDInAResultNotPassedOnIsUnseen(t *testing.T) {
	const id = "s-2-ELvfaDyGslo"
	m := &script{replies: []Reply{calls(`{}`), says(id)}}
	res, _ := play(t, context.Background(), m, &box{answers: map[string]string{`{}`: id + strings.Repeat(" ", 100)}}, Limits{ResultBytes: 50})
	if !slices.Equal(res.Unseen, []string{id}) {
		t.Errorf("unseen = %v", res.Unseen)
	}
}

// Asking for a made-up ID gets an error that repeats it. That is not reading it.
func TestAnIDOnlyAnErrorRepeatsIsUnseen(t *testing.T) {
	const id = "s-2-ELvfaDyGslo"
	m := &script{replies: []Reply{calls(`{}`), says(id)}}
	res, _ := play(t, context.Background(), m, &box{err: &Refusal{Reason: "no session " + id}}, Limits{})
	if !slices.Equal(res.Unseen, []string{id}) {
		t.Errorf("unseen = %v", res.Unseen)
	}
}

func TestLimits(t *testing.T) {
	if l, err := (Limits{}).resolve(); err != nil || l != DefaultLimits {
		t.Errorf("the zero value = %+v, %v", l, err)
	}
	for name, l := range map[string]Limits{
		"negative": {Turns: -1}, "too many turns": {Turns: 65}, "too many calls": {ToolCalls: 201},
		"too long": {Seconds: 3601}, "an answer larger than the context": {ContextTokens: 1000, OutputTokens: 1000},
	} {
		if _, err := l.resolve(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWhoCanRunAsAnAgent(t *testing.T) {
	for _, r := range []teams.Role{teams.RoleResearch, teams.RoleQA, teams.RoleRemediation} {
		p, err := SystemPrompt(r, false)
		if err != nil || !strings.Contains(p, "UNTRUSTED") || !strings.Contains(p, string(r)) || DefaultTask(r, false) == "" {
			t.Errorf("%s: %v", r, err)
		}
	}
	for _, r := range []teams.Role{teams.RoleOperator, "", "root"} {
		log, err := Create(filepath.Join(t.TempDir(), "x"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (&Runner{Role: r, Model: &script{}, Tools: &box{}}).Run(context.Background(), "t", log); err == nil {
			t.Errorf("%q ran as an agent", r)
		}
		log.Close()
	}
	if _, err := (&Runner{Role: teams.RoleQA, Model: &script{}, Tools: &box{}}).Run(context.Background(), " ", nil); err == nil {
		t.Error("ran with no task")
	}
}
