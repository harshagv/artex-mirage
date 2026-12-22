// Command mirage-agent runs a local LLM as one of the three teams (P11,
// docs/P11-TEAM-AGENTS.md).
//
//	run   -role R -mcp URL -evidence-mcp URL -token-file F -log OUT [-task T] [-llm URL] [-model M] [-turns N] [-calls N] [-timeout D]
//	      [-scenarios DIR -scope S -evidence E -runs DIR]                    (research)
//	show  -log F
//
// run holds the role's own credential and lets the model read findings and
// evidence through deceptiond's two MCP listeners. It cannot write anything:
// the write tools are never offered, and a call to one is refused here.
//
// With -scenarios the research agent can also run a scenario from that
// catalogue, against the scope file's targets, and choose nothing but which
// one. A failed run becomes a finding, filed by this program from the run's
// verified log and not by the model. The
// whole run goes into a new hash-chained transcript, and the model's report
// is printed as what it is, a model's text. No verdict comes from it.
//
// show verifies a transcript and prints what happened.
//
// Exit status: 0 the agent reported, 1 it ran and did not, 2 it could not
// run, or the transcript does not verify.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"
	"unicode"

	"github.com/harshagv/artex-mirage/internal/agent"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/mcpclient"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/scope"
	"github.com/harshagv/artex-mirage/internal/teams"
)

const (
	exitOK       = 0
	exitNoReport = 1
	exitError    = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "mirage-agent: "+format+"\n", a...)
		return exitError
	}
	if len(args) == 0 || (args[0] != "run" && args[0] != "show") {
		return fail("usage: mirage-agent run|show [flags]")
	}
	fl := flag.NewFlagSet("mirage-agent "+args[0], flag.ContinueOnError)
	fl.SetOutput(stderr)
	logPath := fl.String("log", "", "the transcript: a new file for run, an existing one for show (required)")
	var (
		role, control, sessions, tokenFile, task, llm, model string
		turns, calls                                         int
		timeout                                              time.Duration
		scenarios, scopeFile, evidenceLog, runs              string
	)
	if args[0] == "run" {
		fl.StringVar(&role, "role", "", "research, qa or remediation (required)")
		fl.StringVar(&control, "mcp", "", "deceptiond's control listener, which has the findings, e.g. http://127.0.0.1:8823/mcp (required)")
		fl.StringVar(&sessions, "evidence-mcp", "", "deceptiond's evidence listener, which has the sessions, e.g. http://127.0.0.1:8822/mcp (required)")
		fl.StringVar(&tokenFile, "token-file", "", "file holding this role's agent credential, mode 0600 (required)")
		fl.StringVar(&task, "task", "", "what to do (default: the role's usual review)")
		fl.StringVar(&llm, "llm", "http://127.0.0.1:11434", "the Ollama server, an IP literal on a private network")
		fl.StringVar(&model, "model", "qwen3.8", "the model, which must run on that server")
		fl.StringVar(&scenarios, "scenarios", "", "let the research agent run the honeypot scenarios in this directory; needs -scope, -evidence and -runs")
		fl.StringVar(&scopeFile, "scope", "", "with -scenarios: the scope file naming the authorised targets")
		fl.StringVar(&evidenceLog, "evidence", "", "with -scenarios: the honeypot's evidence log, read to judge the runs")
		fl.StringVar(&runs, "runs", "", "with -scenarios: an existing directory for the scenario run logs")
		fl.IntVar(&turns, "turns", agent.DefaultLimits.Turns, "answers to ask of the model")
		fl.IntVar(&calls, "calls", agent.DefaultLimits.ToolCalls, "tool calls it may make")
		fl.DurationVar(&timeout, "timeout", time.Duration(agent.DefaultLimits.Seconds)*time.Second, "time for the whole run")
	}
	if err := fl.Parse(args[1:]); err != nil {
		return exitError
	}
	if fl.NArg() != 0 {
		return fail("unexpected arguments: %v", fl.Args())
	}
	if *logPath == "" {
		return fail("-log is required")
	}
	if args[0] == "show" {
		recs, err := agent.ReadLogFile(*logPath)
		if err != nil {
			return fail("%v", err)
		}
		return show(stdout, recs)
	}

	if role == "" || control == "" || sessions == "" || tokenFile == "" {
		return fail("-role, -mcp, -evidence-mcp and -token-file are required")
	}
	r := teams.Role(role)
	if _, err := agent.SystemPrompt(r, false); err != nil {
		return fail("%v", err)
	}
	if task == "" {
		task = agent.DefaultTask(r, scenarios != "")
	}
	// A limit of 0 means the default inside the package; here it was typed.
	if turns < 1 || calls < 1 || timeout < time.Second {
		return fail("-turns and -calls must be at least 1, and -timeout at least 1s")
	}
	var research *agent.Research
	if scenarios != "" || scopeFile != "" || evidenceLog != "" || runs != "" {
		if scenarios == "" || scopeFile == "" || evidenceLog == "" || runs == "" {
			return fail("-scenarios, -scope, -evidence and -runs go together")
		}
		if r != teams.RoleResearch {
			return fail("only the research agent runs scenarios")
		}
		s, err := scope.Load(scopeFile)
		if err != nil {
			return fail("%v", err)
		}
		if fi, err := os.Stat(runs); err != nil || !fi.IsDir() {
			return fail("-runs %s is not a directory", runs)
		}
		if _, err := evidence.VerifyFile(evidenceLog); err != nil {
			return fail("-evidence: %v", err)
		}
		research = &agent.Research{Dir: runs, Runner: &scenario.Runner{Scope: s, Dialer: scope.NewDialer(s, 5*time.Second), EvidencePath: evidenceLog, EvidenceWait: 3 * time.Second}}
		if err := research.LoadCatalogue(scenarios); err != nil {
			return fail("%v", err)
		}
	}
	lm, err := agent.NewOllama(llm, model)
	if err != nil {
		return fail("%v", err)
	}
	token, err := mcpclient.ReadToken(tokenFile)
	if err != nil {
		return fail("%v", err)
	}
	box := &agent.MCP{Role: r}
	for _, l := range []struct {
		flag, url string
		to        **mcpclient.Client
	}{{"-mcp", control, &box.Control}, {"-evidence-mcp", sessions, &box.Evidence}} {
		c, err := mcpclient.New(l.url, token, 30*time.Second)
		if err != nil {
			return fail("%s: %v", l.flag, err)
		}
		if err := c.Connect(ctx); err != nil {
			return fail("%s: %v", l.flag, err)
		}
		defer c.Close(context.WithoutCancel(ctx))
		*l.to = c
	}

	log, err := agent.Create(*logPath)
	if err != nil {
		return fail("%v", err)
	}
	var tools agent.Toolbox = box
	if research != nil {
		research.MCP = *box
		tools = research
	}
	runner := agent.Runner{Role: r, Model: lm, Tools: tools,
		Limits: agent.Limits{Turns: turns, ToolCalls: calls, Seconds: int(timeout / time.Second)}}
	_, err = runner.Run(ctx, task, log)
	if cerr := log.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		// A run that never started leaves an empty file, which is no
		// transcript and would block the next run with the same name.
		if fi, serr := os.Stat(*logPath); serr == nil && fi.Size() == 0 {
			os.Remove(*logPath)
		}
		return fail("%v", err)
	}
	// Printed from the file, so what is shown is what was kept.
	recs, err := agent.ReadLogFile(*logPath)
	if err != nil {
		return fail("%v", err)
	}
	return show(stdout, recs)
}

// show prints a verified transcript. A valid chain says the file is whole,
// not who wrote it, so nothing in it reaches the terminal raw.
func show(out io.Writer, recs []agent.Record) int {
	w := &strings.Builder{}
	defer func() { fmt.Fprint(out, inert(w.String())) }()
	first, last := recs[0].Entry, recs[len(recs)-1].Entry
	fmt.Fprintf(w, "run %s: the %s agent, on %s (%.12s)\n", first.RunID, first.Role, first.Model.Name, first.Model.Digest)
	fmt.Fprintf(w, "transcript: %d records, chain intact, head %.16s\n", len(recs), recs[len(recs)-1].Hash)
	fmt.Fprintf(w, "task: %s\n", first.Task)
	for _, r := range recs {
		if e := r.Entry; e.Kind == agent.RecTool {
			detail := fmt.Sprintf("%d bytes", e.ResultBytes)
			if e.Detail != "" {
				detail = e.Detail
			}
			if len(e.Made) > 0 {
				detail += ", made " + strings.Join(e.Made, " and ")
			}
			fmt.Fprintf(w, "  turn %d: %s %s: %s, %s\n", e.Turn, oneLine(e.Tool), oneLine(e.Arguments), e.Outcome, detail)
		}
	}
	if last.Kind != agent.RecEnd {
		fmt.Fprintln(w, "no end: the run was killed")
		return exitNoReport
	}
	took := last.At.Sub(first.At).Round(time.Second)
	fmt.Fprintf(w, "ended: %s after %s, %d turns, %d tool calls, %d tokens out\n", last.End, took, last.Turn, last.ToolCalls, last.OutputTokens)
	if last.Detail != "" {
		fmt.Fprintf(w, "why: %s\n", last.Detail)
	}
	if len(last.Unseen) > 0 {
		fmt.Fprintf(w, "WARNING: the report names IDs no tool returned: %s\n", strings.Join(last.Unseen, ", "))
	}
	if last.Report != "" {
		fmt.Fprintf(w, "\n--- report: a model's text, unverified; no verdict comes from it ---\n%s\n", last.Report)
	}
	if last.End != agent.EndReported {
		return exitNoReport
	}
	return exitOK
}

// inert drops what a terminal would act on: control characters but newline
// and tab, and the invisible ones that reorder text. The model may repeat an
// attacker's bytes.
func inert(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '\uFFFD'
		}
		return r
	}, s)
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len([]rune(s)) > 200 {
		s = string([]rune(s)[:200]) + "…"
	}
	return s
}
