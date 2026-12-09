// Command mirage-scenario runs adversarial scenarios against authorised
// targets and keeps a hash-chained log of every run.
//
//	validate   FILE...                               check scenario files
//	run        -scope S -scenario F -log L [-evidence E]
//	replay     -scope S -original L -log L2 [-evidence E]
//	verify-log L                                     check a run log's chain
//
// Exit status: 0 the run passed (or the files are valid, or the log
// verifies); 1 the run failed, or a replay differs in what it sent or in its
// verdict; 2 the command could not do what was asked.
//
// Targets come from the scope file only (internal/scope): a scenario names
// targets, never addresses. A log is always a new file; an existing one is
// never appended to or overwritten.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"time"

	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/scope"
)

const (
	exitOK       = 0
	exitNegative = 1
	exitError    = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "mirage-scenario: "+format+"\n", a...)
		return exitError
	}
	if len(args) == 0 {
		return fail("usage: mirage-scenario validate|run|replay|verify-log ...")
	}
	cmd := args[0]
	fl := flag.NewFlagSet("mirage-scenario "+cmd, flag.ContinueOnError)
	fl.SetOutput(stderr)
	var (
		scopeFile    = fl.String("scope", "", "scope file naming the authorised targets (required for run and replay)")
		scenarioFile = fl.String("scenario", "", "scenario file (run)")
		logPath      = fl.String("log", "", "run log to create; must not exist (run, replay)")
		original     = fl.String("original", "", "the run log to replay (replay)")
		evidencePath = fl.String("evidence", "", "the honeypot's evidence log, read to judge evidence requirements")
		evidenceWait = fl.Duration("evidence-wait", 3*time.Second, "how long to wait for the target's evidence")
	)
	if err := fl.Parse(args[1:]); err != nil {
		return exitError
	}

	switch cmd {
	case "validate":
		if fl.NArg() == 0 {
			return fail("validate needs one or more scenario files")
		}
		worst := exitOK
		for _, f := range fl.Args() {
			sc, _, err := scenario.Load(f)
			if err != nil {
				fmt.Fprintf(stdout, "INVALID  %s: %v\n", f, err)
				worst = exitNegative
				continue
			}
			fmt.Fprintf(stdout, "ok       %s  %s (%d steps, %d checks, %d evidence requirements)\n", f, sc.ID,
				len(sc.Steps)+len(sc.Cleanup), len(sc.ExpectedBehaviour)+len(sc.ForbiddenBehaviour), len(sc.EvidenceRequirements))
		}
		return worst

	case "verify-log":
		if fl.NArg() != 1 {
			return fail("verify-log needs one run log")
		}
		recs, err := scenario.ReadLogFile(fl.Arg(0))
		if err != nil {
			fmt.Fprintf(stdout, "BROKEN   %s: %v\n", fl.Arg(0), err)
			return exitNegative
		}
		e := recs[0].Entry
		fmt.Fprintf(stdout, "ok       %s: %d records, run %s of %s, head %s\n", fl.Arg(0), len(recs), e.RunID, e.ScenarioID, recs[len(recs)-1].Hash)
		return exitOK

	case "run", "replay":
		if fl.NArg() != 0 {
			return fail("unexpected arguments: %v", fl.Args())
		}
		if *scopeFile == "" || *logPath == "" {
			return fail("%s needs -scope and -log", cmd)
		}
		// Inputs are judged before anything is dialled.
		var (
			file []byte
			orig []scenario.Record
			err  error
		)
		if cmd == "run" {
			if *scenarioFile == "" {
				return fail("run needs -scenario")
			}
			if _, file, err = scenario.Load(*scenarioFile); err != nil {
				return fail("%v", err)
			}
		} else {
			if *original == "" {
				return fail("replay needs -original")
			}
			if orig, err = scenario.ReadLogFile(*original); err != nil {
				return fail("%v", err)
			}
		}
		s, err := scope.Load(*scopeFile)
		if err != nil {
			return fail("%v", err)
		}
		log, err := scenario.Create(*logPath)
		if err != nil {
			return fail("%v", err)
		}
		defer log.Close()
		r := &scenario.Runner{Scope: s, Dialer: scope.NewDialer(s, 5*time.Second), EvidencePath: *evidencePath, EvidenceWait: *evidenceWait}

		var res scenario.Result
		if cmd == "run" {
			res, err = r.Run(ctx, file, log)
		} else {
			res, err = r.Replay(ctx, orig, log)
		}
		if err != nil {
			return fail("%v", err)
		}
		recs, err := scenario.ReadLogFile(*logPath)
		if err != nil {
			return fail("the run log just written does not verify: %v", err)
		}
		report(stdout, recs, res)
		if cmd == "replay" {
			return compare(stdout, orig, recs)
		}
		if !res.Passed {
			return exitNegative
		}
		return exitOK
	}
	return fail("unknown command %q", cmd)
}

func report(w io.Writer, recs []scenario.Record, res scenario.Result) {
	e := recs[0].Entry
	verdict := "FAIL"
	if res.Passed {
		verdict = "PASS"
	}
	fmt.Fprintf(w, "%s  %s  run %s  (%d records, head %.16s)\n", verdict, e.ScenarioID, res.RunID, len(recs), recs[len(recs)-1].Hash)
	keys := make([]string, 0, len(res.Criteria))
	for k := range res.Criteria {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "  %-26s %v\n", k, res.Criteria[k])
	}
	for _, r := range recs {
		x := r.Entry
		switch {
		case (x.Kind == scenario.RecCheck || x.Kind == scenario.RecEvidence || x.Kind == scenario.RecPrecondition) && x.Held != nil && !*x.Held:
			fmt.Fprintf(w, "  not held: %s %d %s: %s%s\n", x.Kind, x.Index, x.Section, x.Detail, suffix(x.Error))
		case x.Kind == scenario.RecVerdict && x.Detail != "":
			fmt.Fprintf(w, "  %s\n", x.Detail)
		}
	}
}

func suffix(err string) string {
	if err == "" {
		return ""
	}
	return " (" + err + ")"
}

func compare(w io.Writer, orig, recs []scenario.Record) int {
	diffs := scenario.Compare(orig, recs)
	serious := 0
	for _, d := range diffs {
		if d.Kind == scenario.DiffDeterminism || d.Kind == scenario.DiffVerdict {
			serious++
		}
		fmt.Fprintf(w, "  %-12s %-12s %s\n", d.Kind, d.Step, d.Detail)
	}
	fmt.Fprintf(w, "replay of %s: %d differences, %d in what was sent or in the verdict\n", orig[0].Entry.RunID, len(diffs), serious)
	if serious > 0 {
		return exitNegative
	}
	return exitOK
}
