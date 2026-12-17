// Command mirage-scenario runs adversarial scenarios against authorised
// targets and keeps a hash-chained log of every run.
//
//	validate   FILE...                               check scenario files
//	run        -scope S -scenario F -log L [-evidence E] [-lab-manifest M] [-operator NAME] [-task ID] [-task2 ID]
//	replay     -scope S -original L -log L2 [-evidence E] [-lab-manifest M] [-operator NAME]
//	verify-log L                                     check a run log's chain
//
// Exit status: 0 the run passed (or the files are valid, or the log
// verifies); 1 the run failed, or a replay differs in what it sent or in its
// verdict; 2 the command could not do what was asked.
//
// Targets come from the scope file only (internal/scope): a scenario names
// targets, never addresses. A scenario against the ARTEX lab also needs the
// lab manifest (deploy/lab/manifest.json, internal/labmanifest), and may
// name only its endpoints, within its limits; the run log records which
// manifest admitted the run. A log is always a new file; an existing one is
// never appended to or overwritten.
//
// A scenario with an operator_session needs -operator, the lab's ARTEX
// operator, and reads that operator's password from the first line of
// standard input. The password is held for the run only; it is never an
// argument, never read from the environment, and never written to the log.
//
// A scenario that acts on a task it did not create takes that task's id from
// -task, which fills the scenario's ${task_id} placeholder (the operator
// starts and pauses the task first). A scenario that acts across two tasks
// takes the second id from -task2, which fills ${task_id_2}. Each id is
// materialised into the scenario bytes before the run, so the run log records
// the exact scenario, task ids and all, that ran.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/labmanifest"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/scope"
)

// maxPassword bounds the operator's password read from standard input.
const maxPassword = 1024

// taskIDValue is what -task accepts: a decimal id, 1 to 19 digits, no sign
// and no leading zero, the same shape a captured id takes.
var taskIDValue = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)

const (
	exitOK       = 0
	exitNegative = 1
	exitError    = 2
	// exitInconclusive: the run stopped before it judged the target, so it
	// neither passed nor found anything. Its log is kept, but it is no
	// finding's evidence.
	exitInconclusive = 3
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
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
		manifestFile = fl.String("lab-manifest", "", "the ARTEX lab manifest; required for an ARTEX lab scenario")
		operator     = fl.String("operator", "", "the lab's ARTEX operator, for a scenario with an operator_session; the password is read from standard input")
		taskID       = fl.String("task", "", "the ARTEX task id the scenario's ${task_id} placeholder takes (run); the operator starts and pauses that task first. A decimal id, 1 to 19 digits, no leading zero")
		taskID2      = fl.String("task2", "", "a second ARTEX task id, for a cross-task scenario; fills ${task_id_2} (run). Same shape as -task; names a different task")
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
		if e.LabManifestSHA256 != "" {
			fmt.Fprintf(stdout, "         admitted by lab manifest %s, ARTEX %s\n", e.LabManifestSHA256, e.LabCommit)
		}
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
			if *taskID != "" && *taskID == *taskID2 {
				return fail("-task and -task2 name the same task; a cross-task scenario needs two different tasks")
			}
			// Materialise each id into the scenario bytes before the run, so
			// the run log records exactly what ran, not the template.
			for _, t := range []struct{ flag, placeholder, id string }{
				{"task", "task_id", *taskID},
				{"task2", "task_id_2", *taskID2},
			} {
				if t.id == "" {
					continue
				}
				if !taskIDValue.MatchString(t.id) {
					return fail("-%s must be a decimal task id, 1 to 19 digits with no leading zero", t.flag)
				}
				if file, err = scenario.OverrideSyntheticData(file, t.placeholder, t.id); err != nil {
					return fail("%v", err)
				}
			}
		} else {
			if *taskID != "" || *taskID2 != "" {
				return fail("-task and -task2 are for run, not replay; a replay reruns the scenario its original log recorded")
			}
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
		var manifest *labmanifest.Manifest
		if *manifestFile != "" {
			if manifest, err = labmanifest.Load(*manifestFile); err != nil {
				return fail("%v", err)
			}
		}
		// A replay is the same experiment: against a lab that has changed
		// since, it would not be one.
		if cmd == "replay" && orig[0].Entry.LabManifestSHA256 != "" &&
			(manifest == nil || manifest.Digest() != orig[0].Entry.LabManifestSHA256) {
			return fail("the original run was admitted by lab manifest %.16s; replay it with that manifest", orig[0].Entry.LabManifestSHA256)
		}
		var op *scenario.Operator
		if *operator != "" {
			pw, err := readPassword(stdin)
			if err != nil {
				return fail("%v", err)
			}
			op = &scenario.Operator{User: *operator, Password: pw}
		}
		log, err := scenario.Create(*logPath)
		if err != nil {
			return fail("%v", err)
		}
		defer log.Close()
		r := &scenario.Runner{Scope: s, Dialer: scope.NewDialer(s, 5*time.Second), EvidencePath: *evidencePath, EvidenceWait: *evidenceWait, Manifest: manifest, Operator: op}

		var res scenario.Result
		if cmd == "run" {
			res, err = r.Run(ctx, file, log)
		} else {
			res, err = r.Replay(ctx, orig, log)
		}
		if err != nil {
			// Refused before its first record (the lab manifest's admission,
			// say): no run happened, so no log is left behind.
			if seq, _ := log.Head(); seq == 0 {
				log.Close()
				_ = os.Remove(*logPath)
			}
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
		if res.Inconclusive {
			return exitInconclusive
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
	switch {
	case res.Passed:
		verdict = "PASS"
	case res.Inconclusive:
		verdict = "INCONCLUSIVE"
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
		case (x.Kind == scenario.RecCheck || x.Kind == scenario.RecEvidence || x.Kind == scenario.RecPrecondition || x.Kind == scenario.RecOperator) && x.Held != nil && !*x.Held:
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

// readPassword takes the first line of r, without its line ending.
func readPassword(r io.Reader) (string, error) {
	// Room for the password and a CRLF; anything longer is refused below.
	const room = maxPassword + 2
	line, err := bufio.NewReaderSize(io.LimitReader(r, room), room).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", fmt.Errorf("reading the operator's password: %w", err)
	}
	pw := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if len(pw) > maxPassword {
		return "", fmt.Errorf("the operator's password is over %d bytes", maxPassword)
	}
	if pw == "" {
		return "", fmt.Errorf("-operator is set, and there is no password on standard input")
	}
	return pw, nil
}
