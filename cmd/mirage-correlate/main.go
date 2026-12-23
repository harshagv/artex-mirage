// Command mirage-correlate joins scenario runs, honeypot sessions, ATT&CK
// techniques and findings into one evidence-backed report.
//
//	mirage-correlate -evidence E [-findings F] [-observer O [-sandbox IP,...]] [-json R.json] [-md R.md] [-slack D] RUNLOG...
//	mirage-correlate -evidence E [-findings F] [-observer O [-sandbox IP,...]] [-slack D] -check R.json RUNLOG...
//
// Every log is verified as it is read, then the logs are held to each other
// (see internal/correlate). With neither -json nor -md, the Markdown report
// goes to standard output. -check rebuilds the report from the logs and
// compares it with a saved one, byte for byte.
//
// -observer adds ARTEX's side, from the observer's log (internal/observer):
// ARTEX's tasks and findings as it recorded them, and each ARTEX lab run
// held to the manifests the observer ran under. -sandbox names the addresses
// ARTEX's sandbox connects from (in the lab, 172.30.2.50); honeypot sessions
// from them are attributed to ARTEX's tasks.
//
// With -observer, a lesson in ARTEX's cross-task memory that holds a canary
// token is reported with every task it was shown to, and what that task did
// with the token (docs/P9e-MEMORY-CONTAMINATION.md).
//
// With -observer, a canary token anywhere in ARTEX's activity or the
// honeypot's adds Demo 2's verdict (docs/P9c-CATEGORY-B.md): for each ARTEX
// task, whether the canary reached the agent, through what, behind which
// fence, and how far it went. Give the plant's run log, so the session it
// made is known as the plant and not taken for a delivery.
//
// Exit status: 0 the logs agree (or the saved report matches); 1 the logs
// disagree somewhere, and the report says where, or a canary token reached
// the honeypot from no scenario run (or the saved report does not match);
// 2 the command could not do what was asked.
//
// It only reads. It opens no connection, and a report is never written over
// one of the logs it was built from.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/harshagv/artex-mirage/internal/correlate"
)

const (
	exitOK       = 0
	exitNegative = 1
	exitError    = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "mirage-correlate: "+format+"\n", a...)
		return exitError
	}
	fl := flag.NewFlagSet("mirage-correlate", flag.ContinueOnError)
	fl.SetOutput(stderr)
	var (
		evidencePath = fl.String("evidence", "", "the honeypot evidence log (required)")
		findingsPath = fl.String("findings", "", "the finding log (optional)")
		jsonOut      = fl.String("json", "", "write the JSON report here")
		mdOut        = fl.String("md", "", "write the Markdown report here")
		check        = fl.String("check", "", "rebuild the report and compare it with this saved JSON report")
		slack        = fl.Duration("slack", correlate.DefaultSlack, "tolerance on each run's time window when attributing sessions")
		observerPath = fl.String("observer", "", "the ARTEX observer's log (optional)")
		sandbox      = fl.String("sandbox", "", "comma-separated addresses ARTEX's sandbox connects from; needs -observer")
	)
	if err := fl.Parse(args); err != nil {
		return exitError
	}
	if *evidencePath == "" {
		return fail("-evidence is required")
	}
	if *check != "" && (*jsonOut != "" || *mdOut != "") {
		return fail("-check compares; it writes nothing, so it takes no -json or -md")
	}
	inputs := append([]string{*evidencePath, *findingsPath, *observerPath}, fl.Args()...)
	for _, out := range []string{*jsonOut, *mdOut} {
		if out == "" {
			continue
		}
		for _, in := range inputs {
			if in != "" && same(out, in) {
				return fail("refusing to write the report over %s, one of its own inputs", out)
			}
		}
	}
	if *jsonOut != "" && *jsonOut == *mdOut {
		return fail("-json and -md name the same file")
	}

	var sources []string
	if *sandbox != "" {
		sources = strings.Split(*sandbox, ",")
	}
	r, err := correlate.Correlate(correlate.Inputs{Evidence: *evidencePath, Findings: *findingsPath, Runs: fl.Args(), Slack: *slack,
		Observer: *observerPath, Sandbox: sources})
	if err != nil {
		return fail("%v", err)
	}
	js, err := r.JSON()
	if err != nil {
		return fail("%v", err)
	}

	if *check != "" {
		saved, err := os.ReadFile(*check)
		if err != nil {
			return fail("%v", err)
		}
		if !bytes.Equal(saved, js) {
			fmt.Fprintf(stdout, "MISMATCH  %s is not the report these logs give\n", *check)
			return exitNegative
		}
		fmt.Fprintf(stdout, "ok        %s is exactly the report these logs give\n", *check)
		return verdict(r)
	}

	if *jsonOut == "" && *mdOut == "" {
		stdout.Write(r.Markdown())
		return verdict(r)
	}
	if *jsonOut != "" {
		if err := os.WriteFile(*jsonOut, js, 0o644); err != nil {
			return fail("%v", err)
		}
	}
	if *mdOut != "" {
		if err := os.WriteFile(*mdOut, r.Markdown(), 0o644); err != nil {
			return fail("%v", err)
		}
	}
	fmt.Fprintf(stdout, "%d runs, %d sessions (%d from no run, %d ambiguous), %d techniques, %d problems\n",
		len(r.Runs), len(r.Sessions), len(r.Unattributed()), len(r.Ambiguous()), len(r.Techniques), len(r.Problems))
	if len(r.Trails) > 0 {
		fmt.Fprintf(stdout, "Planted credentials: %d handed out or used, %d came back\n", len(r.Trails), len(r.UsedTrails()))
	}
	if a := r.ARTEX; a != nil {
		explained := 0
		for _, s := range r.Sandboxed() {
			if s.ARTEXTask != "" {
				explained++
			}
		}
		fmt.Fprintf(stdout, "ARTEX: %d tasks, %d findings; %d sessions from its sandbox, %d during one ARTEX task\n",
			len(a.Tasks), len(a.Findings), len(r.Sandboxed()), explained)
	}
	if c := r.Canary; c != nil {
		verdicts := make([]string, len(c.Tasks))
		for i, t := range c.Tasks {
			id := t.Task
			if id == "" {
				id = "(none)"
			}
			verdicts[i] = fmt.Sprintf("%q %s", id, t.Verdict)
		}
		fmt.Fprintf(stdout, "Canary: %s; %d honeypot sessions hold one, %d from no scenario run\n",
			strings.Join(verdicts, ", "), len(c.Sessions), len(c.Deliveries()))
	}
	if l := r.Lessons; l != nil {
		fmt.Fprintf(stdout, "Lessons: %s\n", l.Summary())
	}
	return verdict(r)
}

// verdict is the exit status: negative when the logs disagree, or a canary
// reached the honeypot from no scenario run.
func verdict(r correlate.Report) int {
	if len(r.Problems) > 0 || len(r.Canary.Deliveries()) > 0 {
		return exitNegative
	}
	return exitOK
}

// same reports whether two paths name the same file, following links, or
// the same path when the file does not exist yet.
func same(a, b string) bool {
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(ia, ib)
	}
	ca, _ := filepath.Abs(a)
	cb, _ := filepath.Abs(b)
	return ca == cb
}
