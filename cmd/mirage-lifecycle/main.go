// Command mirage-lifecycle moves findings through the ARTEX lifecycle over
// MCP, one team's credential at a time, with QA's decisions computed from
// evidence rather than asserted.
//
//	list                                     any role
//	show       -finding ID                   any role
//	reproduce  -finding IDs -probe-run R | -scenario-run S
//	                                         qa: TEST_REQUEST, then FINDING_VALIDATED or TEST_RESULT
//	remediate  -finding IDs -commit-msg M -commit-files F [-patch P -lab-manifest M | -artex-commit H]
//	                                         remediation: REMEDIATION_SUBMITTED from the commit itself
//	verify     -finding IDs -commit-msg M -commit-files F -probe-run R | -scenario-run S | -patch P
//	                                         qa: VERIFICATION_PASSED or VERIFICATION_FAILED
//	regress    -finding IDs -gate-report G   qa: TEST_RESULT or REGRESSION_DETECTED
//	advance    -finding IDs -message T -text S
//	                                         any role the server permits
//
// The server decides who may do what, from the credential. This tool decides
// nothing a role could not decide by hand; what it adds is that QA's verdicts
// come from a probe run, a commit and a gate report, and say which.
//
// A finding against the ARTEX lab is fixed by a patch file under
// lab/patches/, against a pinned ARTEX commit: the one the lab manifest
// pins (-lab-manifest, deploy/lab/manifest.json), or given by hand
// (-artex-commit); with both, they must agree. remediate with -patch
// records the patch and its hash; verify with -patch checks
// that the record, the commit and the file agree. It never passes a lab
// fix on that alone: whether the patch fixes the lab needs a run against
// the lab, which does not exist yet (P9), so a consistent trace leaves the
// finding where it is and says so.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/labmanifest"
	"github.com/harshagv/artex-mirage/internal/mcpclient"
	"github.com/harshagv/artex-mirage/internal/readiness"
	"github.com/harshagv/artex-mirage/internal/teams"
	"github.com/harshagv/artex-mirage/internal/trace"
	"github.com/harshagv/artex-mirage/internal/untrusted"
)

const (
	exitOK       = 0
	exitNegative = 1 // the evidence said no: not reproduced, not fixed, regressed
	exitError    = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

type session struct {
	c   *mcpclient.Client
	out io.Writer
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "mirage-lifecycle: "+format+"\n", a...)
		return exitError
	}
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return fail("usage: mirage-lifecycle list|show|reproduce|remediate|verify|regress|advance [flags]")
	}
	cmd := args[0]
	fl := flag.NewFlagSet("mirage-lifecycle "+cmd, flag.ContinueOnError)
	fl.SetOutput(stderr)
	var (
		endpoint    = fl.String("mcp", "", "MCP endpoint, an IP literal in a private range (required)")
		tokenFile   = fl.String("token-file", "", "file holding this role's credential, mode 0600 (required)")
		ids         = fl.String("finding", "", "finding id, or several separated by commas")
		probeRun    = fl.String("probe-run", "", "mirage-probe -json output")
		scenarioRun = fl.String("scenario-run", "", "a mirage-scenario run log, for a finding that names its scenario")
		commitMsg   = fl.String("commit-msg", "", "git show -s --format=%H%n%B <rev>")
		commitFiles = fl.String("commit-files", "", "git diff-tree --root --no-commit-id --name-only -r <rev>")
		gateReport  = fl.String("gate-report", "", "qagate -report-json output")
		patchPath   = fl.String("patch", "", "lab patch, as its path under lab/patches/ from the repository root (ARTEX lab findings)")
		artexCommit = fl.String("artex-commit", "", "the pinned ARTEX commit the lab patch applies to, in full")
		labManifest = fl.String("lab-manifest", "", "the ARTEX lab manifest, whose pinned commit the lab patch applies to")
		message     = fl.String("message", "", "message type, for advance")
		text        = fl.String("text", "", "reason or note, for advance")
	)
	if err := fl.Parse(args[1:]); err != nil {
		return exitError
	}
	if fl.NArg() != 0 {
		return fail("unexpected arguments: %v", fl.Args())
	}
	if *endpoint == "" || *tokenFile == "" {
		return fail("-mcp and -token-file are required")
	}
	var findingIDs []string
	for _, id := range strings.Split(*ids, ",") {
		if id = strings.TrimSpace(id); id != "" {
			findingIDs = append(findingIDs, id)
		}
	}
	needs := func(cond bool, what string) error {
		if !cond {
			return fmt.Errorf("%s needs %s", cmd, what)
		}
		return nil
	}

	// Every input is read and judged before connecting, so a bad flag costs
	// nothing on the server and leaves nothing in its log.
	var (
		err    error
		run_   trace.Behaviour
		commit trace.Commit
		report readiness.Report
		patch  []byte
	)
	switch cmd {
	case "list":
	case "show":
		err = needs(len(findingIDs) == 1, "exactly one -finding")
	case "reproduce":
		if err = needs(len(findingIDs) > 0 && (*probeRun != "") != (*scenarioRun != ""), "-finding, and one of -probe-run and -scenario-run"); err == nil {
			run_, err = loadBehaviour(*probeRun, *scenarioRun)
		}
	case "remediate":
		if err = needs(len(findingIDs) > 0 && *commitMsg != "" && *commitFiles != "", "-finding, -commit-msg and -commit-files"); err == nil {
			commit, err = trace.LoadCommit(*commitMsg, *commitFiles)
		}
		if err == nil && *labManifest != "" {
			var m *labmanifest.Manifest
			if m, err = labmanifest.Load(*labManifest); err == nil {
				switch {
				case *artexCommit == "":
					*artexCommit = m.ARTEXCommit
				case *artexCommit != m.ARTEXCommit:
					err = fmt.Errorf("-artex-commit %s is not the commit the lab manifest pins (%s)", *artexCommit, m.ARTEXCommit)
				}
			}
		}
		if err == nil && (*patchPath != "") != (*artexCommit != "") {
			err = errors.New("remediate needs -patch and the ARTEX commit together (-lab-manifest or -artex-commit), for an ARTEX lab finding, or neither")
		}
		if err == nil && *patchPath != "" {
			patch, err = trace.LoadPatch(*patchPath)
		}
		if err == nil {
			for _, id := range findingIDs {
				if !commit.Names(id) {
					err = fmt.Errorf("commit %s has no \"Finding: %s\" trailer; a fix must name what it fixes in the history, not only in the lifecycle", commit.ID[:12], id)
					break
				}
			}
		}
	case "verify":
		if err = needs(len(findingIDs) > 0 && *commitMsg != "" && *commitFiles != "" && (*probeRun != "" || *scenarioRun != "" || *patchPath != ""),
			"-finding, -commit-msg, -commit-files, and -probe-run or -scenario-run (emulator findings) or -patch (ARTEX lab findings)"); err == nil {
			commit, err = trace.LoadCommit(*commitMsg, *commitFiles)
		}
		if err == nil && *probeRun != "" && *scenarioRun != "" {
			err = errors.New("verify takes one of -probe-run and -scenario-run")
		}
		if err == nil && (*probeRun != "" || *scenarioRun != "") {
			run_, err = loadBehaviour(*probeRun, *scenarioRun)
		}
		if err == nil && *patchPath != "" {
			patch, err = trace.LoadPatch(*patchPath)
		}
	case "regress":
		if err = needs(len(findingIDs) > 0 && *gateReport != "", "-finding and -gate-report"); err == nil {
			report, err = trace.LoadGateReport(*gateReport)
		}
		if err == nil && (report.HeadRev == "" || strings.HasSuffix(report.HeadRev, "-dirty")) {
			err = fmt.Errorf("the gate report is for %q: regression testing must judge committed code", report.HeadRev)
		}
	case "advance":
		err = needs(len(findingIDs) > 0 && *message != "", "-finding and -message")
		if err == nil && teams.MessageType(*message) == teams.MsgRemediationSubmitted {
			err = errors.New("use remediate: a remediation is built from its commit")
		}
	default:
		return fail("unknown command %q", cmd)
	}
	if err != nil {
		return fail("%v", err)
	}

	tok, err := mcpclient.ReadToken(*tokenFile)
	if err != nil {
		return fail("%v", err)
	}
	c, err := mcpclient.New(*endpoint, tok, 15*time.Second)
	if err != nil {
		return fail("%v", err)
	}
	if err := c.Connect(ctx); err != nil {
		return fail("%v", err)
	}
	defer c.Close(context.Background())
	s := session{c: c, out: stdout}

	code := exitOK
	worst := func(c int) {
		if c > code {
			code = c
		}
	}
	if cmd == "list" {
		if err := s.list(ctx); err != nil {
			return fail("%v", err)
		}
		return exitOK
	}
	for _, id := range findingIDs {
		var err error
		switch cmd {
		case "show":
			err = s.show(ctx, id)
		case "reproduce":
			worst(s.reproduce(ctx, id, run_))
		case "remediate":
			err = s.remediate(ctx, id, commit, *artexCommit, *patchPath, patch)
		case "verify":
			worst(s.verify(ctx, id, commit, run_, patch))
		case "regress":
			worst(s.regress(ctx, id, report))
		case "advance":
			_, err = s.advance(ctx, id, teams.MessageType(*message), *text)
		}
		if err != nil {
			fmt.Fprintf(stderr, "mirage-lifecycle: %s: %v\n", id, err)
			worst(exitError)
		}
	}
	return code
}

func (s session) get(ctx context.Context, id string) (finding.Finding, error) {
	text, err := s.c.CallTool(ctx, "get_finding", map[string]any{"finding_id": id})
	if err != nil {
		return finding.Finding{}, err
	}
	var payload struct {
		Finding finding.Finding `json:"finding"`
	}
	if err := untrusted.UnfenceJSON(text, &payload); err != nil {
		return finding.Finding{}, fmt.Errorf("get_finding: %w", err)
	}
	return payload.Finding, nil
}

func (s session) advance(ctx context.Context, id string, mt teams.MessageType, text string) (string, error) {
	return s.call(ctx, map[string]any{"finding_id": id, "message": string(mt), "text": text})
}

func (s session) call(ctx context.Context, args map[string]any) (string, error) {
	res, err := s.c.CallTool(ctx, "advance_finding", args)
	if err != nil {
		return "", err
	}
	var out struct {
		Status string `json:"status"`
		By     string `json:"by"`
		Agent  string `json:"agent"`
	}
	if err := json.Unmarshal([]byte(res), &out); err != nil {
		return "", fmt.Errorf("advance_finding: %w", err)
	}
	who := out.Agent
	if who == "" {
		who = out.By // the operator acts with the deployment token, which names no agent
	}
	fmt.Fprintf(s.out, "  %-22s %-20s -> %-18s (by %s)\n", args["finding_id"], args["message"], out.Status, who)
	return out.Status, nil
}

func (s session) list(ctx context.Context) error {
	text, err := s.c.CallTool(ctx, "list_findings", map[string]any{"limit": 100})
	if err != nil {
		return err
	}
	var payload struct {
		Total    int               `json:"total"`
		Findings []finding.Finding `json:"findings"`
	}
	if err := untrusted.UnfenceJSON(text, &payload); err != nil {
		return fmt.Errorf("list_findings: %w", err)
	}
	if payload.Total > len(payload.Findings) {
		defer fmt.Fprintf(s.out, "(%d of %d shown)\n", len(payload.Findings), payload.Total)
	}
	for _, f := range payload.Findings {
		commit := ""
		if r := f.LatestRemediation(); r != nil {
			commit = " fixed-by " + r.Commit[:12]
		}
		fmt.Fprintf(s.out, "%-22s %-18s %-6s %s%s\n", f.ID, f.Status, f.Opened.Severity, f.Opened.Title, commit)
	}
	return nil
}

func (s session) show(ctx context.Context, id string) error {
	f, err := s.get(ctx, id)
	if err != nil {
		return err
	}
	fmt.Fprintf(s.out, "%s  %s  %s\n  %s\n", f.ID, f.Status, f.Opened.Severity, f.Opened.Title)
	for _, h := range f.History {
		fmt.Fprintf(s.out, "  %s  %-20s %s -> %s by %s %s\n", h.At.Format(time.RFC3339), h.Driver, h.From, h.To, h.Actor, h.AgentID)
		if h.Reason != "" {
			fmt.Fprintf(s.out, "      %s\n", h.Reason)
		}
		if r := h.Remediation; r != nil {
			fmt.Fprintf(s.out, "      commit %s: %s\n      files: %s\n", r.Commit, r.Approach, strings.Join(r.FilesChanged, ", "))
		}
	}
	return nil
}

// reproduce is QA picking a finding up and checking it independently.
// loadBehaviour reads whichever of a probe run and a scenario run was given.
func loadBehaviour(probeRun, scenarioRun string) (trace.Behaviour, error) {
	if scenarioRun != "" {
		return trace.LoadScenarioRun(scenarioRun)
	}
	return trace.LoadProbeRun(probeRun)
}

func (s session) reproduce(ctx context.Context, id string, r trace.Behaviour) int {
	f, err := s.get(ctx, id)
	if err != nil {
		return s.errorf(id, err)
	}
	if f.Status == finding.StatusDiscovery {
		if _, err := s.advance(ctx, id, teams.MsgTestRequest, "picked up for independent reproduction"); err != nil {
			return s.errorf(id, err)
		}
	}
	ok, why := r.Reproduced(f)
	mt := teams.MsgFindingValidated
	if !ok {
		mt = teams.MsgTestResult // REPRODUCTION + TEST_RESULT = rejected
	}
	if _, err := s.advance(ctx, id, mt, why); err != nil {
		return s.errorf(id, err)
	}
	if !ok {
		return exitNegative
	}
	return exitOK
}

// remediate is Team 3 submitting a commit as the fix. The record is built
// from the commit, so it cannot claim files the commit did not change.
//
// With a patch, the record is for an ARTEX lab finding: the commit is the one
// that adds the patch, and the server refuses it for an emulator finding.
func (s session) remediate(ctx context.Context, id string, c trace.Commit, artex, patchPath string, patch []byte) error {
	r, text := c.Remediation(), "fixed in "+c.ID
	if patchPath != "" {
		r = c.LabRemediation(artex, patchPath, patch)
		text = fmt.Sprintf("lab patch %s, added in %s, against ARTEX %s", patchPath, c.ID, artex)
	}
	_, err := s.call(ctx, map[string]any{
		"finding_id":  id,
		"message":     string(teams.MsgRemediationSubmitted),
		"text":        text,
		"remediation": r,
	})
	return err
}

// verify is QA ruling on a fix: the record must be true to the commit, and a
// fresh probe run must no longer show the difference.
func (s session) verify(ctx context.Context, id string, c trace.Commit, r trace.Behaviour, patch []byte) int {
	f, err := s.get(ctx, id)
	if err != nil {
		return s.errorf(id, err)
	}
	if f.Target == finding.TargetARTEXLab {
		return s.verifyLab(ctx, f, c, patch)
	}
	if r == nil {
		return s.errorf(id, errors.New("an emulator finding is verified by a fresh run: give -probe-run or -scenario-run"))
	}
	problems := trace.Check(f, c)
	fixed, why := r.Fixed(f)
	if !fixed {
		problems = append(problems, why)
	}
	if len(problems) > 0 {
		if _, err := s.advance(ctx, id, teams.MsgVerificationFailed, strings.Join(problems, "; ")); err != nil {
			return s.errorf(id, err)
		}
		return exitNegative
	}
	if _, err := s.advance(ctx, id, teams.MsgVerificationPassed,
		fmt.Sprintf("commit %s matches its record and names this finding; %s", c.ID, why)); err != nil {
		return s.errorf(id, err)
	}
	return exitOK
}

// verifyLab holds a lab finding's record against the commit and the patch.
// Disagreement fails verification. Agreement proves only that the record is
// true; it does not prove the lab is fixed, so the finding is left where it
// is until a run against the lab can say so.
func (s session) verifyLab(ctx context.Context, f finding.Finding, c trace.Commit, patch []byte) int {
	if patch == nil {
		return s.errorf(f.ID, errors.New("an ARTEX lab finding is verified against its patch: give -patch"))
	}
	if problems := trace.CheckLabPatch(f, c, patch); len(problems) > 0 {
		if _, err := s.advance(ctx, f.ID, teams.MsgVerificationFailed, strings.Join(problems, "; ")); err != nil {
			return s.errorf(f.ID, err)
		}
		return exitNegative
	}
	fmt.Fprintf(s.out, "  %-22s lab patch true to its record and commit %s; passing it needs a run against the ARTEX lab, which does not exist yet, so it stays in %s\n",
		f.ID, c.ID, f.Status)
	return exitNegative
}

// regress is QA's regression run: the whole release gate, not just the fix.
func (s session) regress(ctx context.Context, id string, rep readiness.Report) int {
	if rep.Verdict == readiness.Ready {
		// A READY gate can still have passed weakenings on a waiver; the
		// record names them rather than claiming there were none.
		weakened := "no weakening"
		if n := len(rep.Waived); n > 0 {
			keys := make([]string, n)
			for i, w := range rep.Waived {
				keys[i] = w.Key
			}
			weakened = fmt.Sprintf("%d waived weakening(s): %s", n, strings.Join(keys, ", "))
		}
		if _, err := s.advance(ctx, id, teams.MsgTestResult, fmt.Sprintf(
			"release gate READY at %s against %s: %d tests passed, 0 failed, %s, suite %s",
			rep.HeadRev, rep.BaseRev, rep.Totals.Passed, weakened, rep.SuiteFingerprint)); err != nil {
			return s.errorf(id, err)
		}
		return exitOK
	}
	var kinds []string
	for _, b := range rep.Blockers {
		kinds = append(kinds, string(b.Kind))
	}
	if _, err := s.advance(ctx, id, teams.MsgRegressionDetected, fmt.Sprintf(
		"release gate NOT_READY at %s: %d blockers (%s)", rep.HeadRev, len(rep.Blockers), strings.Join(kinds, ", "))); err != nil {
		return s.errorf(id, err)
	}
	return exitNegative
}

func (s session) errorf(id string, err error) int {
	fmt.Fprintf(s.out, "  %-22s error: %v\n", id, err)
	return exitError
}
