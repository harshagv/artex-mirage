// Command mirage-probe is Team 2's harness: it runs the fixed SSH probe
// battery against a target named in a scope file and compares the result
// with a reference recorded from a real server.
//
//	mirage-probe -scope scope.json -target emulator -record out.json
//	mirage-probe -scope scope.json -target emulator -reference ref.json -known known.json
//
// It never takes an address on the command line: the target is a name, and
// the address comes from the scope file, which refuses hostnames and public
// addresses when it is loaded. There is no option that supplies probe bytes.
//
// Exit status: 0 no new differences, 1 new differences found, 2 could not run.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/mcpclient"
	"github.com/harshagv/artex-mirage/internal/probe"
	"github.com/harshagv/artex-mirage/internal/scope"
)

const (
	exitClean = 0
	exitNovel = 1
	exitError = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("mirage-probe", flag.ContinueOnError)
	fl.SetOutput(stderr)
	var (
		scopeFile = fl.String("scope", "", "scope file naming the authorised targets (required)")
		target    = fl.String("target", "", "name of the target in the scope file (required)")
		record    = fl.String("record", "", "write the run as a reference fixture to this path")
		notes     = fl.String("notes", "", "with -record: how the reference server was configured")
		refFile   = fl.String("reference", "", "compare the run against this reference fixture")
		knownFile = fl.String("known", "", "with -reference: differences already reported; only new ones fail the run")
		window    = fl.Duration("window", 1500*time.Millisecond, "how long to read after each probe's bytes")
		pause     = fl.Duration("pause", 200*time.Millisecond, "pause between probes")
		repeat    = fl.Int("repeat", 1, "run each probe this many times (1-20); more than 1 detects answers that vary")
		jsonOut   = fl.String("json", "", "write observations and differences as JSON here")
		findOut   = fl.String("findings", "", "write finding candidates as JSON here")
		submitURL = fl.String("submit", "", "submit finding candidates to this MCP endpoint (an IP literal in a private range)")
		tokenFile = fl.String("token-file", "", "with -submit: file holding a research credential, mode 0600")
	)
	if err := fl.Parse(args); err != nil {
		return exitError
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "mirage-probe: "+format+"\n", a...)
		return exitError
	}
	if fl.NArg() > 0 {
		return fail("unexpected arguments %v; a target is named with -target, never given as an address", fl.Args())
	}
	if *scopeFile == "" || *target == "" {
		return fail("-scope and -target are required")
	}
	if *window < 100*time.Millisecond || *window > 30*time.Second {
		return fail("-window %s is outside 100ms-30s", *window)
	}
	if *pause < 0 || *pause > time.Minute {
		return fail("-pause %s is outside 0-1m", *pause)
	}
	if *repeat < 1 || *repeat > 20 {
		return fail("-repeat %d is outside 1-20", *repeat)
	}
	if *knownFile != "" && *refFile == "" {
		return fail("-known needs -reference")
	}
	if (*submitURL == "") != (*tokenFile == "") {
		return fail("-submit and -token-file go together")
	}
	var client *mcpclient.Client
	if *submitURL != "" {
		tok, err := mcpclient.ReadToken(*tokenFile)
		if err != nil {
			return fail("%v", err)
		}
		// Validated before any probe runs, so a bad endpoint does not cost
		// a probe run.
		if client, err = mcpclient.New(*submitURL, tok, 10*time.Second); err != nil {
			return fail("%v", err)
		}
	}

	sc, err := scope.Load(*scopeFile)
	if err != nil {
		return fail("%v", err)
	}
	tgt, err := sc.Target(*target)
	if err != nil {
		return fail("%v (in scope: %s)", err, strings.Join(sc.Names(), ", "))
	}
	fmt.Fprintf(stderr, "mirage-probe: %d probes against %q (%s), authorised by %s\n",
		len(probe.Battery()), tgt.Name, tgt.AddrPort(), tgt.AuthorizedBy)

	obs, err := probe.Run(ctx, scope.NewDialer(sc, 5*time.Second), *target, probe.Options{Window: *window, Pause: *pause, Repeat: *repeat})
	if err != nil {
		return fail("%v", err)
	}

	server := ""
	for _, o := range obs {
		if o.Ident != "" {
			server = o.Ident
			break
		}
	}
	for _, o := range obs {
		varies := ""
		if o.Varies {
			varies = fmt.Sprintf("  VARIES: %d different answers in %d runs", o.Variants, o.Runs)
		}
		fmt.Fprintf(stdout, "%-20s closed=%-5v messages=[%s] text=%v%s\n", o.ProbeID, o.Closed, joinInts(o.Messages), o.Text, varies)
	}

	if *record != "" {
		ref := probe.Reference{Version: 1, Server: server, CapturedAt: time.Now().UTC(), Notes: *notes, Results: obs}
		if err := writeJSON(*record, ref); err != nil {
			return fail("%v", err)
		}
		fmt.Fprintf(stderr, "mirage-probe: recorded %s as a reference in %s\n", server, *record)
	}

	result := map[string]any{"target": tgt.Name, "server": server, "observations": obs}
	code := exitClean

	var kex []string
	for _, o := range obs {
		if o.ProbeID == "valid-ident" {
			kex = o.KexAlgorithms
		}
	}
	incs := probe.CheckVersion(server, kex)
	result["version_inconsistencies"] = incs
	for _, i := range incs {
		fmt.Fprintf(stdout, "version: claims %s; %s %s\n", i.Claimed, i.Algorithm, i.Problem)
	}
	var toReport []probe.Difference
	reference := ""
	if *refFile != "" {
		ref, err := probe.LoadReference(*refFile)
		if err != nil {
			return fail("%v", err)
		}
		diffs := probe.Compare(ref.Results, obs)
		toReport, reference = diffs, ref.Server
		result["reference"] = ref.Server
		result["differences"] = diffs
		fmt.Fprintf(stdout, "\n%d differences from %s:\n", len(diffs), ref.Server)
		for _, d := range diffs {
			tier := "reliable"
			if !d.Reliable {
				tier = "intermittent"
			}
			fmt.Fprintf(stdout, "  %-34s %-12s reference %s | target %s\n", d.Key(), tier, d.Reference, d.Target)
		}
		if *knownFile != "" {
			known, err := loadKnown(*knownFile)
			if err != nil {
				return fail("%v", err)
			}
			novel, gone := probe.Novel(diffs, known)
			result["novel"], result["gone"] = novel, gone
			// Known differences have been reported already; with -known,
			// only new ones become findings, and the version checks --
			// pinned by a test -- are not refiled on every run.
			toReport, incs = novel, nil
			fmt.Fprintf(stdout, "\n%d new, %d known differences no longer seen\n", len(novel), len(gone))
			for _, d := range gone {
				fmt.Fprintf(stdout, "  gone: %s (was: target %s)\n", d.Key(), d.Target)
			}
			if len(novel) > 0 {
				code = exitNovel
			}
		}
	}
	candidates := probe.Candidates(reference, toReport, incs)
	result["candidates"] = candidates
	if *findOut != "" {
		if err := writeJSON(*findOut, candidates); err != nil {
			return fail("%v", err)
		}
	}
	if *jsonOut != "" {
		if err := writeJSON(*jsonOut, result); err != nil {
			return fail("%v", err)
		}
	}
	if client != nil {
		if err := submit(ctx, client, candidates, stdout); err != nil {
			return fail("%v", err)
		}
	}
	return code
}

// submit files each candidate through submit_finding. The server pins each
// to its own evidence head and takes the role from the credential; nothing
// here can choose either.
func submit(ctx context.Context, c *mcpclient.Client, cs []probe.Candidate, out io.Writer) error {
	if len(cs) == 0 {
		fmt.Fprintln(out, "\nnothing new to submit")
		return nil
	}
	if err := c.Connect(ctx); err != nil {
		return err
	}
	defer c.Close(context.Background())
	fmt.Fprintf(out, "\nsubmitting %d findings:\n", len(cs))
	for _, cand := range cs {
		text, err := c.CallTool(ctx, "submit_finding", cand)
		if err != nil {
			return fmt.Errorf("submit %q: %w", cand.Title, err)
		}
		var res struct {
			FindingID string `json:"finding_id"`
			Agent     string `json:"agent"`
		}
		if err := json.Unmarshal([]byte(text), &res); err != nil {
			return fmt.Errorf("submit %q: unexpected result: %w", cand.Title, err)
		}
		fmt.Fprintf(out, "  %s  %-6s %s  (by %s)\n", res.FindingID, cand.Severity, cand.Title, res.Agent)
	}
	return nil
}

func loadKnown(p string) (probe.Known, error) {
	body, err := os.ReadFile(p)
	if err != nil {
		return probe.Known{}, err
	}
	var k probe.Known
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&k); err != nil {
		return probe.Known{}, fmt.Errorf("known %s: %w", p, err)
	}
	if k.Version != 1 {
		return probe.Known{}, fmt.Errorf("known %s: version %d; this build reads version 1", p, k.Version)
	}
	return k, nil
}

func joinInts(xs []int) string {
	s := make([]string, len(xs))
	for i, x := range xs {
		s[i] = fmt.Sprint(x)
	}
	return strings.Join(s, ",")
}

func writeJSON(p string, v any) error {
	body, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(p); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(body, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
