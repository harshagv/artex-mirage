// Command mirage-netcheck records which lab environments can reach which.
//
//	mirage-netcheck probe  -plan PLAN.json [-timeout 3s] > LOG.jsonl
//	mirage-netcheck verify LOG.jsonl...
//	mirage-netcheck listen -addr ADDR [-banner TEXT]
//
// probe carries out a plan from inside one environment and writes a
// hash-chained log of every attempt to stdout, with a summary on stderr.
// verify checks logs' chains and that every recorded verdict follows from
// its outcome. listen is a stand-in service: it answers each connection
// with one line and closes it, so a lab network has something to reach (or
// fail to reach) before the real service exists.
//
// Exit status: 0 every check passed, 1 a check failed, 2 an error.
// See internal/netcheck for what the checker will and will not dial.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"time"

	"github.com/harshagv/artex-mirage/internal/netcheck"
)

const (
	exitOK     = 0
	exitFailed = 1
	exitError  = 2
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: mirage-netcheck probe|verify|listen ...")
		return exitError
	}
	switch args[0] {
	case "probe":
		return probe(args[1:], stdout, stderr)
	case "verify":
		return verify(args[1:], stdout, stderr)
	case "listen":
		return listen(args[1:], stderr)
	default:
		fmt.Fprintf(stderr, "mirage-netcheck: unknown command %q\n", args[0])
		return exitError
	}
}

func probe(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("probe", flag.ContinueOnError)
	fl.SetOutput(stderr)
	planPath := fl.String("plan", "", "the plan to carry out (required)")
	timeout := fl.Duration("timeout", 3*time.Second, "per-attempt timeout")
	if err := fl.Parse(args); err != nil {
		return exitError
	}
	if *planPath == "" || fl.NArg() != 0 {
		fmt.Fprintln(stderr, "mirage-netcheck probe: -plan is required, and nothing else")
		return exitError
	}
	if *timeout <= 0 || *timeout > 30*time.Second {
		fmt.Fprintln(stderr, "mirage-netcheck probe: -timeout must be in (0, 30s]")
		return exitError
	}
	body, err := os.ReadFile(*planPath)
	if err != nil {
		fmt.Fprintf(stderr, "mirage-netcheck probe: %v\n", err)
		return exitError
	}
	var plan netcheck.Plan
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&plan); err != nil {
		fmt.Fprintf(stderr, "mirage-netcheck probe: %s: %v\n", *planPath, err)
		return exitError
	}
	results, err := netcheck.NewRunner(*timeout).Run(context.Background(), plan)
	if err != nil {
		fmt.Fprintf(stderr, "mirage-netcheck probe: %v\n", err)
		return exitError
	}
	if err := netcheck.Write(stdout, results); err != nil {
		fmt.Fprintf(stderr, "mirage-netcheck probe: %v\n", err)
		return exitError
	}
	return summarise(stderr, results)
}

func summarise(w io.Writer, results []netcheck.Result) int {
	failed := 0
	for _, r := range results {
		mark := "ok  "
		if !r.Pass {
			mark = "FAIL"
			failed++
		}
		fmt.Fprintf(w, "%s %-4s %-40s expect %-16s got %s\n", mark, r.From, r.Check, r.Expect, r.Outcome)
	}
	if failed > 0 {
		fmt.Fprintf(w, "%d of %d checks failed\n", failed, len(results))
		return exitFailed
	}
	fmt.Fprintf(w, "all %d checks passed\n", len(results))
	return exitOK
}

func verify(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "mirage-netcheck verify: give one or more logs")
		return exitError
	}
	status := exitOK
	for _, path := range args {
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintf(stderr, "mirage-netcheck verify: %v\n", err)
			return exitError
		}
		results, err := netcheck.Verify(f)
		f.Close()
		if err != nil {
			fmt.Fprintf(stderr, "mirage-netcheck verify: %s: %v\n", path, err)
			return exitError
		}
		if len(results) == 0 {
			fmt.Fprintf(stderr, "mirage-netcheck verify: %s is empty\n", path)
			return exitError
		}
		fmt.Fprintf(stdout, "%s: chain intact, %d records\n", path, len(results))
		if summarise(stdout, results) != exitOK {
			status = exitFailed
		}
	}
	return status
}

func listen(args []string, stderr io.Writer) int {
	fl := flag.NewFlagSet("listen", flag.ContinueOnError)
	fl.SetOutput(stderr)
	addr := fl.String("addr", "", "address to listen on (required)")
	banner := fl.String("banner", "STAND-IN", "the line sent to each connection (printable ASCII, at most 64 bytes)")
	if err := fl.Parse(args); err != nil {
		return exitError
	}
	if *addr == "" || fl.NArg() != 0 {
		fmt.Fprintln(stderr, "mirage-netcheck listen: -addr is required, and nothing else")
		return exitError
	}
	if len(*banner) == 0 || len(*banner) > 64 {
		fmt.Fprintln(stderr, "mirage-netcheck listen: -banner must be 1 to 64 bytes")
		return exitError
	}
	for _, r := range *banner {
		if r < 0x20 || r >= 0x7f {
			fmt.Fprintln(stderr, "mirage-netcheck listen: -banner must be printable ASCII")
			return exitError
		}
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(stderr, "mirage-netcheck listen: %v\n", err)
		return exitError
	}
	// Interrupt only: this module imports syscall in two reviewed places
	// and no others. SIGTERM (docker stop) ends the process through the Go
	// runtime's default, which is all a stand-in needs.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() { <-ctx.Done(); ln.Close() }()
	fmt.Fprintf(stderr, "mirage-netcheck listening on %s\n", ln.Addr())
	line := []byte(*banner + "\n")
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return exitOK
			}
			fmt.Fprintf(stderr, "mirage-netcheck listen: %v\n", err)
			return exitError
		}
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write(line)
		conn.Close()
	}
}
