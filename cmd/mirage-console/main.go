// Command mirage-console serves the platform's own dashboard, read-only, on
// loopback (internal/console, docs/P10-CONSOLE.md).
//
//	mirage-console -evidence E [-findings F] [-runs DIR] [-observer O [-sandbox IP,...]] [-lab-manifest M] [-gate DIR] [-listen 127.0.0.1:8790]
//
// It reads the logs, verifies them as it reads, and rebuilds its pages when
// a log changes. It writes nothing, opens no connection, and refuses any
// listen address that is not loopback: it has no login. It stops on SIGINT.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/console"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil)
	stop()
	os.Exit(code)
}

// run serves until ctx ends. ready, if set, receives the bound address.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, ready chan<- string) int {
	fl := flag.NewFlagSet("mirage-console", flag.ContinueOnError)
	fl.SetOutput(stderr)
	listen := fl.String("listen", "127.0.0.1:8790", "loopback address to serve on")
	evidence := fl.String("evidence", "", "the honeypot evidence log (required)")
	findings := fl.String("findings", "", "the finding log")
	runs := fl.String("runs", "", "a directory of scenario run logs (*.jsonl)")
	observer := fl.String("observer", "", "the ARTEX observer's log")
	sandbox := fl.String("sandbox", "", "comma-separated addresses ARTEX's sandbox connects from; needs -observer")
	manifest := fl.String("lab-manifest", "", "the ARTEX lab manifest to hold lab runs and the observer to")
	gate := fl.String("gate", "", "the release gate's directory (readiness.json, test.json), shown as unverified")
	if fl.Parse(args) != nil || fl.NArg() != 0 {
		return 2
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "mirage-console: "+format+"\n", a...)
		return 2
	}
	if *evidence == "" {
		return fail("-evidence is required")
	}
	ap, err := console.CheckListen(*listen)
	if err != nil {
		return fail("%v", err)
	}
	var sources []string
	if *sandbox != "" {
		sources = strings.Split(*sandbox, ",")
	}
	cfg := console.Config{Evidence: *evidence, Findings: *findings, Runs: *runs, Observer: *observer, Sandbox: sources, LabManifest: *manifest, Gate: *gate}
	// The logs are read once before serving, so a log that does not verify
	// is reported here as well as on every page.
	if _, err := console.Build(cfg, time.Now()); err != nil {
		fmt.Fprintf(stderr, "mirage-console: warning: %v\n", err)
	}
	h, err := console.New(cfg, ap, nil)
	if err != nil {
		return fail("%v", err)
	}
	l, err := net.Listen("tcp", ap.String())
	if err != nil {
		return fail("%v", err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	fmt.Fprintf(stdout, "mirage-console: serving http://%s/ (read-only, loopback)\n", l.Addr())
	if ready != nil {
		ready <- l.Addr().String()
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
		return 0
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return 0
		}
		return fail("%v", err)
	}
}
