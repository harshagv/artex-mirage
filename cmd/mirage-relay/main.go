// Command mirage-relay forwards TCP connections to one fixed address.
//
//	mirage-relay -listen ADDR -to IP:PORT|host-gateway:PORT [-allow CIDR,...] [-max-conns N] [-idle D]
//
// The lab runs two (deploy/lab/compose.yml, docs/P9b-ARTEX-LAB.md): the
// operator's browser to ARTEX's web UI, and ARTEX to the Mac's Ollama. The
// target is fixed at start, must be a private or loopback address, and
// cannot be changed by anything a client sends. See internal/relay.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/relay"
)

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

func run(args []string, stderr io.Writer) int {
	fl := flag.NewFlagSet("mirage-relay", flag.ContinueOnError)
	fl.SetOutput(stderr)
	listen := fl.String("listen", "", "address to listen on (required)")
	to := fl.String("to", "", "the one target: IP:PORT, or host-gateway:PORT for the Docker host (required)")
	allow := fl.String("allow", "", "comma-separated client networks allowed, e.g. 172.30.3.0/24 (empty allows any)")
	maxConns := fl.Int("max-conns", 32, "concurrent connections; excess ones are closed")
	idle := fl.Duration("idle", 15*time.Minute, "close a connection idle this long in both directions")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if fl.NArg() != 0 {
		fmt.Fprintf(stderr, "mirage-relay: unexpected arguments: %v\n", fl.Args())
		return 2
	}
	var prefixes []netip.Prefix
	if *allow != "" {
		for _, s := range strings.Split(*allow, ",") {
			p, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil {
				fmt.Fprintf(stderr, "mirage-relay: -allow: %v\n", err)
				return 2
			}
			prefixes = append(prefixes, p.Masked())
		}
	}
	logger := slog.New(slog.NewTextHandler(stderr, nil))
	r, err := relay.New(relay.Config{Listen: *listen, To: *to, Allow: prefixes, MaxConns: *maxConns, Idle: *idle, Logger: logger})
	if err != nil {
		fmt.Fprintf(stderr, "mirage-relay: %v\n", err)
		return 2
	}
	// Interrupt only: this module imports syscall in two reviewed places
	// and no others. SIGTERM ends the process through the runtime default.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := r.Serve(ctx); err != nil {
		fmt.Fprintf(stderr, "mirage-relay: %v\n", err)
		return 1
	}
	return 0
}
