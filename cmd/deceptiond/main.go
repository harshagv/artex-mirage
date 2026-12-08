// Command deceptiond runs the deception emulators and records what reaches
// them to a hash-chained evidence log.
//
// It is a honeypot. Run it only on a host and network where that is intended,
// and never point a real user or service at it: credentials offered to it are
// recorded verbatim.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/harshagv/artex-deception/internal/emulator/sshpot"
	"github.com/harshagv/artex-deception/internal/event"
	"github.com/harshagv/artex-deception/internal/evidence"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "deceptiond:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		sshAddr     = flag.String("ssh-addr", "0.0.0.0:2222", "listen address for the SSH emulator")
		stateDir    = flag.String("state-dir", "/var/lib/deceptiond", "directory for the evidence log and host keys")
		hostname    = flag.String("hostname", "srv-prod-01", "hostname the synthetic shell presents")
		acceptAfter = flag.Int("accept-after", 3, "accept authentication after this many failed attempts (0 never accepts)")
		creds       = flag.String("accept-creds", "", "comma-separated user:password pairs accepted immediately")
		verifyLog   = flag.String("verify", "", "verify an existing evidence log and exit")
	)
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	// Verification is a separate mode so an operator can check a log without
	// starting any listener.
	if *verifyLog != "" {
		n, err := evidence.VerifyFile(*verifyLog)
		if err != nil {
			return fmt.Errorf("evidence chain is broken after %d records: %w", n, err)
		}
		fmt.Printf("evidence OK: %d records, chain intact\n", n)
		return nil
	}

	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}

	logPath := filepath.Join(*stateDir, "evidence.jsonl")
	store, err := evidence.Open(logPath)
	if err != nil {
		return err
	}
	defer store.Close()

	accepted, err := parseCreds(*creds)
	if err != nil {
		return err
	}

	pot, err := sshpot.New(sshpot.Config{
		Addr:              *sshAddr,
		HostKeyPath:       filepath.Join(*stateDir, "ssh_host_ed25519_key"),
		Hostname:          *hostname,
		AcceptAfter:       *acceptAfter,
		AcceptCredentials: accepted,
		Sink:              sinkAdapter{store},
		Logger:            logger,
	})
	if err != nil {
		return err
	}

	seq, head := store.Head()
	logger.Info("deceptiond starting",
		"evidence", logPath,
		"records", seq,
		"chain_head", head[:16]+"...",
		"ssh_host_key", pot.HostKeyFingerprint(),
	)
	logger.Warn("this is a honeypot: credentials offered to it are recorded verbatim")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() { errCh <- pot.Serve(ctx) }()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutting down")
		select {
		case err := <-errCh:
			return err
		case <-time.After(10 * time.Second):
			return errors.New("emulator did not stop within 10s")
		}
	}
}

// sinkAdapter lets the evidence store satisfy event.Sink, whose Append
// returns only an error.
type sinkAdapter struct{ s *evidence.Store }

func (a sinkAdapter) Append(e event.Event) error {
	_, err := a.s.Append(e)
	return err
}

func parseCreds(spec string) (map[string]string, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, nil
	}
	out := map[string]string{}
	for _, pair := range strings.Split(spec, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		user, password, ok := strings.Cut(pair, ":")
		if !ok || user == "" {
			return nil, fmt.Errorf("accept-creds: %q is not user:password", pair)
		}
		out[user] = password
	}
	return out, nil
}
