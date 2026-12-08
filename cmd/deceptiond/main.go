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
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/sshpot"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/mcp"
)

// tokenEnv is the only way to supply the MCP bearer token.
//
// Deliberately not a flag: command lines are world-readable through /proc and
// ps, so a --mcp-token would hand the token to every local account.
const tokenEnv = "MIRAGE_MCP_TOKEN"

// headExportInterval is how often the chain head is copied to the head file.
// Frequent enough that a rewrite has a narrow window, cheap enough to ignore.
const headExportInterval = 30 * time.Second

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
		mcpAddr     = flag.String("mcp-addr", "", "listen address for the MCP evidence server (empty disables it); the token comes from "+tokenEnv)
		headFile    = flag.String("head-file", "", "path to export the evidence chain head to (empty disables it); keep it off-host to detect a rewrite")
		findingsLog = flag.String("findings-path", "", "path to the finding log (empty disables the finding tools, leaving the MCP surface read-only)")
		verifyLog   = flag.String("verify", "", "verify an existing evidence log and exit")
		checkHead   = flag.String("check-head", "", "with -verify: also check the log against this exported head")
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
		if *checkHead != "" {
			if err := evidence.CheckHead(*verifyLog, *checkHead); err != nil {
				return fmt.Errorf("exported head disagrees with the log: %w", err)
			}
			fmt.Printf("exported head OK: %s matches the log\n", *checkHead)
		}
		if *findingsLog != "" {
			fn, err := finding.VerifyFile(*findingsLog)
			if err != nil {
				return fmt.Errorf("finding chain is broken after %d records: %w", fn, err)
			}
			fmt.Printf("findings OK: %d records, chain intact\n", fn)
		}
		return nil
	}
	if *checkHead != "" {
		return errors.New("-check-head only applies together with -verify")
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

	// Built before anything listens, so a misconfigured MCP server is a
	// startup failure rather than a surprise once traffic is arriving.
	// The finding log is opened before anything listens, so a broken chain
	// is a startup failure rather than a tool error under load.
	var findings *finding.Store
	if *findingsLog != "" {
		findings, err = finding.Open(*findingsLog)
		if err != nil {
			return err
		}
		defer findings.Close()
		fseq, fhead := findings.Head()
		logger.Info("finding log opened", "path", *findingsLog, "records", fseq, "chain_head", fhead[:16]+"...")
	}

	var mcpSrv *http.Server
	if *mcpAddr != "" {
		mcpSrv, err = buildMCPServer(*mcpAddr, logPath, findings, logger)
		if err != nil {
			return err
		}
		if findings == nil {
			logger.Info("mcp surface is read-only: pass -findings-path to enable the finding tools")
		}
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

	// Buffered for both producers: the emulator and the MCP server.
	errCh := make(chan error, 2)
	go func() { errCh <- pot.Serve(ctx) }()

	// Nothing else starts until the emulator has actually bound. A bind
	// failure must take the whole daemon down *before* the evidence endpoint
	// is reachable -- otherwise a port clash leaves a window where the log is
	// being served by a process that is on its way out.
	select {
	case err := <-errCh:
		return err
	case <-pot.Ready():
	case <-ctx.Done():
		return nil
	}

	if mcpSrv != nil {
		logger.Info("mcp evidence server listening", "addr", *mcpAddr, "paths", "/ and /mcp")
		go func() {
			if err := mcpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("mcp server: %w", err)
			}
		}()
	}

	if *headFile != "" {
		if err := store.ExportHead(*headFile); err != nil {
			return fmt.Errorf("export chain head: %w", err)
		}
		logger.Info("chain head exported", "path", *headFile, "interval", headExportInterval)
		go exportHeadPeriodically(ctx, store, *headFile, logger)
	}

	var runErr error
	select {
	case runErr = <-errCh:
	case <-ctx.Done():
		logger.Info("shutting down")
		select {
		case runErr = <-errCh:
		case <-time.After(10 * time.Second):
			runErr = errors.New("emulator did not stop within 10s")
		}
	}

	if mcpSrv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = mcpSrv.Shutdown(shutCtx)
	}
	// A final export so the head on disk describes the log as it was left.
	if *headFile != "" {
		if err := store.ExportHead(*headFile); err != nil {
			logger.Error("final chain head export failed", "err", err)
		}
	}
	return runErr
}

// buildMCPServer wires the evidence log to an MCP endpoint ARTEX can call.
func buildMCPServer(addr, logPath string, findings *finding.Store, logger *slog.Logger) (*http.Server, error) {
	token := os.Getenv(tokenEnv)
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf(
			"-mcp-addr is set but %s is empty. The endpoint serves recorded "+
				"attacker sessions, so it will not run unauthenticated. Generate a token:\n"+
				"  export %s=\"$(openssl rand -hex 32)\"",
			tokenEnv, tokenEnv)
	}

	srv, err := mcp.NewServer(mcp.Config{
		Token:        token,
		EvidencePath: logPath,
		Findings:     findings,
		Logger:       logger,
	})
	if err != nil {
		return nil, fmt.Errorf("mcp server: %w", err)
	}

	warnIfUnreachableByArtex(addr, logger)

	return &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}, nil
}

// warnIfUnreachableByArtex flags the one address that looks safest and is in
// fact the one ARTEX will refuse: its SSRF guard rejects loopback by default,
// so a loopback bind only works if the operator opts out on the ARTEX side.
// See docs/ARTEX-INTEGRATION.md.
func warnIfUnreachableByArtex(addr string, logger *slog.Logger) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	if host == "localhost" {
		logger.Warn("mcp bound to localhost: ARTEX refuses loopback MCP URLs by default; bind an RFC1918 address instead")
		return
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		logger.Warn("mcp bound to a loopback address: ARTEX refuses loopback MCP URLs by default; bind an RFC1918 address instead", "addr", addr)
	}
}

func exportHeadPeriodically(ctx context.Context, store *evidence.Store, path string, logger *slog.Logger) {
	t := time.NewTicker(headExportInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := store.ExportHead(path); err != nil {
				logger.Error("chain head export failed", "path", path, "err", err)
			}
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
