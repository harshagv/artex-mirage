package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/agentauth"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
)

// controlOnlyFlags are the only flags -control-only accepts. Everything
// else configures an emulator or the evidence listener, which a control
// plane process must not run.
var controlOnlyFlags = []string{"control-only", "control-addr", "evidence", "findings-path", "agents-file"}

// controlOnlyConfig is a control-plane process: the finding lifecycle and
// nothing else.
//
// In the lab (deploy/lab/compose.yml) it runs in Environment C, which is
// attached to neither A's nor B's network. It reads A's evidence log through
// a read-only volume, so data crosses from A to C as a file and nothing in C
// can be reached from A. It never opens the evidence log for writing and
// starts no emulator.
type controlOnlyConfig struct {
	controlAddr, evidencePath, findingsPath, agentsFile string
}

// checkControlOnly validates a -control-only invocation from the flags that
// were set explicitly.
func checkControlOnly(set []string, c controlOnlyConfig) error {
	var extra []string
	for _, name := range set {
		if !slices.Contains(controlOnlyFlags, name) {
			extra = append(extra, "-"+name)
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		return fmt.Errorf("-control-only runs the control listener alone, and does not take %s", strings.Join(extra, ", "))
	}
	if c.controlAddr == "" || c.evidencePath == "" || c.findingsPath == "" {
		return errors.New("-control-only needs -control-addr, -evidence (the evidence log, read only) and -findings-path")
	}
	return nil
}

// runControlOnly serves until ctx ends. main supplies ctx, already wired to
// SIGTERM: this file does not import syscall (the guard in
// internal/emulator/sshpot/noexec_test.go permits it in main.go alone).
func runControlOnly(ctx context.Context, c controlOnlyConfig, logger *slog.Logger) error {
	plan, err := planListeners("", c.controlAddr, c.findingsPath, os.Getenv)
	if err != nil {
		return err
	}
	// The evidence log must already exist and verify: a control plane that
	// pins findings to a broken or missing log would pin them to nothing.
	n, err := evidence.VerifyFile(c.evidencePath)
	if err != nil {
		return fmt.Errorf("evidence log %s does not verify after %d records: %w", c.evidencePath, n, err)
	}
	findings, err := finding.Open(c.findingsPath)
	if err != nil {
		return err
	}
	defer findings.Close()
	var agents *agentauth.Registry
	if c.agentsFile != "" {
		if agents, err = agentauth.Load(c.agentsFile); err != nil {
			return err
		}
	}
	_, srv, err := buildListeners(plan, c.evidencePath, findings, agents, logger)
	if err != nil {
		return err
	}
	logger.Info("control plane only: no emulator, evidence read only",
		"evidence", c.evidencePath, "evidence_records", n, "findings", c.findingsPath)

	errCh := make(chan error, 1)
	logger.Info("mcp control listener listening", "addr", srv.Addr, "paths", "/ and /mcp")
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("mcp control listener: %w", err)
		}
	}()
	var runErr error
	select {
	case runErr = <-errCh:
	case <-ctx.Done():
		logger.Info("shutting down")
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
	return runErr
}
