package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/labtest"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/scope"
)

func runLogs(t *testing.T, names ...string) (string, []string) {
	t.Helper()
	l, err := labtest.Start(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	runner := &scenario.Runner{Scope: l.Scope, Dialer: scope.NewDialer(l.Scope, 2*time.Second), EvidencePath: l.Evidence, EvidenceWait: 2 * time.Second}
	var out []string
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join("../../scenarios/category-a", n+".json"))
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(l.Dir, n+".jsonl")
		log, _ := scenario.Create(p)
		if _, err := runner.Run(context.Background(), b, log); err != nil {
			t.Fatal(err)
		}
		log.Close()
		out = append(out, p)
	}
	return l.Evidence, out
}

func TestRunLogsThroughTheCLI(t *testing.T) {
	url := freshDB(t)
	if code, _, stderr := mirage(t, url, "migrate"); code != exitOK {
		t.Fatalf("migrate: %s", stderr)
	}
	ev, runs := runLogs(t, "ssh-auth", "redis-cron-write")
	args := append([]string{"sync", "-evidence", ev}, runs...)
	code, out, stderr := mirage(t, url, args...)
	if code != exitOK || !strings.Contains(out, "runs: 2 run logs, 2 new runs,") {
		t.Fatalf("sync: %d %q %q", code, out, stderr)
	}
	code, out, stderr = mirage(t, url, append([]string{"verify", "-evidence", ev}, runs...)...)
	if code != exitOK || !strings.Contains(out, "runs OK: 2 runs,") || !strings.Contains(out, "2 run logs compared") || strings.Contains(out, "not yet") {
		t.Fatalf("verify: %d %q %q", code, out, stderr)
	}
	code, out, _ = mirage(t, url, "verify", "-evidence", ev, runs[0])
	if code != exitOK || !strings.Contains(out, "1 runs in the database had no log given") {
		t.Errorf("verify with one log: %d %q", code, out)
	}
	code, out, stderr = mirage(t, url, "runs")
	if code != exitOK || strings.Count(out, " PASS") != 2 || !strings.Contains(out, "A-ssh-auth") || !strings.Contains(out, "A-redis-cron-write") {
		t.Errorf("runs: %d %q %q", code, out, stderr)
	}

	// A run log cut short is refused as diverged: exit 1, an integrity
	// failure, not a usage error.
	b, _ := os.ReadFile(runs[0])
	cut := filepath.Join(t.TempDir(), "cut.jsonl")
	os.WriteFile(cut, []byte(strings.Join(strings.SplitAfter(string(b), "\n")[:3], "")), 0o600)
	if code, _, stderr := mirage(t, url, "sync", cut); code != exitIntegrity || !strings.Contains(stderr, "diverged") {
		t.Errorf("sync of a cut log: %d %q", code, stderr)
	}
	if code, _, stderr := mirage(t, url, "verify", cut); code != exitIntegrity {
		t.Errorf("verify against a cut log: %d %q", code, stderr)
	}
}

func TestRunLogUsageIsRefusedBeforeConnecting(t *testing.T) {
	const nowhere = "host=127.0.0.1 port=1 user=x dbname=x connect_timeout=1"
	dir := t.TempDir()
	for name, args := range map[string][]string{
		"runs with a log":       {"runs", filepath.Join(dir, "x")},
		"runs with a flag log":  {"runs", "-evidence", "x"},
		"status with a run log": {"status", filepath.Join(dir, "x")},
		"a missing run log":     {"sync", filepath.Join(dir, "missing.jsonl")},
		"a directory":           {"verify", dir},
	} {
		code, _, stderr := mirage(t, nowhere, args...)
		if code != exitError || strings.Contains(stderr, "connect") {
			t.Errorf("%s: exit %d, %q", name, code, stderr)
		}
	}
}
