package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/pgstore"
)

const (
	auditEvidence = "../../audit/p5/evidence.jsonl"
	auditFindings = "../../audit/p5/findings.jsonl"
)

func mirage(t *testing.T, url string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	env := func(k string) string {
		if k == pgstore.URLEnv {
			return url
		}
		return ""
	}
	code := run(context.Background(), args, env, &out, &errb)
	return code, out.String(), errb.String()
}

func TestUsageIsRefusedBeforeConnecting(t *testing.T) {
	// The URL points nowhere reachable: if any of these connected first, it
	// would fail differently.
	const nowhere = "host=127.0.0.1 port=1 user=x dbname=x connect_timeout=1"
	for name, args := range map[string][]string{
		"no command":            nil,
		"a flag first":          {"-evidence", "x"},
		"unknown command":       {"drop"},
		"sync without logs":     {"sync"},
		"migrate with a log":    {"migrate", "-evidence", "x"},
		"status with a log":     {"status", "-findings", "x"},
		"roles outside migrate": {"sync", "-evidence", "x", "-writer", "w"},
		"a stray argument":      {"verify", "extra"},
		"an unknown flag":       {"verify", "-url", "x"},
	} {
		code, _, stderr := mirage(t, nowhere, args...)
		if code != exitError || strings.Contains(stderr, "connect") {
			t.Errorf("%s: exit %d, %q", name, code, stderr)
		}
	}
	if code, _, stderr := mirage(t, "", "verify"); code != exitError || !strings.Contains(stderr, pgstore.URLEnv) {
		t.Errorf("unset URL: exit %d, %q", code, stderr)
	}
}

func TestConnectErrorsDoNotLeakThePassword(t *testing.T) {
	for _, url := range []string{
		"postgres://mirage:pw-s3cret-7@127.0.0.1:1/x?connect_timeout=1",
		"host=127.0.0.1 port=1 user=mirage password=pw-s3cret-7 dbname=x connect_timeout=1",
		"postgres://mirage:pw-s3cret-7@db.example.com/x",
	} {
		code, out, stderr := mirage(t, url, "verify")
		if code != exitError {
			t.Errorf("%s: exit %d", url, code)
		}
		if strings.Contains(stderr+out, "pw-s3cret-7") {
			t.Errorf("the password reached the output: %q", stderr)
		}
	}
}

func TestReplicateTheAuditTrail(t *testing.T) {
	url := freshDB(t)
	code, out, stderr := mirage(t, url, "migrate")
	if code != exitOK || !strings.Contains(out, "schema version 4") {
		t.Fatalf("migrate: %d %q %q", code, out, stderr)
	}
	code, out, stderr = mirage(t, url, "sync", "-evidence", auditEvidence, "-findings", auditFindings)
	if code != exitOK {
		t.Fatalf("sync: %d %q", code, stderr)
	}
	if !strings.Contains(out, "findings: ") || !strings.Contains(out, "evidence: ") {
		t.Errorf("sync output: %q", out)
	}
	code, out, _ = mirage(t, url, "sync", "-findings", auditFindings)
	if code != exitOK || !strings.Contains(out, " 0 new") {
		t.Errorf("second sync: %d %q", code, out)
	}
	code, out, stderr = mirage(t, url, "verify", "-evidence", auditEvidence, "-findings", auditFindings)
	if code != exitOK || strings.Count(out, "chain intact") != 2 || strings.Contains(out, "not yet synced") {
		t.Fatalf("verify: %d %q %q", code, out, stderr)
	}
	code, out, stderr = mirage(t, url, "status")
	if code != exitOK {
		t.Fatalf("status: %d %q", code, stderr)
	}
	if n := strings.Count(out, " CLOSED "); n != 10 {
		t.Errorf("status lists %d CLOSED findings, want 10:\n%s", n, out)
	}
	if !strings.Contains(out, "F-2X62rcx959qrZxpV  REMEDIATION") {
		t.Errorf("the open oversize finding is missing:\n%s", out)
	}
}

func TestVerifyReportsLagAndBreakage(t *testing.T) {
	url := freshDB(t)
	dir := t.TempDir()
	evPath := filepath.Join(dir, "evidence.jsonl")
	body, err := os.ReadFile(auditEvidence)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evPath, body, 0o600); err != nil {
		t.Fatal(err)
	}
	mirage(t, url, "migrate")
	if code, _, stderr := mirage(t, url, "sync", "-evidence", evPath); code != exitOK {
		t.Fatalf("sync: %s", stderr)
	}

	// The file grows: verify passes and says how far behind the replica is.
	st, err := evidence.Open(evPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := st.Append(event.Event{At: time.Now().UTC(), Kind: event.KindSessionClose, Service: "ssh", SessionID: "late", RemoteAddr: "203.0.113.4:9"}); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	code, out, _ := mirage(t, url, "verify", "-evidence", evPath)
	if code != exitOK || !strings.Contains(out, "(2 not yet synced)") {
		t.Errorf("lagging replica: %d %q", code, out)
	}

	// A file from another history: sync and verify both exit 1.
	other := filepath.Join(dir, "other.jsonl")
	ost, _ := evidence.Open(other)
	for i := 0; i < 3; i++ {
		_, _ = ost.Append(event.Event{At: time.Now().UTC(), Kind: event.KindSessionOpen, Service: "ssh", SessionID: "x", RemoteAddr: "203.0.113.5:9"})
	}
	ost.Close()
	if code, _, stderr := mirage(t, url, "sync", "-evidence", other); code != exitIntegrity || !strings.Contains(stderr, "diverged") {
		t.Errorf("diverged sync: %d %q", code, stderr)
	}
	if code, _, _ := mirage(t, url, "verify", "-evidence", other); code != exitIntegrity {
		t.Errorf("diverged verify: %d", code)
	}

	// A record edited behind the triggers' back.
	db, err := pgx.Connect(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(context.Background())
	for _, s := range []string{
		`ALTER TABLE evidence_records DISABLE TRIGGER USER`,
		`UPDATE evidence_records SET remote_addr = '192.0.2.1:1' WHERE seq = 3`,
		`ALTER TABLE evidence_records ENABLE TRIGGER USER`,
	} {
		if _, err := db.Exec(context.Background(), s); err != nil {
			t.Fatal(err)
		}
	}
	code, _, stderr := mirage(t, url, "verify")
	if code != exitIntegrity || !strings.Contains(stderr, "remote_addr column") {
		t.Errorf("tampered replica: %d %q", code, stderr)
	}
}

func TestStatusRefusesABrokenHistory(t *testing.T) {
	url := freshDB(t)
	mirage(t, url, "migrate")
	mirage(t, url, "sync", "-findings", auditFindings)
	db, err := pgx.Connect(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(context.Background())
	// The forgery Team 3 would want: a failed verification turned into a pass.
	for _, s := range []string{
		`ALTER TABLE finding_records DISABLE TRIGGER USER`,
		`UPDATE finding_records SET to_status = 'ACCEPTANCE', driver = 'VERIFICATION_PASSED' WHERE driver = 'VERIFICATION_FAILED'`,
		`ALTER TABLE finding_records ENABLE TRIGGER USER`,
	} {
		if _, err := db.Exec(context.Background(), s); err != nil {
			t.Fatal(err)
		}
	}
	code, out, stderr := mirage(t, url, "status")
	if code != exitIntegrity || out != "" {
		t.Errorf("status over a forged history: exit %d, printed %q (%s)", code, out, stderr)
	}
}

func TestPrintableNeutralisesTerminalControl(t *testing.T) {
	if got := printable("ok\x1b]0;pwned\x07\u009b2J\ttab"); got != "ok?]0;pwned??2J?tab" {
		t.Errorf("printable = %q", got)
	}
}
