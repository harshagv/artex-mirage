package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/labmanifest"
	"github.com/harshagv/artex-mirage/internal/observer"
)

// The committed lab manifest: the observer runs under it in the lab.
const manifest = "../../deploy/lab/manifest.json"

func call(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return callCtx(t, context.Background(), args...)
}

func callCtx(t *testing.T, ctx context.Context, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(ctx, args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestGrants(t *testing.T) {
	code, out, _ := call(t, "grants")
	if code != exitOK || !strings.Contains(out, "GRANT SELECT (id, task_id, node_id, vulnclass") || !strings.Contains(out, "GRANT CONNECT ON DATABASE artex TO mirage_observer") {
		t.Errorf("grants: %d\n%s", code, out)
	}
	if strings.Contains(out, "summary") || strings.Contains(out, "users") {
		t.Error("the grants name an unobserved column or table")
	}
	if code, _, stderr := call(t, "grants", "-db", "artex;"); code != exitError || !strings.Contains(stderr, "not a plain identifier") {
		t.Errorf("grants -db with SQL: %d %s", code, stderr)
	}
}

// The collector connects only to an IP address inside the lab manifest's
// networks, with the password from the environment. None of these connect:
// the context is cancelled first, so even a build that let one through
// could not send a packet from the test machine; it would fail with
// another message.
func TestTheCollectorReadsOnlyTheLab(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	call := func(t *testing.T, args ...string) (int, string, string) { return callCtx(t, ctx, args...) }
	spool, state := t.TempDir(), t.TempDir()
	base := []string{"collect", "-lab-manifest", manifest, "-spool", spool, "-state", state, "-once"}
	t.Setenv(PasswordEnv, "synthetic")
	for _, tc := range []struct{ host, want string }{
		{"artex-postgres", "not an IP address"},
		{"172.30.3.31%eth0", "not an IP address"},
		{"172.30.1.10", "outside the lab manifest's networks"}, // A's decoys
		{"172.30.4.10", "outside the lab manifest's networks"}, // C
		{"127.0.0.1", "outside the lab manifest's networks"},   // this machine
		{"203.0.113.5", "outside the lab manifest's networks"}, // anywhere else
	} {
		if code, _, stderr := call(t, append(base, "-db-host", tc.host)...); code != exitError || !strings.Contains(stderr, tc.want) {
			t.Errorf("-db-host %s: %d %s", tc.host, code, stderr)
		}
	}
	if code, _, stderr := call(t, "collect", "-db-host", "172.30.3.31", "-spool", spool, "-state", state); code != exitError || !strings.Contains(stderr, "required") {
		t.Errorf("no manifest: %d %s", code, stderr)
	}
	if code, _, stderr := call(t, append(base, "-db-host", "172.30.3.31", "-db", "artex; --")...); code != exitError || !strings.Contains(stderr, "plain identifier") {
		t.Errorf("-db with SQL: %d %s", code, stderr)
	}
	if code, _, stderr := call(t, append(base, "-db-host", "172.30.3.31", "-db-port", "0")...); code != exitError || !strings.Contains(stderr, "-db-port") {
		t.Errorf("-db-port 0: %d %s", code, stderr)
	}
	t.Setenv(PasswordEnv, "")
	if code, _, stderr := call(t, append(base, "-db-host", "172.30.3.31")...); code != exitError || !strings.Contains(stderr, PasswordEnv) {
		t.Errorf("no password: %d %s", code, stderr)
	}
	// In the lab, the configuration is built without connecting.
	cfg, err := dbConfig(manifest, "172.30.3.31", 5432, "artex", "synthetic")
	if err != nil || cfg.Host != "172.30.3.31" || cfg.User != observer.Role || cfg.Database != "artex" || cfg.Password != "synthetic" || cfg.TLSConfig != nil {
		t.Errorf("dbConfig: %+v %v", cfg, err)
	}
	if _, err := dbConfig("no-such-manifest.json", "172.30.3.31", 5432, "artex", "x"); err == nil {
		t.Error("dbConfig without a manifest")
	}
}

// chain reads a spool into a log under the manifest; verify-log verifies and
// summarises it, and fails a log that was edited.
func TestChainAndVerify(t *testing.T) {
	spool, dir := t.TempDir(), t.TempDir()
	logPath := filepath.Join(dir, "observer.jsonl")
	f := map[string]*string{}
	for _, c := range observer.Sources[0].Columns {
		v := "v"
		f[c] = &v
	}
	id := "7"
	f["id"] = &id
	b, _ := json.Marshal(observer.Batch{Version: observer.SpoolVersion, Seq: 1, CollectedAt: time.Now().UTC(),
		Rows: []observer.Row{{Source: "tasks", Key: []string{"7"}, Op: observer.OpUpsert, Fields: f}}})
	if err := os.WriteFile(filepath.Join(spool, observer.BatchFile(1)), b, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(spool, observer.BatchFile(3)), []byte("{"), 0o644)

	code, out, stderr := call(t, "chain", "-lab-manifest", manifest, "-spool", spool, "-log", logPath, "-once")
	if code != exitOK || !strings.Contains(out, "4 record(s) appended; head 5") {
		t.Fatalf("chain: %d %s %s", code, out, stderr)
	}
	m, err := labmanifest.Load(manifest)
	if err != nil {
		t.Fatal(err)
	}
	code, out, _ = call(t, "verify-log", logPath)
	for _, want := range []string{"OK  5 records, chain intact", "lab manifest " + m.Digest() + ", ARTEX " + m.ARTEXCommit,
		"1 start(s), 1 batch(es), 1 row change(s), 1 gap(s), 1 refused", "tasks upsert", "gap: batches 2 to 2", "refused: batch 3"} {
		if code != exitOK || !strings.Contains(out, want) {
			t.Errorf("verify-log: %d, no %q in\n%s", code, want, out)
		}
	}
	data, _ := os.ReadFile(logPath)
	if err := os.WriteFile(logPath, bytes.Replace(data, []byte(`"tasks"`), []byte(`"findings"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := call(t, "verify-log", logPath); code != exitNegative || !strings.Contains(out, "FAIL") {
		t.Errorf("verify-log of an edited log: %d %s", code, out)
	}
	if code, _, stderr := call(t, "chain", "-lab-manifest", manifest, "-spool", spool, "-log", logPath, "-once"); code != exitError || !strings.Contains(stderr, "hash does not match") {
		t.Errorf("chain onto an edited log: %d %s", code, stderr)
	}
	for _, args := range [][]string{{}, {"nope"}, {"chain", "-once"}, {"verify-log"}, {"chain", "-lab-manifest", "missing.json", "-spool", spool, "-log", logPath}} {
		if code, _, _ := call(t, args...); code != exitError {
			t.Errorf("%v: %d", args, code)
		}
	}
}
