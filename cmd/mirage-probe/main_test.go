package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/agentauth"
	"github.com/harshagv/artex-mirage/internal/emulator/sshpot"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/mcp"
	"github.com/harshagv/artex-mirage/internal/probe"
	"github.com/harshagv/artex-mirage/internal/teams"
)

const (
	reference = "../../internal/probe/testdata/reference-openssh-10.5.json"
	known     = "../../internal/probe/testdata/known-differences.json"
	// The command's own default. The emulator writes its evidence to disk
	// before it closes a refused connection, so on a slow, busy disk (GitHub's
	// runner) a shorter window ends first and reads as "not closed".
	window = "1500ms"
)

// emulator starts the real emulator, writing evidence to a log, and returns a
// scope file authorising it.
func emulator(t *testing.T) (scopePath, evidencePath string) {
	t.Helper()
	dir := t.TempDir()
	evidencePath = filepath.Join(dir, "evidence.jsonl")
	store, err := evidence.Open(evidencePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	e, err := sshpot.New(sshpot.Config{
		Addr: "127.0.0.1:0", HostKeyPath: filepath.Join(dir, "hk"),
		Sink: event.SinkFunc(func(ev event.Event) error { _, err := store.Append(ev); return err }),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = e.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	<-e.Ready()
	scopePath = filepath.Join(dir, "scope.json")
	body := `{"version":1,"targets":[{"name":"emulator","address":"` + e.Addr().String() + `","authorized_by":"test"}]}`
	if err := os.WriteFile(scopePath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return scopePath, evidencePath
}

func probeRun(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestRefusalsHappenBeforeAnyProbe(t *testing.T) {
	scopePath, _ := emulator(t)
	tok := filepath.Join(t.TempDir(), "tok")
	_ = os.WriteFile(tok, []byte("mirage-agent-x"), 0o644)
	cases := map[string][]string{
		"no scope":                {"-target", "emulator"},
		"an address as argument":  {"-scope", scopePath, "-target", "emulator", "127.0.0.1:22"},
		"target not in scope":     {"-scope", scopePath, "-target", "prod-bastion"},
		"known without reference": {"-scope", scopePath, "-target", "emulator", "-known", known},
		"window too long":         {"-scope", scopePath, "-target", "emulator", "-window", "5m"},
		"repeat too high":         {"-scope", scopePath, "-target", "emulator", "-repeat", "1000"},
		"submit without token":    {"-scope", scopePath, "-target", "emulator", "-submit", "http://127.0.0.1:1/mcp"},
		"loose token file":        {"-scope", scopePath, "-target", "emulator", "-submit", "http://127.0.0.1:1/mcp", "-token-file", tok},
		"submit to a hostname":    {"-scope", scopePath, "-target", "emulator", "-submit", "http://localhost:1/mcp", "-token-file", tok},
	}
	for name, args := range cases {
		code, out, stderr := probeRun(t, args...)
		if code != exitError {
			t.Errorf("%s: exit %d; want %d", name, code, exitError)
		}
		if strings.Contains(stderr, "probes against") || out != "" {
			t.Errorf("%s: probes ran before the refusal", name)
		}
	}
}

func TestAgainstTheKnownListIsClean(t *testing.T) {
	t.Parallel()
	scopePath, _ := emulator(t)
	code, out, stderr := probeRun(t, "-scope", scopePath, "-target", "emulator", "-window", window, "-pause", "0s",
		"-reference", reference, "-known", known)
	if code != exitClean {
		t.Fatalf("exit %d\n%s\n%s", code, out, stderr)
	}
	if !strings.Contains(out, "0 new") {
		t.Errorf("output: %s", out)
	}
}

func TestANewDifferenceExitsOne(t *testing.T) {
	t.Parallel()
	scopePath, _ := emulator(t)
	empty := filepath.Join(t.TempDir(), "known.json")
	_ = os.WriteFile(empty, []byte(`{"version":1,"reference":"SSH-2.0-OpenSSH_10.5","differences":[]}`), 0o644)
	code, out, _ := probeRun(t, "-scope", scopePath, "-target", "emulator", "-window", window, "-pause", "0s",
		"-reference", reference, "-known", empty)
	if code != exitNovel {
		t.Fatalf("exit %d; an emulator with 13 differences against an empty known list must exit %d\n%s", code, exitNovel, out)
	}
}

func TestRecordWritesALoadableReference(t *testing.T) {
	t.Parallel()
	scopePath, _ := emulator(t)
	out := filepath.Join(t.TempDir(), "ref.json")
	if code, _, stderr := probeRun(t, "-scope", scopePath, "-target", "emulator", "-window", window, "-pause", "0s",
		"-repeat", "2", "-record", out, "-notes", "test"); code != exitClean {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	ref, err := probe.LoadReference(out)
	if err != nil {
		t.Fatal(err)
	}
	if ref.Server != sshpot.DefaultServerVersion || ref.Results[0].Runs != 2 {
		t.Errorf("reference = %s, runs %d", ref.Server, ref.Results[0].Runs)
	}
}

// TestFindingsAreSubmittedAsTheResearchAgent drives the whole path: probe the
// emulator, compare, and file findings through MCP with a research
// credential, pinned to the evidence the probes themselves produced.
func TestFindingsAreSubmittedAsTheResearchAgent(t *testing.T) {
	t.Parallel()
	scopePath, evidencePath := emulator(t)
	dir := t.TempDir()
	fs, err := finding.Open(filepath.Join(dir, "findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fs.Close() })
	reg, _ := agentauth.Load(filepath.Join(dir, "agents.json"))
	_, tok, err := reg.Add(teams.RoleResearch, "probe")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := mcp.NewServer(mcp.Config{Token: "deployment-token-0123456789", EvidencePath: evidencePath, Findings: fs, Agents: reg})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	tokPath := filepath.Join(dir, "research.token")
	if err := os.WriteFile(tokPath, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cands := filepath.Join(dir, "candidates.json")

	code, out, stderr := probeRun(t, "-scope", scopePath, "-target", "emulator", "-window", window, "-pause", "0s",
		"-reference", reference, "-findings", cands, "-submit", ts.URL+"/mcp", "-token-file", tokPath)
	if code != exitClean {
		t.Fatalf("exit %d\n%s\n%s", code, out, stderr)
	}

	var cs []probe.Candidate
	body, _ := os.ReadFile(cands)
	// Since P5's remediation: the oversize identification and the missing
	// sntrup761 exchange, both limits of x/crypto.
	if err := json.Unmarshal(body, &cs); err != nil || len(cs) != 2 {
		t.Fatalf("%d candidates (%v); want exactly the 2 unremediated differences", len(cs), err)
	}
	all := fs.List()
	if len(all) != len(cs) {
		t.Fatalf("%d findings filed for %d candidates", len(all), len(cs))
	}
	for _, f := range all {
		if f.SubmittedBy != teams.RoleResearch || f.SubmittedByAgent != "research-1" || f.Status != finding.StatusDiscovery {
			t.Errorf("finding %s: by %s/%s, status %s", f.ID, f.SubmittedBy, f.SubmittedByAgent, f.Status)
		}
		if f.Opened.Evidence.HeadSeq == 0 {
			t.Errorf("finding %s is pinned to an empty log; the probes' own sessions should be in it", f.ID)
		}
	}
	if strings.Contains(out, tok) || strings.Contains(stderr, tok) {
		t.Error("the credential appeared in the output")
	}
	_ = time.Second
}
