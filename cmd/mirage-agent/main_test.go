package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/agentauth"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/mcp"
	"github.com/harshagv/artex-mirage/internal/teams"
)

// lab runs the real control and evidence servers, and a fake Ollama that
// gives the answers in turn. It returns run's flags for a research agent.
func lab(t *testing.T, answers ...string) (flags []string, transcript string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "evidence.jsonl")
	es, err := evidence.Open(log)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := es.Append(event.Event{At: time.Now().UTC(), Kind: event.KindSessionOpen, Service: "ssh", SessionID: "s-1-AAAAAAAAAAA", RemoteAddr: "127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
	es.Close()
	store, err := finding.Open(filepath.Join(dir, "findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	reg, err := agentauth.Load(filepath.Join(dir, "agents.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, tok, err := reg.Add(teams.RoleResearch, "test")
	if err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte(tok), 0o600); err != nil {
		t.Fatal(err)
	}
	serve := func(cfg mcp.Config) string {
		cfg.EvidencePath, cfg.Agents = log, reg
		srv, err := mcp.NewServer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)
		return ts.URL + "/mcp"
	}
	control := serve(mcp.Config{Surface: mcp.SurfaceControl, Findings: store, Token: "control-token-for-tests-only"})
	ev := serve(mcp.Config{Surface: mcp.SurfaceEvidence, Token: "evidence-token-for-tests-only"})
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/tags" {
			w.Write([]byte(`{"models":[{"name":"m:latest","digest":"0123456789abcdef"}]}`))
			return
		}
		if len(answers) == 0 {
			http.Error(w, "nothing left to say", 500)
			return
		}
		w.Write([]byte(answers[0]))
		answers = answers[1:]
	}))
	t.Cleanup(llm.Close)
	transcript = filepath.Join(dir, "run.jsonl")
	return []string{"run", "-role", "research", "-mcp", control, "-evidence-mcp", ev, "-token-file", token, "-llm", llm.URL, "-model", "m", "-log", transcript}, transcript
}

func text(s string) string {
	b, _ := json.Marshal(s)
	return `{"done":true,"message":{"content":` + string(b) + `}}`
}

const listSessions = `{"done":true,"message":{"tool_calls":[{"function":{"name":"list_sessions","arguments":{}}}]}}`

func do(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestRunThenShow(t *testing.T) {
	flags, path := lab(t, listSessions, text("Session s-1-AAAAAAAAAAA opened. So did s-9-BBBBBBBBBBB.\x1b[2J\u202e"))
	code, out, errs := do(flags...)
	if code != exitOK {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	for _, want := range []string{"the research agent, on m:latest (0123456789ab)", "chain intact", "list_sessions {}: ok", "ended: reported",
		"IDs no tool returned: s-9-BBBBBBBBBBB\n", "unverified; no verdict comes from it", "Session s-1-AAAAAAAAAAA opened"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	if strings.ContainsAny(out, "\x1b\u202e") {
		t.Error("the model's control characters reach the terminal")
	}
	if code, again, _ := do("show", "-log", path); code != exitOK || again != out {
		t.Errorf("show: exit %d, and prints something else:\n%s", code, again)
	}
	// The transcript is not overwritten.
	if code, _, errs := do(flags...); code != exitError || !strings.Contains(errs, "exists") {
		t.Errorf("a second run on the same file: exit %d, %s", code, errs)
	}
	if code, again, _ := do("show", "-log", path); code != exitOK || again != out {
		t.Error("the second run changed the first one's transcript")
	}
}

func TestARunWithNoReportExitsOne(t *testing.T) {
	flags, path := lab(t, listSessions)
	if code, out, _ := do(flags...); code != exitNoReport || !strings.Contains(out, "ended: model_failed") || !strings.Contains(out, "nothing left to say") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	// Killed: the end never written.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(raw), "\n")
	if err := os.WriteFile(path, []byte(lines[0]+lines[1]), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := do("show", "-log", path); code != exitNoReport || !strings.Contains(out, "the run was killed") {
		t.Errorf("a killed run: exit %d:\n%s", code, out)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), "list_sessions", "list_findings", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := do("show", "-log", path); code != exitError || out != "" {
		t.Errorf("an edited transcript: exit %d:\n%s", code, out)
	}
}

// A run that could not start leaves no file behind to block the next one.
func TestARunThatCannotStartLeavesNothing(t *testing.T) {
	flags, path := lab(t)
	flags = append(flags, "-model", "absent")
	if code, _, errs := do(flags...); code != exitError || !strings.Contains(errs, "absent") {
		t.Errorf("exit %d: %s", code, errs)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("a file is left: %v", err)
	}
}

func TestWhatRunRefuses(t *testing.T) {
	flags, path := lab(t, text("x"))
	for name, args := range map[string][]string{
		"nothing":            nil,
		"another command":    {"submit"},
		"no log":             {"run", "-role", "qa"},
		"show without a log": {"show"},
		"show of nothing":    {"show", "-log", path},
		"missing flags":      {"run", "-log", path},
		"the operator":       append(flags[:len(flags):len(flags)], "-role", "operator"),
		"the wrong role":     append(flags[:len(flags):len(flags)], "-role", "qa"),
		"a public model":     append(flags[:len(flags):len(flags)], "-llm", "http://8.8.8.8"),
		"a public server":    append(flags[:len(flags):len(flags)], "-mcp", "http://8.8.8.8/mcp"),
		"no turns":           append(flags[:len(flags):len(flags)], "-turns", "0"),
		"too many calls":     append(flags[:len(flags):len(flags)], "-calls", "9999"),
		"no token":           append(flags[:len(flags):len(flags)], "-token-file", path),
		"a stray argument":   append(flags[:len(flags):len(flags)], "extra"),
		"an unknown flag":    append(flags[:len(flags):len(flags)], "-write"),
	} {
		if code, _, errs := do(args...); code != exitError || errs == "" {
			t.Errorf("%s: exit %d, %q", name, code, errs)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s: left a file", name)
		}
	}
}
