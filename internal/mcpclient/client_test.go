package mcpclient

import (
	"context"
	"encoding/json"
	"errors"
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

const deploymentToken = "deployment-token-for-tests-only"

// server runs the real MCP server with a finding store and a registry, and
// returns its URL and a research credential.
func server(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	ev, err := evidence.Open(filepath.Join(dir, "evidence.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ev.Append(event.Event{At: time.Now().UTC(), Kind: event.KindSessionOpen, Service: "ssh", SessionID: "s-1", RemoteAddr: "127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
	_ = ev.Close()
	fs, err := finding.Open(filepath.Join(dir, "findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fs.Close() })
	reg, err := agentauth.Load(filepath.Join(dir, "agents.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, tok, err := reg.Add(teams.RoleResearch, "test")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := mcp.NewServer(mcp.Config{Token: deploymentToken, EvidencePath: filepath.Join(dir, "evidence.jsonl"), Findings: fs, Agents: reg})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts.URL + "/mcp", tok
}

func TestSubmitAFindingAsResearch(t *testing.T) {
	url, tok := server(t)
	c, err := New(url, tok, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer c.Close(ctx)

	text, err := c.CallTool(ctx, "submit_finding", map[string]any{
		"title": "probe finding", "summary": "s", "severity": "low", "component": "internal/emulator/sshpot",
		"techniques": []string{"T1595"}, "reproduction": []string{"step"},
	})
	if err != nil {
		t.Fatalf("submit_finding: %v", err)
	}
	var res struct {
		FindingID string `json:"finding_id"`
		Agent     string `json:"agent"`
	}
	if err := json.Unmarshal([]byte(text), &res); err != nil || res.FindingID == "" || res.Agent != "research-1" {
		t.Fatalf("result = %s (%v)", text, err)
	}
}

// TestARefusalIsAToolErrorNotATransportError: research may not advance a
// finding, and the caller must be able to tell that from a dead server.
func TestARefusalIsAToolErrorNotATransportError(t *testing.T) {
	url, tok := server(t)
	c, _ := New(url, tok, 5*time.Second)
	ctx := context.Background()
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	_, err := c.CallTool(ctx, "advance_finding", map[string]any{"finding_id": "F-x", "message_type": "TEST_REQUEST"})
	var te *ToolError
	if err == nil {
		t.Fatal("research advanced a finding")
	}
	if !errors.As(err, &te) && !strings.Contains(err.Error(), "JSON-RPC error") {
		t.Fatalf("err = %T %v", err, err)
	}
	if !strings.Contains(err.Error(), "may not call advance_finding") {
		t.Errorf("err = %v; want the grant refusal", err)
	}
}

func TestABadCredentialFailsToConnect(t *testing.T) {
	url, _ := server(t)
	c, _ := New(url, "mirage-agent-not-a-real-credential", 5*time.Second)
	if err := c.Connect(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("err = %v; want HTTP 401", err)
	}
}

func TestNewRefusesEndpointsOffTheIsolatedNetwork(t *testing.T) {
	for _, u := range []string{
		"http://localhost:8899/mcp",
		"http://mcp.example.com/mcp",
		"https://8.8.8.8/mcp",
		"http://169.254.169.254/latest/meta-data",
		"http://user:pass@127.0.0.1:8899/mcp",
		"ftp://127.0.0.1/mcp",
		"::not a url",
	} {
		if _, err := New(u, "t", time.Second); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer ts.Close()
	c, err := New(ts.URL, "t", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(context.Background()); err == nil || !strings.Contains(err.Error(), "redirect refused") {
		t.Errorf("err = %v; want the redirect refused", err)
	}
}

func TestAnOversizedResponseIsRefused(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", maxResponse+10)))
	}))
	defer ts.Close()
	c, _ := New(ts.URL, "t", 5*time.Second)
	if err := c.Connect(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("err = %v", err)
	}
}

func TestReadTokenRefusesAReadableFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tok")
	if err := os.WriteFile(p, []byte("  mirage-agent-abc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadToken(p); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("a 0644 token file was accepted: %v", err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if tok, err := ReadToken(p); err != nil || tok != "mirage-agent-abc" {
		t.Errorf("ReadToken = %q, %v", tok, err)
	}
	empty := filepath.Join(dir, "empty")
	_ = os.WriteFile(empty, []byte("\n"), 0o600)
	if _, err := ReadToken(empty); err == nil {
		t.Error("an empty token file was accepted")
	}
}

func TestListTools(t *testing.T) {
	url, tok := server(t)
	c, err := New(url, tok, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	tools, err := c.ListTools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tool := range tools {
		names[tool.Name] = true
		if tool.Description == "" || !json.Valid(tool.InputSchema) {
			t.Errorf("%s has no description or schema", tool.Name)
		}
	}
	if !names["submit_finding"] || names["advance_finding"] {
		t.Errorf("research is offered %v", names)
	}
}
