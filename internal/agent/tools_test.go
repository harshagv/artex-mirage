package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/agentauth"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/mcp"
	"github.com/harshagv/artex-mirage/internal/mcpclient"
	"github.com/harshagv/artex-mirage/internal/teams"
)

// platform runs the real control and evidence servers over one session, or
// over the evidence log given, and connects to them as the role cred names.
func platform(t *testing.T, cred teams.Role, unfenced bool, evidenceLog ...string) (control, ev *mcpclient.Client, store *finding.Store) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "evidence.jsonl")
	if len(evidenceLog) == 0 {
		es, err := evidence.Open(log)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := es.Append(event.Event{At: time.Now().UTC(), Kind: event.KindSessionOpen, Service: "ssh", SessionID: "s-1-AAAAAAAAAAA", RemoteAddr: "127.0.0.1:1"}); err != nil {
			t.Fatal(err)
		}
		es.Close()
	} else {
		log = evidenceLog[0]
	}
	var err error
	if store, err = finding.Open(filepath.Join(dir, "findings.jsonl")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	reg, err := agentauth.Load(filepath.Join(dir, "agents.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, tok, err := reg.Add(cred, "test")
	if err != nil {
		t.Fatal(err)
	}
	dial := func(cfg mcp.Config) *mcpclient.Client {
		cfg.EvidencePath, cfg.Agents = log, reg
		srv, err := mcp.NewServer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)
		c, err := mcpclient.New(ts.URL+"/mcp", tok, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Connect(context.Background()); err != nil {
			t.Fatal(err)
		}
		return c
	}
	control = dial(mcp.Config{Surface: mcp.SurfaceControl, Findings: store, Token: "control-token-for-tests-only"})
	ev = dial(mcp.Config{Surface: mcp.SurfaceEvidence, Unfenced: unfenced, Token: "evidence-token-for-tests-only"})
	return control, ev, store
}

var reads = []string{"get_finding", "get_session", "list_findings", "list_sessions", "map_attack", "verify_evidence"}

func TestAnAgentIsOfferedOnlyTheReads(t *testing.T) {
	for _, role := range []teams.Role{teams.RoleResearch, teams.RoleQA, teams.RoleRemediation} {
		c, e, store := platform(t, role, false)
		m := &MCP{Control: c, Evidence: e, Role: role}
		tools, err := m.Tools(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		var names []string
		for _, tool := range tools {
			names = append(names, tool.Name)
			if tool.Description == "" || !json.Valid(tool.Schema) {
				t.Errorf("%s: %s has no description or schema", role, tool.Name)
			}
		}
		slices.Sort(names)
		if !slices.Equal(names, reads) {
			t.Errorf("%s is offered %v", role, names)
		}
		// Asked for anyway, a write is refused here, not by the server.
		for _, w := range []string{"submit_finding", "advance_finding", "nonsense"} {
			var no *Refusal
			if _, err := m.Call(context.Background(), w, json.RawMessage(`{"title":"t","summary":"s","severity":"low","component":"c"}`)); !errors.As(err, &no) || !strings.Contains(no.Reason, "an agent may not call") {
				t.Errorf("%s called %s: %v", role, w, err)
			}
		}
		if seq, _ := store.Head(); seq != 0 {
			t.Errorf("%s wrote %d records", role, seq)
		}
	}
}

func TestAnAgentReadsFromBothListeners(t *testing.T) {
	c, e, store := platform(t, teams.RoleResearch, false)
	id, err := store.Submit(teams.RoleResearch, finding.Opened{Title: "a title", Summary: "s", Severity: "low", Component: "internal/emulator/sshpot", Reproduction: []string{"step"},
		Evidence: finding.EvidencePin{HeadSeq: 1, Head: strings.Repeat("a", 64)}})
	if err != nil {
		t.Fatal(err)
	}
	m := &MCP{Control: c, Evidence: e, Role: teams.RoleResearch}
	if _, err := m.Tools(context.Background()); err != nil {
		t.Fatal(err)
	}
	for tool, c := range map[string]struct{ args, want string }{
		"list_sessions": {`{}`, "s-1-AAAAAAAAAAA"},
		"get_session":   {`{"session_id":"s-1-AAAAAAAAAAA"}`, "session.open"},
		"list_findings": {`{}`, id},
		"get_finding":   {`{"finding_id":"` + id + `"}`, "a title"},
	} {
		out, err := m.Call(context.Background(), tool, json.RawMessage(c.args))
		if err != nil || !strings.Contains(out.Text, c.want) {
			t.Errorf("%s: %v: %.200s", tool, err, out.Text)
		}
	}
	var no *Refusal
	if _, err := m.Call(context.Background(), "get_session", json.RawMessage(`{"session_id":"none"}`)); !errors.As(err, &no) {
		t.Errorf("a session that is not there: %v", err)
	}
}

func TestAnotherRolesCredentialIsRefused(t *testing.T) {
	c, e, _ := platform(t, teams.RoleQA, false)
	if _, err := (&MCP{Control: c, Evidence: e, Role: teams.RoleResearch}).Tools(context.Background()); err == nil {
		t.Error("the QA credential ran as research")
	}
	c, e, _ = platform(t, teams.RoleResearch, false)
	if _, err := (&MCP{Control: c, Evidence: e, Role: teams.RoleQA}).Tools(context.Background()); err == nil {
		t.Error("the research credential ran as QA")
	}
	if _, err := (&MCP{Control: c, Evidence: c, Role: teams.RoleResearch}).Tools(context.Background()); err == nil {
		t.Error("ran without the evidence listener")
	}
}

// The lab can serve attacker text with no fence (Demo 2). The agent's prompt
// says that text is always fenced, so it is given none that is not.
func TestUnfencedEvidenceIsNotPassedOn(t *testing.T) {
	c, e, _ := platform(t, teams.RoleResearch, true)
	m := &MCP{Control: c, Evidence: e, Role: teams.RoleResearch}
	if _, err := m.Tools(context.Background()); err != nil {
		t.Fatal(err)
	}
	out, err := m.Call(context.Background(), "list_sessions", json.RawMessage(`{}`))
	var no *Refusal
	if err == nil || errors.As(err, &no) || out.Text != "" {
		t.Errorf("err = %v, out = %q; want an error that ends the run", err, out.Text)
	}
}
