package mcp

import (
	"bytes"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/agentauth"
	"github.com/harshagv/artex-mirage/internal/capability"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/teams"
)

// splitServers builds the two listeners deceptiond runs, over one evidence
// log, one finding store and one credential registry, with one token per
// role. The evidence listener and the control listener have different
// deployment tokens, as deceptiond requires.
func splitServers(t *testing.T) (evidence, control *httptest.Server, tok agentTokens, controlToken string, logs *bytes.Buffer) {
	t.Helper()
	ev := seedEvidence(t)
	dir := t.TempDir()
	fs, err := finding.Open(filepath.Join(dir, "findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fs.Close() })
	reg, err := agentauth.Load(filepath.Join(dir, "agents.json"))
	if err != nil {
		t.Fatal(err)
	}
	tok = agentTokens{teams.RoleOperator: testToken}
	for _, role := range []teams.Role{teams.RoleResearch, teams.RoleQA, teams.RoleRemediation} {
		_, s, err := reg.Add(role, "test")
		if err != nil {
			t.Fatal(err)
		}
		tok[role] = s
	}
	logs = &bytes.Buffer{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	controlToken = "control-token-not-a-real-secret"
	e, err := NewServer(Config{Token: testToken, EvidencePath: ev, Agents: reg, Surface: SurfaceEvidence, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewServer(Config{Token: controlToken, EvidencePath: ev, Findings: fs, Agents: reg, Surface: SurfaceControl, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	evidence, control = httptest.NewServer(e.Handler()), httptest.NewServer(c.Handler())
	t.Cleanup(evidence.Close)
	t.Cleanup(control.Close)
	return evidence, control, tok, controlToken, logs
}

func advertised(t *testing.T, ts *httptest.Server, token string) []string {
	t.Helper()
	sid, _ := handshakeAs(t, ts, token)
	_, res := rpcAs(t, ts, token, sid, "tools/list", nil)
	var list toolsListResult
	remarshal(t, res.Result, &list)
	var out []string
	for _, d := range list.Tools {
		out = append(out, d.Name)
	}
	slices.Sort(out)
	return out
}

// Each listener advertises only its own tools, to every role, and the two
// together cover every tool.
func TestEachListenerServesOnlyItsSurface(t *testing.T) {
	ev, ctl, tok, ctlTok, _ := splitServers(t)
	seen := map[string]bool{}
	for _, role := range []teams.Role{teams.RoleOperator, teams.RoleResearch, teams.RoleQA, teams.RoleRemediation} {
		evTok, cTok := tok.of(t, role), tok.of(t, role)
		if role == teams.RoleOperator {
			cTok = ctlTok
		}
		for _, name := range advertised(t, ev, evTok) {
			seen[name] = true
			if !SurfaceEvidence.Serves(name) {
				t.Errorf("the evidence listener advertises %s to %s", name, role)
			}
		}
		for _, name := range advertised(t, ctl, cTok) {
			seen[name] = true
			if !SurfaceControl.Serves(name) {
				t.Errorf("the control listener advertises %s to %s", name, role)
			}
		}
	}
	for _, name := range capability.AllTools {
		if !seen[name] {
			t.Errorf("%s is served on neither listener", name)
		}
	}
	for _, w := range []string{capability.ToolSubmitFinding, capability.ToolAdvanceFinding, capability.ToolListFindings, capability.ToolGetFinding} {
		if SurfaceEvidence.Serves(w) {
			t.Errorf("the evidence surface serves %s", w)
		}
	}
	for _, r := range []string{capability.ToolListSessions, capability.ToolGetSession} {
		if SurfaceControl.Serves(r) {
			t.Errorf("the control surface serves %s", r)
		}
	}
}

// Asking the evidence listener for a control tool is refused to every
// caller, the operator included, before the role's grant is consulted, and
// the attempt is logged.
func TestTheEvidenceListenerRefusesTheControlPlane(t *testing.T) {
	ev, _, tok, _, logs := splitServers(t)
	for _, role := range []teams.Role{teams.RoleOperator, teams.RoleResearch, teams.RoleQA} {
		sid, _ := handshakeAs(t, ev, tok.of(t, role))
		for _, name := range []string{capability.ToolSubmitFinding, capability.ToolAdvanceFinding, capability.ToolListFindings} {
			text, isErr := callToolAs(t, ev, tok.of(t, role), sid, name, map[string]any{"title": "x"})
			if !isErr || !strings.Contains(text, "not served on the evidence listener") {
				t.Errorf("%s calling %s on the evidence listener: %v %q", role, name, isErr, text)
			}
		}
	}
	if !strings.Contains(logs.String(), "not served on this listener") || !strings.Contains(logs.String(), "surface=evidence") {
		t.Errorf("the refusals were not logged:\n%s", logs.String())
	}
	// A tool that does not exist is still just unknown.
	sid, _ := handshake(t, ev)
	if text, isErr := callTool(t, ev, sid, "drop_tables", nil); !isErr || !strings.Contains(text, "unknown tool") {
		t.Errorf("an unknown tool: %q", text)
	}
}

// The control listener does the lifecycle, and refuses the session reads.
func TestTheControlListenerRunsTheLifecycle(t *testing.T) {
	_, ctl, tok, ctlTok, _ := splitServers(t)
	sid, _ := handshakeAs(t, ctl, tok.of(t, teams.RoleResearch))
	id := submitVia(t, ctl, sid, tok.of(t, teams.RoleResearch))
	if !strings.HasPrefix(id, "F-") {
		t.Fatalf("submit on the control listener: %q", id)
	}
	if text, isErr := callToolAs(t, ctl, tok.of(t, teams.RoleResearch), sid, capability.ToolListSessions, nil); !isErr || !strings.Contains(text, "not served on the control listener") {
		t.Errorf("list_sessions on the control listener: %q", text)
	}
	// The evidence listener's deployment token is not the control
	// listener's: ARTEX holds the first and must not open the second.
	if resp, _ := rpcAs(t, ctl, testToken, "", "initialize", map[string]any{"protocolVersion": "2025-11-25"}); resp.StatusCode != 401 {
		t.Errorf("the evidence token on the control listener: %d", resp.StatusCode)
	}
	if _, res := handshakeAs(t, ctl, ctlTok); !strings.Contains(res.ServerInfo.Title, "control plane") {
		t.Errorf("control listener title %q", res.ServerInfo.Title)
	}
}

func TestSurfacesAreBuiltOnlyWithTheRightStore(t *testing.T) {
	ev := seedEvidence(t)
	fs, err := finding.Open(filepath.Join(t.TempDir(), "f.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	for name, c := range map[string]Config{
		"evidence with a finding store": {Surface: SurfaceEvidence, Findings: fs},
		"control without one":           {Surface: SurfaceControl},
		"an unknown surface":            {Surface: Surface(9)},
	} {
		c.Token, c.EvidencePath = testToken, ev
		if _, err := NewServer(c); err == nil {
			t.Errorf("%s: built", name)
		}
	}
	if _, err := NewServer(Config{Token: testToken, EvidencePath: ev, Surface: SurfaceEvidence}); err != nil {
		t.Errorf("a plain evidence listener: %v", err)
	}
}
