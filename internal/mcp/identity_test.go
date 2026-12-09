package mcp

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/agentauth"
	"github.com/harshagv/artex-mirage/internal/capability"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/teams"
)

// TestTheRoleComesFromTheCredentialNotTheCall is the whole of P2 in one test.
//
// P1b took the role from the request body. An agent holding the deployment
// token could therefore submit as research, validate as qa and pass its own
// verification as remediation. This asserts that the body can no longer say
// anything about it: a qa credential claiming research is refused, and the
// refusal names the credential's role rather than silently using one of them.
func TestTheRoleComesFromTheCredentialNotTheCall(t *testing.T) {
	ts, store, tok := newFindingServer(t)
	qa := tok.of(t, teams.RoleQA)
	sid, _ := handshakeAs(t, ts, qa)

	text, isErr := callToolAs(t, ts, qa, sid, "advance_finding", map[string]any{
		"finding_id": "F-whatever", "role": "research", "message": "TEST_REQUEST",
	})
	if !isErr {
		t.Fatalf("a call claiming another role succeeded: %s", text)
	}
	if !strings.Contains(text, "credential is qa") {
		t.Errorf("error = %q; want it to name the credential's real role", text)
	}

	// And nothing was written on the way to being refused.
	if n := len(store.List()); n != 0 {
		t.Errorf("%d findings exist after a refused call", n)
	}
}

// TestOmittingTheRoleIsTheSupportedWay checks the other half: a caller that
// lets its credential speak for it works, and the result says who acted.
func TestOmittingTheRoleIsTheSupportedWay(t *testing.T) {
	ts, _, tok := newFindingServer(t)
	research := tok.of(t, teams.RoleResearch)
	sid, _ := handshakeAs(t, ts, research)

	text, isErr := callToolAs(t, ts, research, sid, "submit_finding", map[string]any{
		"title": "no role argument here", "severity": "low",
	})
	if isErr {
		t.Fatalf("submit_finding without a role argument: %s", text)
	}
	for _, want := range []string{`"by": "research"`, `"agent": "research-1"`} {
		if !strings.Contains(text, want) {
			t.Errorf("result does not report %s:\n%s", want, text)
		}
	}
}

// TestTheFindingLogNamesTheAgentNotJustTheRole is the audit property. After an
// incident the question is which agent acted, and "qa" does not answer it.
func TestTheFindingLogNamesTheAgentNotJustTheRole(t *testing.T) {
	ts, store, tok := newFindingServer(t)
	research := tok.of(t, teams.RoleResearch)
	qa := tok.of(t, teams.RoleQA)

	sid, _ := handshakeAs(t, ts, research)
	id := submitVia(t, ts, sid, research)

	qaSid, _ := handshakeAs(t, ts, qa)
	advanceVia(t, ts, qaSid, qa, id, "TEST_REQUEST")

	f, ok := store.Get(id)
	if !ok {
		t.Fatalf("finding %s is missing", id)
	}
	if f.SubmittedByAgent == "" {
		t.Error("the opening entry does not name the agent that submitted it")
	}
	if len(f.History) == 0 {
		t.Fatal("no history")
	}
	last := f.History[len(f.History)-1]
	if last.AgentID == "" {
		t.Error("the transition does not name the agent that drove it")
	}
	if last.AgentID == f.SubmittedByAgent {
		t.Errorf("the submitting and advancing agents are both %q; they are different credentials", last.AgentID)
	}
	if !strings.HasPrefix(last.AgentID, "qa-") {
		t.Errorf("transition agent = %q; want a qa credential", last.AgentID)
	}
}

// TestARevokedCredentialIsRefusedAtTheDoor covers the incident response path:
// an operator revokes a leaked agent token while the daemon is running.
func TestARevokedCredentialIsRefusedAtTheDoor(t *testing.T) {
	dir := t.TempDir()
	fstore, err := finding.Open(filepath.Join(dir, "findings.jsonl"))
	if err != nil {
		t.Fatalf("finding.Open: %v", err)
	}
	t.Cleanup(func() { fstore.Close() })
	reg, err := agentauth.Load(filepath.Join(dir, "agents.json"))
	if err != nil {
		t.Fatalf("agentauth.Load: %v", err)
	}
	id, token, err := reg.Add(teams.RoleResearch, "")
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	srv, err := NewServer(Config{Token: testToken, EvidencePath: seedEvidence(t), Findings: fstore, Agents: reg})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	sid, _ := handshakeAs(t, ts, token)
	if _, isErr := callToolAs(t, ts, token, sid, "list_findings", map[string]any{}); isErr {
		t.Fatal("the credential did not work before revocation")
	}

	if err := reg.Revoke(id); err != nil {
		t.Fatalf("Revoke: %v", err)
	}

	// Revocation must take effect immediately, and the session id the agent
	// already holds must not keep it alive: the credential is the
	// authentication boundary, not the session.
	resp, _ := rpcAs(t, ts, token, sid, "tools/list", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status after revocation = %d; want 401", resp.StatusCode)
	}
}

// TestAnUnknownCredentialLearnsNothing keeps the 401 uninformative. A caller
// must not be able to tell a revoked agent from one that never existed, nor
// probe which roles have credentials.
func TestAnUnknownCredentialLearnsNothing(t *testing.T) {
	ts, _, _ := newFindingServer(t)
	bodies := map[string]string{}
	for _, token := range []string{
		"nonsense",
		agentauth.TokenPrefix + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"",
	} {
		resp, _ := rpcAs(t, ts, token, "", "initialize", map[string]any{"protocolVersion": "2025-11-25"})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("token %q: status %d; want 401", token, resp.StatusCode)
		}
		buf := make([]byte, 256)
		n, _ := resp.Body.Read(buf)
		bodies[token] = string(buf[:n])
	}
	var seen string
	for token, body := range bodies {
		if seen == "" {
			seen = body
			continue
		}
		if body != seen {
			t.Errorf("token %q got a different 401 body (%q vs %q); that is an oracle", token, body, seen)
		}
	}
}

// TestTheCapabilityGateRunsBeforeTheArguments matters because argument parsing
// is attacker-reachable surface. A role with no grant for a tool should never
// get as far as its arguments.
func TestTheCapabilityGateRunsBeforeTheArguments(t *testing.T) {
	ts, _, tok := newFindingServer(t)
	research := tok.of(t, teams.RoleResearch)
	sid, _ := handshakeAs(t, ts, research)

	// Garbage arguments, and a tool research does not hold. If the arguments
	// were parsed first the error would be about them.
	text, isErr := callToolAs(t, ts, research, sid, "advance_finding", "not-an-object")
	if !isErr {
		t.Fatal("research advanced a finding")
	}
	if !strings.Contains(text, "may not call advance_finding") {
		t.Errorf("error = %q; want the grant refusal, not an argument error", text)
	}
}

// TestAnUnknownToolIsStillUnknown keeps "you may not" and "there is no such
// thing" distinct. Conflating them leaves an operator debugging a permission
// problem that looks like a typo.
func TestAnUnknownToolIsStillUnknown(t *testing.T) {
	ts, _, tok := newFindingServer(t)
	qa := tok.of(t, teams.RoleQA)
	sid, _ := handshakeAs(t, ts, qa)

	text, isErr := callToolAs(t, ts, qa, sid, "delete_everything", map[string]any{})
	if !isErr {
		t.Fatal("an invented tool succeeded")
	}
	if !strings.Contains(text, "unknown tool") {
		t.Errorf("error = %q; want it to say the tool does not exist", text)
	}
	if strings.Contains(text, "not granted") {
		t.Errorf("error = %q; an invented tool must not read as a permission problem", text)
	}
}

// TestWithoutARegistryOnlyTheOperatorExists documents the deliberate
// restriction: a deployment that has not issued credentials cannot act as any
// team. P1b's hole was that any caller could claim any role; the way to not
// have that hole is for there to be no way to claim one.
func TestWithoutARegistryOnlyTheOperatorExists(t *testing.T) {
	dir := t.TempDir()
	fstore, err := finding.Open(filepath.Join(dir, "findings.jsonl"))
	if err != nil {
		t.Fatalf("finding.Open: %v", err)
	}
	t.Cleanup(func() { fstore.Close() })
	srv, err := NewServer(Config{Token: testToken, EvidencePath: seedEvidence(t), Findings: fstore})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	sid, _ := handshake(t, ts)

	// The operator can read and can drive an operator message.
	if _, isErr := callTool(t, ts, sid, "list_findings", map[string]any{}); isErr {
		t.Error("the deployment token cannot read")
	}
	// But it cannot create a finding, because FINDING_SUBMITTED is research's.
	text, isErr := callTool(t, ts, sid, "submit_finding", map[string]any{"title": "x", "severity": "low"})
	if !isErr {
		t.Fatalf("the deployment token submitted a finding: %s", text)
	}
	// And there is no way to ask for another role.
	text2, isErr2 := callTool(t, ts, sid, "advance_finding", map[string]any{
		"finding_id": "F-x", "role": "qa", "message": "TEST_REQUEST",
	})
	if !isErr2 {
		t.Fatalf("the deployment token acted as qa: %s", text2)
	}
	if !strings.Contains(text2, "credential is operator") {
		t.Errorf("error = %q; want it to name the credential's role", text2)
	}
}

// TestEveryAdvertisedToolIsCallableByItsAudience closes the loop between the
// grant table and the dispatcher. A tool advertised to a role must dispatch
// for that role: if these two ever disagree, an agent is being told to do
// something the server will refuse.
func TestEveryAdvertisedToolIsCallableByItsAudience(t *testing.T) {
	ts, _, tok := newFindingServer(t)
	for _, role := range teams.AllRoles {
		token := tok.of(t, role)
		sid, _ := handshakeAs(t, ts, token)
		_, res := rpcAs(t, ts, token, sid, "tools/list", nil)
		var list toolsListResult
		remarshal(t, res.Result, &list)
		if len(list.Tools) == 0 {
			t.Fatalf("%s was offered no tools at all", role)
		}
		for _, d := range list.Tools {
			if !capability.MayCallTool(role, d.Name) {
				t.Errorf("%s is advertised %s but the grant table refuses it", role, d.Name)
			}
			// Calling it with empty arguments may well fail on its merits;
			// what must not happen is a refusal on permission grounds.
			text, _ := callToolAs(t, ts, token, sid, d.Name, map[string]any{})
			if strings.Contains(text, "not granted") {
				t.Errorf("%s called advertised tool %s and was refused: %s", role, d.Name, text)
			}
		}
	}
}
