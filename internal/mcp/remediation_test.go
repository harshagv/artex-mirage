package mcp

import (
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/teams"
)

var sampleRemediation = map[string]any{
	"commit":        strings.Repeat("a", 40),
	"files_changed": []string{"internal/emulator/sshpot/ident.go"},
	"root_cause":    "x/crypto's identification exchange is lenient by design and cannot be configured.",
	"approach":      "do the exchange in front of it",
}

func toRemediationVia(t *testing.T) (string, func(map[string]any) (string, bool), *finding.Store) {
	t.Helper()
	ts, store, tok := newFindingServer(t)
	sid, _ := handshake(t, ts)
	id := submitVia(t, ts, sid, tok.of(t, teams.RoleResearch))
	advanceVia(t, ts, sid, tok.of(t, teams.RoleQA), id, "TEST_REQUEST")
	advanceVia(t, ts, sid, tok.of(t, teams.RoleQA), id, "FINDING_VALIDATED")
	call := func(args map[string]any) (string, bool) {
		args["finding_id"] = id
		return callToolAs(t, ts, tok.of(t, teams.RoleRemediation), sid, "advance_finding", args)
	}
	return id, call, store
}

func TestRemediationOverMCPRecordsTheCommit(t *testing.T) {
	id, call, store := toRemediationVia(t)
	if text, isErr := call(map[string]any{"message": "REMEDIATION_SUBMITTED", "remediation": sampleRemediation}); isErr {
		t.Fatalf("refused: %s", text)
	}
	f, _ := store.Get(id)
	r := f.LatestRemediation()
	if r == nil || r.Commit != sampleRemediation["commit"] || f.Status != finding.StatusVerification {
		t.Fatalf("status %s, remediation %+v", f.Status, r)
	}
	if last := f.History[len(f.History)-1]; last.AgentID != "remediation-1" {
		t.Errorf("agent = %q", last.AgentID)
	}
}

func TestRemediationOverMCPRefusals(t *testing.T) {
	cases := map[string]struct {
		args map[string]any
		want string
	}{
		"no record": {map[string]any{"message": "REMEDIATION_SUBMITTED", "text": "fixed"}, "needs a remediation record"},
		"a test in the record": {map[string]any{"message": "REMEDIATION_SUBMITTED", "remediation": map[string]any{
			"commit": strings.Repeat("a", 40), "files_changed": []string{"internal/emulator/sshpot/ssh_test.go"}, "root_cause": "r",
		}}, "Team 1's tests"},
		"outside the component": {map[string]any{"message": "REMEDIATION_SUBMITTED", "remediation": map[string]any{
			"commit": strings.Repeat("a", 40), "files_changed": []string{"internal/mcp/server.go"}, "root_cause": "r",
		}}, "outside the finding's component"},
		"record on another message": {map[string]any{"message": "REMEDIATION_REQUEST", "remediation": sampleRemediation}, "only goes with REMEDIATION_SUBMITTED"},
	}
	for name, c := range cases {
		id, call, store := toRemediationVia(t)
		text, isErr := call(c.args)
		if !isErr || !strings.Contains(text, c.want) {
			t.Errorf("%s: isErr=%v %s; want refusal containing %q", name, isErr, text, c.want)
		}
		if f, _ := store.Get(id); f.Status != finding.StatusRemediation || len(f.Notes) != 0 {
			t.Errorf("%s: status %s, %d notes after a refusal", name, f.Status, len(f.Notes))
		}
	}
}
