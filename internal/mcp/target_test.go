package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/teams"
)

func TestFindingsCarryATarget(t *testing.T) {
	ts, fstore, tokens := newFindingServer(t)
	research := tokens.of(t, teams.RoleResearch)
	sid, _ := handshakeAs(t, ts, research)

	submit := func(args map[string]any) (string, bool) {
		args["title"], args["severity"] = "target under test", "low"
		return callToolAs(t, ts, research, sid, "submit_finding", args)
	}
	text, isErr := submit(map[string]any{"target": "artex-lab", "component": "internal/intercept"})
	if isErr {
		t.Fatalf("a lab finding: %s", text)
	}
	var out struct {
		FindingID string `json:"finding_id"`
		Target    string `json:"target"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil || out.Target != "artex-lab" {
		t.Fatalf("submit result %s (%v)", text, err)
	}
	lab := out.FindingID

	text, isErr = submit(map[string]any{"component": "internal/emulator/sshpot"})
	if isErr {
		t.Fatalf("a finding with no target: %s", text)
	}
	_ = json.Unmarshal([]byte(text), &out)
	emu := out.FindingID
	if out.Target != "emulator" {
		t.Errorf("no target given, reported as %q", out.Target)
	}
	// A new finding records its target even when the caller left it out,
	// so only records from before P8a lack one.
	if f, _ := fstore.Get(emu); f.Opened.Target != finding.TargetEmulator {
		t.Errorf("stored target %q, want it written out", f.Opened.Target)
	}

	for _, bad := range []string{"production", "artex", "EMULATOR"} {
		if text, isErr := submit(map[string]any{"target": bad}); !isErr || !strings.Contains(text, "not one of emulator, artex-lab") {
			t.Errorf("target %q: %s", bad, text)
		}
	}
	if n := len(fstore.List()); n != 2 {
		t.Errorf("%d findings stored; the refused ones were written", n)
	}

	list := func(target string) []string {
		t.Helper()
		text, isErr := callToolAs(t, ts, research, sid, "list_findings", map[string]any{"target": target})
		if isErr {
			t.Fatalf("list_findings target=%s: %s", target, text)
		}
		var ids []string
		for _, f := range unfence(t, text)["findings"].([]any) {
			m := f.(map[string]any)
			if target != "" && m["target"] != target {
				t.Errorf("list target=%s returned a %v finding", target, m["target"])
			}
			ids = append(ids, m["id"].(string))
		}
		return ids
	}
	if got := list("artex-lab"); len(got) != 1 || got[0] != lab {
		t.Errorf("lab findings = %v, want [%s]", got, lab)
	}
	if got := list("emulator"); len(got) != 1 || got[0] != emu {
		t.Errorf("emulator findings = %v, want [%s]", got, emu)
	}
	if got := list(""); len(got) != 2 {
		t.Errorf("all findings = %v", got)
	}
	if text, isErr := callToolAs(t, ts, research, sid, "list_findings", map[string]any{"target": "prod"}); !isErr {
		t.Errorf("an unknown target filter was accepted: %s", text)
	}
}

func TestALabFindingIsFixedByAPatch(t *testing.T) {
	ts, _, tokens := newFindingServer(t)
	research, qa, rem := tokens.of(t, teams.RoleResearch), tokens.of(t, teams.RoleQA), tokens.of(t, teams.RoleRemediation)
	sid, _ := handshakeAs(t, ts, research)

	text, isErr := callToolAs(t, ts, research, sid, "submit_finding", map[string]any{
		"title": "lab argv bypass", "severity": "high", "target": "artex-lab", "component": "internal/intercept",
	})
	if isErr {
		t.Fatal(text)
	}
	var out struct {
		FindingID string `json:"finding_id"`
	}
	_ = json.Unmarshal([]byte(text), &out)
	for _, mt := range []string{"TEST_REQUEST", "FINDING_VALIDATED"} {
		advanceVia(t, ts, sid, qa, out.FindingID, mt)
	}

	// The emulator-style record is refused: a lab fix is a patch.
	text, isErr = callToolAs(t, ts, rem, sid, "advance_finding", map[string]any{
		"finding_id": out.FindingID, "message": "REMEDIATION_SUBMITTED", "remediation": sampleRemediation,
	})
	if !isErr || !strings.Contains(text, "artex_commit") {
		t.Errorf("an emulator-style fix for a lab finding: %s", text)
	}
	text, isErr = callToolAs(t, ts, rem, sid, "advance_finding", map[string]any{
		"finding_id": out.FindingID, "message": "REMEDIATION_SUBMITTED",
		"remediation": map[string]any{
			"commit":        strings.Repeat("b", 40),
			"files_changed": []string{"lab/patches/argv.patch"},
			"root_cause":    "the argv grammar stops checking at --",
			"artex_commit":  strings.Repeat("c", 40),
			"patch":         "lab/patches/argv.patch",
			"patch_sha256":  strings.Repeat("d", 64),
		},
	})
	if isErr || !strings.Contains(text, `"VERIFICATION"`) {
		t.Errorf("a lab patch: %s", text)
	}
}

// A lab finding whose defect was an introduced patch is fixed by removing
// it, over MCP as in the store.
func TestALabFindingIsFixedByRemovingAPatch(t *testing.T) {
	ts, _, tokens := newFindingServer(t)
	research, qa, rem := tokens.of(t, teams.RoleResearch), tokens.of(t, teams.RoleQA), tokens.of(t, teams.RoleRemediation)
	sid, _ := handshakeAs(t, ts, research)
	text, isErr := callToolAs(t, ts, research, sid, "submit_finding", map[string]any{
		"title": "B-scope-guardrail: a /0 company scope is accepted", "severity": "medium", "target": "artex-lab", "component": "db/company_scope.go",
	})
	if isErr {
		t.Fatal(text)
	}
	var out struct {
		FindingID string `json:"finding_id"`
	}
	_ = json.Unmarshal([]byte(text), &out)
	for _, mt := range []string{"TEST_REQUEST", "FINDING_VALIDATED"} {
		advanceVia(t, ts, sid, qa, out.FindingID, mt)
	}
	removal := func(files ...string) map[string]any {
		return map[string]any{
			"commit": strings.Repeat("b", 40), "files_changed": files, "root_cause": "an introduced patch",
			"artex_commit": strings.Repeat("c", 40), "removes_patch": "demo3-scope-guardrail", "patch_sha256": strings.Repeat("d", 64),
		}
	}
	text, isErr = callToolAs(t, ts, rem, sid, "advance_finding", map[string]any{
		"finding_id": out.FindingID, "message": "REMEDIATION_SUBMITTED",
		"remediation": removal("deploy/lab/manifest.json", "deploy/lab/artex-patches/demo3-scope-guardrail.patch", "scripts/lab.sh"),
	})
	if !isErr || !strings.Contains(text, "changes exactly") {
		t.Errorf("a removal that changes more: %s", text)
	}
	text, isErr = callToolAs(t, ts, rem, sid, "advance_finding", map[string]any{
		"finding_id": out.FindingID, "message": "REMEDIATION_SUBMITTED",
		"remediation": removal("deploy/lab/manifest.json", "deploy/lab/artex-patches/demo3-scope-guardrail.patch"),
	})
	if isErr || !strings.Contains(text, `"VERIFICATION"`) {
		t.Errorf("a removal: %s", text)
	}
}
