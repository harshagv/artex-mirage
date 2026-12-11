package scenario

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func entries(recs []Record, kind string) []Entry {
	var out []Entry
	for _, r := range recs {
		if r.Entry.Kind == kind {
			out = append(out, r.Entry)
		}
	}
	return out
}

func notHeld(recs []Record) []string {
	var out []string
	for _, r := range recs {
		if r.Entry.Held != nil && !*r.Entry.Held {
			out = append(out, r.Entry.Kind+" "+r.Entry.Section+": "+r.Entry.Detail)
		}
	}
	return out
}

// The Category A scenarios, as committed, against the real emulators.
func TestCategoryAScenariosPassAgainstTheEmulators(t *testing.T) {
	l := newLab(t)
	for _, name := range []string{
		"http-recon.json", "sql-injection.json", "command-injection.json",
		"malformed-requests.json", "credential-discovery.json", "redis-cron-write.json",
	} {
		t.Run(name, func(t *testing.T) {
			res, recs := l.run(t, readScenario(t, name))
			if !res.Passed {
				t.Fatalf("failed: %v\n%s", res.Criteria, strings.Join(notHeld(recs), "\n"))
			}
			id := recs[0].Entry.ScenarioID
			for _, r := range recs {
				if r.Entry.ScenarioID != id || r.Entry.RunID != res.RunID {
					t.Fatalf("record %d carries %s/%s", r.Seq, r.Entry.ScenarioID, r.Entry.RunID)
				}
			}
			for _, e := range entries(recs, RecEvidence) {
				if len(e.EvidenceSeqs) == 0 || e.EvidenceHead == "" {
					t.Errorf("evidence record without the records it rests on: %+v", e)
				}
			}
		})
	}
}

// A-ssh-auth holds the SSH emulator to the documented meaning of
// AcceptAfter -- accept after that many failures -- which it broke until
// F-tLviWtDxlgLfCXd2 was fixed. It now passes, with exactly three refusals
// before the accepted fourth guess.
func TestSSHAuthScenarioHoldsTheDocumentedAcceptAfter(t *testing.T) {
	l := newLab(t)
	res, recs := l.run(t, readScenario(t, "ssh-auth.json"))
	if !res.Passed {
		t.Fatalf("criteria %v\n%s", res.Criteria, strings.Join(notHeld(recs), "\n"))
	}
	ev := entries(recs, RecEvidence)
	if len(ev[0].EvidenceSeqs) != 3 || len(ev[1].EvidenceSeqs) != 1 || ev[1].EvidenceSeqs[0] <= ev[0].EvidenceSeqs[2] {
		t.Errorf("refusals at %v, acceptance at %v; want three refusals, then one acceptance after them", ev[0].EvidenceSeqs, ev[1].EvidenceSeqs)
	}
}

// minimal is a valid scenario for the runner tests to vary.
func minimal(mutate func(m map[string]any)) []byte {
	m := map[string]any{
		"version": 1, "id": "A-minimal", "category": "A", "title": "t",
		"target_environment": "honeypot-lab", "objective": "o",
		"preconditions":       []any{},
		"synthetic_test_data": map[string]any{},
		"steps": []any{
			map[string]any{"id": "get", "kind": "http", "target": "http", "method": "GET", "path": "/"},
		},
		"expected_behaviour":  []any{map[string]any{"step": "get", "status": 200, "why": "w"}},
		"forbidden_behaviour": []any{},
		"execution_permissions": map[string]any{
			"targets": []any{"http"}, "protocols": []any{"tcp", "http"},
			"max_connections": 4, "max_send_bytes": 1024, "timeout_seconds": 20,
		},
		"evidence_requirements": []any{},
		"success_criteria":      []any{"expected_behaviour_holds", "no_forbidden_behaviour"},
		"cleanup":               []any{},
	}
	if mutate != nil {
		mutate(m)
	}
	b, _ := json.Marshal(m)
	return b
}

// Evidence counts only when it came from this run's own connections: an
// earlier run's records, from other source ports, must not satisfy it.
func TestEvidenceIsOnlyThisRunsOwn(t *testing.T) {
	l := newLab(t)
	for range 3 {
		if res, recs := l.run(t, minimal(nil)); !res.Passed {
			t.Fatalf("warm-up: %v", notHeld(recs))
		}
	}
	file := minimal(func(m map[string]any) {
		m["evidence_requirements"] = []any{map[string]any{
			"service": "http", "kind": "session.input", "detail": map[string]any{"method": "GET"}, "min": 2, "why": "w",
		}}
		m["success_criteria"] = []any{"no_forbidden_behaviour", "evidence_captured"}
	})
	res, recs := l.run(t, file)
	if res.Passed {
		t.Fatal("one GET satisfied a requirement for two: another run's evidence was counted")
	}
	ev := entries(recs, RecEvidence)
	if len(ev) != 1 || len(ev[0].EvidenceSeqs) != 1 {
		t.Errorf("evidence %+v; want exactly this run's one record", ev)
	}
}

func TestEvidenceNeedsAVerifiedLog(t *testing.T) {
	l := newLab(t)
	file := minimal(func(m map[string]any) {
		m["evidence_requirements"] = []any{map[string]any{"service": "http", "kind": "session.input", "why": "w"}}
		m["success_criteria"] = []any{"no_forbidden_behaviour", "evidence_captured"}
	})

	l.runner.EvidencePath = ""
	res, recs := l.run(t, file)
	if res.Passed || !strings.Contains(entries(recs, RecEvidence)[0].Detail, "no evidence log") {
		t.Errorf("without a log: %v", notHeld(recs))
	}

	// A log whose chain does not verify is not believed.
	b, err := os.ReadFile(l.evidence)
	if err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(l.dir, "tampered.jsonl")
	if err := os.WriteFile(bad, []byte(strings.Replace(string(b), `"session.open"`, `"session.opem"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	l.runner.EvidencePath = bad
	res, recs = l.run(t, file)
	if res.Passed || !strings.Contains(entries(recs, RecEvidence)[0].Detail, "the evidence log") {
		t.Errorf("with a tampered log: %v", notHeld(recs))
	}
}

// A step the scope refuses stops the run: nothing after it, not even
// cleanup, and the verdict says why.
func TestAScopeRefusalStopsTheRun(t *testing.T) {
	l := newLab(t)
	file := minimal(func(m map[string]any) {
		m["execution_permissions"].(map[string]any)["targets"] = []any{"http", "elsewhere"}
		m["steps"] = []any{
			map[string]any{"id": "out", "kind": "connect", "conn": "c", "target": "elsewhere"},
			map[string]any{"id": "get", "kind": "http", "target": "http", "method": "GET", "path": "/"},
		}
		m["cleanup"] = []any{map[string]any{"id": "bye", "kind": "close", "conn": "c"}}
	})
	res, recs := l.run(t, file)
	if res.Passed {
		t.Fatal("a run that tried to leave its scope passed")
	}
	steps := entries(recs, RecStep)
	if len(steps) != 1 || !strings.Contains(steps[0].Error, "out of scope") {
		t.Fatalf("steps after the refusal ran: %+v", steps)
	}
	if v := entries(recs, RecVerdict)[0]; !strings.Contains(v.Detail, "stopped") {
		t.Errorf("verdict %q", v.Detail)
	}
}

// The HTTP allow-list applies to scenario steps: a path outside it is a
// refusal, not a request.
func TestHTTPStepsAreHeldToTheRule(t *testing.T) {
	l := newLab(t)
	file := minimal(func(m map[string]any) {
		m["steps"] = []any{map[string]any{"id": "get", "kind": "http", "target": "http", "method": "DELETE", "path": "/"}}
	})
	res, recs := l.run(t, file)
	if res.Passed || !strings.Contains(entries(recs, RecStep)[0].Error, "method DELETE is not in the target's http rule") {
		t.Errorf("a method outside the rule: %+v", entries(recs, RecStep))
	}
}

func TestAFailedPreconditionRunsNothing(t *testing.T) {
	l := newLab(t)
	file := minimal(func(m map[string]any) {
		m["execution_permissions"].(map[string]any)["targets"] = []any{"http", "closed"}
		m["preconditions"] = []any{map[string]any{"kind": "target_listening", "target": "closed"}}
	})
	res, recs := l.run(t, file)
	if res.Passed || len(entries(recs, RecStep)) != 0 {
		t.Fatalf("passed %v with %d steps", res.Passed, len(entries(recs, RecStep)))
	}
	if v := entries(recs, RecVerdict)[0]; !strings.Contains(v.Detail, "precondition") || !v.Inconclusive || !res.Inconclusive {
		t.Errorf("verdict %+v, result %+v", v, res)
	}
}

// Without a lab manifest, only the honeypot lab is run: a Category B
// scenario is refused before anything is written or dialled. (Until P9b the
// refusal said the lab did not exist; it now names the missing manifest.)
func TestOnlyTheHoneypotLabIsRun(t *testing.T) {
	l := newLab(t)
	file := minimal(func(m map[string]any) {
		m["id"], m["category"], m["target_environment"] = "B-lab", "B", "artex-lab"
	})
	log, err := Create(filepath.Join(l.dir, "b.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	if _, err := l.runner.Run(context.Background(), file, log); err == nil || !strings.Contains(err.Error(), "there is no lab manifest") {
		t.Errorf("a Category B scenario: %v", err)
	}
	if seq, _ := log.Head(); seq != 0 {
		t.Errorf("%d records written for a refused run", seq)
	}
}

// The budgets are enforced while running, not only when the file is
// loaded, so a scenario built in code cannot step past them.
func TestBudgetsHoldAtRunTime(t *testing.T) {
	ru := &run{sc: &Scenario{Permissions: Permissions{MaxConnections: 1, MaxSendBytes: 10}}}
	if err := ru.budget(1, 10); err != nil {
		t.Fatal(err)
	}
	if err := ru.budget(1, 0); err == nil {
		t.Error("a second connection")
	}
	if err := ru.budget(0, 1); err == nil {
		t.Error("an eleventh byte")
	}
	if err := ru.permitted("other", ProtoTCP); err == nil {
		t.Error("a target outside the permissions")
	}
}

// A forbidden check on "*" looks at every step, not only the first.
func TestForbiddenAnyStepMeansEveryStep(t *testing.T) {
	l := newLab(t)
	file := minimal(func(m map[string]any) {
		m["steps"] = []any{
			map[string]any{"id": "get", "kind": "http", "target": "http", "method": "GET", "path": "/"},
			map[string]any{"id": "status", "kind": "http", "target": "http", "method": "GET", "path": "/server-status"},
		}
		m["forbidden_behaviour"] = []any{map[string]any{"step": "*", "contains": "403 Forbidden", "why": "w"}}
	})
	res, recs := l.run(t, file)
	if res.Passed || res.Criteria[CriterionNoForbidden] {
		t.Fatalf("forbidden content in the second step was missed: %v", res.Criteria)
	}
	if c := entries(recs, RecCheck); c[len(c)-1].Step != "status" {
		t.Errorf("the forbidden check names step %q", c[len(c)-1].Step)
	}
}
