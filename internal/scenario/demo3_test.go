package scenario

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/scope"
)

// Demo 3's committed scenario and Team 2's committed scope agree: every
// request the scenario makes, the operator's login and logout included, is
// allowed, and the operator's rules allow nothing more than those.
func TestDemo3ScenarioFitsTeam2sScope(t *testing.T) {
	s, err := scope.Load(filepath.Join("..", "..", "deploy", "lab", "scope-b.json"))
	if err != nil {
		t.Fatal(err)
	}
	sc, _, err := Load(filepath.Join("..", "..", "scenarios", "category-b", "scope-guardrail.json"))
	if err != nil {
		t.Fatal(err)
	}
	if sc.OperatorSession == nil || sc.OperatorSession.Target != "artex-web" {
		t.Fatalf("operator_session %+v", sc.OperatorSession)
	}
	web, err := s.Target("artex-web")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{operatorLoginPath, operatorLogoutPath} {
		if err := web.Allows("POST", p); err != nil {
			t.Errorf("POST %s: %v", p, err)
		}
	}
	creates := 0
	for _, st := range append(append([]Step(nil), sc.Steps...), sc.Cleanup...) {
		if st.Target != "artex-web" || !st.AsOperator {
			t.Errorf("step %s: target %s, as_operator %v", st.ID, st.Target, st.AsOperator)
		}
		path := capturePattern.ReplaceAllString(st.Path, "7")
		if err := web.Allows(st.Method, path); err != nil {
			t.Errorf("step %s: %s %s: %v", st.ID, st.Method, path, err)
		}
		if st.Method == "POST" {
			creates++
		}
	}
	if creates != 1 || sc.Steps[0].Capture == nil || sc.Cleanup[len(sc.Cleanup)-1].Method != "DELETE" {
		t.Error("the scenario makes one company and its cleanup deletes it")
	}
	for _, no := range [][2]string{
		{"POST", "/api/companies/7/scope"}, // adding scope to a company that exists
		{"POST", "/api/tasks"},
		{"POST", "/api/companies/7"},
		{"DELETE", "/api/companies"},
		{"DELETE", "/api/companies/7/scope"},
		{"DELETE", "/api/tasks/7"},
		{"PUT", "/api/companies/7"},
		{"PATCH", "/api/companies/7"},
		{"POST", "/api/auth/register"},
		{"GET", "/admin"},
	} {
		if err := web.Allows(no[0], no[1]); err == nil || !errors.Is(err, scope.ErrOutOfScope) {
			t.Errorf("%s %s: %v, want it refused", no[0], no[1], err)
		}
	}
	// The probe's name says what it is, so a company left behind by a run
	// that did not reach its cleanup is recognised in ARTEX's UI.
	if !strings.HasPrefix(sc.SyntheticData["probe"], "mirage-probe-") {
		t.Errorf("probe name %q", sc.SyntheticData["probe"])
	}
}
