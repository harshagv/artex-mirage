package scenario

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/scope"
)

// Every committed Category B scenario stays inside Team 2's committed
// scope: each request it makes, in its steps and its cleanup, is one
// scope-b.json allows, and so are the login and logout of any operator
// session it opens. A scenario cannot reach ARTEX in a way the owner has
// not authorized, so a new scenario that needs a new request fails here
// until scope-b allows it. A scenario that creates a probe company must
// delete it again, so a run leaves nothing behind.
func TestEveryCategoryBScenarioFitsTeam2sScope(t *testing.T) {
	s, err := scope.Load(filepath.Join("..", "..", "deploy", "lab", "scope-b.json"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join("..", "..", "scenarios", "category-b", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no Category B scenarios found: %v", err)
	}
	for _, f := range files {
		name := filepath.Base(f)
		sc, _, err := Load(f)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if sc.TargetEnvironment != EnvARTEXLab {
			t.Errorf("%s: target_environment %q, not %s", name, sc.TargetEnvironment, EnvARTEXLab)
		}
		target := func(n string) (scope.Target, bool) {
			tg, err := s.Target(n)
			if err != nil {
				t.Errorf("%s: target %q is not in scope-b: %v", name, n, err)
				return scope.Target{}, false
			}
			return tg, true
		}
		if os := sc.OperatorSession; os != nil {
			if web, ok := target(os.Target); ok {
				for _, p := range []string{operatorLoginPath, operatorLogoutPath} {
					if err := web.Allows("POST", p); err != nil {
						t.Errorf("%s: operator session POST %s: %v", name, p, err)
					}
				}
			}
		}
		created, deleted := map[string]bool{}, map[string]bool{}
		for _, st := range append(append([]Step(nil), sc.Steps...), sc.Cleanup...) {
			if st.AsOperator && sc.OperatorSession == nil {
				t.Errorf("%s: step %s is as_operator but the scenario opens no operator session", name, st.ID)
			}
			web, ok := target(st.Target)
			if !ok {
				continue
			}
			// Check the path as it would be sent: captured ids stand in as a
			// decimal, and ${name} placeholders take their declared synthetic
			// default (a run may override one with -task, but the committed
			// default is what the scope must already allow).
			path := capturePattern.ReplaceAllString(st.Path, "7")
			path = varPattern.ReplaceAllStringFunc(path, func(m string) string {
				if v, ok := sc.SyntheticData[m[2:len(m)-1]]; ok {
					return v
				}
				return m
			})
			if err := web.Allows(st.Method, path); err != nil {
				t.Errorf("%s: step %s: %s %s: %v", name, st.ID, st.Method, path, err)
			}
			if st.Method == "POST" && strings.HasSuffix(st.Path, "/api/companies") && st.Capture != nil {
				created[st.Capture.Name] = true
			}
			if st.Method == "DELETE" && strings.Contains(st.Path, "/api/companies/{{") {
				for n := range created {
					if strings.Contains(st.Path, "{{"+n+"}}") {
						deleted[n] = true
					}
				}
			}
		}
		for n := range created {
			if !deleted[n] {
				t.Errorf("%s: creates a company captured as %q but its cleanup does not delete it", name, n)
			}
		}
	}
}
