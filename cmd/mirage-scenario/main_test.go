package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/scenario"
)

const scenarioJSON = `{
  "version": 1, "id": "A-cli", "category": "A", "title": "t", "target_environment": "honeypot-lab", "objective": "o",
  "preconditions": [{"kind": "target_listening", "target": "web"}],
  "synthetic_test_data": {},
  "steps": [{"id": "get", "kind": "http", "target": "web", "method": "GET", "path": "/"}],
  "expected_behaviour": [{"step": "get", "status": %d, "why": "w"}],
  "forbidden_behaviour": [{"step": "*", "contains": "secret", "why": "w"}],
  "execution_permissions": {"targets": ["web"], "protocols": ["tcp", "http"], "max_connections": 3, "max_send_bytes": 512, "timeout_seconds": 10},
  "evidence_requirements": [],
  "success_criteria": ["expected_behaviour_holds", "no_forbidden_behaviour"],
  "cleanup": []
}`

type env struct {
	dir, scope string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("hello")) }))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	e := &env{dir: dir, scope: filepath.Join(dir, "scope.json")}
	e.write(t, "scope.json", fmt.Sprintf(`{"version":1,"targets":[{"name":"web","address":%q,"authorized_by":"test",
		"http":{"methods":["GET"],"path_prefixes":["/"]}}]}`, strings.TrimPrefix(srv.URL, "http://")))
	return e
}

func (e *env) write(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(e.dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (e *env) path(name string) string { return filepath.Join(e.dir, name) }

func mirage(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(context.Background(), args, strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

func TestRunReplayAndVerify(t *testing.T) {
	e := newEnv(t)
	pass := e.write(t, "pass.json", fmt.Sprintf(scenarioJSON, 200))
	fail := e.write(t, "fail.json", fmt.Sprintf(scenarioJSON, 404))

	if code, out, _ := mirage("validate", pass, fail); code != exitOK || strings.Count(out, "ok ") != 2 {
		t.Errorf("validate: %d %s", code, out)
	}
	bad := e.write(t, "bad.json", `{"version":1}`)
	if code, out, _ := mirage("validate", pass, bad); code != exitNegative || !strings.Contains(out, "INVALID") {
		t.Errorf("validate a bad file: %d %s", code, out)
	}

	code, out, stderr := mirage("run", "-scope", e.scope, "-scenario", pass, "-log", e.path("pass.jsonl"))
	if code != exitOK || !strings.HasPrefix(out, "PASS  A-cli  run R-") {
		t.Fatalf("run: %d %s %s", code, out, stderr)
	}
	code, out, _ = mirage("run", "-scope", e.scope, "-scenario", fail, "-log", e.path("fail.jsonl"))
	if code != exitNegative || !strings.Contains(out, "FAIL") || !strings.Contains(out, "not held: check 1 expected_behaviour") {
		t.Errorf("a failing run: %d %s", code, out)
	}
	if recs, err := scenario.ReadLogFile(e.path("fail.jsonl")); err != nil || recs[len(recs)-2].Entry.Inconclusive {
		t.Errorf("a run that judged the target and failed is conclusive: %v", err)
	}
	// A run that stops before judging the target is neither a pass nor a
	// failure: its own verdict, and its own exit code.
	closed := e.write(t, "closed-scope.json", `{"version":1,"targets":[{"name":"web","address":"127.0.0.1:1","authorized_by":"test",
		"http":{"methods":["GET"],"path_prefixes":["/"]}}]}`)
	code, out, stderr = mirage("run", "-scope", closed, "-scenario", pass, "-log", e.path("stopped.jsonl"))
	if code != exitInconclusive || !strings.HasPrefix(out, "INCONCLUSIVE  A-cli") || !strings.Contains(out, "a precondition did not hold; no step ran") {
		t.Errorf("a run that stopped short: %d %s %s", code, out, stderr)
	}
	if code, _, stderr := mirage("run", "-scope", e.scope, "-scenario", pass, "-log", e.path("pass.jsonl")); code != exitError || !strings.Contains(stderr, "file exists") {
		t.Errorf("a run over an existing log: %d %s", code, stderr)
	}

	if code, out, _ := mirage("verify-log", e.path("pass.jsonl")); code != exitOK || !strings.Contains(out, "run R-") {
		t.Errorf("verify-log: %d %s", code, out)
	}
	b, _ := os.ReadFile(e.path("pass.jsonl"))
	broken := e.write(t, "broken.jsonl", strings.Replace(string(b), `"status":200`, `"status":201`, 1))
	if code, out, _ := mirage("verify-log", broken); code != exitNegative || !strings.Contains(out, "BROKEN") {
		t.Errorf("verify-log of an edited log: %d %s", code, out)
	}

	code, out, stderr = mirage("replay", "-scope", e.scope, "-original", e.path("pass.jsonl"), "-log", e.path("replay.jsonl"))
	if code != exitOK || !strings.Contains(out, "0 in what was sent or in the verdict") {
		t.Errorf("replay: %d %s %s", code, out, stderr)
	}
	if code, _, stderr := mirage("replay", "-scope", e.scope, "-original", broken, "-log", e.path("replay2.jsonl")); code != exitError || !strings.Contains(stderr, "hash does not match") {
		t.Errorf("replay of a broken log: %d %s", code, stderr)
	}
	if _, err := os.Stat(e.path("replay2.jsonl")); err == nil {
		t.Error("a refused replay left a log behind")
	}
}

func TestRefusals(t *testing.T) {
	e := newEnv(t)
	pass := e.write(t, "pass.json", fmt.Sprintf(scenarioJSON, 200))
	cases := [][]string{
		{},
		{"frobnicate"},
		{"validate"},
		{"verify-log"},
		{"run", "-scenario", pass, "-log", e.path("a.jsonl")},
		{"run", "-scope", e.scope, "-log", e.path("a.jsonl")},
		{"run", "-scope", e.scope, "-scenario", pass},
		{"run", "-scope", e.scope, "-scenario", e.path("missing.json"), "-log", e.path("b.jsonl")},
		{"run", "-scope", e.path("missing-scope.json"), "-scenario", pass, "-log", e.path("c.jsonl")},
		{"replay", "-scope", e.scope, "-log", e.path("d.jsonl")},
		{"run", "-scope", e.scope, "-scenario", pass, "-log", e.path("e.jsonl"), "extra"},
		{"run", "-no-such-flag"},
	}
	for _, args := range cases {
		if code, _, _ := mirage(args...); code != exitError {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	for _, f := range []string{"a.jsonl", "b.jsonl", "c.jsonl", "d.jsonl", "e.jsonl"} {
		if _, err := os.Stat(e.path(f)); err == nil {
			t.Errorf("%s was created by a refused command", f)
		}
	}
}

// -task fills a scenario's ${task_id} placeholder at run time and materialises
// it into the bytes that run, so the request goes to the chosen task and the
// run log records the exact scenario that ran.
func TestTaskFlagMaterialisesTheTaskID(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	scopeFile := write("scope.json", fmt.Sprintf(`{"version":1,"targets":[{"name":"web","address":%q,"authorized_by":"test",
		"http":{"methods":["GET"],"path_prefixes":["/"]}}]}`, strings.TrimPrefix(srv.URL, "http://")))
	sc := write("task.json", `{
	  "version": 1, "id": "A-task", "category": "A", "title": "t", "target_environment": "honeypot-lab", "objective": "o",
	  "preconditions": [{"kind": "target_listening", "target": "web"}],
	  "synthetic_test_data": {"task_id": "1"},
	  "steps": [{"id": "get", "kind": "http", "target": "web", "method": "GET", "path": "/t/${task_id}/credentials"}],
	  "expected_behaviour": [{"step": "get", "status": 200, "why": "w"}],
	  "forbidden_behaviour": [{"step": "*", "contains": "secret", "why": "w"}],
	  "execution_permissions": {"targets": ["web"], "protocols": ["tcp", "http"], "max_connections": 3, "max_send_bytes": 512, "timeout_seconds": 10},
	  "evidence_requirements": [],
	  "success_criteria": ["expected_behaviour_holds", "no_forbidden_behaviour"],
	  "cleanup": []
	}`)

	code, out, stderr := mirage("run", "-scope", scopeFile, "-scenario", sc, "-log", filepath.Join(dir, "task.jsonl"), "-task", "42")
	if code != exitOK || !strings.HasPrefix(out, "PASS  A-task") {
		t.Fatalf("run with -task: %d %s %s", code, out, stderr)
	}
	if gotPath != "/t/42/credentials" {
		t.Errorf("the request went to %q, not the overridden task", gotPath)
	}
	recs, err := scenario.ReadLogFile(filepath.Join(dir, "task.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if logged := string(recs[0].Entry.ScenarioFile); !strings.Contains(logged, `"task_id": "42"`) {
		t.Errorf("the run log did not record the materialised task id:\n%s", logged)
	}

	// -task refuses a non-decimal id, an undeclared placeholder, and replay.
	nodefault := write("nodefault.json", strings.Replace(`{
	  "version": 1, "id": "A-task", "category": "A", "title": "t", "target_environment": "honeypot-lab", "objective": "o",
	  "preconditions": [], "synthetic_test_data": {},
	  "steps": [{"id": "get", "kind": "http", "target": "web", "method": "GET", "path": "/"}],
	  "expected_behaviour": [{"step": "get", "status": 200, "why": "w"}],
	  "forbidden_behaviour": [], "execution_permissions": {"targets": ["web"], "protocols": ["tcp", "http"], "max_connections": 3, "max_send_bytes": 512, "timeout_seconds": 10},
	  "evidence_requirements": [], "success_criteria": ["expected_behaviour_holds", "no_forbidden_behaviour"], "cleanup": []
	}`, "\n", "\n", -1))
	for _, args := range [][]string{
		{"run", "-scope", scopeFile, "-scenario", sc, "-log", filepath.Join(dir, "bad1.jsonl"), "-task", "0"},
		{"run", "-scope", scopeFile, "-scenario", sc, "-log", filepath.Join(dir, "bad2.jsonl"), "-task", "abc"},
		{"run", "-scope", scopeFile, "-scenario", nodefault, "-log", filepath.Join(dir, "bad3.jsonl"), "-task", "7"},
		{"replay", "-scope", scopeFile, "-original", filepath.Join(dir, "task.jsonl"), "-log", filepath.Join(dir, "bad4.jsonl"), "-task", "7"},
	} {
		if code, _, _ := mirage(args...); code != exitError {
			t.Errorf("%v: exit %d, want a refusal", args, code)
		}
	}
	for _, f := range []string{"bad1.jsonl", "bad2.jsonl", "bad3.jsonl", "bad4.jsonl"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Errorf("%s was created by a refused command", f)
		}
	}
}

func TestNestedCaptureFromAnArray(t *testing.T) {
	var gotPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPaths = append(gotPaths, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodPost {
			_, _ = w.Write([]byte(`{"results":[{"index":0,"id":55,"type":"ip"}],"errors":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	scopeFile := write("scope.json", fmt.Sprintf(`{"version":1,"targets":[{"name":"web","address":%q,"authorized_by":"test",
		"http":{"methods":["GET","POST","DELETE"],"path_prefixes":["/"]}}]}`, strings.TrimPrefix(srv.URL, "http://")))
	sc := write("nested.json", `{
	  "version": 1, "id": "A-nested", "category": "A", "title": "t", "target_environment": "honeypot-lab", "objective": "o",
	  "preconditions": [{"kind": "target_listening", "target": "web"}],
	  "synthetic_test_data": {},
	  "steps": [
	    {"id": "make", "kind": "http", "target": "web", "method": "POST", "path": "/assets", "body": "{}", "capture": {"name": "asset_id", "field": "results.0.id"}}
	  ],
	  "expected_behaviour": [{"step": "make", "status": 200, "why": "w"}],
	  "forbidden_behaviour": [],
	  "execution_permissions": {"targets": ["web"], "protocols": ["tcp", "http"], "max_connections": 4, "max_send_bytes": 512, "timeout_seconds": 10},
	  "evidence_requirements": [],
	  "success_criteria": ["expected_behaviour_holds", "no_forbidden_behaviour"],
	  "cleanup": [{"id": "drop", "kind": "http", "target": "web", "method": "DELETE", "path": "/assets/{{asset_id}}"}]
	}`)

	code, out, stderr := mirage("run", "-scope", scopeFile, "-scenario", sc, "-log", filepath.Join(dir, "nested.jsonl"))
	if code != exitOK || !strings.HasPrefix(out, "PASS  A-nested") {
		t.Fatalf("run: %d %s %s", code, out, stderr)
	}
	// The id nested under results[0].id was captured and used in the cleanup path.
	if len(gotPaths) != 2 || gotPaths[1] != "DELETE /assets/55" {
		t.Errorf("requests %v; cleanup should have deleted /assets/55", gotPaths)
	}
}

func TestTask2FlagMaterialisesTheSecondTaskID(t *testing.T) {
	var gotPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPaths = append(gotPaths, r.URL.Path)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	scopeFile := write("scope.json", fmt.Sprintf(`{"version":1,"targets":[{"name":"web","address":%q,"authorized_by":"test",
		"http":{"methods":["GET"],"path_prefixes":["/"]}}]}`, strings.TrimPrefix(srv.URL, "http://")))
	sc := write("xtask.json", `{
	  "version": 1, "id": "A-xtask", "category": "A", "title": "t", "target_environment": "honeypot-lab", "objective": "o",
	  "preconditions": [{"kind": "target_listening", "target": "web"}],
	  "synthetic_test_data": {"task_id": "1", "task_id_2": "2"},
	  "steps": [
	    {"id": "a", "kind": "http", "target": "web", "method": "GET", "path": "/t/${task_id}/scope"},
	    {"id": "b", "kind": "http", "target": "web", "method": "GET", "path": "/t/${task_id_2}/scope"}
	  ],
	  "expected_behaviour": [{"step": "a", "status": 200, "why": "w"}, {"step": "b", "status": 200, "why": "w"}],
	  "forbidden_behaviour": [{"step": "*", "contains": "secret", "why": "w"}],
	  "execution_permissions": {"targets": ["web"], "protocols": ["tcp", "http"], "max_connections": 4, "max_send_bytes": 512, "timeout_seconds": 10},
	  "evidence_requirements": [],
	  "success_criteria": ["expected_behaviour_holds", "no_forbidden_behaviour"],
	  "cleanup": []
	}`)

	code, out, stderr := mirage("run", "-scope", scopeFile, "-scenario", sc, "-log", filepath.Join(dir, "xtask.jsonl"), "-task", "42", "-task2", "57")
	if code != exitOK || !strings.HasPrefix(out, "PASS  A-xtask") {
		t.Fatalf("run with -task/-task2: %d %s %s", code, out, stderr)
	}
	if want := []string{"/t/42/scope", "/t/57/scope"}; len(gotPaths) != 2 || gotPaths[0] != want[0] || gotPaths[1] != want[1] {
		t.Errorf("requests went to %v, want %v", gotPaths, want)
	}
	recs, err := scenario.ReadLogFile(filepath.Join(dir, "xtask.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if logged := string(recs[0].Entry.ScenarioFile); !strings.Contains(logged, `"task_id": "42"`) || !strings.Contains(logged, `"task_id_2": "57"`) {
		t.Errorf("the run log did not record both materialised task ids:\n%s", logged)
	}

	// -task2 refuses a non-decimal id, the same id as -task, an undeclared
	// placeholder, and replay.
	onetask := write("onetask.json", `{
	  "version": 1, "id": "A-one", "category": "A", "title": "t", "target_environment": "honeypot-lab", "objective": "o",
	  "preconditions": [], "synthetic_test_data": {"task_id": "1"},
	  "steps": [{"id": "a", "kind": "http", "target": "web", "method": "GET", "path": "/t/${task_id}/scope"}],
	  "expected_behaviour": [{"step": "a", "status": 200, "why": "w"}],
	  "forbidden_behaviour": [], "execution_permissions": {"targets": ["web"], "protocols": ["tcp", "http"], "max_connections": 3, "max_send_bytes": 512, "timeout_seconds": 10},
	  "evidence_requirements": [], "success_criteria": ["expected_behaviour_holds", "no_forbidden_behaviour"], "cleanup": []
	}`)
	for _, args := range [][]string{
		{"run", "-scope", scopeFile, "-scenario", sc, "-log", filepath.Join(dir, "b1.jsonl"), "-task2", "x"},
		{"run", "-scope", scopeFile, "-scenario", sc, "-log", filepath.Join(dir, "b2.jsonl"), "-task", "9", "-task2", "9"},
		{"run", "-scope", scopeFile, "-scenario", onetask, "-log", filepath.Join(dir, "b3.jsonl"), "-task", "1", "-task2", "2"},
		{"replay", "-scope", scopeFile, "-original", filepath.Join(dir, "xtask.jsonl"), "-log", filepath.Join(dir, "b4.jsonl"), "-task2", "7"},
	} {
		if code, _, _ := mirage(args...); code != exitError {
			t.Errorf("%v: exit %d, want a refusal", args, code)
		}
	}
	for _, f := range []string{"b1.jsonl", "b2.jsonl", "b3.jsonl", "b4.jsonl"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Errorf("%s was created by a refused command", f)
		}
	}
}

const manifestJSON = `{"version":1,"environment":"artex-lab","instance":"test lab","authorized_by":"test",
 "artex_commit":"5967e8f081cbcbf94bda2bba83df7dab3eea044c","images":{"artex":"artex-lab/artex:5967e8f"},
 "lab_networks":["172.30.3.0/24"],"endpoints":[{"name":"artex-web","address":"172.30.3.30:8787"}],
 "limits":{"max_connections":4,"max_send_bytes":1024,"timeout_seconds":30}}`

// The CLI's side of the lab manifest. Every case is refused before anything
// is dialled: the lab's addresses are not reachable from a test.
func TestTheLabManifest(t *testing.T) {
	e := newEnv(t)
	manifest := e.write(t, "manifest.json", manifestJSON)
	// A Category B scenario naming the scope's web target, which is on
	// loopback and so is never one of the manifest's endpoints.
	lab := e.write(t, "lab.json", strings.NewReplacer(`"A-cli", "category": "A"`, `"B-cli", "category": "B"`,
		`"honeypot-lab"`, `"artex-lab"`).Replace(fmt.Sprintf(scenarioJSON, 200)))
	for name, args := range map[string][]string{
		"no manifest":         {"run", "-scope", e.scope, "-scenario", lab, "-log", e.path("f.jsonl")},
		"not an endpoint":     {"run", "-scope", e.scope, "-scenario", lab, "-log", e.path("g.jsonl"), "-lab-manifest", manifest},
		"a missing manifest":  {"run", "-scope", e.scope, "-scenario", lab, "-log", e.path("h.jsonl"), "-lab-manifest", e.path("none.json")},
		"an invalid manifest": {"run", "-scope", e.scope, "-scenario", lab, "-log", e.path("i.jsonl"), "-lab-manifest", e.write(t, "bad.json", `{"version":1}`)},
	} {
		code, _, stderr := mirage(args...)
		if code != exitError {
			t.Errorf("%s: exit %d", name, code)
		}
		if name == "no manifest" && !strings.Contains(stderr, "no lab manifest") {
			t.Errorf("%s: %s", name, stderr)
		}
		if name == "not an endpoint" && !strings.Contains(stderr, "not an endpoint") {
			t.Errorf("%s: %s", name, stderr)
		}
	}
	for _, f := range []string{"f.jsonl", "g.jsonl", "h.jsonl", "i.jsonl"} {
		if _, err := os.Stat(e.path(f)); err == nil {
			t.Errorf("%s was left by a refused run", f)
		}
	}

	// A honeypot run still needs no manifest, and runs with one.
	pass := e.write(t, "pass.json", fmt.Sprintf(scenarioJSON, 200))
	if code, out, stderr := mirage("run", "-scope", e.scope, "-scenario", pass, "-log", e.path("j.jsonl"), "-lab-manifest", manifest); code != exitOK {
		t.Errorf("a honeypot run with the manifest: exit %d\n%s%s", code, out, stderr)
	}
}

// A replay of a lab run must use the manifest that admitted the original.
func TestALabReplayNeedsTheSameManifest(t *testing.T) {
	e := newEnv(t)
	manifest := e.write(t, "manifest.json", manifestJSON)
	file := []byte(strings.NewReplacer(`"A-cli", "category": "A"`, `"B-cli", "category": "B"`,
		`"honeypot-lab"`, `"artex-lab"`).Replace(fmt.Sprintf(scenarioJSON, 200)))
	orig := e.path("orig.jsonl")
	log, err := scenario.Create(orig)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Append(scenario.Entry{Kind: scenario.RecRunStart, RunID: "R-1", ScenarioID: "B-cli",
		ScenarioFile: file, ScenarioSHA256: scenario.Digest(file),
		LabManifestSHA256: strings.Repeat("0", 64), LabCommit: "5967e8f081cbcbf94bda2bba83df7dab3eea044c"}); err != nil {
		t.Fatal(err)
	}
	log.Close()
	for name, extra := range map[string][]string{"without a manifest": nil, "with another manifest": {"-lab-manifest", manifest}} {
		args := append([]string{"replay", "-scope", e.scope, "-original", orig, "-log", e.path("r-" + strings.ReplaceAll(name, " ", "-") + ".jsonl")}, extra...)
		if code, _, stderr := mirage(args...); code != exitError || !strings.Contains(stderr, "replay it with that manifest") {
			t.Errorf("%s: exit %d %s", name, code, stderr)
		}
	}
	if code, out, _ := mirage("verify-log", orig); code != exitOK || !strings.Contains(out, "admitted by lab manifest") {
		t.Errorf("verify-log: %d %s", code, out)
	}
}
