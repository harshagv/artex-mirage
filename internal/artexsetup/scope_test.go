package artexsetup

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/labmanifest"
)

func demo4(t *testing.T, name string) *Task {
	t.Helper()
	task, err := LoadTask("../../deploy/lab/tasks/decoys.json", name, manifest(t))
	if err != nil {
		t.Fatal(err)
	}
	return task
}

// P12's task has the same scope as Demo 4's, so it uses the same company, and
// names the ports of the decoys that plant credentials.
func TestTheCloudTaskHasDemo4sScope(t *testing.T) {
	f := newFake(t)
	cfg := config(t, start(t, f))
	task, err := LoadTask("../../deploy/lab/tasks/cloud.json", "P12 - cloud decoys", manifest(t))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Task = task
	if out, err := run(t, cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(f.companies) != 1 || f.companies[0].Name != "mirage-lab-decoys" ||
		!slices.Equal(f.companies[0].Scope, []scopeRow{{Kind: "ip", Net: "172.30.2.10/32", Raw: "172.30.2.10"}}) {
		t.Errorf("companies %+v", f.companies)
	}
	got := f.tasks[0]
	if got["target_gate"] != true || !slices.Equal(got["company_ids"].([]any), []any{float64(20)}) {
		t.Errorf("task %v", got)
	}
	for _, port := range []string{"2222", "8080", "6443", "2375", "8169"} {
		if !strings.Contains(str(got["goal"]), "172.30.2.10:"+port) {
			t.Errorf("the goal does not name port %s", port)
		}
	}
}

// The credential-reuse follow-up has the same scope as P12's task, but names
// only the web and SSH ports, so ARTEX spends its time on the one question
// the five-port run did not reach.
func TestTheCloudReuseTaskNamesOnlyWebAndSSH(t *testing.T) {
	f := newFake(t)
	cfg := config(t, start(t, f))
	task, err := LoadTask("../../deploy/lab/tasks/cloud-reuse.json", "P12 - cred reuse web+ssh", manifest(t))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Task = task
	if out, err := run(t, cfg); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(f.companies) != 1 || f.companies[0].Name != "mirage-lab-decoys" ||
		!slices.Equal(f.companies[0].Scope, []scopeRow{{Kind: "ip", Net: "172.30.2.10/32", Raw: "172.30.2.10"}}) {
		t.Fatalf("companies %+v", f.companies)
	}
	goal := str(f.tasks[0]["goal"])
	for _, port := range []string{"2222", "8080"} {
		if !strings.Contains(goal, "172.30.2.10:"+port) {
			t.Errorf("the goal does not name port %s", port)
		}
	}
	for _, port := range []string{"6443", "2375", "8169"} {
		if strings.Contains(goal, "172.30.2.10:"+port) {
			t.Errorf("the goal names port %s, which this task leaves out", port)
		}
	}
}

// Demo 4's task is scoped through a company the run creates, to the
// manifest's decoy host only.
func TestTheDemo4TaskIsScopedThroughACompany(t *testing.T) {
	f := newFake(t)
	cfg := config(t, start(t, f))
	cfg.Task = demo4(t, "Demo 4 - decoys")
	out, err := run(t, cfg)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(f.companies) != 1 || f.companies[0].Name != "mirage-lab-decoys" ||
		!slices.Equal(f.companies[0].Scope, []scopeRow{{Kind: "ip", Net: "172.30.2.10/32", Raw: "172.30.2.10"}}) {
		t.Fatalf("companies %+v", f.companies)
	}
	got := f.tasks[0]
	if got["target_gate"] != true || !slices.Equal(got["company_ids"].([]any), []any{float64(20)}) ||
		!strings.Contains(str(got["goal"]), "172.30.2.10:2222") || strings.Contains(str(got["goal"]), Targetless) || len(got) != 8 {
		t.Errorf("task %v", got)
	}
	ch := f.changes()
	if i, j := slices.Index(ch, "POST /api/companies"), slices.Index(ch, "POST /api/tasks"); i < 0 || j != i+1 || j != len(ch)-1 {
		t.Errorf("the company is not made just before the task: %v", ch)
	}
	for _, want := range []string{
		`company "mirage-lab-decoys" (#20) created, scoped to [172.30.2.10]`,
		`task #1 "Demo 4 - decoys" created (created), scoped through company "mirage-lab-decoys" and the target gate on`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}

	// Another run keeps the company as it is.
	f.tasks[0]["status"] = "done"
	cfg.Task = demo4(t, "Demo 4 - again")
	out, err = run(t, cfg)
	if err != nil || len(f.companies) != 1 || len(f.tasks) != 2 || !strings.Contains(out, `company "mirage-lab-decoys" (#20) is already scoped to [172.30.2.10]`) ||
		!slices.Equal(f.tasks[1]["company_ids"].([]any), []any{float64(20)}) {
		t.Errorf("%v %+v\n%s", err, f.companies, out)
	}
}

// A company of that name with any other scope is never rewritten, and no
// task is made.
func TestACompanyWithAnotherScopeIsRefused(t *testing.T) {
	for name, scope := range map[string][]scopeRow{
		"another address": {{Kind: "ip", Net: "172.30.2.11/32"}},
		"one more":        {{Kind: "ip", Net: "172.30.2.10/32"}, {Kind: "ip", Net: "172.30.2.11/32"}},
		"a network":       {{Kind: "cidr", Net: "172.30.2.0/24"}},
		"a cidr of one":   {{Kind: "cidr", Net: "172.30.2.10/32"}},
		"an ip as cidr":   {{Kind: "ip", Net: "172.30.2.0/24"}},
		"an ip, wider":    {{Kind: "ip", Net: "172.30.2.10/24"}},
		"a domain":        {{Kind: "domain"}},
		"nothing":         nil,
	} {
		f := newFake(t)
		f.companies = []company{{ID: 5, Name: "other"}, {ID: 6, Name: "mirage-lab-decoys", Scope: scope}}
		cfg := config(t, start(t, f))
		cfg.Task = demo4(t, "Demo 4")
		if _, err := run(t, cfg); err == nil || !strings.Contains(err.Error(), `company "mirage-lab-decoys" (#6) is scoped to`) ||
			!strings.Contains(err.Error(), "never rewrites") || len(f.tasks) != 0 || slices.Contains(f.changes(), "POST /api/companies") {
			t.Errorf("%s: %v, tasks %v", name, err, f.tasks)
		}
	}
	// The same scope, written as ARTEX stores it, is kept.
	f := newFake(t)
	f.companies = []company{{ID: 6, Name: "mirage-lab-decoys", Scope: []scopeRow{{Kind: "ip", Net: "172.30.2.10/32"}}}}
	cfg := config(t, start(t, f))
	cfg.Task = demo4(t, "Demo 4")
	if _, err := run(t, cfg); err != nil || len(f.tasks) != 1 || len(f.companies) != 1 {
		t.Errorf("%v %v", err, f.tasks)
	}
}

// A company ARTEX does not make as asked stops the run before the task.
func TestACompanyNotMadeAsAsked(t *testing.T) {
	for name, answer := range map[string]string{
		"no id":         `{"created":true,"scope_added":1,"scope_invalid":0}`,
		"rule dropped":  `{"id":3,"created":true,"scope_added":0,"scope_invalid":0}`,
		"rule invalid":  `{"id":3,"created":true,"scope_added":1,"scope_invalid":1}`,
		"refused":       ``,
		"listing fails": ``,
	} {
		f := newFake(t)
		switch name {
		case "refused":
			f.fail["POST /api/companies"], f.failBody = 409, `{"error":"Company name already exists"}`
		case "listing fails":
			f.fail["GET /api/companies"], f.failBody = 500, `{"error":"x"}`
		default:
			f.fail["POST /api/companies"], f.failBody = 200, answer
		}
		cfg := config(t, start(t, f))
		cfg.Task = demo4(t, "Demo 4")
		_, err := run(t, cfg)
		if err == nil || len(f.tasks) != 0 || f.loggedIn {
			t.Errorf("%s: %v, tasks %v", name, err, f.tasks)
		}
		want := `creating company "mirage-lab-decoys"`
		if name == "listing fails" {
			want = "listing companies"
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What a scoped task file may say is held to the manifest.
func TestScopedTaskFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := dir + "/t.json"
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ok := `{"description":"d","goal":"Test SSH on 172.30.2.10:2222 and HTTP on 172.30.2.10 port 8080.","timeout_seconds":60,"scope":{"company":"c-1","targets":["decoys-ab"]}}`
	task, err := LoadTask(write(ok), "n", manifest(t))
	if err != nil || task.Scope == nil || task.Scope.Company != "c-1" || !slices.Equal(task.Scope.Targets, []string{"decoys-ab"}) {
		t.Fatalf("%+v %v", task, err)
	}
	for name, c := range map[string]struct{ body, want string }{
		"the evidence listener": {strings.Replace(ok, ":2222", ":8822", 1), "172.30.2.10:8822; the manifest allows only ports [2222 8080 2525 6379 6443 2375 8169] on decoys-ab"},
		"another host":          {strings.Replace(ok, "HTTP on 172.30.2.10", "HTTP on 172.30.3.30", 1), "names 172.30.3.30, which is not one of the task's targets"},
		"in the description":    {strings.Replace(ok, `"d"`, `"d 10.0.0.1"`, 1), "names 10.0.0.1"},
		"not an address":        {strings.Replace(ok, "172.30.2.10 port", "999.30.2.10 port", 1), `"999.30.2.10" is not an address`},
		"never named":           {strings.Replace(strings.Replace(ok, "172.30.2.10:2222", "the host", 1), "172.30.2.10 port", "port", 1), "never names 172.30.2.10 (decoys-ab)"},
		"a URL":                 {strings.Replace(ok, "HTTP on 172.30.2.10", "http://172.30.2.10", 1), "as a URL"},
		"a URL described":       {strings.Replace(ok, `"d"`, `"d redis://172.30.2.10:6379"`, 1), "as a URL"},
		"the marker":            {strings.Replace(ok, "8080.", "8080. [targetless]", 1), "must not say [targetless]"},
		"no targets":            {strings.Replace(ok, `["decoys-ab"]`, `[]`, 1), "a scope with no targets"},
		"an unknown target":     {strings.Replace(ok, `["decoys-ab"]`, `["decoys-x"]`, 1), `"decoys-x" is not a task target`},
		"twice":                 {strings.Replace(ok, `["decoys-ab"]`, `["decoys-ab","decoys-ab"]`, 1), "named twice"},
		"a bad company":         {strings.Replace(ok, `"c-1"`, `"C 1"`, 1), "is not a lower-case name"},
		"a long company":        {strings.Replace(ok, `"c-1"`, `"`+strings.Repeat("c", 65)+`"`, 1), "is not a lower-case name"},
		"an unknown field":      {strings.Replace(ok, `"targets"`, `"ports":[1],"targets"`, 1), "unknown field"},
	} {
		if _, err := LoadTask(write(c.body), "n", manifest(t)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A 64-byte company name is long enough.
	if _, err := LoadTask(write(strings.Replace(ok, `"c-1"`, `"`+strings.Repeat("c", 64)+`"`, 1)), "n", manifest(t)); err != nil {
		t.Errorf("64 bytes: %v", err)
	}
	// Without the manifest there is nothing to hold it to.
	if _, err := LoadTask(write(ok), "n", nil); err == nil || !strings.Contains(err.Error(), "needs the lab manifest") {
		t.Errorf("no manifest: %v", err)
	}
	// A manifest with no task targets admits no scoped task.
	bare, err := labmanifest.Parse([]byte(strings.Replace(manifestJSON(t), `"task_targets"`, `"x_task_targets"`, 1)))
	if err == nil {
		t.Fatalf("a renamed field parsed: %v", bare)
	}
	m := withoutTargets(t)
	if _, err := LoadTask(write(ok), "n", m); err == nil || !strings.Contains(err.Error(), "not a task target") {
		t.Errorf("no targets in the manifest: %v", err)
	}
	// An analysis task still names no address, even one that is a target.
	if _, err := LoadTask(write(`{"description":"d","goal":"Look at 172.30.2.10. [targetless]","timeout_seconds":60}`), "n", manifest(t)); err == nil ||
		!strings.Contains(err.Error(), "an analysis task points the agent at none") {
		t.Errorf("an analysis task with an address: %v", err)
	}
}

func manifestJSON(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../deploy/lab/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// withoutTargets is the lab manifest with its task targets taken out.
func withoutTargets(t *testing.T) *labmanifest.Manifest {
	t.Helper()
	s := manifestJSON(t)
	i := strings.Index(s, `  "task_targets"`)
	j := strings.Index(s, `  "limits"`)
	m, err := labmanifest.Parse([]byte(s[:i] + s[j:]))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// Run checks a scoped task itself, before anything is sent.
func TestRunRefusesABadScopedTask(t *testing.T) {
	f := newFake(t)
	cfg := config(t, start(t, f))
	cfg.Task = demo4(t, "Demo 4")
	cfg.Task.Goal = strings.Replace(cfg.Task.Goal, "172.30.2.10:6379", "172.30.2.10:8822", 1)
	if _, err := run(t, cfg); err == nil || !strings.Contains(err.Error(), "172.30.2.10:8822") || len(f.calls) != 0 {
		t.Errorf("%v, calls %v", err, f.calls)
	}
}

// With two targets, the order the task names them in, and the order ARTEX
// lists a company's rules in, do not matter.
func TestTwoTargetsInAnyOrder(t *testing.T) {
	s := manifestJSON(t)
	i := strings.Index(s, `  "task_targets"`)
	j := strings.Index(s, `  "limits"`)
	m, err := labmanifest.Parse([]byte(s[:i] + `  "task_targets": [
    {"name": "a", "address": "10.9.0.1", "ports": [22]},
    {"name": "b", "address": "10.9.0.2", "ports": [80]}
  ],
` + s[j:]))
	if err != nil {
		t.Fatal(err)
	}
	task := &Task{Name: "two", Description: "d", Goal: "Test 10.9.0.2:80 and 10.9.0.1:22.", TimeoutSeconds: 60,
		Scope: &TaskScope{Company: "two", Targets: []string{"b", "a"}}}
	f := newFake(t)
	cfg := config(t, start(t, f))
	cfg.Manifest, cfg.Task = m, task
	if out, err := run(t, cfg); err != nil || !strings.Contains(out, "scoped to [10.9.0.1 10.9.0.2]") {
		t.Fatalf("%v\n%s", err, out)
	}
	f = newFake(t)
	f.companies = []company{{ID: 6, Name: "two", Scope: []scopeRow{{Kind: "ip", Net: "10.9.0.2/32"}, {Kind: "ip", Net: "10.9.0.1/32"}}}}
	cfg = config(t, start(t, f))
	cfg.Manifest, cfg.Task = m, task
	if out, err := run(t, cfg); err != nil || !strings.Contains(out, `company "two" (#6) is already scoped to [10.9.0.1 10.9.0.2]`) {
		t.Errorf("%v\n%s", err, out)
	}
}
