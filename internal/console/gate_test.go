package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// gateDir writes a gate directory: readiness.json with the given totals,
// and test.json from the lines.
func gateDir(t *testing.T, totals GateTotals, lines ...string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), ".qa")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	rd, _ := json.Marshal(map[string]any{"verdict": "READY", "generated_at": "2026-12-11T01:00:00Z", "base_rev": "652890f",
		"head_rev": "7ad0b02-dirty", "suite_fingerprint": "5e2dc63156709c52", "totals": totals})
	if err := os.WriteFile(filepath.Join(dir, "readiness.json"), rd, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "test.json"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func ev(action, pkg, test string) string {
	b, _ := json.Marshal(map[string]string{"Action": action, "Package": module + pkg, "Test": test})
	if test == "" {
		b, _ = json.Marshal(map[string]string{"Action": action, "Package": module + pkg})
	}
	return string(b)
}

func goodGate(t *testing.T, totals GateTotals) string {
	return gateDir(t, totals,
		ev("start", "internal/agentauth", ""),
		ev("run", "internal/agentauth", "TestTokens"),
		ev("output", "internal/agentauth", "TestTokens"),
		ev("run", "internal/agentauth", "TestTokens/sub"),
		ev("pass", "internal/agentauth", "TestTokens/sub"),
		ev("pass", "internal/agentauth", "TestTokens"),
		ev("run", "internal/agentauth", "TestRevoked"),
		ev("pass", "internal/agentauth", "TestRevoked"),
		ev("pass", "internal/agentauth", ""),
		ev("run", "internal/mcp", "TestGrants"),
		ev("fail", "internal/mcp", "TestGrants"),
		ev("run", "internal/mcp", "Test<img src=x onerror=alert(1)>"),
		ev("skip", "internal/mcp", "Test<img src=x onerror=alert(1)>"),
		ev("fail", "internal/mcp", ""),
		ev("run", "internal/teams", "TestHangs"),
		ev("pass", "internal/evidence", ""),
		ev("run", "internal/evidence", "TestChain"),
		ev("pass", "internal/evidence", "TestChain"),
		// test.json is untrusted: a package can claim to pass while a test
		// in it failed or never finished. Neither is passed.
		ev("run", "internal/scope", "TestFailsInside"),
		ev("fail", "internal/scope", "TestFailsInside"),
		ev("pass", "internal/scope", ""),
		ev("run", "internal/observer", "TestNeverEnds"),
		ev("pass", "internal/observer", ""),
	)
}

// The totals test.json records above.
var goodTotals = GateTotals{Packages: 5, Tests: 8, Passed: 3, Failed: 2, Skipped: 1, Incomplete: 2}

func gateServer(t *testing.T, l *lab, dir string) *Server {
	t.Helper()
	s, err := New(Config{Evidence: l.evidence, Findings: l.findings, Runs: l.runs, Gate: dir}, netipHost(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestTheGateIsShownUnverified(t *testing.T) {
	l := newLab(t)
	dir := goodGate(t, goodTotals)
	s := gateServer(t, l, dir)
	res, body := get(t, s, "GET", "/artex", host)
	if res.StatusCode != 200 {
		t.Fatalf("%d\n%s", res.StatusCode, body)
	}
	g := section(t, body, "<h2>Test results from the release gate", "<h2>Identified")
	for _, w := range []string{`<div class="unverified">`, "<strong>Unverified.</strong>", "Nothing chains or signs them",
		"Directory <code>.qa</code>: verdict <strong>READY</strong>, generated 2026-12-11 01:00:00Z, head <code>7ad0b02</code> <span class=\"warn\">with uncommitted changes</span> against base <code>652890f</code>",
		"8 tests in 5 packages: 3 passed, 2 failed, 1 skipped.",
		"<h3>Agent permission test results</h3>", "<h3>Evidence integrity test results</h3>", "<h3>Scope enforcement test results</h3>",
		"Test&lt;img src=x onerror=alert(1)&gt;"} {
		if !strings.Contains(g, w) {
			t.Errorf("the gate section has no %q", w)
		}
	}
	if strings.Contains(g, "The gate's two files disagree") {
		t.Error("files that agree are said to disagree")
	}
	if strings.Contains(body, "<img") || strings.Contains(g, "TestTokens/sub") {
		t.Error("a raw test name, or a subtest, is on the page")
	}
	row := func(pkg string) string { return section(t, g, "<code>"+pkg+"</code>", "</tr>") }
	for pkg, want := range map[string][]string{
		"internal/agentauth":  {`</code></td><td><span class="ok">passed</span></td>`, "<td>2</td><td>0</td><td>0</td><td>0</td>", "2 test(s)"},
		"internal/mcp":        {`</code></td><td><span class="bad">fail</span></td>`, "<td>0</td><td>1</td><td>1</td><td>0</td>", `<span class="bad">fail</span> <code>TestGrants</code>`},
		"internal/teams":      {`</code></td><td><span class="bad">did not finish</span></td>`, "<td>0</td><td>0</td><td>0</td><td>1</td>"},
		"internal/capability": {`</code></td><td><span class="bad">not in the gate's run</span></td>`, "<td>—</td>"},
		"internal/evidence":   {`</code></td><td><span class="ok">passed</span></td>`, "1 test(s)"},
		"internal/scope":      {`</code></td><td><span class="bad">the run says passed, but a test in it did not</span></td>`, "<td>0</td><td>1</td><td>0</td><td>0</td>"},
		"internal/observer":   {`</code></td><td><span class="bad">the run says passed, but a test in it did not</span></td>`, "<td>0</td><td>0</td><td>0</td><td>1</td>"},
	} {
		r := row(pkg)
		for _, w := range want {
			if !strings.Contains(r, w) {
				t.Errorf("%s row has no %q: %s", pkg, w, r)
			}
		}
		if bad := !strings.Contains(r, `<td><span class="ok">passed</span></td>`); bad != strings.Contains(g, `<tr class="alarmrow"><td><code>`+pkg+`</code>`) {
			t.Errorf("%s marked wrong", pkg)
		}
	}
	// The other views carry no gate section.
	if _, ov := get(t, s, "GET", "/", host); strings.Contains(ov, "Unverified.") {
		t.Error("the overview shows the gate")
	}
}

func TestTheGateFilesMustAgree(t *testing.T) {
	l := newLab(t)
	off := goodTotals
	off.Tests, off.Failed, off.Packages = 9, 0, 48
	_, body := get(t, gateServer(t, l, goodGate(t, off)), "GET", "/artex", host)
	for _, w := range []string{"The gate's two files disagree", "readiness.json says 48 packages, test.json records 5",
		"readiness.json says 9 tests, test.json records 8", "readiness.json says 0 failed, test.json records 2"} {
		if !strings.Contains(body, w) {
			t.Errorf("no %q", w)
		}
	}
	if strings.Contains(body, "says 3 passed") {
		t.Error("an agreeing count is listed")
	}
}

// A gate that cannot be read takes down its own section, never the page.
func TestABadGateTakesDownOnlyItsSection(t *testing.T) {
	l := newLab(t)
	cases := map[string]func(dir string){
		"no such file":                  func(dir string) { os.Remove(filepath.Join(dir, "readiness.json")) },
		"readiness.json: invalid":       func(dir string) { os.WriteFile(filepath.Join(dir, "readiness.json"), []byte("{"), 0o600) },
		"readiness.json has no verdict": func(dir string) { os.WriteFile(filepath.Join(dir, "readiness.json"), []byte("{}"), 0o600) },
		"test.json line 2":              func(dir string) { os.WriteFile(filepath.Join(dir, "test.json"), []byte("{}\n{\n"), 0o600) },
		"test.json: no such file":       func(dir string) { os.Remove(filepath.Join(dir, "test.json")) },
	}
	for want, breakIt := range cases {
		dir := goodGate(t, goodTotals)
		breakIt(dir)
		res, body := get(t, gateServer(t, l, dir), "GET", "/artex", host)
		g := section(t, body, "<h2>Test results from the release gate", "<h2>Identified")
		w := want
		if want == "readiness.json: invalid" {
			w = "readiness.json: unexpected end of JSON input"
		}
		if want == "test.json: no such file" {
			w = "test.json: no such file"
		}
		if res.StatusCode != 200 || !strings.Contains(g, "The gate's files could not be read") || !strings.Contains(g, w) {
			t.Errorf("%s: %d\n%s", want, res.StatusCode, g)
		}
		if !strings.Contains(body, "<h2>Evidence integrity</h2>") {
			t.Errorf("%s took down the page", want)
		}
	}
	_, body := get(t, l.server(t), "GET", "/artex", host)
	if !strings.Contains(body, "No gate directory was given.") {
		t.Error("no gate is not said")
	}
}

func TestTheGateIsBounded(t *testing.T) {
	dir := goodGate(t, goodTotals)
	defer func(f, l int) { maxGateFile, maxGateLine = f, l }(maxGateFile, maxGateLine)
	maxGateFile = 100
	if _, err := readGate(dir); err == nil || !strings.Contains(err.Error(), "is over 100 bytes") {
		t.Errorf("an oversized file: %v", err)
	}
	maxGateFile, maxGateLine = 64<<20, 40
	if _, err := readGate(dir); err == nil || !strings.Contains(err.Error(), "token too long") {
		t.Errorf("an oversized line: %v", err)
	}
}

// The section follows the gate's files when a new gate run rewrites them.
func TestTheGateIsFollowed(t *testing.T) {
	l := newLab(t)
	dir := goodGate(t, goodTotals)
	s := gateServer(t, l, dir)
	get(t, s, "GET", "/artex", host)
	rd, _ := os.ReadFile(filepath.Join(dir, "readiness.json"))
	if err := os.WriteFile(filepath.Join(dir, "readiness.json"), []byte(strings.Replace(string(rd), `"READY"`, `"BLOCKED"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, body := get(t, s, "GET", "/artex", host); !strings.Contains(body, "verdict <strong>BLOCKED</strong>") {
		t.Error("the console did not follow the gate")
	}
}
