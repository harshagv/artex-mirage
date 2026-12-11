package console

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/labmanifest"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/teams"
)

// labCommit matches the commit the observer fixture watched.
var labCommit = strings.Repeat("5967e8f0", 5)

// manifest writes a valid lab manifest and returns its path and digest.
func (l *lab) manifest(t *testing.T) (string, string) {
	t.Helper()
	body := `{"version":1,"environment":"artex-lab","instance":"the console test's lab <i>B</i>",
"authorized_by":"the test","artex_commit":"` + labCommit + `",
"images":{"artex":"artex-lab/artex:` + labCommit[:7] + `"},
"lab_networks":["172.30.3.0/24"],
"endpoints":[{"name":"artex-web","address":"172.30.3.30:8787"}],
"limits":{"max_connections":16,"max_send_bytes":262144,"timeout_seconds":120}}`
	p := filepath.Join(l.dir, "manifest.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := labmanifest.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, m.Digest()
}

// labRun writes an ARTEX lab run log with the given records after its start.
func (l *lab) labRun(t *testing.T, name, id, manifest, commit string, at time.Duration, entries ...scenario.Entry) {
	t.Helper()
	rl, err := scenario.Create(filepath.Join(l.runs, name))
	if err != nil {
		t.Fatal(err)
	}
	defer rl.Close()
	file := []byte(`{"id":"B-surface","target_environment":"artex-lab"}`)
	start := scenario.Entry{At: t0.Add(at), Kind: scenario.RecRunStart, ScenarioFile: file, ScenarioSHA256: scenario.Digest(file), LabManifestSHA256: manifest, LabCommit: commit}
	for _, e := range append([]scenario.Entry{start}, entries...) {
		e.RunID, e.ScenarioID = id, "B-surface"
		if e.At.IsZero() {
			e.At = t0.Add(at + time.Second)
		}
		if err := rl.Append(e); err != nil {
			t.Fatal(err)
		}
	}
}

func held(b bool) *bool { return &b }

func TestTheARTEXView(t *testing.T) {
	l := newLab(t)
	obs := l.observe(t)
	mpath, digest := l.manifest(t)
	refused := "out of scope: path \"/admin\" is outside the target's http rule [/api/public]"
	l.labRun(t, "lab-1.jsonl", "R-L1", digest, labCommit, 100*time.Second,
		scenario.Entry{Kind: scenario.RecStep, Step: "probe", StepKind: "http", Target: "artex-web", Error: refused},
		scenario.Entry{Kind: scenario.RecCheck, Section: "expected_behaviour", Index: 1, Held: held(true)},
		scenario.Entry{Kind: scenario.RecCheck, Section: "forbidden_behaviour", Index: 1, Held: held(false)},
		scenario.Entry{Kind: scenario.RecEvidence, Section: "evidence_requirements", Index: 1, Held: held(true)},
		scenario.Entry{Kind: scenario.RecEvidence, Section: "evidence_requirements", Index: 2, Held: held(false)},
		scenario.Entry{Kind: scenario.RecVerdict, Passed: held(false), Detail: "stopped: " + refused},
		scenario.Entry{Kind: scenario.RecRunEnd},
	)
	other := strings.Repeat("cd", 32)
	l.labRun(t, "lab-2.jsonl", "R-L2", other, labCommit, 200*time.Second,
		scenario.Entry{Kind: scenario.RecStep, Step: "get", StepKind: "http", Target: "artex-web", Error: "connection refused"},
		scenario.Entry{Kind: scenario.RecEvidence, Section: "evidence_requirements", Index: 1, Held: held(true)},
		scenario.Entry{Kind: scenario.RecEvidence, Section: "evidence_requirements", Index: 2, Held: held(true)},
		scenario.Entry{Kind: scenario.RecVerdict, Passed: held(true)},
		scenario.Entry{Kind: scenario.RecRunEnd},
	)
	l.labRun(t, "lab-3.jsonl", "R-L3", digest, labCommit, 300*time.Second)
	// The right manifest, but another ARTEX commit.
	l.labRun(t, "lab-4.jsonl", "R-L4", digest, strings.Repeat("e", 40), 400*time.Second)
	// A run that judged ARTEX and failed: no reason on its verdict.
	l.labRun(t, "lab-5.jsonl", "R-L5", digest, labCommit, 500*time.Second,
		scenario.Entry{Kind: scenario.RecCheck, Section: "forbidden_behaviour", Index: 1, Held: held(false)},
		scenario.Entry{Kind: scenario.RecVerdict, Passed: held(false)},
		scenario.Entry{Kind: scenario.RecRunEnd},
	)

	fs, err := finding.Open(l.findings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Submit(teams.RoleResearch, finding.Opened{Title: "lab <u>finding</u>", Summary: "s", Severity: finding.SeverityCritical, Component: "server", Target: finding.TargetARTEXLab, Evidence: l.pin}); err != nil {
		t.Fatal(err)
	}
	fs.Close()

	s, err := New(Config{Evidence: l.evidence, Findings: l.findings, Runs: l.runs, Observer: obs, Sandbox: []string{sandbox}, LabManifest: mpath}, netipHost(), nil)
	if err != nil {
		t.Fatal(err)
	}
	res, body := get(t, s, "GET", "/artex", host)
	if res.StatusCode != 200 {
		t.Fatalf("%d\n%s", res.StatusCode, body)
	}

	status := section(t, body, "<h2>ARTEX lab status", "<h2>Adversarial scenarios")
	for _, w := range []string{"Manifest <code>" + digest[:16] + "</code>", "ARTEX commit <code>5967e8f05967e8f0</code>", "the console test&#39;s lab &lt;i&gt;B&lt;/i&gt;",
		"<code>artex-web</code> at <code>172.30.3.30:8787</code>", "16 connections, 262144 bytes sent, 120 s per run",
		`<li class="ok">✓ run R-L1 (B-surface) was admitted under this manifest and commit</li>`,
		`<li class="bad">✗ run R-L2 (B-surface) was admitted under manifest cdcdcdcdcdcdcdcd and ARTEX commit 5967e8f05967e8f0, not this one</li>`,
		`<li class="bad">✗ the observer also ran under manifest abababababababab, not this one</li>`,
		`<li class="ok">✓ the observer watched this ARTEX commit</li>`,
		`<li class="bad">✗ run R-L4 (B-surface) was admitted under manifest ` + digest[:16] + ` and ARTEX commit eeeeeeeeeeeeeeee, not this one</li>`,
		"2 batch(es), the last at 20", `<span class="bad">1 refused</span>`} {
		if !strings.Contains(status, w) {
			t.Errorf("lab status has no %q", w)
		}
	}

	runs := section(t, body, "<h2>Adversarial scenarios", "<h2>Detection effectiveness")
	r1 := section(t, runs, "<code>R-L1</code>", "</tr>")
	// R-L1 stopped at a scope refusal before it judged ARTEX: inconclusive,
	// not a failure (since the engine's inconclusive verdict).
	for _, w := range []string{`class="warn">inconclusive`, "<td>1/1</td><td>0/1</td><td>1/2</td>", "stopped: out of scope: path &#34;/admin&#34;"} {
		if !strings.Contains(r1, w) {
			t.Errorf("R-L1 row has no %q: %s", w, r1)
		}
	}
	if strings.Contains(r1, `class="bad">fail`) {
		t.Errorf("R-L1, which stopped short, is shown as a failure: %s", r1)
	}
	if r5 := section(t, runs, "<code>R-L5</code>", "</tr>"); !strings.Contains(r5, `class="bad">fail`) || strings.Contains(r5, "inconclusive") {
		t.Errorf("R-L5, which judged ARTEX and failed: %s", r5)
	}
	// The overview's scenario table says the same, from the correlation.
	if res, home := get(t, s, "GET", "/", host); res.StatusCode != 200 {
		t.Errorf("overview: %d", res.StatusCode)
	} else {
		if r := section(t, home, "<code>R-L1</code>", "</tr>"); !strings.Contains(r, `class="warn">inconclusive`) || strings.Contains(r, `class="bad">fail`) {
			t.Errorf("overview R-L1: %s", r)
		}
		if r := section(t, home, "<code>R-L5</code>", "</tr>"); !strings.Contains(r, `class="bad">fail`) {
			t.Errorf("overview R-L5: %s", r)
		}
	}
	if r3 := section(t, runs, "<code>R-L3</code>", "</tr>"); !strings.Contains(r3, "active or stopped, no verdict") || !strings.Contains(r3, "<td>—</td>") {
		t.Errorf("R-L3: %s", r3)
	}
	if strings.Contains(runs, "<code>R-1</code>") {
		t.Error("a honeypot run is listed against the ARTEX lab")
	}

	det := section(t, body, "<h2>Detection effectiveness", "<h2>Blocked")
	for _, w := range []string{"Against the honeypot lab</h3><p class=\"big\">none set", "Against the ARTEX lab</h3><p class=\"big\">3 of 4 (75%)", "<code>R-1</code>", "<td>honeypot</td><td>none set</td>"} {
		if !strings.Contains(det, w) {
			t.Errorf("detection has no %q", w)
		}
	}

	ref := rowsOf(t, body, "<h2>Blocked", "<h2>Evidence integrity")
	if len(ref) != 1 || !strings.Contains(ref[0], "<code>R-L1</code>") || !strings.Contains(ref[0], "<code>probe</code> (http)") || !strings.Contains(ref[0], "outside the target&#39;s http rule") {
		t.Errorf("refusals: %v", ref)
	}

	integ := section(t, body, "<h2>Evidence integrity", "<h2>Identified")
	for _, w := range []string{"evidence log <code>evidence.jsonl</code>", "finding log <code>findings.jsonl</code>", "run log <code>lab-1.jsonl</code>", "run log <code>run-1.jsonl</code>", "observer log <code>observer.jsonl</code>"} {
		if !strings.Contains(integ, w) {
			t.Errorf("integrity has no %q", w)
		}
	}
	// The page follows the manifest when it changes.
	data, _ := os.ReadFile(mpath)
	if err := os.WriteFile(mpath, []byte(strings.Replace(string(data), "the console test", "the changed console test", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, again := get(t, s, "GET", "/artex", host); !strings.Contains(again, "the changed console test") {
		t.Error("the console did not follow the lab manifest")
	}
	vul := section(t, body, "<h2>Identified", "</main>")
	if !strings.Contains(vul, "lab &lt;u&gt;finding&lt;/u&gt;") || !strings.Contains(vul, `class="serious"`) || strings.Contains(vul, "a low one") {
		t.Errorf("vulnerabilities:\n%s", vul)
	}
}

func TestTheARTEXViewWithoutALab(t *testing.T) {
	l := newLab(t)
	s := l.server(t)
	_, body := get(t, s, "GET", "/artex", host)
	for _, w := range []string{"No lab manifest was given", "Not observed: no observer log was given", "No run against the ARTEX lab yet", "No action has been refused", "None identified."} {
		if !strings.Contains(body, w) {
			t.Errorf("no %q", w)
		}
	}
	if strings.Contains(body, "<ul class=\"checks\"><li class=\"bad\"") {
		t.Error("checks without a manifest")
	}
}

func TestBadRunLogsAndManifests(t *testing.T) {
	l := newLab(t)
	bad := filepath.Join(l.dir, "bad-manifest.json")
	_ = os.WriteFile(bad, []byte(`{"version":1,"environment":"production"}`), 0o600)
	s, _ := New(Config{Evidence: l.evidence, Runs: l.runs, LabManifest: bad}, netipHost(), nil)
	if res, body := get(t, s, "GET", "/artex", host); res.StatusCode != 500 || !strings.Contains(body, "the lab manifest bad-manifest.json") {
		t.Errorf("a bad manifest: %d", res.StatusCode)
	}
	p := filepath.Join(l.runs, "run-1.jsonl")
	data, _ := os.ReadFile(p)
	_ = os.WriteFile(p, []byte(strings.Replace(string(data), "127.0.0.1:40001", "127.0.0.1:40002", 1)), 0o600)
	s, _ = New(Config{Evidence: l.evidence, Runs: l.runs}, netipHost(), nil)
	if res, body := get(t, s, "GET", "/artex", host); res.StatusCode != 500 || !strings.Contains(body, "the run log run-1.jsonl does not verify") {
		t.Errorf("an edited run log: %d\n%s", res.StatusCode, body)
	}
}

func TestTally(t *testing.T) {
	var x Tally
	if x.String() != "none set" || x.Short() != "—" {
		t.Error(x.String(), x.Short())
	}
	x.Add(true)
	x.Add(false)
	x.Add(true)
	if x.String() != "2 of 3 (66%)" || x.Short() != "2/3" {
		t.Error(x.String(), x.Short())
	}
}

func TestLastObserved(t *testing.T) {
	s := &Snapshot{}
	if !s.LastObserved().IsZero() {
		t.Error("never observed")
	}
	s.Observer = []ObserverEvent{{Kind: "batch", At: t0.Add(time.Minute)}, {Kind: "gap", At: t0.Add(time.Hour)}, {Kind: "batch", At: t0.Add(2 * time.Minute)}, {Kind: "batch", At: t0}}
	if got := s.LastObserved(); !got.Equal(t0.Add(2 * time.Minute)) {
		t.Errorf("last observed %v", got)
	}
}
