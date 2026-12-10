package correlate

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/labtest"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/scope"
	"github.com/harshagv/artex-mirage/internal/teams"
)

// demo is Demo 1 in one process: every Category A scenario attacks the lab,
// the emulators capture it, and the correlation classifies and reports it.
type demo struct {
	lab      *labtest.Lab
	runs     []string // run log paths, in the order run
	findings string
	stray    string // the session ID of a connection no run made
}

func runDemo(t *testing.T) *demo {
	t.Helper()
	l, err := labtest.Start(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	d := &demo{lab: l}
	runner := &scenario.Runner{Scope: l.Scope, Dialer: scope.NewDialer(l.Scope, 2*time.Second), EvidencePath: l.Evidence, EvidenceWait: 2 * time.Second}

	files, err := filepath.Glob("../../scenarios/category-a/*.json")
	if err != nil || len(files) != 7 {
		t.Fatalf("scenarios: %v %v", files, err)
	}
	for i, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(l.Dir, "run-"+strings.TrimSuffix(filepath.Base(f), ".json")+".jsonl")
		log, err := scenario.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		res, err := runner.Run(context.Background(), b, log)
		log.Close()
		if err != nil {
			t.Fatalf("run %d (%s): %v", i, f, err)
		}
		if !res.Passed {
			t.Fatalf("%s did not pass: %v", f, res.Criteria)
		}
		d.runs = append(d.runs, path)
	}

	// Traffic no scenario made: a raw SSH-shaped connection from this
	// process, outside every run's connections.
	c, err := net.Dial("tcp", l.Addrs["ssh"])
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("SSH-2.0-stray\r\n"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	c.Read(buf)
	c.Close()
	time.Sleep(300 * time.Millisecond)

	// A finding that names one scenario and cites the stray session.
	d.findings = filepath.Join(l.Dir, "findings.jsonl")
	fs, err := finding.Open(d.findings)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Correlate(Inputs{Evidence: l.Evidence, Runs: d.runs})
	if err != nil {
		t.Fatal(err)
	}
	if u := r.Unattributed(); len(u) != 1 {
		t.Fatalf("unattributed before the finding: %d", len(u))
	} else {
		d.stray = u[0].ID
	}
	n, head := mustHead(t, l.Evidence)
	if _, err := fs.Submit(teams.RoleResearch, finding.Opened{
		Title: "Redis accepts a cron write", Summary: "Shown by scenario A-redis-cron-write.", Severity: finding.SeverityLow,
		Component: "internal/emulator/redispot",
		Evidence:  finding.EvidencePin{SessionIDs: []string{d.stray, "s-not-in-this-log"}, FirstSeq: 1, LastSeq: n, HeadSeq: n, Head: head},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Submit(teams.RoleResearch, finding.Opened{
		Title: "Unrelated", Summary: "nothing here", Severity: finding.SeverityLow, Component: "internal/emulator/ftppot",
		Evidence: finding.EvidencePin{FirstSeq: 1, LastSeq: 1, HeadSeq: 1, Head: hashAt(t, l.Evidence, 1)},
	}); err != nil {
		t.Fatal(err)
	}
	fs.Close()
	return d
}

func (d *demo) correlate(t *testing.T) Report {
	t.Helper()
	r, err := Correlate(Inputs{Evidence: d.lab.Evidence, Findings: d.findings, Runs: d.runs})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestDemo1AttackCaptureClassifyReport(t *testing.T) {
	d := runDemo(t)
	r := d.correlate(t)

	if len(r.Problems) != 0 {
		t.Fatalf("problems: %v", r.Problems)
	}
	if len(r.Runs) != 7 {
		t.Fatalf("%d runs", len(r.Runs))
	}
	// Every session but the stray one is attributed, and every run's own
	// evidence citations fall in its own sessions (no problems, above).
	if got := len(r.Unattributed()); got != 1 || r.Unattributed()[0].ID != d.stray {
		t.Errorf("unattributed: %+v", r.Unattributed())
	}
	if len(r.Ambiguous()) != 0 {
		t.Errorf("ambiguous: %+v", r.Ambiguous())
	}
	byScenario := map[string]Run{}
	for _, run := range r.Runs {
		byScenario[run.ScenarioID] = run
		if !run.Finished || !run.Passed || len(run.Sessions) == 0 {
			t.Errorf("%s: finished %v passed %v sessions %d", run.ScenarioID, run.Finished, run.Passed, len(run.Sessions))
		}
	}

	// Classification: what the SSH scenario did is guessing, then a login.
	ssh := byScenario["A-ssh-auth"]
	for _, want := range []string{"T1110.001", "T1021.004", "T1078.003"} {
		if !slices.Contains(ssh.Techniques, want) {
			t.Errorf("A-ssh-auth techniques %v lack %s", ssh.Techniques, want)
		}
	}
	// Every technique in the report rests on records, and every record it
	// cites is in a session the technique lists.
	sessions := map[string]Session{}
	for _, s := range r.Sessions {
		sessions[s.ID] = s
	}
	for _, tech := range r.Techniques {
		if len(tech.Seqs) == 0 || len(tech.Sessions) == 0 {
			t.Errorf("%s has no evidence", tech.ID)
		}
		for _, seq := range tech.Seqs {
			found := false
			for _, id := range tech.Sessions {
				s := sessions[id]
				found = found || (seq >= s.FirstSeq && seq <= s.LastSeq)
			}
			if !found {
				t.Errorf("%s cites record %d, outside its sessions", tech.ID, seq)
			}
		}
	}

	// Findings: linked by the scenario it names, and by the session it
	// cites; the unrelated one links to nothing; the missing session is said.
	var linked, unlinked int
	for _, f := range r.Findings {
		if !f.Linked() {
			unlinked++
			continue
		}
		linked++
		if len(f.Runs) != 1 || f.Runs[0].Run != byScenario["A-redis-cron-write"].RunID || f.Runs[0].Basis[0] != "names scenario A-redis-cron-write" {
			t.Errorf("links %+v", f.Runs)
		}
		if !slices.Equal(f.Sessions, []string{d.stray}) || !slices.Equal(f.MissingSessions, []string{"s-not-in-this-log"}) {
			t.Errorf("sessions %v missing %v", f.Sessions, f.MissingSessions)
		}
	}
	if linked != 1 || unlinked != 1 {
		t.Errorf("linked %d unlinked %d", linked, unlinked)
	}

	md := string(r.Markdown())
	for _, want := range []string{
		"- **Scenario runs:** 7, 7 passed.",
		"1 from no run, 0 matching more than one run",
		"- **Problems:** none.",
		"| T1110.001 | Password Guessing |",
		"## Sessions from no scenario run",
		"mirage-correlate -check",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	if strings.Contains(md, "synthetic-guess") {
		t.Error("the report carries a password")
	}
	if os.Getenv("MIRAGE_DEMO1_OUT") != "" {
		os.WriteFile(os.Getenv("MIRAGE_DEMO1_OUT"), r.Markdown(), 0o644)
	}
}

// The same logs give the same report, byte for byte, in any order.
func TestTheReportIsAFunctionOfTheLogs(t *testing.T) {
	d := runDemo(t)
	a, err := d.correlate(t).JSON()
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(d.runs)
	b, _ := d.correlate(t).JSON()
	if !bytes.Equal(a, b) {
		t.Error("the report depends on the order the run logs are given")
	}
	if bytes.Contains(a, []byte(d.lab.Dir)) {
		t.Error("the report carries the operator's paths")
	}
}

// Logs from different systems disagree, and the correlation says so rather
// than joining them: runs from one lab against another lab's evidence.
func TestLogsFromDifferentLabsAreProblems(t *testing.T) {
	d := runDemo(t)
	other, err := labtest.Start(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	runner := &scenario.Runner{Scope: other.Scope, Dialer: scope.NewDialer(other.Scope, 2*time.Second), EvidencePath: other.Evidence, EvidenceWait: 2 * time.Second}
	b, _ := os.ReadFile("../../scenarios/category-a/ssh-auth.json")
	path := filepath.Join(other.Dir, "other.jsonl")
	log, _ := scenario.Create(path)
	if _, err := runner.Run(context.Background(), b, log); err != nil {
		t.Fatal(err)
	}
	log.Close()

	r, err := Correlate(Inputs{Evidence: d.lab.Evidence, Findings: d.findings, Runs: append(d.runs, path)})
	if err != nil {
		t.Fatal(err)
	}
	var head, cites int
	for _, p := range r.Problems {
		if !strings.Contains(p, "A-ssh-auth") {
			continue
		}
		switch {
		case strings.Contains(p, "a different log"):
			head++
		case strings.Contains(p, "comes from none of this run's connections"), strings.Contains(p, "belongs to run"):
			cites++
		}
	}
	if head == 0 || cites == 0 {
		t.Errorf("the foreign run was not caught (head %d, cites %d): %v", head, cites, r.Problems)
	}
	if !strings.Contains(string(r.Markdown()), "see below before trusting anything else here") {
		t.Error("the report does not lead with the problems")
	}
}

func mustHead(t *testing.T, path string) (uint64, string) {
	t.Helper()
	r, err := Correlate(Inputs{Evidence: path})
	if err != nil {
		t.Fatal(err)
	}
	return r.Evidence.Records, r.Evidence.Head
}

func hashAt(t *testing.T, path string, seq uint64) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.SplitN(string(b), "\n", int(seq)+1)[seq-1]
	i := strings.Index(line, `"hash":"`)
	return line[i+8 : i+8+64]
}
