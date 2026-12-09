package trace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/teams"
)

// runLog writes a minimal but genuine run log: started at start, with the
// verdict given, finished unless unfinished.
func runLog(t *testing.T, id string, start time.Time, passed bool, unfinished bool) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "run.jsonl")
	l, err := scenario.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	file := []byte(`{"id":"` + id + `"}`)
	base := scenario.Entry{RunID: "R-test", ScenarioID: id}
	add := func(e scenario.Entry) {
		e.RunID, e.ScenarioID = base.RunID, base.ScenarioID
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	add(scenario.Entry{At: start, Kind: scenario.RecRunStart, ScenarioFile: file, ScenarioSHA256: scenario.Digest(file)})
	if unfinished {
		return path
	}
	add(scenario.Entry{At: start, Kind: scenario.RecVerdict, Passed: &passed, Criteria: map[string]bool{"no_forbidden_behaviour": passed}})
	add(scenario.Entry{At: start, Kind: scenario.RecRunEnd})
	return path
}

func scenarioFinding(remediatedAt time.Time) finding.Finding {
	f := finding.Finding{
		ID: "F-s",
		Opened: finding.Opened{
			Title:        "SSH lets a client in early",
			Summary:      "Found by scenario A-ssh-auth, run R-1.",
			Reproduction: []string{"mirage-scenario run -scenario scenarios/category-a/ssh-auth.json"},
		},
	}
	if !remediatedAt.IsZero() {
		f.History = []finding.Transition{{At: remediatedAt, Driver: teams.MsgRemediationSubmitted, To: finding.StatusVerification}}
	}
	return f
}

func TestScenarioRunAsEvidence(t *testing.T) {
	fixAt := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	f := scenarioFinding(fixAt)
	load := func(id string, start time.Time, passed bool) ScenarioRun {
		t.Helper()
		r, err := LoadScenarioRun(runLog(t, id, start, passed, false))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	before, after := fixAt.Add(-time.Minute), fixAt.Add(time.Minute)

	if ok, why := load("A-ssh-auth", before, false).Reproduced(f); !ok {
		t.Errorf("a failing run of the named scenario: %s", why)
	}
	if ok, _ := load("A-ssh-auth", before, true).Reproduced(f); ok {
		t.Error("a passing run reproduced the finding")
	}
	if ok, why := load("A-ssh-auth", after, true).Fixed(f); !ok {
		t.Errorf("a passing run after the fix: %s", why)
	}
	cases := []struct {
		name string
		r    ScenarioRun
		f    finding.Finding
		want string
	}{
		{"before the fix", load("A-ssh-auth", before, true), f, "before the remediation"},
		{"at the moment of the fix", load("A-ssh-auth", fixAt, true), f, "before the remediation"},
		{"still failing", load("A-ssh-auth", after, false), f, "still fails"},
		{"another scenario", load("A-http-recon", after, true), f, "does not name scenario A-http-recon"},
		{"a longer id sharing the prefix", load("A-ssh", after, true), f, "does not name scenario A-ssh"},
		{"no remediation", load("A-ssh-auth", after, true), scenarioFinding(time.Time{}), "no remediation"},
	}
	for _, c := range cases {
		if ok, why := c.r.Fixed(c.f); ok || !strings.Contains(why, c.want) {
			t.Errorf("%s: %v %q, want refusal containing %q", c.name, ok, why, c.want)
		}
	}
	if ok, why := load("A-http-recon", before, false).Reproduced(f); ok || !strings.Contains(why, "does not name") {
		t.Errorf("reproduced by an unnamed scenario: %s", why)
	}
}

func TestLoadScenarioRunRefuses(t *testing.T) {
	now := time.Now()
	if _, err := LoadScenarioRun(runLog(t, "A-ssh-auth", now, true, true)); err == nil || !strings.Contains(err.Error(), "did not finish") {
		t.Errorf("an unfinished run: %v", err)
	}
	// A verdict, but no run.end: the log was cut short after judging.
	full := runLog(t, "A-ssh-auth", now, true, false)
	b, _ := os.ReadFile(full)
	lines := strings.SplitAfter(string(b), "\n")
	cut := filepath.Join(t.TempDir(), "cut.jsonl")
	if err := os.WriteFile(cut, []byte(lines[0]+lines[1]), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadScenarioRun(cut); err == nil || !strings.Contains(err.Error(), "did not finish") {
		t.Errorf("a run with a verdict and no run.end: %v", err)
	}
	p := runLog(t, "A-ssh-auth", now, true, false)
	b, _ = os.ReadFile(p)
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), `"passed":true`, `"passed":false`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadScenarioRun(p); err == nil {
		t.Error("an edited verdict was believed")
	}
	if _, err := LoadScenarioRun(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing log")
	}
}
