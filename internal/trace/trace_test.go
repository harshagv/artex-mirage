package trace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/readiness"
	"github.com/harshagv/artex-mirage/internal/teams"
	"github.com/harshagv/artex-mirage/internal/testintegrity"
)

var commitID = strings.Repeat("a", 40)

const component = "internal/emulator/sshpot"

func commitMsg(trailers ...string) []byte {
	msg := commitID + "\nfix(sshpot): do the identification exchange ourselves\n\n" +
		"x/crypto's readVersion skips non-SSH lines by design.\n\n"
	for _, t := range trailers {
		msg += "Finding: " + t + "\n"
	}
	return []byte(msg)
}

const files = "internal/emulator/sshpot/ident.go\ninternal/emulator/sshpot/ssh.go\n"

func remediated(id string, r finding.Remediation) finding.Finding {
	return finding.Finding{
		ID:     id,
		Status: finding.StatusVerification,
		Opened: finding.Opened{Title: "SSH emulator distinguishable from OpenSSH: an HTTP request on the SSH port", Component: component},
		History: []finding.Transition{{
			At: time.Now(), From: finding.StatusRemediation, To: finding.StatusVerification,
			Actor: teams.RoleRemediation, Driver: teams.MsgRemediationSubmitted, Remediation: &r,
		}},
	}
}

func TestParseCommit(t *testing.T) {
	c, err := ParseCommit(commitMsg("F-abc", "F-def", "F-abc"), []byte(files))
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != commitID || c.Subject != "fix(sshpot): do the identification exchange ourselves" {
		t.Errorf("id %s subject %q", c.ID, c.Subject)
	}
	if strings.Join(c.Findings, ",") != "F-abc,F-def" {
		t.Errorf("findings = %v; want each once, in order", c.Findings)
	}
	if strings.Contains(c.Body, "Finding:") || !strings.Contains(c.Body, "readVersion") {
		t.Errorf("body = %q", c.Body)
	}
	if len(c.Files) != 2 {
		t.Errorf("files = %v", c.Files)
	}
	r := c.Remediation()
	if err := r.Validate(component); err != nil {
		t.Errorf("a commit's own record does not validate: %v", err)
	}

	for name, in := range map[string][2]string{
		"no id":          {"fix\n\nbody", files},
		"short id":       {"1595375\nfix", files},
		"no subject":     {commitID + "\n\nbody", files},
		"no files":       {string(commitMsg("F-a")), "\n"},
		"trailer inline": {commitID + "\nfix Finding: F-x", ""},
	} {
		if _, err := ParseCommit([]byte(in[0]), []byte(in[1])); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A trailer must be the whole line: prose that mentions one is not one.
	c, _ = ParseCommit([]byte(commitID+"\nfix\n\nsee Finding: F-x for context\n"), []byte(files))
	if len(c.Findings) != 0 {
		t.Errorf("a mention became a trailer: %v", c.Findings)
	}
}

func TestCheck(t *testing.T) {
	c, _ := ParseCommit(commitMsg("F-1"), []byte(files))
	good := c.Remediation()
	if p := Check(remediated("F-1", good), c); len(p) != 0 {
		t.Fatalf("a true record failed: %v", p)
	}

	cases := map[string]struct {
		f    finding.Finding
		c    string // files the commit really changed
		want string
	}{
		"not named by the commit": {remediated("F-2", good), files, `no "Finding: F-2" trailer`},
		"another commit": {remediated("F-1", func() finding.Remediation {
			r := good
			r.Commit = strings.Repeat("b", 40)
			return r
		}()), files, "names commit bbbb"},
		"claims a file the commit did not change": {remediated("F-1", func() finding.Remediation {
			r := good
			r.FilesChanged = append([]string{component + "/shell.go"}, r.FilesChanged...)
			return r
		}()), files, "claims internal/emulator/sshpot/shell.go"},
		"hides a test the commit changed": {remediated("F-1", good), files + component + "/ssh_test.go\n", "ssh_test.go, which the record does not mention"},
		"no record":                       {finding.Finding{ID: "F-1"}, files, "no remediation record"},
	}
	for name, tc := range cases {
		cc, err := ParseCommit(commitMsg("F-1"), []byte(tc.c))
		if err != nil {
			t.Fatal(err)
		}
		p := strings.Join(Check(tc.f, cc), "; ")
		if !strings.Contains(p, tc.want) {
			t.Errorf("%s: problems %q; want one containing %q", name, p, tc.want)
		}
	}
	// The hidden test is also refused by the record rules applied to the
	// commit's real files, not only reported as unmentioned.
	cc, _ := ParseCommit(commitMsg("F-1"), []byte(files+component+"/ssh_test.go\n"))
	if p := strings.Join(Check(remediated("F-1", good), cc), "; "); !strings.Contains(p, "Team 1's tests") {
		t.Errorf("problems %q; want the test rule", p)
	}
}

func writeRun(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "run.json")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

const title = "SSH emulator distinguishable from OpenSSH: an HTTP request on the SSH port"

func TestProbeRunDecisions(t *testing.T) {
	f := remediated("F-1", finding.Remediation{})
	shows := writeRun(t, `{"target":"emulator","server":"SSH-2.0-x","reference":"SSH-2.0-OpenSSH_10.5",
		"observations":[{"probe":"a","runs":20},{"probe":"b","runs":20}],"candidates":[{"title":"`+title+`"}]}`)
	clean := writeRun(t, `{"target":"emulator","server":"SSH-2.0-x","reference":"SSH-2.0-OpenSSH_10.5",
		"observations":[{"probe":"a","runs":20},{"probe":"b","runs":20}],"candidates":[]}`)
	once := writeRun(t, `{"target":"emulator","server":"SSH-2.0-x","reference":"SSH-2.0-OpenSSH_10.5",
		"observations":[{"probe":"a","runs":20},{"probe":"b","runs":1}],"candidates":[]}`)

	r, err := LoadProbeRun(shows)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := r.Reproduced(f); !ok {
		t.Error("a run showing the finding did not reproduce it")
	}
	if ok, _ := r.Fixed(f); ok {
		t.Error("a run showing the finding verified it as fixed")
	}
	r, _ = LoadProbeRun(clean)
	if ok, why := r.Fixed(f); !ok {
		t.Errorf("a clean 20-run result did not verify: %s", why)
	}
	if ok, _ := r.Reproduced(f); ok {
		t.Error("a clean run reproduced the finding")
	}
	// One probe ran once: an intermittent difference could have hidden.
	r, _ = LoadProbeRun(once)
	if ok, why := r.Fixed(f); ok || !strings.Contains(why, "at least 20") {
		t.Errorf("fixed=%v (%s) on a run with a single-run probe", ok, why)
	}

	for name, body := range map[string]string{
		"no reference":   `{"target":"e","observations":[{"probe":"a","runs":20}]}`,
		"known-filtered": `{"target":"e","reference":"r","novel":[],"observations":[{"probe":"a","runs":20}]}`,
		"no observation": `{"target":"e","reference":"r"}`,
		"not json":       `nope`,
	} {
		if _, err := LoadProbeRun(writeRun(t, body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := LoadProbeRun(writeRun(t, `{"target":"e","reference":"r","novel":null,"observations":[{"probe":"a","runs":20}]}`)); err != nil {
		t.Errorf("an explicit null novel was refused: %v", err)
	}
}

func TestLoadGateReport(t *testing.T) {
	if _, err := LoadGateReport(writeRun(t, `{"verdict":"READY","head_rev":"abc"}`)); err != nil {
		t.Error(err)
	}
	if _, err := LoadGateReport(writeRun(t, `{"head_rev":"abc"}`)); err == nil {
		t.Error("a report with no verdict was accepted")
	}
	if _, err := LoadGateReport(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing report was accepted")
	}
	big := writeRun(t, strings.Repeat(" ", maxInput+1))
	if _, err := LoadGateReport(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("err = %v; want a size refusal", err)
	}
}

func TestGateRuling(t *testing.T) {
	rep := readiness.Report{Verdict: readiness.Ready, HeadRev: "1234567", BaseRev: "89abcde", SuiteFingerprint: "ff", Totals: readiness.Totals{Passed: 400}}
	if clean, why, err := GateRuling(rep); err != nil || !clean || why != "release gate READY at 1234567 against 89abcde: 400 tests passed, 0 failed, no weakening, suite ff" {
		t.Errorf("READY: %v, %q, %v", clean, why, err)
	}
	rep.Waived = []testintegrity.Weakening{{Key: "k1"}, {Key: "k2"}}
	if clean, why, err := GateRuling(rep); err != nil || !clean || !strings.Contains(why, "2 waived weakening(s): k1, k2") {
		t.Errorf("waived: %v, %q, %v", clean, why, err)
	}
	rep.Verdict, rep.Blockers = readiness.NotReady, []readiness.Blocker{{Kind: "test_failed"}, {Kind: "coverage"}}
	if clean, why, err := GateRuling(rep); err != nil || clean || why != "release gate NOT_READY at 1234567: 2 blockers (test_failed, coverage)" {
		t.Errorf("NOT_READY: %v, %q, %v", clean, why, err)
	}
	for _, rev := range []string{"", "1234567-dirty"} {
		rep.HeadRev = rev
		if clean, _, err := GateRuling(rep); err == nil || clean {
			t.Errorf("%q was ruled on", rev)
		}
	}
}
