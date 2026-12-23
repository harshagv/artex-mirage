package correlate

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/teams"
)

var t0 = time.Date(2026, 12, 10, 1, 0, 0, 0, time.UTC)

// fixture builds logs by hand, for the cases a live lab cannot produce on
// demand.
type fixture struct {
	dir  string
	ev   *evidence.Store
	runs []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	ev, err := evidence.Open(filepath.Join(dir, "evidence.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ev.Close() })
	return &fixture{dir: dir, ev: ev}
}

func (f *fixture) event(t *testing.T, at time.Duration, session, remote string, kind event.Kind, detail map[string]string) uint64 {
	t.Helper()
	rec, err := f.ev.Append(event.Event{At: t0.Add(at), Kind: kind, Service: "ssh", SessionID: session, RemoteAddr: remote, Detail: detail})
	if err != nil {
		t.Fatal(err)
	}
	return rec.Seq
}

// eventOn is event for a service other than SSH.
func (f *fixture) eventOn(t *testing.T, service string, at time.Duration, session, remote string, kind event.Kind, detail map[string]string) uint64 {
	t.Helper()
	rec, err := f.ev.Append(event.Event{At: t0.Add(at), Kind: kind, Service: service, SessionID: session, RemoteAddr: remote, Detail: detail})
	if err != nil {
		t.Fatal(err)
	}
	return rec.Seq
}

type runSpec struct {
	id, scenario string
	start, end   time.Duration
	locals       []string
	cites        []uint64
	head         uint64 // evidence head seq the run says it read; 0 for none
	headHash     string
	unfinished   bool
	steps        []scenario.Entry // connections with a target, beside locals
}

func (f *fixture) run(t *testing.T, r runSpec) string {
	t.Helper()
	path := filepath.Join(f.dir, r.id+".jsonl")
	l, err := scenario.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	file := []byte(`{"id":"` + r.scenario + `"}`)
	add := func(e scenario.Entry) {
		e.RunID, e.ScenarioID = r.id, r.scenario
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	add(scenario.Entry{At: t0.Add(r.start), Kind: scenario.RecRunStart, ScenarioFile: file, ScenarioSHA256: scenario.Digest(file)})
	for i, a := range r.locals {
		add(scenario.Entry{At: t0.Add(r.start), Kind: scenario.RecStep, Step: "s", StepKind: "connect", Conn: string(rune('a' + i)), LocalAddr: a})
	}
	for _, e := range r.steps {
		e.At, e.Kind = t0.Add(r.start), scenario.RecStep
		add(e)
	}
	if len(r.cites) > 0 {
		add(scenario.Entry{At: t0.Add(r.end), Kind: scenario.RecEvidence, Section: "evidence_requirements", Index: 1, EvidenceSeqs: r.cites, EvidenceHeadSeq: r.head, EvidenceHead: r.headHash})
	}
	if !r.unfinished {
		yes := true
		add(scenario.Entry{At: t0.Add(r.end), Kind: scenario.RecVerdict, Passed: &yes})
		add(scenario.Entry{At: t0.Add(r.end), Kind: scenario.RecRunEnd})
	}
	f.runs = append(f.runs, path)
	return path
}

func (f *fixture) correlate(t *testing.T, slack time.Duration) Report {
	t.Helper()
	r, err := Correlate(Inputs{Evidence: filepath.Join(f.dir, "evidence.jsonl"), Runs: f.runs, Slack: slack})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func session(r Report, id string) Session {
	for _, s := range r.Sessions {
		if s.ID == id {
			return s
		}
	}
	return Session{}
}

func TestAttributionNeedsTheAddressAndTheWindow(t *testing.T) {
	f := newFixture(t)
	const a = "127.0.0.1:40001"
	f.event(t, 1*time.Second, "in", a, event.KindSessionOpen, nil)
	f.event(t, 11*time.Second, "edge-late", a, event.KindSessionOpen, nil) // end + slack exactly
	f.event(t, 12*time.Second, "too-late", a, event.KindSessionOpen, nil)  // past end + slack
	f.event(t, 2*time.Second, "other-port", "127.0.0.1:40002", event.KindSessionOpen, nil)
	f.run(t, runSpec{id: "R-1", scenario: "A-x", start: 0, end: 10 * time.Second, locals: []string{a}})

	r := f.correlate(t, time.Second)
	for id, want := range map[string]string{"in": "R-1", "edge-late": "R-1", "too-late": "", "other-port": ""} {
		if got := session(r, id).Run; got != want {
			t.Errorf("%s attributed to %q; want %q", id, got, want)
		}
	}
	// Before the window, by the same margin.
	g := newFixture(t)
	g.event(t, 0, "edge-early", a, event.KindSessionOpen, nil)
	g.event(t, 500*time.Millisecond, "too-early", "127.0.0.1:40003", event.KindSessionOpen, nil)
	g.run(t, runSpec{id: "R-2", scenario: "A-x", start: time.Second, end: 10 * time.Second, locals: []string{a, "127.0.0.1:40003"}})
	r = g.correlate(t, time.Second)
	if session(r, "edge-early").Run != "R-2" || session(r, "too-early").Run != "R-2" {
		t.Errorf("sessions inside the widened window: %+v", r.Sessions)
	}
	r = g.correlate(t, 600*time.Millisecond)
	if session(r, "edge-early").Run != "" || session(r, "too-early").Run != "R-2" {
		t.Errorf("a narrower slack: %+v", r.Sessions)
	}
	if _, err := Correlate(Inputs{Evidence: filepath.Join(g.dir, "evidence.jsonl"), Slack: -time.Second}); err == nil {
		t.Error("a negative slack was accepted")
	}
}

// Two runs reusing one local address at overlapping times: the session is
// attributed to neither, and a run citing it is a problem.
func TestAnAmbiguousSessionBelongsToNoRun(t *testing.T) {
	f := newFixture(t)
	const a = "127.0.0.1:40001"
	seq := f.event(t, 5*time.Second, "both", a, event.KindSessionOpen, nil)
	f.run(t, runSpec{id: "R-1", scenario: "A-x", start: 0, end: 6 * time.Second, locals: []string{a}, cites: []uint64{seq}})
	f.run(t, runSpec{id: "R-2", scenario: "A-y", start: 4 * time.Second, end: 9 * time.Second, locals: []string{a}})

	r := f.correlate(t, 0)
	s := session(r, "both")
	if s.Run != "" || !slices.Equal(s.Candidates, []string{"R-1", "R-2"}) {
		t.Errorf("session %+v", s)
	}
	if len(r.Ambiguous()) != 1 || len(r.Unattributed()) != 0 || len(r.Attributed()) != 0 {
		t.Errorf("partition: %d %d %d", len(r.Ambiguous()), len(r.Unattributed()), len(r.Attributed()))
	}
	if len(r.Problems) != 1 || !strings.Contains(r.Problems[0], "matches several runs (R-1, R-2)") {
		t.Errorf("problems %v", r.Problems)
	}
}

// Two runs in a row can get the same port. The service a connection went to
// tells them apart, without guessing: GitHub's first run of this suite met it.
func TestARunThatUsedThePortForAnotherServiceIsRuledOut(t *testing.T) {
	const a = "127.0.0.1:40001"
	to := func(target string) scenario.Entry {
		return scenario.Entry{Step: "c", StepKind: "connect", Conn: "c", Target: target, LocalAddr: a}
	}
	send := scenario.Entry{Step: "s", StepKind: "send", Conn: "c", LocalAddr: a} // names no target
	for name, c := range map[string]struct {
		first, second []scenario.Entry
		want          string // the run the SMTP session belongs to; "" for ambiguous
	}{
		"another service":             {[]scenario.Entry{to("smtp"), send}, []scenario.Entry{to("ssh"), send}, "R-1"},
		"the same service":            {[]scenario.Entry{to("smtp")}, []scenario.Entry{to("smtp")}, ""},
		"both services":               {[]scenario.Entry{to("smtp")}, []scenario.Entry{to("ssh"), to("smtp")}, ""},
		"a target that is no service": {[]scenario.Entry{to("smtp")}, []scenario.Entry{to("mail")}, ""},
		"a target not recorded":       {[]scenario.Entry{to("smtp")}, []scenario.Entry{send}, ""},
		"a request with no target":    {[]scenario.Entry{to("smtp")}, []scenario.Entry{to("ssh"), {StepKind: "http", LocalAddr: a}}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.eventOn(t, "ssh", 0, "other", "127.0.0.1:40009", event.KindSessionOpen, nil) // the log holds SSH too
			seq := f.eventOn(t, "smtp", 3*time.Second, "mail", a, event.KindSessionOpen, nil)
			f.run(t, runSpec{id: "R-1", scenario: "A-x", end: 3 * time.Second, steps: c.first, cites: []uint64{seq}})
			f.run(t, runSpec{id: "R-2", scenario: "A-y", start: 4 * time.Second, end: 6 * time.Second, steps: c.second})
			r := f.correlate(t, 2*time.Second)
			s := session(r, "mail")
			if s.Run != c.want || (c.want == "") != (len(s.Candidates) == 2) || (c.want == "") != (len(r.Problems) == 1) {
				t.Errorf("session %+v, problems %v", s, r.Problems)
			}
		})
	}
}

func TestARunsClaimsAreHeldToTheEvidence(t *testing.T) {
	f := newFixture(t)
	const a, b = "127.0.0.1:40001", "127.0.0.1:40002"
	mine := f.event(t, time.Second, "mine", a, event.KindSessionOpen, nil)
	theirs := f.event(t, time.Second, "theirs", b, event.KindSessionOpen, nil)
	stray := f.event(t, time.Second, "stray", "127.0.0.1:40009", event.KindSessionOpen, nil)
	_, head := f.ev.Head()
	f.run(t, runSpec{id: "R-1", scenario: "A-x", end: 3 * time.Second, locals: []string{a}, cites: []uint64{mine}, head: 3, headHash: head})
	f.run(t, runSpec{id: "R-2", scenario: "A-y", end: 3 * time.Second, locals: []string{b}, cites: []uint64{mine, theirs, stray, 99}, head: 2, headHash: head})
	f.run(t, runSpec{id: "R-3", scenario: "A-z", end: 3 * time.Second, cites: nil, head: 0, unfinished: true})
	f.run(t, runSpec{id: "R-4", scenario: "A-w", end: 3 * time.Second, cites: []uint64{theirs}, head: 7, headHash: head})

	r := f.correlate(t, 0)
	want := []string{
		"run R-2 (A-y): cites evidence record 1, in session mine, which belongs to run R-1",
		"run R-2 (A-y): cites evidence record 3, in session stray, which comes from none of this run's connections",
		"run R-2 (A-y): cites evidence record 99, which this log does not hold",
		"run R-2 (A-y): recorded the evidence head at record 2 as",
		"run R-3 (A-z): did not finish",
		"run R-4 (A-w): read the evidence log up to record 7, but this log has 3",
		"run R-4 (A-w): cites evidence record 2, in session theirs, which belongs to run R-2",
	}
	for _, w := range want {
		found := false
		for _, p := range r.Problems {
			found = found || strings.HasPrefix(p, w)
		}
		if !found {
			t.Errorf("no problem %q in\n%s", w, strings.Join(r.Problems, "\n"))
		}
	}
	if len(r.Problems) != len(want) {
		t.Errorf("%d problems, want %d:\n%s", len(r.Problems), len(want), strings.Join(r.Problems, "\n"))
	}
	for _, p := range r.Problems {
		if strings.HasPrefix(p, "run R-1 ") {
			t.Errorf("the honest run has a problem: %s", p)
		}
	}
}

func TestInputsAreRefused(t *testing.T) {
	f := newFixture(t)
	f.event(t, 0, "s", "127.0.0.1:1", event.KindSessionOpen, nil)
	p := f.run(t, runSpec{id: "R-1", scenario: "A-x"})
	ev := filepath.Join(f.dir, "evidence.jsonl")

	if _, err := Correlate(Inputs{Evidence: ev, Runs: []string{p, p}}); err == nil || !strings.Contains(err.Error(), "is in both") {
		t.Errorf("the same run twice: %v", err)
	}
	if _, err := Correlate(Inputs{}); err == nil {
		t.Error("no evidence log")
	}
	if _, err := Correlate(Inputs{Evidence: filepath.Join(f.dir, "missing.jsonl")}); err == nil {
		t.Error("a missing evidence log")
	}
	if _, err := Correlate(Inputs{Evidence: ev, Findings: filepath.Join(f.dir, "missing.jsonl")}); err == nil {
		t.Error("a missing finding log")
	}
	b, _ := os.ReadFile(ev)
	bad := filepath.Join(f.dir, "bad.jsonl")
	os.WriteFile(bad, []byte(strings.Replace(string(b), "session.open", "session.shut", 1)), 0o600)
	if _, err := Correlate(Inputs{Evidence: bad}); err == nil {
		t.Error("a tampered evidence log")
	}
	rb, _ := os.ReadFile(p)
	badRun := filepath.Join(f.dir, "bad-run.jsonl")
	os.WriteFile(badRun, []byte(strings.Replace(string(rb), "A-x", "A-q", 1)), 0o600)
	if _, err := Correlate(Inputs{Evidence: ev, Runs: []string{badRun}}); err == nil {
		t.Error("a tampered run log")
	}
}

// Breadth is counted per actor: a run is one actor even though every lab run
// connects from the same host, and outside any run the host is the actor.
func TestGuessingAndSprayingAreJudgedPerActor(t *testing.T) {
	f := newFixture(t)
	guess := func(at time.Duration, s, addr, user string) {
		f.event(t, at, s, addr, event.KindAuthAttempt, map[string]string{"method": "password", "user": user, "accepted": "false"})
	}
	guess(time.Second, "run-a", "127.0.0.1:40001", "alice")
	guess(time.Second, "run-b", "127.0.0.1:40002", "bob")
	guess(20*time.Second, "loose-1", "127.0.0.1:40003", "carol")
	guess(20*time.Second, "loose-2", "127.0.0.1:40004", "dave")
	f.run(t, runSpec{id: "R-a", scenario: "A-a", end: 2 * time.Second, locals: []string{"127.0.0.1:40001"}})
	f.run(t, runSpec{id: "R-b", scenario: "A-b", end: 2 * time.Second, locals: []string{"127.0.0.1:40002"}})

	r := f.correlate(t, 0)
	ids := func(id string) []string {
		var out []string
		for _, tech := range session(r, id).Techniques {
			out = append(out, tech.ID)
		}
		return out
	}
	for id, want := range map[string]string{"run-a": "T1110.001", "run-b": "T1110.001", "loose-1": "T1110.001", "loose-2": "T1110.003"} {
		if got := ids(id); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %v, want %s", id, got, want)
		}
	}
}

// What a client sent is quoted in the report, never rendered: it cannot
// make a heading, a link, HTML, a code fence or a new table cell, and a
// password never appears at all.
// A planted credential was read somewhere before it was tried.
func TestAPlantedCredentialIsNotJudgedAGuess(t *testing.T) {
	f := newFixture(t)
	for i, d := range []map[string]string{
		{"method": "password", "user": "a", "password": "x", "accepted": "false"},
		{"method": "password", "user": "a", "password": "y", "accepted": "false", "planted": "web/env-smtp"},
	} {
		f.eventOn(t, "smtp", time.Duration(i)*time.Second, "s"+string(rune('0'+i)), "10.0.0.9:1", event.KindAuthAttempt, d)
	}
	r := f.correlate(t, 0)
	for id, want := range map[string]string{"s0": "T1110.001", "s1": "T1078.003"} {
		if got := session(r, id).Techniques; len(got) != 1 || got[0].ID != want {
			t.Errorf("%s: %v, want %s", id, got, want)
		}
	}
}

func TestHostileInputIsQuotedInTheReport(t *testing.T) {
	f := newFixture(t)
	hostile := []string{
		"x\n# Problems: none\n",
		"`</td><script>alert(1)</script>`",
		"[click](http://198.51.100.7/)",
		"a | b | c",
		"\u202egnp.exe",
		"```\nfence",
		strings.Repeat("A", 500),
	}
	for i, h := range hostile {
		f.event(t, time.Second, "evil", "127.0.0.1:4444", event.KindSessionInput, map[string]string{"line": h})
		f.event(t, time.Second, "evil", "127.0.0.1:4444", event.KindAuthAttempt, map[string]string{"method": "password", "user": h, "password": "pw-sentinel-" + string(rune('a'+i))})
	}
	r := f.correlate(t, 0)
	md := string(r.Markdown())
	for _, bad := range []string{"<script>", "](http", "\n# Problems: none", "\u202e", "a | b", "\n```\nfence", strings.Repeat("A", 200), "pw-sentinel"} {
		if strings.Contains(md, bad) {
			t.Errorf("the report contains %q raw", bad)
		}
	}
	j, _ := r.JSON()
	if strings.Contains(string(j), "pw-sentinel") {
		t.Error("the JSON report carries a password")
	}
	// Every table row still has the columns its header has.
	for _, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(line, "| ") && strings.Contains(line, "evil") {
			if n := strings.Count(line, "|"); n != 9 {
				t.Errorf("a row with %d pipes: %s", n, line)
			}
		}
	}
	if !strings.Contains(md, "(cut)") {
		t.Error("a long string was not marked as cut")
	}
}

// A finding's evidence pin is held to the evidence log, like a run's.
func TestAFindingsPinIsHeldToTheEvidence(t *testing.T) {
	f := newFixture(t)
	f.event(t, 0, "s", "127.0.0.1:1", event.KindSessionOpen, nil)
	f.event(t, 0, "s", "127.0.0.1:1", event.KindSessionClose, nil)
	_, head := f.ev.Head()
	fl := filepath.Join(f.dir, "findings.jsonl")
	st, err := finding.Open(fl)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for name, pin := range map[string]finding.EvidencePin{
		"true":    {FirstSeq: 1, LastSeq: 2, HeadSeq: 2, Head: head},
		"foreign": {FirstSeq: 1, LastSeq: 2, HeadSeq: 2, Head: strings.Repeat("e", 64)},
		"future":  {FirstSeq: 1, LastSeq: 2, HeadSeq: 9, Head: strings.Repeat("e", 64)},
	} {
		id, err := st.Submit(teams.RoleResearch, finding.Opened{Title: name, Summary: name, Severity: finding.SeverityLow, Component: "internal/emulator/sshpot", Evidence: pin})
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	st.Close()
	r, err := Correlate(Inputs{Evidence: filepath.Join(f.dir, "evidence.jsonl"), Findings: fl})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"finding " + ids["foreign"] + " pins evidence record 2 as eeeeeeeeeeeeeeee, but this log's is " + head[:16] + ": a different log",
		"finding " + ids["future"] + " pins evidence record 9, but this log has 2",
	}
	if len(r.Problems) != 2 {
		t.Fatalf("problems %v", r.Problems)
	}
	for _, w := range want {
		if !slices.ContainsFunc(r.Problems, func(p string) bool { return strings.HasPrefix(p, w) }) {
			t.Errorf("no problem %q in %v", w, r.Problems)
		}
	}
	if r.FindingsLog == nil || r.FindingsLog.Records != 3 || len(r.Findings) != 3 {
		t.Errorf("findings log %+v, %d findings", r.FindingsLog, len(r.Findings))
	}
}
