package console

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/correlate"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/teams"
)

var t0 = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

// Values an attacker or agent controls, and one the console must never show.
const (
	hostileUser  = `<script>alert("user")</script>`
	hostileCmd   = `cat /etc/passwd"><img src=x onerror=alert(1)>`
	hostileTitle = `<b onmouseover=alert(2)>title</b>`
	// A synthetic password, built at runtime so no credential-shaped
	// literal sits in the source.
	passwordPrefix = "never-shown-"
)

type lab struct {
	dir, evidence, findings, runs string
	ev                            *evidence.Store
	password                      string
	pin                           finding.EvidencePin
}

func newLab(t *testing.T) *lab {
	t.Helper()
	dir := t.TempDir()
	l := &lab{dir: dir, evidence: filepath.Join(dir, "evidence.jsonl"), findings: filepath.Join(dir, "findings.jsonl"), runs: filepath.Join(dir, "runs"),
		password: passwordPrefix + strings.Repeat("x", 6)}
	var err error
	if l.ev, err = evidence.Open(l.evidence); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.ev.Close() })
	add := func(at time.Duration, svc, sess, from string, kind event.Kind, d map[string]string) evidence.Record {
		rec, err := l.ev.Append(event.Event{At: t0.Add(at), Service: svc, SessionID: sess, RemoteAddr: from, Kind: kind, Detail: d})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	add(1*time.Second, "ssh", "s-1", "127.0.0.1:40001", event.KindSessionOpen, nil)
	add(2*time.Second, "ssh", "s-1", "127.0.0.1:40001", event.KindAuthAttempt, map[string]string{"method": "password", "user": hostileUser, "password": l.password, "accepted": "true"})
	add(3*time.Second, "ssh", "s-1", "127.0.0.1:40001", event.KindSessionExec, map[string]string{"command": hostileCmd})
	add(4*time.Second, "http", "h-1", "203.0.113.9:5555", event.KindSessionInput, map[string]string{"method": "GET", "target": "/.env", "line": "GET /.env HTTP/1.1"})
	last := add(5*time.Second, "ssh", "s-1", "127.0.0.1:40001", event.KindSessionClose, nil)

	// One run made s-1.
	if err := os.MkdirAll(l.runs, 0o700); err != nil {
		t.Fatal(err)
	}
	rl, err := scenario.Create(filepath.Join(l.runs, "run-1.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	file := []byte(`{"id":"A-ssh-auth"}`)
	yes := true
	for _, e := range []scenario.Entry{
		{At: t0, Kind: scenario.RecRunStart, ScenarioFile: file, ScenarioSHA256: scenario.Digest(file)},
		{At: t0, Kind: scenario.RecStep, Step: "c", StepKind: "connect", Conn: "a", LocalAddr: "127.0.0.1:40001"},
		{At: t0.Add(6 * time.Second), Kind: scenario.RecVerdict, Passed: &yes},
		{At: t0.Add(6 * time.Second), Kind: scenario.RecRunEnd},
	} {
		e.RunID, e.ScenarioID = "R-1", "A-ssh-auth"
		if err := rl.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	rl.Close()

	fs, err := finding.Open(l.findings)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	pin := finding.EvidencePin{SessionIDs: []string{"s-1"}, FirstSeq: 1, LastSeq: 5, HeadSeq: last.Seq, Head: last.Hash}
	l.pin = pin
	if _, err := fs.Submit(teams.RoleResearch, finding.Opened{Title: hostileTitle, Summary: "s", Severity: finding.SeverityHigh, Component: "internal/emulator/sshpot", Evidence: pin}); err != nil {
		t.Fatal(err)
	}
	low, err := fs.Submit(teams.RoleResearch, finding.Opened{Title: "a low one", Summary: "s", Severity: finding.SeverityLow, Component: "internal/emulator/httppot", Evidence: pin})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Advance(low, teams.RoleQA, teams.MsgTestRequest, ""); err != nil {
		t.Fatal(err)
	}
	// A rejected finding, high as it is, is not outstanding.
	rej, err := fs.Submit(teams.RoleResearch, finding.Opened{Title: "rejected and not outstanding", Summary: "s", Severity: finding.SeverityHigh, Component: "internal/emulator/sshpot", Evidence: pin})
	if err != nil {
		t.Fatal(err)
	}
	for _, mt := range []teams.MessageType{teams.MsgTestRequest, teams.MsgTestResult} {
		if _, err := fs.Advance(rej, teams.RoleQA, mt, ""); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func (l *lab) server(t *testing.T) *Server {
	t.Helper()
	s, err := New(Config{Evidence: l.evidence, Findings: l.findings, Runs: l.runs}, netip.MustParseAddrPort("127.0.0.1:8790"), func() time.Time { return t0.Add(time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func get(t *testing.T, h http.Handler, method, path, host string) (*http.Response, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	req.Host = host
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	res := w.Result()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

const host = "127.0.0.1:8790"

func TestTheViewsShowTheLogs(t *testing.T) {
	l := newLab(t)
	s := l.server(t)
	res, body := get(t, s, "GET", "/", host)
	if res.StatusCode != 200 {
		t.Fatalf("overview: %d\n%s", res.StatusCode, body)
	}
	for _, want := range []string{"Adversarial security overview", "2 decoy service(s)", "5 records, chain intact",
		"Not observed", "A-ssh-auth", "pass", "Outstanding findings: 2, of which 1 critical or high",
		"Team 2, research (research)", "Team 1, QA (qa)", `class="serious"`} {
		if !strings.Contains(body, want) {
			t.Errorf("overview has no %q", want)
		}
	}
	res, body = get(t, s, "GET", "/honeypot", host)
	if res.StatusCode != 200 {
		t.Fatalf("honeypot: %d", res.StatusCode)
	}
	for _, want := range []string{"Honeypot intelligence", "<code>ssh</code>", "<code>http</code>", "run <code>R-1</code>", "no run",
		"<code>203.0.113.9</code>", "GET /.env HTTP/1.1", "1 attempt(s), accepted", "The latest 5 records"} {
		if !strings.Contains(body, want) {
			t.Errorf("honeypot has no %q", want)
		}
	}
	// Newest first.
	if strings.Index(body, "session.close") > strings.Index(body, "session.open") {
		t.Error("the timeline is not newest first")
	}
}

// What attackers and agents sent is shown as text, never as markup, and no
// password reaches any page.
func TestHostileValuesAreDataAndPasswordsNeverShow(t *testing.T) {
	l := newLab(t)
	s := l.server(t)
	for _, path := range []string{"/", "/honeypot"} {
		_, body := get(t, s, "GET", path, host)
		for _, raw := range []string{"<script>", "<img", "<b onmouseover"} {
			if strings.Contains(body, raw) {
				t.Errorf("%s holds raw %q", path, raw)
			}
		}
		if strings.Contains(body, passwordPrefix) {
			t.Errorf("%s shows a password", path)
		}
	}
	_, body := get(t, s, "GET", "/honeypot", host)
	if !strings.Contains(body, "&lt;script&gt;alert(&#34;user&#34;)&lt;/script&gt;") {
		t.Error("the hostile user name is not shown escaped")
	}
	if !strings.Contains(body, "cat /etc/passwd&#34;&gt;&lt;img src=x onerror=alert(1)&gt;") {
		t.Error("the hostile command is not shown escaped")
	}
	_, body = get(t, s, "GET", "/", host)
	if !strings.Contains(body, "&lt;b onmouseover=alert(2)&gt;title&lt;/b&gt;") {
		t.Error("the hostile finding title is not shown escaped")
	}
}

func TestTheServerOnlyReadsForLoopback(t *testing.T) {
	l := newLab(t)
	s := l.server(t)
	for _, h := range []string{"localhost:8790", "[::1]:8790", "127.0.0.1:8790", "LOCALHOST:8790"} {
		if res, _ := get(t, s, "GET", "/", h); res.StatusCode != 200 {
			t.Errorf("Host %s: %d", h, res.StatusCode)
		}
	}
	// DNS rebinding: someone else's name, pointed at 127.0.0.1.
	for _, h := range []string{"evil.example:8790", "127.0.0.1:9999", "localhost", "127.0.0.1.nip.io:8790", ""} {
		if res, _ := get(t, s, "GET", "/", h); res.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("Host %q: %d", h, res.StatusCode)
		}
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH", "OPTIONS"} {
		if res, _ := get(t, s, m, "/", host); res.StatusCode != http.StatusMethodNotAllowed || res.Header.Get("Allow") != "GET, HEAD" {
			t.Errorf("%s: %d", m, res.StatusCode)
		}
	}
	if res, body := get(t, s, "HEAD", "/", host); res.StatusCode != 200 || body != "" {
		t.Errorf("HEAD: %d %q", res.StatusCode, body)
	}
	if res, _ := get(t, s, "GET", "/?x=1", host); res.StatusCode != http.StatusBadRequest {
		t.Errorf("a query: %d", res.StatusCode)
	}
	for _, p := range []string{"/nope", "/static/", "/static/../templates/layout.html", "/templates/layout.html"} {
		if res, _ := get(t, s, "GET", p, host); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
	res, css := get(t, s, "GET", "/static/console.css", host)
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/css") || !strings.Contains(css, "--bg") {
		t.Errorf("stylesheet: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	// Every answer, refusals included, carries the headers.
	for _, path := range []string{"/", "/nope"} {
		res, body := get(t, s, "GET", path, host)
		h := res.Header
		if csp := h.Get("Content-Security-Policy"); csp != CSP || !strings.HasPrefix(csp, "default-src 'none';") || strings.Contains(csp, "script") ||
			strings.Contains(csp, "unsafe") || !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "form-action 'none'") || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" ||
			h.Get("Referrer-Policy") != "no-referrer" || h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s headers: %v", path, h)
		}
		if strings.Contains(body, "<script") || strings.Contains(body, "style=") || strings.Contains(body, "<form") {
			t.Errorf("%s holds script, inline style or a form", path)
		}
	}
	if res, _ := get(t, s, "GET", "/", "evil.example:8790"); res.Header.Get("Content-Security-Policy") != CSP {
		t.Error("a refused Host has no CSP")
	}

	for _, addr := range []string{"127.0.0.1:8790", "[::1]:8790", "127.0.0.2:1"} {
		if _, err := CheckListen(addr); err != nil {
			t.Errorf("CheckListen(%s): %v", addr, err)
		}
	}
	for _, addr := range []string{"0.0.0.0:8790", "[::]:8790", "192.168.1.10:8790", "172.30.4.10:8790", "localhost:8790", "127.0.0.1", "127.0.0.1:0"} {
		if _, err := CheckListen(addr); err == nil {
			t.Errorf("CheckListen accepted %s", addr)
		}
	}
	if _, err := New(Config{}, netip.MustParseAddrPort(host), nil); err == nil {
		t.Error("New without an evidence log")
	}
}

// The pages follow the logs as they grow, and a log that stops verifying
// takes everything off the page but the reason.
func TestTheConsoleFollowsTheLogs(t *testing.T) {
	l := newLab(t)
	s := l.server(t)
	if _, body := get(t, s, "GET", "/honeypot", host); !strings.Contains(body, "The latest 5 records") {
		t.Fatal("first read")
	}
	if _, err := l.ev.Append(event.Event{At: t0.Add(time.Minute), Service: "redis", SessionID: "r-1", RemoteAddr: "203.0.113.7:1", Kind: event.KindSessionOpen}); err != nil {
		t.Fatal(err)
	}
	if _, body := get(t, s, "GET", "/honeypot", host); !strings.Contains(body, "The latest 6 records") || !strings.Contains(body, "<code>redis</code>") {
		t.Error("the console did not follow the evidence log")
	}
	l.ev.Close()
	data, _ := os.ReadFile(l.evidence)
	if err := os.WriteFile(l.evidence, []byte(strings.Replace(string(data), `"/.env"`, `"/.envy"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	res, body := get(t, s, "GET", "/", host)
	if res.StatusCode != http.StatusInternalServerError || !strings.Contains(body, "A log does not verify") || !strings.Contains(body, "the evidence log evidence.jsonl does not verify") {
		t.Errorf("an edited evidence log: %d\n%s", res.StatusCode, body)
	}
	if strings.Contains(body, "Outstanding findings") || strings.Contains(body, "/.env") {
		t.Error("a page built from a log that does not verify")
	}
}

func TestTeams(t *testing.T) {
	at := t0
	fs := []finding.Finding{{SubmittedBy: teams.RoleResearch, CreatedAt: at,
		History: []finding.Transition{{At: at.Add(time.Minute), Actor: teams.RoleQA}, {At: at.Add(2 * time.Minute), Actor: teams.RoleRemediation}, {At: at.Add(3 * time.Minute), Actor: "someone"}}}}
	got := Teams(fs)
	want := []string{"Team 1, QA (qa)", "Team 2, research (research)", "Team 3, remediation (remediation)", "someone"}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i := range want {
		if got[i].Role != want[i] || got[i].Actions != 1 {
			t.Errorf("%d: %+v", i, got[i])
		}
	}
}

// Every optional branch of the views renders: html/template only finds a
// wrong field name when it executes one.
func TestEveryBranchRenders(t *testing.T) {
	l := newLab(t)
	s := l.server(t)
	snap, err := Build(Config{Evidence: l.evidence, Findings: l.findings, Runs: l.runs}, t0)
	if err != nil {
		t.Fatal(err)
	}
	r := &snap.Report
	r.Problems = []string{"run R-9 cites an evidence head this log does not hold"}
	r.Runs = append(r.Runs, correlate.Run{RunID: "R-2", ScenarioID: "B-anonymous-surface", Finished: true, Passed: false, LabManifestSHA256: strings.Repeat("ab", 32)},
		correlate.Run{RunID: "R-3", ScenarioID: "A-unfinished"})
	r.ObserverLog = &correlate.ObserverRef{LogRef: correlate.LogRef{Name: "observer.jsonl", Records: 9, Head: strings.Repeat("cd", 32)},
		Manifests: []string{strings.Repeat("ab", 32)}, Commits: []string{strings.Repeat("5967e8f0", 5)}, Batches: 3, Gaps: []string{"activity 4..6"}, Refused: []uint64{7}}
	r.ARTEX = &correlate.ARTEX{Tasks: make([]correlate.ARTEXTask, 2), Findings: make([]correlate.ARTEXFinding, 1)}
	r.Trails = []correlate.Trail{{Credential: "web/env-admin", GivenCount: 3},
		{Credential: "web/env-sftp", UsedCount: 2, Used: []correlate.Handling{{Seq: 41, Service: "ssh", Source: "10.0.0.9", After: 40, SameSource: true}, {Seq: 77}}},
		{Credential: "web/env-smtp", UsedCount: 1, Used: []correlate.Handling{{Seq: 51, Service: "smtp", Source: "10.0.0.8", After: 50}}},
		{Credential: "docker/reports-db", UsedCount: 1, Used: []correlate.Handling{{Seq: 61, Service: "mysql", Source: "172.30.2.50", ARTEXTask: "9", After: 60, SameSource: true}}}}
	base := r.Sessions[0]
	for _, mod := range []func(*correlate.Session){
		func(x *correlate.Session) { x.Run, x.Candidates = "", []string{"R-1", "R-2"} },
		func(x *correlate.Session) { x.Run, x.ARTEXTask = "", "task-7" },
		func(x *correlate.Session) { x.Run, x.TaskCandidates = "", []string{"task-7", "task-8"} },
		func(x *correlate.Session) { x.Run, x.FromSandbox = "", true },
	} {
		x := base
		mod(&x)
		r.Sessions = append(r.Sessions, x)
	}
	want := map[string][]string{
		"/": {"1 problem(s): the logs disagree", "cites an evidence head", "Observed, incomplete", "<code>observer.jsonl</code>: 9 records, 3 batch(es), gaps <code>activity 4..6</code>",
			"1 refused", "<code>5967e8f05967e8f0</code>", "2 ARTEX task(s), 1 finding(s) of its own", "ARTEX lab", `<span class="bad">fail</span>`,
			"Active or stopped: <code>A-unfinished</code>", `<span class="warn">no verdict</span>`},
		"/honeypot": {"ambiguous", "ARTEX task <code>task-7</code>", "ARTEX tasks <code>task-7</code> <code>task-8</code> (ambiguous)", "ARTEX's sandbox, no task",
			`<code>web/env-admin</code></td><td>3</td><td>0</td><td><span class="muted">not seen</span>`, "<td>ssh, record 41, from <code>10.0.0.9</code>, given it in record 40</td>",
			"<td>smtp, record 51, from <code>10.0.0.8</code>, given to another source in record 50</td>",
			"<td>mysql, record 61, from <code>172.30.2.50</code> (ARTEX task <code>9</code>), given it in record 60</td>"},
	}
	for path, wants := range want {
		status, body, err := s.render(s.tmpl[path], path, snap, nil)
		if err != nil || status != 200 {
			t.Fatalf("%s: %d %v", path, status, err)
		}
		for _, w := range wants {
			if !strings.Contains(string(body), w) {
				t.Errorf("%s has no %q", path, w)
			}
		}
	}
	// Refused batches alone make it incomplete; a complete log is not.
	r.ObserverLog.Gaps = nil
	if _, body, _ := s.render(s.tmpl["/"], "/", snap, nil); !strings.Contains(string(body), "Observed, incomplete") {
		t.Error("refused batches alone are not shown as incomplete")
	}
	r.ObserverLog.Refused = nil
	_, body, _ := s.render(s.tmpl["/"], "/", snap, nil)
	if !strings.Contains(string(body), `<p class="big">Observed</p>`) {
		t.Error("a complete observer log is not shown as observed")
	}
}

func netipHost() netip.AddrPort { return netip.MustParseAddrPort(host) }
