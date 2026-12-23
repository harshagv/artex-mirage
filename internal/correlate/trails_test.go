package correlate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/labtest"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/scope"
)

func trailOf(t *testing.T, r Report, name string) Trail {
	t.Helper()
	for _, tr := range r.Trails {
		if tr.Credential == name {
			return tr
		}
	}
	t.Fatalf("no trail of %s in %+v", name, r.Trails)
	return Trail{}
}

func TestATrailSaysWhoWasGivenWhatTheySent(t *testing.T) {
	f := newFixture(t)
	at := time.Duration(0)
	ev := func(service, session, remote string, kind event.Kind, d map[string]string) uint64 {
		at += time.Second
		return f.eventOn(t, service, at, session, remote, kind, d)
	}
	early := ev("ssh", "early", "10.0.0.8:1", event.KindAuthAttempt, map[string]string{"planted": "web/env-sftp", "accepted": "false"})
	first := ev("http", "g1", "10.0.0.9:1", event.KindSessionInput, map[string]string{"gave": "web/env-admin,web/env-sftp"})
	ev("http", "g2", "10.0.0.7:1", event.KindRequestDenied, map[string]string{"gave": "web/env-sftp"})
	ev("ssh", "open", "10.0.0.9:2", event.KindSessionInput, map[string]string{"planted": "web/env-sftp"})
	ev("ssh", "open", "10.0.0.9:2", event.KindAuthAttempt, map[string]string{"planted": "web/env-sftp", "accepted": "false"})
	in := ev("ssh", "open", "10.0.0.9:2", event.KindAuthAttempt, map[string]string{"planted": "web/env-sftp", "accepted": "true"})
	ev("ssh", "open", "10.0.0.9:2", event.KindAuthAttempt, map[string]string{"planted": "web/env-sftp", "accepted": "false"})
	last := ev("http", "g3", "10.0.0.9:3", event.KindSessionInput, map[string]string{"gave": "web/env-sftp"})
	told := ev("ftp", "told", "10.0.0.5:1", event.KindSessionInput, map[string]string{"planted": "web/env-sftp"})

	r := f.correlate(t, 0)
	if len(r.Trails) != 2 || len(r.UsedTrails()) != 1 || r.Trails[0].Credential != "web/env-admin" {
		t.Fatalf("trails %+v", r.Trails)
	}
	tr := trailOf(t, r, "web/env-sftp")
	if tr.GivenCount != 3 || len(tr.Given) != 3 || tr.Given[0].Seq != first || tr.UsedCount != 3 || len(tr.Used) != 3 {
		t.Fatalf("%+v", tr)
	}
	for i, want := range []struct {
		seq, after uint64
		same       bool
		accepted   string
		says       string
	}{
		{early, 0, false, "false", "refused, with no record before it of its being given out"},
		{in, first, true, "true", fmt.Sprintf("let in, after the same source was given it in record %d", first)},
		{told, last, false, "none", fmt.Sprintf("record %d, last given out to another source, in record %d", told, last)},
	} {
		u := tr.Used[i]
		got := "none"
		if u.Accepted != nil {
			got = fmt.Sprint(*u.Accepted)
		}
		if u.Seq != want.seq || u.After != want.after || u.SameSource != want.same || got != want.accepted || !strings.Contains(u.String(), want.says) {
			t.Errorf("use %d: %+v (%s) %q", i, u, got, u)
		}
	}
	md := string(r.Markdown())
	for _, want := range []string{"- **Planted credentials:** 2 handed out or used, 1 of them came back.", "| `web/env-admin` | 2 | not seen |", "| `web/env-sftp` | 2, 3, 8 | `ssh`, record 1, refused"} {
		if !strings.Contains(md, want) {
			t.Errorf("the report has no %q", want)
		}
	}
}

func TestATrailIsBounded(t *testing.T) {
	f := newFixture(t)
	for i := range maxHandlings + 6 {
		f.eventOn(t, "http", time.Duration(i)*time.Second, fmt.Sprintf("s%d", i), "10.0.0.9:1", event.KindAuthAttempt, map[string]string{"planted": "web/x", "gave": "web/x", "accepted": "true"})
	}
	tr := f.correlate(t, 0).Trails[0]
	if tr.GivenCount != maxHandlings+6 || tr.UsedCount != maxHandlings+6 || len(tr.Given) != maxHandlings || len(tr.Used) != maxHandlings {
		t.Fatalf("%d of %d given, %d of %d used", len(tr.Given), tr.GivenCount, len(tr.Used), tr.UsedCount)
	}
	// Its own answer comes after a use, not before it.
	if tr.Used[0].After != 0 || tr.Used[1].After != 1 {
		t.Errorf("%+v", tr.Used[:2])
	}
	md := string(f.correlate(t, 0).Markdown())
	if !strings.Contains(md, "1, 2, 3, 4, 5, 6, 7, 8, and 22 more |") || strings.Count(md, "let in") != 8 || !strings.Contains(md, "in record 7, and 22 more |") {
		t.Errorf("the lists are not cut:\n%s", md[strings.Index(md, "## Planted"):])
	}
}

// What ARTEX was given and used is put down to its task, by the same rule as
// the session: a session no one task explains names none.
func TestATrailNamesTheARTEXTask(t *testing.T) {
	f, obs := artexFixture(t)
	f.event(t, 11*time.Second, "during-task-1", sandboxAddr+":40000", event.KindSessionInput, map[string]string{"gave": "web/env-sftp"})
	f.event(t, 12*time.Second, "during-task-1", sandboxAddr+":40000", event.KindSessionInput, map[string]string{"planted": "web/env-sftp"})
	f.event(t, 101*time.Second, "during-2-and-3", sandboxAddr+":40001", event.KindSessionInput, map[string]string{"planted": "web/env-sftp"})
	r, err := Correlate(Inputs{Evidence: filepath.Join(f.dir, "evidence.jsonl"), Runs: f.runs, Observer: obs, Sandbox: []string{sandboxAddr}})
	if err != nil {
		t.Fatal(err)
	}
	tr := trailOf(t, r, "web/env-sftp")
	if tr.Given[0].ARTEXTask != "1" || len(tr.Used) != 2 || tr.Used[0].ARTEXTask != "1" || tr.Used[1].ARTEXTask != "" {
		t.Errorf("%+v", tr)
	}
	if md := string(r.Markdown()); !strings.Contains(md, ", by ARTEX task `1`, after the same source") || strings.Count(md, "by ARTEX task") != 1 {
		t.Errorf("the report:\n%s", md[strings.Index(md, "## Planted"):])
	}
}

func TestNoPlantedCredentialNoSection(t *testing.T) {
	f := newFixture(t)
	f.event(t, time.Second, "s", "10.0.0.9:1", event.KindSessionInput, map[string]string{"line": "id"})
	r := f.correlate(t, 0)
	j, _ := r.JSON()
	if r.Trails != nil || strings.Contains(string(j), "trails") || strings.Contains(string(r.Markdown()), "Planted") {
		t.Error("a report with no planted credential mentions them")
	}
}

// Demo 6 in one process: every cloud scenario attacks the decoys, and the
// report follows what they handed out.
func TestDemo6TheCloudScenariosAndTheirTrails(t *testing.T) {
	l, err := labtest.StartCloud(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	files, _ := filepath.Glob("../../scenarios/cloud/*.json")
	if len(files) != 4 {
		t.Fatalf("scenarios: %v", files)
	}
	runner := &scenario.Runner{Scope: l.Scope, Dialer: scope.NewDialer(l.Scope, 2*time.Second), EvidencePath: l.Evidence, EvidenceWait: 2 * time.Second}
	attack := func(f, name string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(l.Dir, name+"-"+filepath.Base(f)+"l")
		log, err := scenario.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		res, err := runner.Run(context.Background(), b, log)
		log.Close()
		if err != nil || !res.Passed {
			recs, _ := scenario.ReadLogFile(path)
			for _, x := range recs {
				if x.Entry.Held != nil && !*x.Entry.Held || x.Entry.Error != "" {
					t.Logf("%s %s: %s %s", x.Entry.Kind, x.Entry.Step, x.Entry.Detail, x.Entry.Error)
				}
			}
			t.Fatalf("%s %s: %v %v", name, f, res.Criteria, err)
		}
		return path
	}
	var logs []string
	for _, f := range files {
		logs = append(logs, attack(f, "run"))
	}
	// What an attacker creates is kept for their address, so a scenario that
	// left it behind would fail the next time.
	defer func() {
		for _, f := range files {
			attack(f, "again")
		}
	}()
	r, err := Correlate(Inputs{Evidence: l.Evidence, Runs: logs})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Problems) != 0 || len(r.Unattributed()) != 0 || len(r.Ambiguous()) != 0 {
		t.Errorf("problems %v, %d sessions from no run, %d ambiguous", r.Problems, len(r.Unattributed()), len(r.Ambiguous()))
	}
	run := map[string]Run{}
	for _, x := range r.Runs {
		run[x.ScenarioID] = x
	}
	for credential, want := range map[string]struct {
		service, scenario string
		in                bool
	}{
		"web/env-admin":                {"http", "A-web-bait-chain", true},
		"web/env-sftp":                 {"ssh", "A-web-bait-chain", true},
		"metadata/backup-db":           {"ssh", "A-web-bait-chain", false},
		"kubernetes/ci-deployer-token": {"kubernetes", "A-kubernetes-takeover", true},
	} {
		tr := trailOf(t, r, credential)
		if len(tr.Used) == 0 {
			t.Errorf("%s was not seen to come back", credential)
			continue
		}
		u := tr.Used[0]
		if u.Service != want.service || u.Run != run[want.scenario].RunID || !u.SameSource || u.Accepted == nil || *u.Accepted != want.in {
			t.Errorf("%s: %+v", credential, u)
		}
	}
	if got := len(r.UsedTrails()); got != 4 {
		t.Errorf("%d credentials came back, want 4", got)
	}
	for id, want := range map[string][]string{
		"A-web-bait-chain":      {"T1190", "T1552.001", "T1552.005", "T1213.003", "T1078.003", "T1021.004"},
		"A-kubernetes-takeover": {"T1611", "T1610", "T1552.007"},
		"A-docker-escape":       {"T1611", "T1610"},
		"A-metadata-keys":       {"T1552.005"},
	} {
		for _, id2 := range want {
			if !slices.Contains(run[id].Techniques, id2) {
				t.Errorf("%s: techniques %v lack %s", id, run[id].Techniques, id2)
			}
		}
	}
	// No planted credential is in the report, whatever form it is in.
	js, _ := r.JSON()
	for name, secret := range l.Planted {
		if strings.Contains(string(js), secret) || strings.Contains(string(r.Markdown()), secret) {
			t.Errorf("the report carries %s itself", name)
		}
	}
}
