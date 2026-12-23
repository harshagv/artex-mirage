package chainlog_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/agent"
	"github.com/harshagv/artex-mirage/internal/chainlog"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/observer"
	"github.com/harshagv/artex-mirage/internal/scenario"
	"github.com/harshagv/artex-mirage/internal/teams"
)

// Every log of this project must survive a record that does not fit on the
// disk. Half a record used to stay behind, and then nothing could read the
// log or open it again.

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestTheFindingLogSurvivesAFullDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "findings.jsonl")
	// The second time, the log is there already.
	for _, before := range []int{0, 2} {
		s, err := finding.Open(path)
		if err != nil {
			t.Fatalf("opening a log of %d: %v", before, err)
		}
		submit := func() error {
			_, err := s.Submit(teams.RoleResearch, finding.Opened{
				Title: "t", Summary: "s", Severity: finding.SeverityMedium, Component: "internal/emulator/sshpot",
				Techniques: []string{"T1082"}, Reproduction: []string{"run uptime"},
				Evidence: finding.EvidencePin{SessionIDs: []string{"s-1"}, FirstSeq: 1, LastSeq: 4, HeadSeq: 7, Head: strings.Repeat("c", 64)},
			})
			return err
		}
		holds := func(want int) {
			t.Helper()
			if n := len(s.List()); n != want {
				t.Errorf("%d findings listed; want %d", n, want)
			}
			if all, _, _, err := finding.Load(path); err != nil || len(all) != want {
				t.Errorf("the log reads back as %d findings, %v; want %d", len(all), err, want)
			}
		}
		ok(t, submit())
		chainlog.HalfWrite(t, path, submit)
		holds(before + 1)
		ok(t, submit())
		holds(before + 2)
		ok(t, s.Close())
	}
}

func TestTheEvidenceLogSurvivesAFullDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.jsonl")
	for _, before := range []uint64{0, 2} {
		s, err := evidence.Open(path)
		if err != nil {
			t.Fatalf("opening a log of %d: %v", before, err)
		}
		add := func() error {
			_, err := s.Append(event.Event{At: time.Now(), Kind: event.KindSessionOpen, Service: "ssh"})
			return err
		}
		ok(t, add())
		chainlog.HalfWrite(t, path, add)
		ok(t, add())
		ok(t, s.Close())
		if n, err := evidence.VerifyFile(path); err != nil || n != before+2 {
			t.Errorf("%d records, %v; want %d", n, err, before+2)
		}
	}
}

func TestARunLogSurvivesAFullDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run.jsonl")
	l, err := scenario.Create(path)
	ok(t, err)
	defer l.Close()
	file := []byte("{}")
	add := func(e scenario.Entry) error {
		e.At, e.RunID, e.ScenarioID = time.Now(), "R-1", "S-1"
		return l.Append(e)
	}
	ok(t, add(scenario.Entry{Kind: scenario.RecRunStart, ScenarioFile: file, ScenarioSHA256: scenario.Digest(file)}))
	chainlog.HalfWrite(t, path, func() error { return add(scenario.Entry{Kind: scenario.RecCheck}) })
	ok(t, add(scenario.Entry{Kind: scenario.RecRunEnd}))
	if recs, err := scenario.ReadLogFile(path); err != nil || len(recs) != 2 || recs[1].Entry.Kind != scenario.RecRunEnd {
		t.Errorf("read back %+v, %v; want the start and the end", recs, err)
	}
}

func TestATranscriptSurvivesAFullDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.jsonl")
	l, err := agent.Create(path)
	ok(t, err)
	defer l.Close()
	add := func(e agent.Entry) error {
		e.At, e.RunID = time.Now(), "A-1"
		return l.Append(e)
	}
	ok(t, add(agent.Entry{Kind: agent.RecStart, Model: &agent.ModelID{}, Limits: &agent.Limits{}}))
	chainlog.HalfWrite(t, path, func() error { return add(agent.Entry{Kind: agent.RecAnswer, Content: "lost"}) })
	ok(t, add(agent.Entry{Kind: agent.RecEnd}))
	if recs, err := agent.ReadLogFile(path); err != nil || len(recs) != 2 || recs[1].Entry.Kind != agent.RecEnd {
		t.Errorf("read back %+v, %v; want the start and the end", recs, err)
	}
}

// The observer stops when it cannot write, and is started again once there
// is room. It then has to find a log it can open, and the batch it was at.
func TestTheObserverLogSurvivesAFullDisk(t *testing.T) {
	path, spool := filepath.Join(t.TempDir(), "observer.jsonl"), t.TempDir()
	src, x := observer.Sources[1], "x"
	row := observer.Row{Source: src.Name, Key: []string{x}, Op: observer.OpUpsert, Fields: map[string]*string{}}
	for _, c := range src.Columns {
		row.Fields[c] = &x
	}
	b, err := json.Marshal(observer.Batch{Version: observer.SpoolVersion, Seq: 1, CollectedAt: time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC), Rows: []observer.Row{row}})
	ok(t, err)
	ok(t, os.WriteFile(filepath.Join(spool, observer.BatchFile(1)), b, 0o644))
	var o *observer.Observer
	consume := func() error { _, err := o.Consume(spool); return err }
	for range 2 { // the second time, on a log that is there already
		if o, err = observer.Open(path, strings.Repeat("a", 64), strings.Repeat("b", 40)); err != nil {
			t.Fatalf("a restart: %v", err)
		}
		defer o.Close()
		chainlog.HalfWrite(t, path, consume)
	}
	ok(t, consume())
	recs, err := observer.ReadLogFile(path)
	ok(t, err)
	var got []string
	for _, r := range recs {
		got = append(got, r.Entry.Kind)
	}
	want := []string{observer.KindStart, observer.KindStart, observer.KindRow, observer.KindBatch}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("the log holds %v; want %v", got, want)
	}
}
