package correlate

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/observer"
)

// A lab run is observed only if, when it started, the observer's latest
// start was under the manifest that admitted it.
func TestTheObserverMustRunUnderTheRunsManifestWhenItStarts(t *testing.T) {
	manifestC := strings.Repeat("c", 64)
	ref := &ObserverRef{Manifests: []string{manifestA, manifestB},
		starts: []observerStart{{at: t0, manifest: manifestA}, {at: t0.Add(100 * time.Second), manifest: manifestB}}}
	run := func(id, m string, at time.Duration) Run {
		return Run{RunID: id, ScenarioID: "B-x", LabManifestSHA256: m, Started: t0.Add(at)}
	}
	runs := []Run{
		run("R-before", manifestA, -10*time.Second),
		run("R-ok-a", manifestA, 50*time.Second),
		run("R-stale", manifestB, 50*time.Second),
		run("R-at-restart", manifestB, 100*time.Second),
		run("R-ok-b", manifestB, 150*time.Second),
		run("R-left", manifestA, 150*time.Second),
		run("R-never", manifestC, 150*time.Second),
		{RunID: "R-honeypot", ScenarioID: "A-x", Started: t0.Add(-time.Hour)},
	}
	got := checkLabRuns(runs, ref)
	want := []string{
		"run R-before (B-x) was admitted by lab manifest " + manifestA[:16] + ", which the observer ran under only after the run started",
		"run R-stale (B-x) was admitted by lab manifest " + manifestB[:16] + ", but the observer was running under " + manifestA[:16] + " when it started",
		"run R-left (B-x) was admitted by lab manifest " + manifestA[:16] + ", but the observer was running under " + manifestB[:16] + " when it started",
		"run R-never (B-x) was admitted by lab manifest " + manifestC[:16] + ", which the observer never ran under",
	}
	if len(got) != len(want) {
		t.Fatalf("problems %q", got)
	}
	for i, w := range want {
		if !strings.HasPrefix(got[i], w) {
			t.Errorf("problem %d: %q, want %q...", i, got[i], w)
		}
	}
}

// Each start is read from the log with its time and manifest, in order.
func TestTheObserversStartsAreRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "observer.jsonl")
	for _, s := range []observerStart{{at: t0, manifest: manifestA}, {at: t0.Add(100 * time.Second), manifest: manifestB}} {
		o, err := observer.OpenAt(path, s.manifest, commit, func() time.Time { return s.at })
		if err != nil {
			t.Fatal(err)
		}
		o.Close()
	}
	ref, _, _, _, err := loadObserver(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(ref.starts) != 2 || !ref.starts[0].at.Equal(t0) || ref.starts[0].manifest != manifestA ||
		!ref.starts[1].at.Equal(t0.Add(100*time.Second)) || ref.starts[1].manifest != manifestB {
		t.Errorf("starts %+v", ref.starts)
	}
}
