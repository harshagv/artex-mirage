package scenario

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/labmanifest"
	"github.com/harshagv/artex-mirage/internal/scope"
)

const testManifest = `{"version":1,"environment":"artex-lab","instance":"test lab","authorized_by":"test",
 "artex_commit":"5967e8f081cbcbf94bda2bba83df7dab3eea044c",
 "images":{"artex":"artex-lab/artex:5967e8f"},
 "lab_networks":["172.30.3.0/24","172.30.5.0/24"],
 "endpoints":[{"name":"artex-web","address":"172.30.3.30:8787"}],
 "limits":{"max_connections":4,"max_send_bytes":2048,"timeout_seconds":30}}`

// admissionRunner is a runner whose scope names the ARTEX lab's endpoint, an
// address in the lab that is not an endpoint, and one of A's decoys. Every
// case here is decided before anything is dialled, so nothing is.
func admissionRunner(t *testing.T, withManifest bool) *Runner {
	t.Helper()
	sc, err := scope.Parse([]byte(`{"version":1,"targets":[
		{"name":"artex-web","address":"172.30.3.30:8787","authorized_by":"test","http":{"methods":["GET"],"path_prefixes":["/api/"]}},
		{"name":"artex-db","address":"172.30.3.31:5432","authorized_by":"test"},
		{"name":"http","address":"172.30.2.10:8080","authorized_by":"test","http":{"methods":["GET"],"path_prefixes":["/"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{Scope: sc, Dialer: scope.NewDialer(sc, time.Second)}
	if withManifest {
		if r.Manifest, err = labmanifest.Parse([]byte(testManifest)); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func labScenario(t *testing.T, mutate func(map[string]any)) *Scenario {
	t.Helper()
	sc, err := Parse(minimal(func(m map[string]any) {
		m["id"], m["category"], m["target_environment"] = "B-lab", "B", "artex-lab"
		m["execution_permissions"].(map[string]any)["targets"] = []any{"artex-web"}
		m["steps"] = []any{map[string]any{"id": "get", "kind": "http", "target": "artex-web", "method": "GET", "path": "/api/ready"}}
		if mutate != nil {
			mutate(m)
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func honeypotScenario(t *testing.T, target string) *Scenario {
	t.Helper()
	sc, err := Parse(minimal(func(m map[string]any) {
		m["execution_permissions"].(map[string]any)["targets"] = []any{target}
		m["steps"] = []any{map[string]any{"id": "get", "kind": "http", "target": target, "method": "GET", "path": "/api/ready"}}
	}))
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func TestTheManifestAdmitsOnlyItsEndpoints(t *testing.T) {
	r := admissionRunner(t, true)
	adm, err := r.admit(labScenario(t, nil))
	if err != nil {
		t.Fatalf("the lab's own endpoint: %v", err)
	}
	if adm.manifest != r.Manifest.Digest() || adm.commit != r.Manifest.ARTEXCommit {
		t.Errorf("admission %+v", adm)
	}

	targets := func(names ...any) func(map[string]any) {
		return func(m map[string]any) {
			m["execution_permissions"].(map[string]any)["targets"] = names
			m["steps"] = []any{map[string]any{"id": "c", "kind": "connect", "conn": "c", "target": names[0]}}
			m["expected_behaviour"] = []any{map[string]any{"step": "c", "contains": "x", "why": "w"}}
		}
	}
	perms := func(k string, v int) func(map[string]any) {
		return func(m map[string]any) { m["execution_permissions"].(map[string]any)[k] = v }
	}
	for name, c := range map[string]struct {
		edit func(map[string]any)
		want string
	}{
		"in the lab, not an endpoint": {targets("artex-db"), "not an endpoint"},
		"one of A's decoys":           {targets("http"), "not an endpoint"},
		"an endpoint and a decoy":     {targets("artex-web", "http"), "not an endpoint"},
		"not in the scope":            {targets("elsewhere"), "out of scope"},
		"over the connection limit":   {perms("max_connections", 5), "above the lab's limit"},
		"over the send limit":         {perms("max_send_bytes", 2049), "above the lab's limit"},
		"over the time limit":         {perms("timeout_seconds", 31), "above the lab's limit"},
	} {
		if _, err := r.admit(labScenario(t, c.edit)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}

	// A honeypot scenario may target A's decoys, and never the ARTEX lab.
	if adm, err := r.admit(honeypotScenario(t, "http")); err != nil || adm != (admission{}) {
		t.Errorf("a honeypot scenario at a decoy: %+v %v", adm, err)
	}
	if _, err := r.admit(honeypotScenario(t, "artex-web")); err == nil || !strings.Contains(err.Error(), "inside the ARTEX lab") {
		t.Errorf("a honeypot scenario at ARTEX: %v", err)
	}
	if _, err := r.admit(honeypotScenario(t, "artex-db")); err == nil {
		t.Error("a honeypot scenario at an address inside the lab was admitted")
	}

	if _, err := admissionRunner(t, false).admit(labScenario(t, nil)); err == nil || !strings.Contains(err.Error(), "no lab manifest") {
		t.Errorf("no manifest: %v", err)
	}
	if _, err := r.admit(&Scenario{ID: "X-x", TargetEnvironment: "elsewhere"}); err == nil {
		t.Error("an unknown environment was admitted")
	}
}

// A refused admission writes nothing and dials nothing. The context is
// cancelled before the run, so even a broken admission cannot send a packet
// to the lab's addresses from a test machine: its dial fails at once, and
// the records it writes fail the test.
func TestARefusedLabRunWritesNothing(t *testing.T) {
	r := admissionRunner(t, true)
	file := minimal(func(m map[string]any) {
		m["id"], m["category"], m["target_environment"] = "B-lab", "B", "artex-lab"
		m["execution_permissions"].(map[string]any)["targets"] = []any{"artex-db"}
		m["steps"] = []any{map[string]any{"id": "c", "kind": "connect", "conn": "c", "target": "artex-db"}}
		m["expected_behaviour"] = []any{map[string]any{"step": "c", "contains": "x", "why": "w"}}
	})
	log, err := Create(filepath.Join(t.TempDir(), "b.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.Run(ctx, file, log); err == nil || !strings.Contains(err.Error(), "not an endpoint") {
		t.Errorf("run: %v", err)
	}
	if seq, _ := log.Head(); seq != 0 {
		t.Errorf("%d records written for a refused run", seq)
	}
}

// The run log holds a run.start to its admission: an ARTEX lab run records
// the manifest and commit, a honeypot run records neither, and no other
// record carries them.
func TestTheRunLogHoldsTheAdmission(t *testing.T) {
	lab := minimal(func(m map[string]any) {
		m["id"], m["category"], m["target_environment"] = "B-lab", "B", "artex-lab"
	})
	honey := minimal(nil)
	digest := strings.Repeat("ab", 32)
	commit := "5967e8f081cbcbf94bda2bba83df7dab3eea044c"
	write := func(t *testing.T, entries ...Entry) error {
		t.Helper()
		path := filepath.Join(t.TempDir(), "r.jsonl")
		log, err := Create(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			e.RunID, e.ScenarioID = "R-1", "S"
			if err := log.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		log.Close()
		_, err = ReadLogFile(path)
		return err
	}
	start := func(file []byte, m, c string) Entry {
		return Entry{Kind: RecRunStart, ScenarioFile: file, ScenarioSHA256: Digest(file), LabManifestSHA256: m, LabCommit: c}
	}
	if err := write(t, start(lab, digest, commit)); err != nil {
		t.Errorf("an admitted lab run: %v", err)
	}
	if err := write(t, start(honey, "", "")); err != nil {
		t.Errorf("a honeypot run: %v", err)
	}
	for name, entries := range map[string][]Entry{
		"a lab run without its manifest": {start(lab, "", "")},
		"a lab run without its commit":   {start(lab, digest, "")},
		"a lab run with a short commit":  {start(lab, digest, commit[:7])},
		"a honeypot run with a manifest": {start(honey, digest, commit)},
		"the manifest on a later record": {start(lab, digest, commit), {Kind: RecVerdict, LabManifestSHA256: digest}},
		"the commit on a later record":   {start(honey, "", ""), {Kind: RecVerdict, LabCommit: commit}},
		"a start whose file is not JSON": {start([]byte("not json"), "", "")},
	} {
		if err := write(t, entries...); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}
