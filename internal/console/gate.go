package console

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// The release gate's files are not logs. Nothing chains or signs them, and
// anyone who can write the gate's directory could change them, so the
// console reads them only for the section that says so, and a problem with
// them takes down that section alone. They are bounded as they are read.
var (
	maxGateFile = 64 << 20
	maxGateLine = 4 << 20
)

// gateGroups are the packages whose tests the request names, by what they
// test. Each package is listed as the gate's run recorded it, or as missing.
var gateGroups = []struct {
	Name, Why string
	Packages  []string
}{
	{"Agent permission", "Per-agent credentials, what each team role may do and say, and the MCP server's grants and refusals",
		[]string{"internal/agentauth", "internal/capability", "internal/teams", "internal/mcp"}},
	{"Evidence integrity", "The hash chain the logs share, the evidence log, and the ARTEX observer's log",
		[]string{"internal/chainlog", "internal/evidence", "internal/observer"}},
	{"Scope enforcement", "Target scopes, the ARTEX lab manifest, the relays' one fixed destination each, and the lab's reachability checks",
		[]string{"internal/scope", "internal/labmanifest", "internal/relay", "internal/netcheck"}},
}

// module is this repository's module path, which the gate's package names
// carry.
const module = "github.com/harshagv/artex-mirage/"

// GateTest is one top-level test as the gate's run recorded it.
type GateTest struct{ Name, Status string }

// GatePackage is one package's tests in the gate's run.
type GatePackage struct {
	Path                                string
	Missing                             bool // the run has no record of it
	Status                              string
	OK                                  bool
	Passed, Failed, Skipped, Incomplete int
	Tests                               []GateTest
}

// GateGroup is the packages for one of the request's kinds of test.
type GateGroup struct {
	Name, Why string
	Packages  []GatePackage
}

// GateTotals are the gate's own counts.
type GateTotals struct {
	Packages   int `json:"packages"`
	Tests      int `json:"tests"`
	Passed     int `json:"passed"`
	Failed     int `json:"failed"`
	Skipped    int `json:"skipped"`
	Incomplete int `json:"incomplete"`
}

// Gate is the release gate's last run, as its files say. Unverified.
type Gate struct {
	Dir              string
	Verdict          string
	Generated        time.Time
	HeadRev, BaseRev string
	Dirty            bool
	Fingerprint      string
	Totals           GateTotals
	Groups           []GateGroup
	Disagree         []string // where readiness.json and test.json differ
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(maxGateFile)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxGateFile {
		return nil, fmt.Errorf("%s is over %d bytes", filepath.Base(path), maxGateFile)
	}
	return b, nil
}

// testEvent is one line of `go test -json`.
type testEvent struct {
	Action, Package, Test string
}

// readGate reads readiness.json and test.json from the gate's directory.
func readGate(dir string) (*Gate, error) {
	g := &Gate{Dir: filepath.Base(dir)}
	b, err := readBounded(filepath.Join(dir, "readiness.json"))
	if err != nil {
		return nil, err
	}
	var rd struct {
		Verdict     string     `json:"verdict"`
		Generated   time.Time  `json:"generated_at"`
		BaseRev     string     `json:"base_rev"`
		HeadRev     string     `json:"head_rev"`
		Fingerprint string     `json:"suite_fingerprint"`
		Totals      GateTotals `json:"totals"`
	}
	if err := json.Unmarshal(b, &rd); err != nil {
		return nil, fmt.Errorf("readiness.json: %w", err)
	}
	if rd.Verdict == "" {
		return nil, errors.New("readiness.json has no verdict")
	}
	g.Verdict, g.Generated, g.BaseRev, g.Fingerprint, g.Totals = rd.Verdict, rd.Generated.UTC(), rd.BaseRev, rd.Fingerprint, rd.Totals
	g.HeadRev, g.Dirty = strings.CutSuffix(rd.HeadRev, "-dirty")

	b, err = readBounded(filepath.Join(dir, "test.json"))
	if err != nil {
		return nil, err
	}
	pkgStatus := map[string]string{}
	tests := map[string]map[string]string{} // package -> top-level test -> status
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	// The scanner's limit is the larger of its buffer and its max, so the
	// buffer starts no larger than the max.
	sc.Buffer(make([]byte, 0, min(64<<10, maxGateLine)), maxGateLine)
	line := 0
	for sc.Scan() {
		line++
		var e testEvent
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, fmt.Errorf("test.json line %d: %w", line, err)
		}
		if e.Package == "" {
			continue
		}
		switch {
		case e.Test == "" && (e.Action == "pass" || e.Action == "fail" || e.Action == "skip"):
			pkgStatus[e.Package] = e.Action
		case e.Test != "" && !strings.Contains(e.Test, "/"):
			if tests[e.Package] == nil {
				tests[e.Package] = map[string]string{}
			}
			switch e.Action {
			case "run":
				if tests[e.Package][e.Test] == "" {
					tests[e.Package][e.Test] = "did not finish"
				}
			case "pass", "fail", "skip":
				tests[e.Package][e.Test] = e.Action
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("test.json: %w", err)
	}

	pkgOf := func(path string) GatePackage {
		p := GatePackage{Path: path}
		full := module + path
		st, ran := pkgStatus[full]
		if !ran && tests[full] == nil {
			p.Missing = true
			return p
		}
		if st == "" {
			st = "did not finish"
		}
		p.Status = st
		for name, s := range tests[full] {
			p.Tests = append(p.Tests, GateTest{Name: name, Status: s})
			switch s {
			case "pass":
				p.Passed++
			case "fail":
				p.Failed++
			case "skip":
				p.Skipped++
			default:
				p.Incomplete++
			}
		}
		sort.Slice(p.Tests, func(i, j int) bool { return p.Tests[i].Name < p.Tests[j].Name })
		p.OK = st == "pass" && p.Failed == 0 && p.Incomplete == 0
		return p
	}
	for _, gg := range gateGroups {
		grp := GateGroup{Name: gg.Name, Why: gg.Why}
		for _, path := range gg.Packages {
			grp.Packages = append(grp.Packages, pkgOf(path))
		}
		g.Groups = append(g.Groups, grp)
	}

	// The two files come from one run; say so where they do not agree.
	var t GateTotals
	for _, m := range tests {
		for _, s := range m {
			t.Tests++
			switch s {
			case "pass":
				t.Passed++
			case "fail":
				t.Failed++
			case "skip":
				t.Skipped++
			default:
				t.Incomplete++
			}
		}
	}
	t.Packages = len(pkgStatus)
	for _, c := range []struct {
		what     string
		say, got int
	}{
		{"packages", g.Totals.Packages, t.Packages}, {"tests", g.Totals.Tests, t.Tests}, {"passed", g.Totals.Passed, t.Passed},
		{"failed", g.Totals.Failed, t.Failed}, {"skipped", g.Totals.Skipped, t.Skipped}, {"did not finish", g.Totals.Incomplete, t.Incomplete},
	} {
		if c.say != c.got {
			g.Disagree = append(g.Disagree, fmt.Sprintf("readiness.json says %d %s, test.json records %d", c.say, c.what, c.got))
		}
	}
	return g, nil
}
