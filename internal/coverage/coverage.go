// Package coverage reads Go cover profiles and holds coverage to per-package
// floors.
//
// A floor is a promise that a package's tests will not quietly shrink. It
// ratchets: -ratchet raises a floor to what the suite currently achieves and
// never lowers one. Lowering a floor is a weakening in the same sense as
// deleting a test, so internal/testintegrity treats it as one and it needs a
// waiver.
//
// Coverage measures what ran, not what was checked. A package can reach 100%
// with tests that assert nothing. That is why this is one input to the
// readiness verdict and not the verdict: the integrity diff is what notices
// assertions going missing.
package coverage

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// block identifies one profile block. Two profiles naming the same block (the
// same file and range) are the same statements, and must be counted once.
type block struct {
	file                string
	startLine, startCol int
	endLine, endCol     int
}

// Package is one package's statement coverage.
type Package struct {
	ImportPath string  `json:"import_path"`
	Statements int     `json:"statements"`
	Covered    int     `json:"covered"`
	Percent    float64 `json:"percent"`
}

// Profile is a parsed cover profile, aggregated by package.
type Profile struct {
	Mode     string             `json:"mode"`
	Packages map[string]Package `json:"packages"`
}

// Parse reads a cover profile as written by `go test -coverprofile`.
//
// A block that appears more than once -- which happens when packages are
// tested together and one profile covers code another package also counted --
// is merged by taking the highest hit count. Summing would double-count
// statements; taking the first would drop coverage a later package provided.
func Parse(r io.Reader) (Profile, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)

	p := Profile{Packages: map[string]Package{}}
	stmts := map[block]int{}
	hits := map[block]int{}

	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		if line == 1 {
			mode, ok := strings.CutPrefix(text, "mode: ")
			if !ok {
				return Profile{}, fmt.Errorf("coverage: line 1 is %q, not a mode line", text)
			}
			p.Mode = mode
			continue
		}
		b, n, count, err := parseLine(text)
		if err != nil {
			return Profile{}, fmt.Errorf("coverage: line %d: %w", line, err)
		}
		if prev, ok := stmts[b]; ok && prev != n {
			return Profile{}, fmt.Errorf("coverage: line %d: block %s:%d.%d counted as %d and %d statements", line, b.file, b.startLine, b.startCol, prev, n)
		}
		stmts[b] = n
		if count > hits[b] {
			hits[b] = count
		}
	}
	if err := sc.Err(); err != nil {
		return Profile{}, fmt.Errorf("coverage: read profile: %w", err)
	}
	if p.Mode == "" {
		return Profile{}, errors.New("coverage: empty profile")
	}

	for b, n := range stmts {
		pkg := path.Dir(b.file)
		agg := p.Packages[pkg]
		agg.ImportPath = pkg
		agg.Statements += n
		if hits[b] > 0 {
			agg.Covered += n
		}
		p.Packages[pkg] = agg
	}
	for k, agg := range p.Packages {
		if agg.Statements > 0 {
			agg.Percent = round1(100 * float64(agg.Covered) / float64(agg.Statements))
		}
		p.Packages[k] = agg
	}
	return p, nil
}

// parseLine parses "file.go:12.3,14.2 5 1".
func parseLine(s string) (block, int, int, error) {
	colon := strings.LastIndex(s, ":")
	if colon < 0 {
		return block{}, 0, 0, fmt.Errorf("no file separator in %q", s)
	}
	file, rest := s[:colon], s[colon+1:]
	fields := strings.Fields(rest)
	if len(fields) != 3 {
		return block{}, 0, 0, fmt.Errorf("want range, statements and count in %q", s)
	}
	start, end, ok := strings.Cut(fields[0], ",")
	if !ok {
		return block{}, 0, 0, fmt.Errorf("bad range %q", fields[0])
	}
	var b block
	var err error
	b.file = file
	if b.startLine, b.startCol, err = lineCol(start); err != nil {
		return block{}, 0, 0, err
	}
	if b.endLine, b.endCol, err = lineCol(end); err != nil {
		return block{}, 0, 0, err
	}
	n, err := strconv.Atoi(fields[1])
	if err != nil || n < 0 {
		return block{}, 0, 0, fmt.Errorf("bad statement count %q", fields[1])
	}
	count, err := strconv.Atoi(fields[2])
	if err != nil || count < 0 {
		return block{}, 0, 0, fmt.Errorf("bad hit count %q", fields[2])
	}
	return b, n, count, nil
}

func lineCol(s string) (int, int, error) {
	l, c, ok := strings.Cut(s, ".")
	if !ok {
		return 0, 0, fmt.Errorf("bad position %q", s)
	}
	line, err := strconv.Atoi(l)
	if err != nil {
		return 0, 0, fmt.Errorf("bad line in %q", s)
	}
	col, err := strconv.Atoi(c)
	if err != nil {
		return 0, 0, fmt.Errorf("bad column in %q", s)
	}
	return line, col, nil
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

// Floors maps an import path to the minimum statement coverage, in percent.
type Floors map[string]float64

type floorsFile struct {
	Version int    `json:"version"`
	Floors  Floors `json:"floors"`
}

// LoadFloors reads a floors file. A missing file is no floors.
func LoadFloors(p string) (Floors, error) {
	body, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Floors{}, nil
		}
		return nil, fmt.Errorf("coverage: read %s: %w", p, err)
	}
	return ParseFloors(body)
}

// ParseFloors parses and validates floors.
func ParseFloors(body []byte) (Floors, error) {
	var f floorsFile
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("coverage: parse floors: %w", err)
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("coverage: floors file is version %d; this build reads version 1", f.Version)
	}
	for pkg, v := range f.Floors {
		if math.IsNaN(v) || v < 0 || v > 100 {
			return nil, fmt.Errorf("coverage: floor for %s is %v; want 0-100", pkg, v)
		}
	}
	if f.Floors == nil {
		f.Floors = Floors{}
	}
	return f.Floors, nil
}

// Save writes floors with sorted keys, so the file diffs cleanly in review:
// a floor change should be one line, not a reshuffle.
func (f Floors) Save(p string) error {
	body, err := json.MarshalIndent(floorsFile{Version: 1, Floors: f}, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, body, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Shortfall is a package below its floor.
type Shortfall struct {
	ImportPath string  `json:"import_path"`
	Floor      float64 `json:"floor"`
	Actual     float64 `json:"actual"`
	Missing    bool    `json:"missing,omitempty"`
}

// Check compares a profile against floors. It returns the packages below
// their floor and the packages that have no floor at all.
//
// A floored package absent from the profile is a shortfall, not a pass:
// a package whose tests stopped producing coverage -- deleted, or excluded by
// a build tag -- must not satisfy its floor by vanishing.
func Check(p Profile, floors Floors) (short []Shortfall, unfloored []string) {
	pkgs := make([]string, 0, len(floors))
	for pkg := range floors {
		pkgs = append(pkgs, pkg)
	}
	sort.Strings(pkgs)
	for _, pkg := range pkgs {
		floor := floors[pkg]
		got, ok := p.Packages[pkg]
		if !ok {
			short = append(short, Shortfall{ImportPath: pkg, Floor: floor, Missing: true})
			continue
		}
		if got.Percent < floor {
			short = append(short, Shortfall{ImportPath: pkg, Floor: floor, Actual: got.Percent})
		}
	}
	for pkg, got := range p.Packages {
		if _, ok := floors[pkg]; !ok && got.Statements > 0 {
			unfloored = append(unfloored, pkg)
		}
	}
	sort.Strings(unfloored)
	return short, unfloored
}

// Ratchet returns floors raised to the profile's current coverage, minus a
// margin, and never lowered.
//
// The margin exists because coverage moves a little when unrelated code is
// added: a floor set to exactly today's figure fails the next harmless change,
// and a gate that fails on harmless changes gets turned off.
//
// The margin is the larger of `margin` percentage points and one statement.
// Points alone mean nothing in a small package: internal/chainlog has ten
// statements, so one statement is ten points, and a 2-point margin there would
// set a floor that only 100% clears -- one uncovered line added anywhere in
// the package would fail the gate.
func Ratchet(p Profile, floors Floors, margin float64) Floors {
	out := Floors{}
	for k, v := range floors {
		out[k] = v
	}
	for pkg, got := range p.Packages {
		if got.Statements == 0 {
			continue
		}
		candidate := math.Floor((got.Percent-margin)*10) / 10
		if got.Covered > 0 {
			oneLess := math.Floor(1000*float64(got.Covered-1)/float64(got.Statements)) / 10
			candidate = math.Min(candidate, oneLess)
		}
		if candidate < 0 {
			candidate = 0
		}
		if candidate > out[pkg] {
			out[pkg] = candidate
		}
	}
	return out
}
