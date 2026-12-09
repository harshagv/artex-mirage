package coverage

import (
	"path/filepath"
	"strings"
	"testing"
)

const profile = `mode: atomic
example.com/m/a/a.go:3.10,5.2 2 1
example.com/m/a/a.go:7.10,9.2 3 0
example.com/m/b/b.go:1.1,2.2 5 4
`

func mustParse(t *testing.T, s string) Profile {
	t.Helper()
	p, err := Parse(strings.NewReader(s))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

func TestParseAggregatesByPackage(t *testing.T) {
	p := mustParse(t, profile)
	if p.Mode != "atomic" {
		t.Errorf("mode = %q", p.Mode)
	}
	a := p.Packages["example.com/m/a"]
	if a.Statements != 5 || a.Covered != 2 || a.Percent != 40 {
		t.Errorf("a = %+v; want 2 of 5, 40%%", a)
	}
	b := p.Packages["example.com/m/b"]
	if b.Statements != 5 || b.Covered != 5 || b.Percent != 100 {
		t.Errorf("b = %+v; want 5 of 5", b)
	}
}

// TestDuplicateBlocksAreCountedOnce is the case that makes naive summing
// wrong: with -coverpkg, two test binaries both report the same block. Summed,
// a package's statements double and its percentage is meaningless.
func TestDuplicateBlocksAreCountedOnce(t *testing.T) {
	p := mustParse(t, profile+"example.com/m/a/a.go:7.10,9.2 3 6\nexample.com/m/a/a.go:3.10,5.2 2 0\n")
	a := p.Packages["example.com/m/a"]
	if a.Statements != 5 {
		t.Errorf("statements = %d; want 5 -- duplicate blocks were double-counted", a.Statements)
	}
	if a.Covered != 5 {
		t.Errorf("covered = %d; want 5 -- the later hit should count, the later miss should not undo the earlier hit", a.Covered)
	}
}

func TestParseRejectsMalformedProfiles(t *testing.T) {
	cases := map[string]string{
		"empty":              "",
		"no mode":            "a.go:1.1,2.2 1 1\n",
		"no colon":           "mode: set\nnope\n",
		"two fields":         "mode: set\na.go:1.1,2.2 1\n",
		"bad range":          "mode: set\na.go:1.1-2.2 1 1\n",
		"negative count":     "mode: set\na.go:1.1,2.2 1 -1\n",
		"inconsistent block": "mode: set\na.go:1.1,2.2 1 1\na.go:1.1,2.2 2 1\n",
	}
	for name, s := range cases {
		if _, err := Parse(strings.NewReader(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCheckReportsShortfalls(t *testing.T) {
	p := mustParse(t, profile)
	short, unfloored := Check(p, Floors{"example.com/m/a": 50, "example.com/m/b": 90})
	if len(short) != 1 || short[0].ImportPath != "example.com/m/a" || short[0].Actual != 40 {
		t.Errorf("short = %+v; want a at 40 against 50", short)
	}
	if len(unfloored) != 0 {
		t.Errorf("unfloored = %v", unfloored)
	}
}

// TestAVanishedPackageDoesNotSatisfyItsFloor: if a package's tests are
// deleted, the package drops out of the profile. That must fail the floor,
// not skip it.
func TestAVanishedPackageDoesNotSatisfyItsFloor(t *testing.T) {
	p := mustParse(t, profile)
	short, _ := Check(p, Floors{"example.com/m/gone": 70})
	if len(short) != 1 || !short[0].Missing {
		t.Fatalf("a floored package absent from the profile passed: %+v", short)
	}
}

func TestCheckListsUnflooredPackages(t *testing.T) {
	_, unfloored := Check(mustParse(t, profile), Floors{"example.com/m/a": 10})
	if len(unfloored) != 1 || unfloored[0] != "example.com/m/b" {
		t.Errorf("unfloored = %v; want b", unfloored)
	}
}

func TestRatchetRaisesAndNeverLowers(t *testing.T) {
	p := mustParse(t, profile) // a = 40, b = 100
	got := Ratchet(p, Floors{"example.com/m/a": 60}, 2)
	if got["example.com/m/a"] != 60 {
		t.Errorf("a = %v; a ratchet lowered a floor from 60", got["example.com/m/a"])
	}
	// b is 5 of 5 statements. 100 - 2 points would be 98, which only 100%
	// clears; one statement less is 80, and the larger margin wins.
	if got["example.com/m/b"] != 80 {
		t.Errorf("b = %v; want 80 (4 of 5 statements)", got["example.com/m/b"])
	}
}

// TestRatchetMarginInLargePackagesIsInPoints: where a statement is worth less
// than the margin, the margin in points applies.
func TestRatchetMarginInLargePackagesIsInPoints(t *testing.T) {
	p := Profile{Packages: map[string]Package{"x": {ImportPath: "x", Statements: 1000, Covered: 900, Percent: 90}}}
	if got := Ratchet(p, Floors{}, 2)["x"]; got != 88 {
		t.Errorf("floor = %v; want 88", got)
	}
}

// TestARatchetedFloorSurvivesOneUncoveredStatement is the property the margin
// exists for, stated directly.
func TestARatchetedFloorSurvivesOneUncoveredStatement(t *testing.T) {
	for _, n := range []int{1, 2, 3, 10, 16, 50, 211, 1000} {
		now := Profile{Packages: map[string]Package{"x": {ImportPath: "x", Statements: n, Covered: n, Percent: 100}}}
		floor := Ratchet(now, Floors{}, 2)["x"]
		after := round1(100 * float64(n) / float64(n+1))
		if after < floor {
			t.Errorf("%d statements, all covered: floor %v, and adding one uncovered statement gives %v -- the next harmless change fails", n, floor, after)
		}
	}
}

func TestFloorsRoundTripAndRejectNonsense(t *testing.T) {
	path := filepath.Join(t.TempDir(), "floors.json")
	in := Floors{"x/a": 81.5, "x/b": 0}
	if err := in.Save(path); err != nil {
		t.Fatal(err)
	}
	out, err := LoadFloors(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 || out["x/a"] != 81.5 {
		t.Errorf("round trip = %v", out)
	}

	for name, body := range map[string]string{
		"over 100":      `{"version":1,"floors":{"a":101}}`,
		"negative":      `{"version":1,"floors":{"a":-1}}`,
		"wrong version": `{"version":2,"floors":{}}`,
		"unknown field": `{"version":1,"floors":{},"margin":2}`,
	} {
		if _, err := ParseFloors([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	missing, err := LoadFloors(filepath.Join(t.TempDir(), "absent.json"))
	if err != nil || len(missing) != 0 {
		t.Errorf("missing file = %v, %v; want empty floors and no error", missing, err)
	}
}

func FuzzParseNeverPanics(f *testing.F) {
	f.Add(profile)
	f.Add("mode: set\n:1.1,1.1 0 0\n")
	f.Fuzz(func(t *testing.T, s string) {
		p, err := Parse(strings.NewReader(s))
		if err != nil {
			return
		}
		for pkg, agg := range p.Packages {
			if agg.Covered > agg.Statements || agg.Percent < 0 || agg.Percent > 100 {
				t.Fatalf("%s: impossible aggregate %+v", pkg, agg)
			}
		}
	})
}
