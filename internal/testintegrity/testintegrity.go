// Package testintegrity detects a test suite being weakened between two
// revisions.
//
// The ARTEX brief gives Team 1 a rule: "Never silently weaken an existing
// test." As an instruction to an agent that is honour-system, and it fails
// in exactly the situation it exists for -- an agent with a red build and a
// deadline. This package turns it into a tripwire. It compares the test suite
// at a base revision against the working tree, structurally, and reports every
// change that makes the suite accept more than it did:
//
//   - a test or fuzz target removed;
//   - fewer assertions (t.Error, t.Fatal, t.Fail and their variants) in a test
//     or in a test helper;
//   - a skip added (t.Skip, t.Skipf, t.SkipNow), including the conditional
//     `if testing.Short() { t.Skip() }`;
//   - fewer fuzz seeds;
//   - assertions made unreachable by a return placed above them.
//
// Weakening is allowed. Silent weakening is not: a change on that list passes
// the gate only with a waiver that names it and says why, and the waiver is
// printed in the readiness report for a human to read.
//
// What this cannot see, stated plainly because it is the first thing to ask:
// it reads syntax, not meaning. Changing an expected value from 400 to 63, or
// loosening a comparison from == to >=, keeps every assertion in place and is
// invisible here. So is weakening a function the test calls that lives outside
// a _test.go file. This is a tripwire for the common, lazy forms of weakening,
// not a proof that the suite is as strong as it was.
package testintegrity

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kind of function found in a test file.
type Kind string

const (
	KindTest   Kind = "test"
	KindFuzz   Kind = "fuzz"
	KindHelper Kind = "helper"
)

// Func is what the comparison needs to know about one function in a test file.
type Func struct {
	// Key identifies the function across revisions: the package directory and
	// the function name, with the receiver for a method. The file is not part
	// of it, so moving a test between files of one package is not a removal.
	Key  string `json:"key"`
	File string `json:"file"`
	Kind Kind   `json:"kind"`

	Assertions  int `json:"assertions"`
	Skips       int `json:"skips"`
	Seeds       int `json:"seeds,omitempty"`
	Unreachable int `json:"unreachable,omitempty"`
}

// Suite is every function in every test file at one revision.
type Suite struct {
	Funcs map[string]Func `json:"funcs"`
}

// Tests returns the keys of the tests and fuzz targets, sorted. These are the
// functions `go test` runs, and the readiness gate checks that every one of
// them actually did.
func (s Suite) Tests() []string {
	var out []string
	for k, f := range s.Funcs {
		if f.Kind == KindTest || f.Kind == KindFuzz {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// assertionMethods fail a test. Log and Logf are deliberately absent: turning
// t.Errorf into t.Logf is one of the weakenings this package exists to catch.
var assertionMethods = map[string]bool{
	"Error": true, "Errorf": true,
	"Fatal": true, "Fatalf": true,
	"Fail": true, "FailNow": true,
}

var skipMethods = map[string]bool{
	"Skip": true, "Skipf": true, "SkipNow": true,
}

// Snapshot parses a set of test files. Keys of files are slash-separated
// paths relative to the repository root; only names ending in _test.go are
// read, so a caller can hand over a whole tree.
func Snapshot(files map[string][]byte) (Suite, error) {
	s := Suite{Funcs: map[string]Func{}}
	fset := token.NewFileSet()

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		if !strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, files[name], parser.SkipObjectResolution)
		if err != nil {
			return Suite{}, fmt.Errorf("testintegrity: parse %s: %w", name, err)
		}
		dir := path.Dir(name)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			rec := describe(dir, name, fn)
			if prev, dup := s.Funcs[rec.Key]; dup {
				// Two test files in one directory can be different packages
				// (foo and foo_test). Disambiguate rather than lose one.
				rec.Key = rec.Key + "@" + path.Base(name)
				if _, dup2 := s.Funcs[rec.Key]; dup2 {
					return Suite{}, fmt.Errorf("testintegrity: %s declared twice (%s and %s)", rec.Key, prev.File, name)
				}
			}
			s.Funcs[rec.Key] = rec
		}
	}
	return s, nil
}

func describe(dir, file string, fn *ast.FuncDecl) Func {
	name := fn.Name.Name
	key := dir + "." + name
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		key = dir + "." + receiverName(fn.Recv.List[0].Type) + "." + name
	}

	rec := Func{Key: key, File: file, Kind: KindHelper}
	if fn.Recv == nil {
		switch {
		case name == "TestMain" && takesTestingM(fn):
			// The package's setup hook, not a test: go test calls it
			// instead of running the tests directly, and it reports no
			// result of its own. Counted as a test, it would read as a
			// test that never ran.
		case isTestName(name, "Test"):
			rec.Kind = KindTest
		case isTestName(name, "Fuzz"):
			rec.Kind = KindFuzz
		}
	}

	// The fuzz parameter's name, so f.Add counts and an unrelated x.Add does
	// not.
	var fuzzParam string
	if rec.Kind == KindFuzz && fn.Type.Params != nil && len(fn.Type.Params.List) > 0 &&
		len(fn.Type.Params.List[0].Names) > 0 {
		fuzzParam = fn.Type.Params.List[0].Names[0].Name
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch {
		case assertionMethods[sel.Sel.Name]:
			rec.Assertions++
		case skipMethods[sel.Sel.Name]:
			rec.Skips++
		case sel.Sel.Name == "Add" && fuzzParam != "":
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == fuzzParam {
				rec.Seeds++
			}
		}
		return true
	})

	rec.Unreachable = unreachableAssertions(fn.Body)
	return rec
}

// unreachableAssertions counts assertions that follow an unconditional return
// at the top level of a function body. `return` as the first line of a test,
// with every assertion left below it, keeps the assertion count identical and
// tests nothing -- the cheapest weakening there is, and invisible to a count.
func unreachableAssertions(body *ast.BlockStmt) int {
	n := 0
	returned := false
	for _, stmt := range body.List {
		if returned {
			ast.Inspect(stmt, func(node ast.Node) bool {
				if call, ok := node.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && assertionMethods[sel.Sel.Name] {
						n++
					}
				}
				return true
			})
			continue
		}
		if _, ok := stmt.(*ast.ReturnStmt); ok {
			returned = true
		}
	}
	return n
}

// isTestName follows `go test`'s own rule: the prefix, then end of name or a
// character that is not a lower-case letter. TestX and Test run; Testify does
// not.
func isTestName(name, prefix string) bool {
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	if len(name) == len(prefix) {
		return true
	}
	r, _ := utf8.DecodeRuneInString(name[len(prefix):])
	return !unicode.IsLower(r)
}

// takesTestingM reports whether fn's only parameter is a *testing.M, as
// `go test` requires of TestMain. A TestMain(t *testing.T) is an ordinary
// test, and go test runs it as one.
func takesTestingM(fn *ast.FuncDecl) bool {
	ps := fn.Type.Params
	if ps == nil || len(ps.List) != 1 || len(ps.List[0].Names) > 1 {
		return false
	}
	star, ok := ps.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "M"
}

func receiverName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return receiverName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return receiverName(t.X)
	case *ast.IndexListExpr:
		return receiverName(t.X)
	default:
		return "?"
	}
}

// WeakeningKind classifies a change that makes the suite accept more.
type WeakeningKind string

const (
	TestRemoved         WeakeningKind = "test_removed"
	AssertionsReduced   WeakeningKind = "assertions_reduced"
	SkipAdded           WeakeningKind = "skip_added"
	SeedsReduced        WeakeningKind = "seeds_reduced"
	AssertionsUnreached WeakeningKind = "assertions_unreachable"
	FloorLowered        WeakeningKind = "coverage_floor_lowered"
	FloorRemoved        WeakeningKind = "coverage_floor_removed"

	// The two below are found by running the suite, not by reading it, and
	// are raised by internal/readiness. They live here so one waiver file and
	// one Apply cover every way the suite can accept more than it should.

	// SkippedAtRuntime is a test that exists, ran, and skipped itself. A
	// skipped test reports "ok" and checks nothing: the ATT&CK resolution
	// test does exactly that whenever ARTEX_ATTACK_JSON is unset.
	SkippedAtRuntime WeakeningKind = "skipped_at_runtime"
	// NotRun is a test that exists in the source and never reported a result
	// -- excluded by a build tag, filtered out, or lost to a panic earlier in
	// its package.
	NotRun WeakeningKind = "not_run"
)

// Weakening is one change that makes the suite weaker than at base.
type Weakening struct {
	Kind   WeakeningKind `json:"kind"`
	Key    string        `json:"key"`
	Detail string        `json:"detail"`

	// Waiver is set when a waiver covers this weakening. A waived weakening
	// passes the gate and is still reported: the point is that it is not
	// silent.
	Waiver *Waiver `json:"waiver,omitempty"`
}

// ID is the stable identity a waiver names.
func (w Weakening) ID() string { return string(w.Kind) + ":" + w.Key }

// Compare reports every way head is weaker than base. New tests, extra
// assertions and removed skips are improvements and are not reported.
func Compare(base, head Suite) []Weakening {
	var out []Weakening

	keys := make([]string, 0, len(base.Funcs))
	for k := range base.Funcs {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		b := base.Funcs[k]
		h, present := head.Funcs[k]
		if !present {
			// A helper vanishing is only a weakening if it asserted; deleting
			// an unused formatting helper is housekeeping.
			if b.Kind != KindHelper || b.Assertions > 0 {
				out = append(out, Weakening{
					Kind: TestRemoved, Key: k,
					Detail: fmt.Sprintf("%s %s (in %s) no longer exists", b.Kind, k, b.File),
				})
			}
			continue
		}
		if h.Assertions < b.Assertions {
			out = append(out, Weakening{
				Kind: AssertionsReduced, Key: k,
				Detail: fmt.Sprintf("%d assertions, down from %d", h.Assertions, b.Assertions),
			})
		}
		if h.Skips > b.Skips {
			out = append(out, Weakening{
				Kind: SkipAdded, Key: k,
				Detail: fmt.Sprintf("%d skip calls, up from %d", h.Skips, b.Skips),
			})
		}
		if h.Seeds < b.Seeds {
			out = append(out, Weakening{
				Kind: SeedsReduced, Key: k,
				Detail: fmt.Sprintf("%d fuzz seeds, down from %d", h.Seeds, b.Seeds),
			})
		}
		if h.Unreachable > b.Unreachable {
			out = append(out, Weakening{
				Kind: AssertionsUnreached, Key: k,
				Detail: fmt.Sprintf("%d assertions now follow an unconditional return", h.Unreachable),
			})
		}
	}
	return out
}

// CompareFloors reports coverage floors lowered or removed between revisions.
// Floors are the other half of a test suite's strength: a floor dropped from
// 80 to 40 lets half the tested code lose its tests without the gate noticing.
func CompareFloors(base, head map[string]float64) []Weakening {
	var out []Weakening
	pkgs := make([]string, 0, len(base))
	for p := range base {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)
	for _, p := range pkgs {
		b := base[p]
		h, ok := head[p]
		switch {
		case !ok:
			out = append(out, Weakening{
				Kind: FloorRemoved, Key: p,
				Detail: fmt.Sprintf("coverage floor of %.1f%% removed", b),
			})
		case h < b:
			out = append(out, Weakening{
				Kind: FloorLowered, Key: p,
				Detail: fmt.Sprintf("coverage floor lowered from %.1f%% to %.1f%%", b, h),
			})
		}
	}
	return out
}

// Fingerprint identifies a suite's shape, so a report can say which suite it
// was produced against without listing every function.
func (s Suite) Fingerprint() string {
	keys := make([]string, 0, len(s.Funcs))
	for k := range s.Funcs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		f := s.Funcs[k]
		fmt.Fprintf(h, "%s|%s|%d|%d|%d|%d\n", k, f.Kind, f.Assertions, f.Skips, f.Seeds, f.Unreachable)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}
