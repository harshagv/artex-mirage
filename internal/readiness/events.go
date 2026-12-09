package readiness

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// Event is one line of `go test -json` output (cmd/test2json).
type Event struct {
	Time       time.Time `json:"Time"`
	Action     string    `json:"Action"`
	Package    string    `json:"Package"`
	ImportPath string    `json:"ImportPath"`
	Test       string    `json:"Test"`
	Elapsed    float64   `json:"Elapsed"`
	Output     string    `json:"Output"`
}

// Status of one test or package.
type Status string

const (
	Pass Status = "pass"
	Fail Status = "fail"
	Skip Status = "skip"
	// Incomplete is a test that started and never finished: its package was
	// killed by a panic in another test, or by the -timeout.
	Incomplete Status = "incomplete"
)

// TestRun is the result of one top-level test.
type TestRun struct {
	Package string  `json:"package"`
	Name    string  `json:"name"`
	Status  Status  `json:"status"`
	Elapsed float64 `json:"elapsed_seconds"`
	// FailedSubtests names the subtests that failed, so a report can say
	// which case broke instead of only which test.
	FailedSubtests []string `json:"failed_subtests,omitempty"`
	// Output is the tail of what the test printed, kept for failures and
	// skips: a skip's reason is the only explanation it gives.
	Output string `json:"output,omitempty"`
}

// PackageRun is the result of one package.
type PackageRun struct {
	ImportPath string  `json:"import_path"`
	Status     Status  `json:"status"`
	Elapsed    float64 `json:"elapsed_seconds"`
	NoTests    bool    `json:"no_tests,omitempty"`
	// BuildFailed is a package whose tests did not compile, so none of them
	// ran.
	BuildFailed bool   `json:"build_failed,omitempty"`
	Output      string `json:"output,omitempty"`
}

// Run is a parsed `go test -json` stream.
type Run struct {
	Tests    map[string]*TestRun    `json:"tests"` // keyed package + " " + name
	Packages map[string]*PackageRun `json:"packages"`
}

// outputTail bounds what a report keeps of a test's output. A failing test
// can print megabytes; the reason it failed is nearly always at the end.
const outputTail = 4096

// ParseEvents reads a `go test -json` stream.
//
// Lines that are not JSON are tolerated and attached to no test: go vet and
// the build can write plain text into the same stream, and refusing the whole
// run because of one line of compiler output would hide the failure it
// describes.
func ParseEvents(r io.Reader) (Run, error) {
	run := Run{Tests: map[string]*TestRun{}, Packages: map[string]*PackageRun{}}
	out := map[string]*strings.Builder{}
	pkgOut := map[string]*strings.Builder{}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16<<20)
	sawEvent := false
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var e Event
		if err := json.Unmarshal(line, &e); err != nil {
			continue
		}
		sawEvent = true

		// Build failures arrive keyed by ImportPath (Go 1.24+), with the
		// package's own "fail" event carrying no test.
		if e.Action == "build-output" || e.Action == "build-fail" {
			pkg := strings.TrimSuffix(e.ImportPath, " [test]")
			if i := strings.Index(pkg, " ["); i >= 0 {
				pkg = pkg[:i]
			}
			p := pkgRun(run, pkg)
			p.BuildFailed = true
			appendTail(builder(pkgOut, pkg), e.Output)
			continue
		}
		if e.Package == "" {
			continue
		}

		if e.Test == "" {
			p := pkgRun(run, e.Package)
			switch e.Action {
			case "pass", "fail", "skip":
				p.Status = Status(e.Action)
				p.Elapsed = e.Elapsed
			case "output":
				if strings.Contains(e.Output, "[no test files]") {
					p.NoTests = true
				}
				appendTail(builder(pkgOut, e.Package), e.Output)
			}
			continue
		}

		top, sub, isSub := strings.Cut(e.Test, "/")
		key := e.Package + " " + top
		t, ok := run.Tests[key]
		if !ok {
			t = &TestRun{Package: e.Package, Name: top, Status: Incomplete}
			run.Tests[key] = t
		}
		switch e.Action {
		case "output":
			appendTail(builder(out, key), e.Output)
		case "pass", "fail", "skip":
			if isSub {
				if e.Action == "fail" {
					t.FailedSubtests = append(t.FailedSubtests, sub)
				}
				continue
			}
			t.Status = Status(e.Action)
			t.Elapsed = e.Elapsed
		}
	}
	if err := sc.Err(); err != nil {
		return Run{}, fmt.Errorf("readiness: read test events: %w", err)
	}
	if !sawEvent {
		return Run{}, fmt.Errorf("readiness: no test events in the input; was it produced by `go test -json`?")
	}

	for key, t := range run.Tests {
		if t.Status != Pass {
			if b, ok := out[key]; ok {
				t.Output = tail(b.String())
			}
		}
		sort.Strings(t.FailedSubtests)
	}
	for pkg, p := range run.Packages {
		if p.Status == "" {
			p.Status = Incomplete
		}
		if p.Status != Pass {
			if b, ok := pkgOut[pkg]; ok {
				p.Output = tail(b.String())
			}
		}
	}
	return run, nil
}

func pkgRun(run Run, pkg string) *PackageRun {
	p, ok := run.Packages[pkg]
	if !ok {
		p = &PackageRun{ImportPath: pkg}
		run.Packages[pkg] = p
	}
	return p
}

func builder(m map[string]*strings.Builder, k string) *strings.Builder {
	b, ok := m[k]
	if !ok {
		b = &strings.Builder{}
		m[k] = b
	}
	return b
}

// appendTail keeps the builder from growing past twice the tail it will be
// cut to, so a test that prints in a loop cannot exhaust memory here.
func appendTail(b *strings.Builder, s string) {
	b.WriteString(s)
	if b.Len() > 2*outputTail {
		keep := tail(b.String())
		b.Reset()
		b.WriteString(keep)
	}
}

func tail(s string) string {
	if len(s) <= outputTail {
		return s
	}
	s = s[len(s)-outputTail:]
	// Do not start mid-rune.
	for i := 0; i < len(s) && i < 4; i++ {
		if s[i]&0xC0 != 0x80 {
			return s[i:]
		}
	}
	return s
}

// Counts summarises top-level tests by status.
func (r Run) Counts() (pass, fail, skip, incomplete int) {
	for _, t := range r.Tests {
		switch t.Status {
		case Pass:
			pass++
		case Fail:
			fail++
		case Skip:
			skip++
		default:
			incomplete++
		}
	}
	return
}
