// Package readiness turns a test run into a release verdict: Team 1's gate.
//
// It combines four inputs, each of which is easy to satisfy alone and
// meaningless alone:
//
//   - the run: every test passed. Satisfied trivially by deleting the ones
//     that fail.
//   - the integrity diff (internal/testintegrity): no test was weakened
//     against the base revision. That is what stops the first input being
//     satisfied by deletion.
//   - the source-to-run reconciliation: every test in the source actually
//     ran and did not skip itself. A skipped test reports "ok". So does a
//     test excluded by a build tag, by never reporting at all.
//   - coverage floors (internal/coverage): what the tests execute has not
//     shrunk.
//
// The verdict is READY only when all four agree. Every reason it is not is a
// Blocker naming the specific test, package or floor, because a gate that
// says "no" without saying what to fix gets turned off.
//
// The gate does not fix anything, retry anything, or decide a failure is
// flaky. A flaky test is a finding about the test; marking it as such is a
// waiver, with a name and a reason, and the report prints it.
package readiness

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/coverage"
	"github.com/harshagv/artex-mirage/internal/message"
	"github.com/harshagv/artex-mirage/internal/teams"
	"github.com/harshagv/artex-mirage/internal/testintegrity"
)

// Verdict of the gate.
type Verdict string

const (
	Ready    Verdict = "READY"
	NotReady Verdict = "NOT_READY"
)

// BlockerKind classifies why the verdict is NOT_READY.
type BlockerKind string

const (
	TestFailed       BlockerKind = "test_failed"
	PackageFailed    BlockerKind = "package_failed"
	Weakened         BlockerKind = "suite_weakened"
	BelowFloor       BlockerKind = "coverage_below_floor"
	NoCoverage       BlockerKind = "coverage_missing"
	BadApprover      BlockerKind = "waiver_approver_not_permitted"
	NothingRan       BlockerKind = "nothing_ran"
	ExpiredWaiverUse BlockerKind = "waiver_expired"
)

// Blocker is one reason the verdict is NOT_READY.
type Blocker struct {
	Kind    BlockerKind `json:"kind"`
	Subject string      `json:"subject"`
	Detail  string      `json:"detail"`
}

// ApproverCheck reports whether a waiver's approved_by may approve. Nil
// means approvers are not checked, which the report says.
type ApproverCheck func(approvedBy string) error

// Input is everything the gate looks at.
type Input struct {
	// Module is the module path, to map source directories to the import
	// paths `go test` reports.
	Module string

	BaseRev, HeadRev string

	Base, Head testintegrity.Suite
	Run        Run

	// Profile is nil when no coverage profile was given.
	Profile                *coverage.Profile
	BaseFloors, HeadFloors coverage.Floors

	Waivers   []testintegrity.Waiver
	Approvers ApproverCheck

	Now time.Time
}

// Totals counts the run.
type Totals struct {
	Packages   int `json:"packages"`
	Tests      int `json:"tests"`
	Passed     int `json:"passed"`
	Failed     int `json:"failed"`
	Skipped    int `json:"skipped"`
	Incomplete int `json:"incomplete"`
}

// CoverageRow is one package's coverage against its floor.
type CoverageRow struct {
	ImportPath string   `json:"import_path"`
	Statements int      `json:"statements"`
	Percent    float64  `json:"percent"`
	Floor      *float64 `json:"floor,omitempty"`
	OK         bool     `json:"ok"`
}

// Report is the gate's output.
type Report struct {
	Verdict          Verdict   `json:"verdict"`
	GeneratedAt      time.Time `json:"generated_at"`
	BaseRev          string    `json:"base_rev"`
	HeadRev          string    `json:"head_rev"`
	SuiteFingerprint string    `json:"suite_fingerprint"`
	Totals           Totals    `json:"totals"`

	Blockers []Blocker `json:"blockers"`
	// Waived weakenings passed the gate on a waiver. They are listed so a
	// deliberate weakening is never a silent one.
	Waived   []testintegrity.Weakening `json:"waived"`
	Stale    []testintegrity.Waiver    `json:"stale_waivers"`
	Warnings []string                  `json:"warnings"`

	Failures    []TestRun     `json:"failures"`
	Skips       []TestRun     `json:"skips"`
	Regressions []string      `json:"regressions"`
	Coverage    []CoverageRow `json:"coverage"`

	// Messages are the envelopes Team 1 would send for this run, built
	// through message.New so the sender's right to send them is checked by
	// the same code as everywhere else.
	Messages []message.Envelope `json:"messages"`
}

// Evaluate runs the gate.
func Evaluate(in Input) (Report, error) {
	if in.Module == "" {
		return Report{}, fmt.Errorf("readiness: no module path")
	}
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	r := Report{
		GeneratedAt:      in.Now.UTC(),
		BaseRev:          in.BaseRev,
		HeadRev:          in.HeadRev,
		SuiteFingerprint: in.Head.Fingerprint(),
		Blockers:         []Blocker{},
		Waived:           []testintegrity.Weakening{},
		Stale:            []testintegrity.Waiver{},
		Warnings:         []string{},
		Failures:         []TestRun{},
		Skips:            []TestRun{},
		Regressions:      []string{},
		Coverage:         []CoverageRow{},
		Messages:         []message.Envelope{},
	}

	pass, fail, skip, incomplete := in.Run.Counts()
	r.Totals = Totals{
		Packages: len(in.Run.Packages), Tests: len(in.Run.Tests),
		Passed: pass, Failed: fail, Skipped: skip, Incomplete: incomplete,
	}
	if len(in.Run.Tests) == 0 {
		r.block(NothingRan, "suite", "the run reported no tests at all")
	}

	// --- packages that failed outside any one test -----------------------
	//
	// A panic stops its package: the panicking test is reported as failed,
	// and every test after it emits nothing at all -- not even "run". Those
	// silent tests are named here, because "TestX failed" does not tell a
	// reader that five other tests were never checked.
	headByRun := indexByRunKey(in.Module, in.Head)
	failedPkgs := map[string]bool{}
	for _, pkg := range sortedKeys(in.Run.Packages) {
		p := in.Run.Packages[pkg]
		if !p.BuildFailed && p.Status != Fail && p.Status != Incomplete {
			continue
		}
		failedPkgs[pkg] = true
		lost := unfinished(in.Run, headByRun, pkg)
		switch {
		case p.BuildFailed:
			r.block(PackageFailed, pkg, fmt.Sprintf("tests did not compile; %d tests in this package did not run", len(lost)))
		case testsWithStatus(in.Run, pkg, Fail) == 0:
			r.block(PackageFailed, pkg, "package failed with no failing test (a timeout, or TestMain)"+lostDetail(lost))
		case len(lost) > 0:
			r.block(PackageFailed, pkg, "a test failure stopped the package (a panic, or t.FailNow in TestMain)"+lostDetail(lost))
		}
	}

	// --- failing tests, and which of them are regressions ----------------
	baseByRun := indexByRunKey(in.Module, in.Base)
	for _, key := range sortedKeys(in.Run.Tests) {
		t := in.Run.Tests[key]
		switch t.Status {
		case Fail:
			r.Failures = append(r.Failures, *t)
			detail := "failed"
			if len(t.FailedSubtests) > 0 {
				detail = "failed in " + strings.Join(t.FailedSubtests, ", ")
			}
			if _, existed := baseByRun[key]; existed {
				r.Regressions = append(r.Regressions, t.Package+"."+t.Name)
				detail += " (existed at base: a regression)"
			} else {
				detail += " (new since base)"
			}
			r.block(TestFailed, t.Package+"."+t.Name, detail)
		case Skip:
			r.Skips = append(r.Skips, *t)
		}
	}

	// --- reconcile source against the run ---------------------------------
	var weakenings []testintegrity.Weakening
	weakenings = append(weakenings, testintegrity.Compare(in.Base, in.Head)...)
	weakenings = append(weakenings, testintegrity.CompareFloors(in.BaseFloors, in.HeadFloors)...)

	for _, runKey := range sortedKeys(headByRun) {
		srcKey := headByRun[runKey]
		pkg, _, _ := strings.Cut(runKey, " ")
		t, ran := in.Run.Tests[runKey]
		switch {
		case !ran && failedPkgs[pkg]:
			// Already blocked as a package failure; listing each test again
			// would bury the cause under its consequences.
		case !ran:
			weakenings = append(weakenings, testintegrity.Weakening{
				Kind: testintegrity.NotRun, Key: srcKey,
				Detail: "in the source but reported no result: excluded by a build tag, filtered out, or its package was not tested",
			})
		case t.Status == Skip:
			weakenings = append(weakenings, testintegrity.Weakening{
				Kind: testintegrity.SkippedAtRuntime, Key: srcKey,
				Detail: "skipped: " + skipReason(t.Output),
			})
		}
	}
	for _, runKey := range sortedKeys(in.Run.Tests) {
		if _, inSource := headByRun[runKey]; !inSource {
			r.Warnings = append(r.Warnings, fmt.Sprintf(
				"%s ran but was not found in the source the gate read; the gate's view of the suite is incomplete",
				strings.Replace(runKey, " ", ".", 1)))
		}
	}

	outcome := testintegrity.Apply(weakenings, in.Waivers, in.Now)
	for _, w := range outcome.Unwaived {
		r.block(Weakened, string(w.Kind)+" "+w.Key, w.Detail)
	}
	for _, w := range outcome.Expired {
		r.block(ExpiredWaiverUse, w.ID(), fmt.Sprintf("waiver expired %s; the weakening it covered is unwaived again", w.Expires.UTC().Format(time.DateOnly)))
	}
	r.Waived = append(r.Waived, outcome.Waived...)
	r.Stale = append(r.Stale, outcome.Stale...)
	for _, w := range outcome.Stale {
		r.Warnings = append(r.Warnings, fmt.Sprintf(
			"waiver %s matches nothing: remove it, or it stands as pre-approval for a weakening that has not happened yet", w.ID()))
	}

	if in.Approvers == nil {
		if len(in.Waivers) > 0 {
			r.Warnings = append(r.Warnings, "waiver approvers were not checked against the credential registry (no -agents-file)")
		}
	} else {
		for _, w := range in.Waivers {
			if err := in.Approvers(w.ApprovedBy); err != nil {
				r.block(BadApprover, w.ID(), err.Error())
			}
		}
	}

	// --- coverage ---------------------------------------------------------
	switch {
	case in.Profile == nil && len(in.HeadFloors) > 0:
		r.block(NoCoverage, "coverage", fmt.Sprintf("%d packages have coverage floors and no coverage profile was given", len(in.HeadFloors)))
	case in.Profile != nil:
		short, unfloored := coverage.Check(*in.Profile, in.HeadFloors)
		shortBy := map[string]coverage.Shortfall{}
		for _, s := range short {
			shortBy[s.ImportPath] = s
			if s.Missing {
				r.block(BelowFloor, s.ImportPath, fmt.Sprintf("floor %.1f%%, and the package is absent from the coverage profile", s.Floor))
			} else {
				r.block(BelowFloor, s.ImportPath, fmt.Sprintf("%.1f%% is below its floor of %.1f%%", s.Actual, s.Floor))
			}
		}
		for _, pkg := range sortedKeys(in.Profile.Packages) {
			p := in.Profile.Packages[pkg]
			row := CoverageRow{ImportPath: pkg, Statements: p.Statements, Percent: p.Percent, OK: true}
			if f, ok := in.HeadFloors[pkg]; ok {
				f := f
				row.Floor = &f
				_, low := shortBy[pkg]
				row.OK = !low
			}
			r.Coverage = append(r.Coverage, row)
		}
		for _, pkg := range unfloored {
			p := in.Profile.Packages[pkg]
			if p.Covered == 0 {
				// The ratchet cannot help: a floor of zero is no floor.
				r.Warnings = append(r.Warnings, fmt.Sprintf("%s: no test executes any of its %d statements", pkg, p.Statements))
				continue
			}
			r.Warnings = append(r.Warnings, fmt.Sprintf("%s has no coverage floor; run `make qa-ratchet` to set one", pkg))
		}
	}

	r.Verdict = Ready
	if len(r.Blockers) > 0 {
		r.Verdict = NotReady
	}
	sort.SliceStable(r.Blockers, func(i, j int) bool {
		return blockerRank(r.Blockers[i].Kind) < blockerRank(r.Blockers[j].Kind)
	})

	msgs, err := envelopes(r)
	if err != nil {
		return Report{}, err
	}
	r.Messages = msgs
	return r, nil
}

func (r *Report) block(k BlockerKind, subject, detail string) {
	r.Blockers = append(r.Blockers, Blocker{Kind: k, Subject: subject, Detail: detail})
}

// blockerRank orders blockers so the report leads with what most likely
// explains the rest: a package that did not compile explains its tests not
// running, which explains its coverage dropping.
func blockerRank(k BlockerKind) int {
	switch k {
	case NothingRan:
		return 0
	case PackageFailed:
		return 1
	case TestFailed:
		return 2
	case Weakened, ExpiredWaiverUse:
		return 3
	case BadApprover:
		return 4
	default:
		return 5
	}
}

// envelopes builds TEST_RESULT, and REGRESSION_DETECTED when a test that
// existed at base now fails.
//
// Test output is deliberately left out of both. A failing test in this
// module can print an evidence record, and evidence is attacker-authored; the
// message would carry it to an agent as a colleague's report. The output is
// in the report file, which a person reads.
func envelopes(r Report) ([]message.Envelope, error) {
	verdict := "pass"
	if r.Verdict != Ready {
		verdict = "fail"
	}
	tr, err := message.New(teams.RoleQA, teams.RoleOperator, "", r.SuiteFingerprint, message.TestResult{
		Target:  "artex-mirage@" + orUnknown(r.HeadRev),
		Suite:   r.SuiteFingerprint,
		Passed:  r.Totals.Passed,
		Failed:  r.Totals.Failed,
		Skipped: r.Totals.Skipped,
		Verdict: verdict,
	})
	if err != nil {
		return nil, fmt.Errorf("readiness: build TEST_RESULT: %w", err)
	}
	out := []message.Envelope{tr}

	if len(r.Regressions) > 0 {
		components := map[string]bool{}
		for _, t := range r.Regressions {
			components[t[:strings.LastIndex(t, ".")]] = true
		}
		rd, err := message.New(teams.RoleQA, teams.RoleRemediation, "", r.SuiteFingerprint, message.RegressionDetected{
			Component:    strings.Join(sortedKeys(components), ", "),
			BrokenTests:  r.Regressions,
			IntroducedBy: orUnknown(r.HeadRev),
		})
		if err != nil {
			return nil, fmt.Errorf("readiness: build REGRESSION_DETECTED: %w", err)
		}
		out = append(out, rd)
	}
	return out, nil
}

// indexByRunKey maps "importpath TestName" to the suite key, for tests and
// fuzz targets: the functions `go test` runs.
func indexByRunKey(module string, s testintegrity.Suite) map[string]string {
	out := map[string]string{}
	for key, f := range s.Funcs {
		if f.Kind != testintegrity.KindTest && f.Kind != testintegrity.KindFuzz {
			continue
		}
		dir := path.Dir(f.File)
		name := strings.TrimPrefix(key, dir+".")
		if i := strings.Index(name, "@"); i >= 0 {
			name = name[:i]
		}
		importPath := module
		if dir != "." {
			importPath = module + "/" + dir
		}
		out[importPath+" "+name] = key
	}
	return out
}

// unfinished lists the source tests of pkg that produced no result or never
// finished.
func unfinished(run Run, headByRun map[string]string, pkg string) []string {
	var out []string
	for runKey := range headByRun {
		p, name, _ := strings.Cut(runKey, " ")
		if p != pkg {
			continue
		}
		if t, ok := run.Tests[runKey]; !ok || t.Status == Incomplete {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func lostDetail(lost []string) string {
	if len(lost) == 0 {
		return ""
	}
	const show = 8
	names := lost
	more := ""
	if len(names) > show {
		names, more = names[:show], fmt.Sprintf(" and %d more", len(lost)-show)
	}
	return fmt.Sprintf("; %d tests never ran: %s%s", len(lost), strings.Join(names, ", "), more)
}

func testsWithStatus(run Run, pkg string, st Status) int {
	n := 0
	for _, t := range run.Tests {
		if t.Package == pkg && t.Status == st {
			n++
		}
	}
	return n
}

// skipReason pulls the skip message out of a test's output: the last line
// that is not test2json's own "--- SKIP" framing.
func skipReason(output string) string {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if l == "" || strings.HasPrefix(l, "--- SKIP") || strings.HasPrefix(l, "=== ") {
			continue
		}
		// "file_test.go:43: reason" -> "reason"
		if _, after, ok := strings.Cut(l, ": "); ok && strings.Contains(l[:strings.Index(l, ": ")], "_test.go:") {
			l = after
		}
		if len(l) > 300 {
			l = l[:300] + "..."
		}
		return l
	}
	return "(no reason given)"
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
