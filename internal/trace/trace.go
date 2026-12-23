// Package trace links findings to the commits that fix them, and decides
// QA's lifecycle steps from evidence rather than from anyone's say-so.
//
// The link runs both ways. A remediation commit names each finding it fixes
// in a "Finding:" trailer; the finding's REMEDIATION_SUBMITTED transition
// records the commit, the files it changed and the root cause. Check holds
// the two against each other: a record that claims files the commit did not
// touch, or a commit that touches files the record does not mention, fails
// verification.
//
// The package reads git's output; it does not run git. The module forbids
// os/exec outside the emulator's own process, so the Makefile runs git and
// hands this package files, exactly as it hands qagate the output of go test.
package trace

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	pathpkg "path"
	"regexp"
	"slices"
	"strings"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/readiness"
)

// maxInput bounds every file this package reads.
const maxInput = 8 << 20

// Commit is one commit, as `git show -s --format=%H%n%B` and
// `git diff-tree --root --no-commit-id --name-only -r` print it.
type Commit struct {
	ID       string
	Subject  string
	Body     string // the message after the subject, trailers removed
	Findings []string
	Files    []string
}

var (
	objectName = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	trailer    = regexp.MustCompile(`^Finding: (F-[A-Za-z0-9_-]{1,64})$`)
)

// ParseCommit reads a commit's message and its changed files.
func ParseCommit(message, files []byte) (Commit, error) {
	if len(message) > maxInput || len(files) > maxInput {
		return Commit{}, errors.New("commit input too large")
	}
	lines := strings.Split(strings.ReplaceAll(string(message), "\r\n", "\n"), "\n")
	if len(lines) < 2 || !objectName.MatchString(lines[0]) {
		return Commit{}, errors.New("commit message must start with the full commit id on its own line (git show -s --format=%H%n%B)")
	}
	c := Commit{ID: lines[0], Subject: strings.TrimSpace(lines[1])}
	if c.Subject == "" {
		return Commit{}, errors.New("commit has no subject")
	}
	var body []string
	for _, l := range lines[2:] {
		if m := trailer.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			if !slices.Contains(c.Findings, m[1]) {
				c.Findings = append(c.Findings, m[1])
			}
			continue
		}
		body = append(body, l)
	}
	c.Body = strings.TrimSpace(strings.Join(body, "\n"))

	for _, f := range strings.Split(string(files), "\n") {
		if f = strings.TrimSpace(f); f != "" {
			c.Files = append(c.Files, f)
		}
	}
	if len(c.Files) == 0 {
		return Commit{}, errors.New("commit changes no files (a merge commit is not a remediation)")
	}
	return c, nil
}

// LoadCommit reads ParseCommit's two inputs from files.
func LoadCommit(messagePath, filesPath string) (Commit, error) {
	msg, err := readBounded(messagePath)
	if err != nil {
		return Commit{}, err
	}
	files, err := readBounded(filesPath)
	if err != nil {
		return Commit{}, err
	}
	return ParseCommit(msg, files)
}

// Remediation is the record Team 3 submits for this commit. The files come
// from the commit, not from whoever is submitting, and the root cause is the
// commit body: whoever reads the finding reads what the commit says.
func (c Commit) Remediation() finding.Remediation {
	return finding.Remediation{
		Commit:       c.ID,
		FilesChanged: slices.Clone(c.Files),
		RootCause:    c.Body,
		Approach:     c.Subject,
	}
}

// LabRemediation is the record for an ARTEX lab finding fixed by the patch
// at patchPath in this commit, against the pinned ARTEX commit artex. The
// hash is of the patch as it is, so a later edit to the file shows.
func (c Commit) LabRemediation(artex, patchPath string, patch []byte) finding.Remediation {
	r := c.Remediation()
	sum := sha256.Sum256(patch)
	r.ARTEXCommit, r.Patch, r.PatchSHA256 = artex, patchPath, hex.EncodeToString(sum[:])
	return r
}

// LoadPatch reads a lab patch named by its repository-relative path, which
// must be a .patch file under lab/patches/, and refuses one that is not a
// unified diff a clean path at a time.
func LoadPatch(repoPath string) ([]byte, error) {
	if pathpkg.Clean(repoPath) != repoPath || !strings.HasPrefix(repoPath, finding.LabPatchDir) || !strings.HasSuffix(repoPath, ".patch") {
		return nil, fmt.Errorf("%q is not a .patch file under %s (give the path relative to the repository root)", repoPath, finding.LabPatchDir)
	}
	b, err := readBounded(repoPath)
	if err != nil {
		return nil, err
	}
	if _, err := PatchPaths(b); err != nil {
		return nil, fmt.Errorf("%s: %w", repoPath, err)
	}
	return b, nil
}

// Names reports whether the commit carries a trailer for the finding.
func (c Commit) Names(id string) bool { return slices.Contains(c.Findings, id) }

// Check compares a finding's latest remediation record with the commit it
// claims, and returns every disagreement. None means the record is true to
// the repository.
func Check(f finding.Finding, c Commit) []string {
	r := f.LatestRemediation()
	if r == nil {
		return []string{"the finding has no remediation record"}
	}
	var problems []string
	if r.Commit != c.ID {
		problems = append(problems, fmt.Sprintf("the record names commit %s; this is %s", r.Commit, c.ID))
	}
	if !c.Names(f.ID) {
		problems = append(problems, fmt.Sprintf("the commit has no \"Finding: %s\" trailer", f.ID))
	}
	for _, p := range r.FilesChanged {
		if !slices.Contains(c.Files, p) {
			problems = append(problems, fmt.Sprintf("the record claims %s, which the commit does not change", p))
		}
	}
	for _, p := range c.Files {
		if !slices.Contains(r.FilesChanged, p) {
			problems = append(problems, fmt.Sprintf("the commit changes %s, which the record does not mention", p))
		}
	}
	// The store validated the claimed files; the actual ones are checked by
	// the same rules, so a commit cannot hide a test change by leaving it out
	// of the claim.
	actual := *r
	actual.FilesChanged = c.Files
	if err := actual.ValidateFor(f.Opened.TargetOf(), f.Opened.Component); err != nil {
		problems = append(problems, "the commit itself: "+strings.TrimPrefix(err.Error(), finding.ErrInvalidRemediation.Error()+": "))
	}
	return problems
}

// CheckLabPatch holds an ARTEX lab finding's latest remediation against the
// commit that added its patch and the patch file itself: the commit checks
// of Check, then the patch's SHA-256, then the files the patch changes in
// ARTEX. A lab fix may not change ARTEX's tests or fixtures, for the same
// reason an emulator fix may not change ours, and when the finding's
// component is an ARTEX path, the patch stays inside it.
//
// Whether the patch applies cleanly to the pinned ARTEX commit needs that
// commit checked out; that is the lab's job (P9), not this function's.
func CheckLabPatch(f finding.Finding, c Commit, patch []byte) []string {
	if f.Opened.TargetOf() != finding.TargetARTEXLab {
		return []string{fmt.Sprintf("finding %s is against %s, not the ARTEX lab: it has no patch", f.ID, f.Opened.TargetOf())}
	}
	problems := Check(f, c)
	r := f.LatestRemediation()
	if r == nil {
		return problems
	}
	if sum := sha256.Sum256(patch); hex.EncodeToString(sum[:]) != r.PatchSHA256 {
		problems = append(problems, fmt.Sprintf("the patch hashes to %s; the record says %s", hex.EncodeToString(sum[:]), r.PatchSHA256))
	}
	paths, err := PatchPaths(patch)
	if err != nil {
		return append(problems, "the patch: "+err.Error())
	}
	comp := f.Opened.Component
	scoped := strings.Contains(comp, "/") && pathpkg.Clean(comp) == comp && !strings.HasPrefix(comp, "/")
	for _, p := range paths {
		switch {
		case strings.HasSuffix(p, "_test.go") || strings.HasSuffix(p, ".test.ts") || strings.HasSuffix(p, ".test.tsx") || strings.HasSuffix(p, ".spec.ts"):
			problems = append(problems, fmt.Sprintf("the patch changes %s, a test: a fix may not change the tests that judge it", p))
		case p == "testdata" || strings.HasPrefix(p, "testdata/") || strings.Contains(p, "/testdata/"):
			problems = append(problems, fmt.Sprintf("the patch changes %s, a test fixture", p))
		case scoped && !strings.HasPrefix(p, comp+"/"):
			problems = append(problems, fmt.Sprintf("the patch changes %s, outside the finding's component %s", p, comp))
		}
	}
	return problems
}

// PatchPaths returns the files a unified diff changes, from its file
// headers: the "+++ b/" path, or the "--- a/" one for a deletion. It
// refuses a diff with no file or no hunk, and any path that is not clean
// and relative.
func PatchPaths(patch []byte) ([]string, error) {
	if len(patch) > maxInput {
		return nil, errors.New("patch too large")
	}
	var (
		paths []string
		minus string
		hunks int
	)
	strip := func(h string) string {
		if i := strings.IndexByte(h, '\t'); i >= 0 {
			h = h[:i]
		}
		return strings.TrimSpace(h)
	}
	for _, l := range strings.Split(strings.ReplaceAll(string(patch), "\r\n", "\n"), "\n") {
		switch {
		case strings.HasPrefix(l, "--- "):
			minus = strip(l[4:])
		case strings.HasPrefix(l, "+++ "):
			plus := strip(l[4:])
			if minus == "" {
				return nil, errors.New("a +++ header with no --- before it")
			}
			p := plus
			if p == "/dev/null" {
				p = minus
			}
			if p == "/dev/null" {
				return nil, errors.New("a file header naming /dev/null on both sides")
			}
			if strings.HasPrefix(p, "a/") || strings.HasPrefix(p, "b/") {
				p = p[2:]
			}
			if p == "" || strings.HasPrefix(p, "/") || pathpkg.Clean(p) != p || p == ".." || strings.HasPrefix(p, "../") || strings.Contains(p, `\`) {
				return nil, fmt.Errorf("path %q is not clean and relative", p)
			}
			if !slices.Contains(paths, p) {
				paths = append(paths, p)
			}
			minus = ""
		case strings.HasPrefix(l, "@@ "):
			hunks++
		}
	}
	if len(paths) == 0 || hunks == 0 {
		return nil, errors.New("not a unified diff: no file header or no hunk")
	}
	return paths, nil
}

// MinVerificationRuns is how many times each probe must have run before an
// absent difference counts as fixed. One of the P4 differences appeared in
// some runs and not others; a single clean run proves nothing about it.
const MinVerificationRuns = 20

// ProbeRun is a mirage-probe -json result, as far as QA needs it.
type ProbeRun struct {
	Target    string `json:"target"`
	Server    string `json:"server"`
	Reference string `json:"reference"`

	Observations []struct {
		ProbeID string `json:"probe"`
		Runs    int    `json:"runs"`
	} `json:"observations"`
	Candidates []struct {
		Title string `json:"title"`
	} `json:"candidates"`

	// Novel is present only when the run was filtered through a known list.
	Novel json.RawMessage `json:"novel"`
}

// LoadProbeRun reads a mirage-probe -json result and refuses one that cannot
// support a lifecycle decision.
func LoadProbeRun(path string) (ProbeRun, error) {
	b, err := readBounded(path)
	if err != nil {
		return ProbeRun{}, err
	}
	var r ProbeRun
	if err := json.Unmarshal(b, &r); err != nil {
		return ProbeRun{}, fmt.Errorf("%s: %w", path, err)
	}
	switch {
	case r.Reference == "":
		return ProbeRun{}, fmt.Errorf("%s: the run compared against no reference, so it has no differences to judge by", path)
	case len(r.Novel) > 0 && !bytes.Equal(r.Novel, []byte("null")):
		return ProbeRun{}, fmt.Errorf("%s: the run was filtered through a known-differences list, which hides exactly the findings being judged; run without -known", path)
	case len(r.Observations) == 0:
		return ProbeRun{}, fmt.Errorf("%s: no observations", path)
	}
	return r, nil
}

// MinRuns is the fewest runs any probe had.
func (r ProbeRun) MinRuns() int {
	min := -1
	for _, o := range r.Observations {
		if min < 0 || o.Runs < min {
			min = o.Runs
		}
	}
	return max(min, 0)
}

// Shows reports whether the run produced a candidate with this title. A
// finding filed by mirage-probe has the title of the candidate it came from,
// and the title is a function of the probe or inconsistency alone, so the
// same defect gives the same title on every run.
func (r ProbeRun) Shows(title string) bool {
	for _, c := range r.Candidates {
		if c.Title == title {
			return true
		}
	}
	return false
}

// Fixed decides QA's verification from a fresh run: the finding's
// difference must be absent from a run with enough repeats to have seen an
// intermittent one.
func (r ProbeRun) Fixed(f finding.Finding) (bool, string) {
	if n := r.MinRuns(); n < MinVerificationRuns {
		return false, fmt.Sprintf("the run repeated each probe %d times; verification needs at least %d (-repeat %d)", n, MinVerificationRuns, MinVerificationRuns)
	}
	if r.Shows(f.Opened.Title) {
		return false, fmt.Sprintf("a fresh run against %s (%d runs per probe) still shows it", r.Target, r.MinRuns())
	}
	return true, fmt.Sprintf("absent from a fresh run against %s (%s), %d runs per probe, compared with %s", r.Target, r.Server, r.MinRuns(), r.Reference)
}

// Reproduced decides QA's reproduction from an independent run.
func (r ProbeRun) Reproduced(f finding.Finding) (bool, string) {
	if r.Shows(f.Opened.Title) {
		return true, fmt.Sprintf("reproduced by an independent run against %s (%s), %d runs per probe, compared with %s", r.Target, r.Server, r.MinRuns(), r.Reference)
	}
	return false, fmt.Sprintf("not reproduced: an independent run against %s (%d runs per probe) does not show it", r.Target, r.MinRuns())
}

// LoadGateReport reads qagate's -report-json output.
func LoadGateReport(path string) (readiness.Report, error) {
	b, err := readBounded(path)
	if err != nil {
		return readiness.Report{}, err
	}
	var r readiness.Report
	if err := json.Unmarshal(b, &r); err != nil {
		return readiness.Report{}, fmt.Errorf("%s: %w", path, err)
	}
	if r.Verdict != readiness.Ready && r.Verdict != readiness.NotReady {
		return readiness.Report{}, fmt.Errorf("%s: no verdict", path)
	}
	return r, nil
}

// GateRuling is what a gate report says about a fix: clean, or a regression,
// with the text for the finding's record. An error means it cannot rule: it
// did not judge committed code.
func GateRuling(rep readiness.Report) (clean bool, why string, err error) {
	if rep.HeadRev == "" || strings.HasSuffix(rep.HeadRev, "-dirty") {
		return false, "", fmt.Errorf("the gate report is for %q: regression testing must judge committed code", rep.HeadRev)
	}
	if rep.Verdict != readiness.Ready {
		var kinds []string
		for _, b := range rep.Blockers {
			kinds = append(kinds, string(b.Kind))
		}
		return false, fmt.Sprintf("release gate NOT_READY at %s: %d blockers (%s)", rep.HeadRev, len(rep.Blockers), strings.Join(kinds, ", ")), nil
	}
	// A READY gate can still have passed weakenings on a waiver; the record
	// names them rather than claiming there were none.
	weakened := "no weakening"
	if n := len(rep.Waived); n > 0 {
		keys := make([]string, n)
		for i, w := range rep.Waived {
			keys[i] = w.Key
		}
		weakened = fmt.Sprintf("%d waived weakening(s): %s", n, strings.Join(keys, ", "))
	}
	return true, fmt.Sprintf("release gate READY at %s against %s: %d tests passed, 0 failed, %s, suite %s",
		rep.HeadRev, rep.BaseRev, rep.Totals.Passed, weakened, rep.SuiteFingerprint), nil
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, 0, 4096)
	buf := bytes.NewBuffer(b)
	n, err := buf.ReadFrom(io.LimitReader(f, maxInput+1))
	if err != nil {
		return nil, err
	}
	if n > maxInput {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxInput)
	}
	return buf.Bytes(), nil
}
