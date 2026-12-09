package finding

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// Remediation is what a REMEDIATION_SUBMITTED transition says was done: the
// commit, the files it changed, and why the defect existed.
//
// It is mandatory. Without it a finding can move to VERIFICATION on a
// sentence, and QA has nothing to verify against: no commit to check out, no
// diff to compare with the claim. With it, the finding names the commit, the
// commit names the finding (a "Finding:" trailer), and either can be found
// from the other.
//
// What the store checks here is the claim's shape. Whether the commit exists
// and changes exactly these files is a question about the repository, which
// the server cannot see; QA answers it with `mirage-lifecycle trace` before
// passing verification.
type Remediation struct {
	Commit       string   `json:"commit"`
	FilesChanged []string `json:"files_changed"`
	RootCause    string   `json:"root_cause"`
	Approach     string   `json:"approach,omitempty"`
}

var (
	// ErrRemediationRequired is REMEDIATION_SUBMITTED without a record.
	ErrRemediationRequired = errors.New("REMEDIATION_SUBMITTED needs a remediation record: the commit, the files it changed, and the root cause")
	// ErrInvalidRemediation is a record that fails Validate.
	ErrInvalidRemediation = errors.New("invalid remediation")
)

// commitPattern accepts a full object name, SHA-1 or SHA-256. An abbreviated
// one is refused: it can become ambiguous as the repository grows, and a
// record is meant to stay unambiguous for as long as the log is kept.
var commitPattern = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

const (
	maxRemediationFiles = 100
	maxRemediationText  = 4000
)

// Validate checks a remediation for a finding against component.
//
// Files must be clean repository-relative paths. Three kinds are refused
// outright, because they belong to QA, and a fix that changes the thing
// judging it is not a fix:
//
//   - test files (*_test.go): the brief's "Do not modify Team 1's tests to
//     bypass failures";
//   - anything under a testdata directory: fixtures are tests' expectations;
//   - anything under qa/: the coverage floors and waivers the release gate
//     reads.
//
// When component is a repository path, every file must be inside it, so a
// fix for the SSH emulator cannot also change the MCP server.
func (r Remediation) Validate(component string) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalidRemediation, fmt.Sprintf(format, a...))
	}
	if !commitPattern.MatchString(r.Commit) {
		return bad("commit %q is not a full lowercase object name (40 or 64 hex characters)", r.Commit)
	}
	if len(r.FilesChanged) == 0 {
		return bad("files_changed is empty: a remediation that changed nothing is not a remediation")
	}
	if len(r.FilesChanged) > maxRemediationFiles {
		return bad("%d files changed; at most %d in one remediation", len(r.FilesChanged), maxRemediationFiles)
	}
	scope := ""
	if strings.Contains(component, "/") && path.Clean(component) == component && !strings.HasPrefix(component, "/") {
		scope = component + "/"
	}
	seen := map[string]bool{}
	for _, f := range r.FilesChanged {
		switch {
		case f == "" || len(f) > 512:
			return bad("file path %q is empty or too long", f)
		case strings.HasPrefix(f, "/") || strings.Contains(f, `\`) || path.Clean(f) != f || f == ".." || strings.HasPrefix(f, "../"):
			return bad("file path %q is not a clean repository-relative path", f)
		case seen[f]:
			return bad("file %s listed twice", f)
		case strings.HasSuffix(f, "_test.go"):
			return bad("%s is a test: the spec forbids modifying Team 1's tests to bypass failures", f)
		case f == "testdata" || strings.HasPrefix(f, "testdata/") || strings.Contains(f, "/testdata/"):
			return bad("%s is a test fixture: fixtures are the tests' expectations, and those are QA's", f)
		case strings.HasPrefix(f, "qa/"):
			return bad("%s is release-gate configuration, which is QA's", f)
		case scope != "" && !strings.HasPrefix(f, scope):
			return bad("%s is outside the finding's component %s", f, component)
		}
		seen[f] = true
	}
	if strings.TrimSpace(r.RootCause) == "" {
		return bad("root_cause is empty: say why the defect existed, not only that it is fixed")
	}
	if len(r.RootCause) > maxRemediationText || len(r.Approach) > maxRemediationText {
		return bad("root_cause and approach are limited to %d bytes each", maxRemediationText)
	}
	return nil
}

func (r *Remediation) clone() *Remediation {
	if r == nil {
		return nil
	}
	out := *r
	out.FilesChanged = append([]string(nil), r.FilesChanged...)
	return &out
}

// LatestRemediation returns the remediation of the most recent
// REMEDIATION_SUBMITTED, or nil. A finding that failed verification and was
// fixed again has more than one; the latest is the one under verification.
func (f Finding) LatestRemediation() *Remediation {
	for i := len(f.History) - 1; i >= 0; i-- {
		if f.History[i].Remediation != nil {
			return f.History[i].Remediation.clone()
		}
	}
	return nil
}
