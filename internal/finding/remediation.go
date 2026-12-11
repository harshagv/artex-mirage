package finding

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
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

	// For a finding against the ARTEX lab, the fix is not a change to this
	// repository's code: it is a patch against a pinned ARTEX commit, kept
	// in this repository under lab/patches/ and applied only to the lab.
	// Commit is then the commit that adds the patch file, and these say
	// which ARTEX commit it applies to, which file it is, and its exact
	// content. The chain runs finding -> patch file -> ARTEX commit.
	ARTEXCommit string `json:"artex_commit,omitempty"`
	Patch       string `json:"patch,omitempty"`
	PatchSHA256 string `json:"patch_sha256,omitempty"`

	// RemovesPatch is the other way a lab finding is fixed (P9d, Demo 3):
	// its defect was deliberately introduced into the lab build by one of
	// the lab manifest's artex_patches, and the fix removes that patch. It
	// names the patch; PatchSHA256 is then the removed file's hash, and
	// the commit changes exactly that file and the manifest, nothing else.
	// It is last, and omitted when empty, so older records encode as they
	// were written.
	RemovesPatch string `json:"removes_patch,omitempty"`
}

// LabPatchDir is where lab patches live in this repository.
const LabPatchDir = "lab/patches/"

// The lab manifest, and the directory of the patches it introduces into the
// lab build (internal/labmanifest).
const (
	LabManifestPath = "deploy/lab/manifest.json"
	ARTEXPatchDir   = "deploy/lab/artex-patches/"
)

// patchName is an artex_patches name, as internal/labmanifest takes it.
var patchName = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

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

// ValidateFor checks a remediation for a finding against target and
// component.
//
// An emulator finding is fixed in this repository's code, and takes no lab
// fields. An ARTEX lab finding is fixed by a patch file: the record must name
// the pinned ARTEX commit, the patch under lab/patches/, and its SHA-256, and
// the commit may change nothing but files under lab/patches/. This
// repository's own code is not how a lab defect is fixed, and Team 2's rule
// that no team modifies a target directly holds for Team 3's fixes too: the
// patch is applied to the lab, never to anyone else's ARTEX.
func (r Remediation) ValidateFor(target Target, component string) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalidRemediation, fmt.Sprintf(format, a...))
	}
	switch target {
	case TargetEmulator:
		if r.ARTEXCommit != "" || r.Patch != "" || r.PatchSHA256 != "" || r.RemovesPatch != "" {
			return bad("artex_commit, patch, patch_sha256 and removes_patch are for ARTEX lab findings; an emulator finding is fixed in this repository's code")
		}
		return r.Validate(component)
	case TargetARTEXLab:
		if r.RemovesPatch != "" {
			return r.validateRemoval()
		}
		if !commitPattern.MatchString(r.ARTEXCommit) {
			return bad("artex_commit %q is not a full lowercase object name: a lab patch applies to one pinned ARTEX commit", r.ARTEXCommit)
		}
		if !sha256Hex.MatchString(r.PatchSHA256) {
			return bad("patch_sha256 %q is not a lowercase SHA-256 hex digest", r.PatchSHA256)
		}
		p := r.Patch
		if p == "" || path.Clean(p) != p || !strings.HasPrefix(p, LabPatchDir) || !strings.HasSuffix(p, ".patch") || strings.Contains(p, `\`) {
			return bad("patch %q is not a .patch file under %s", p, LabPatchDir)
		}
		if err := r.validateFiles(LabPatchDir, "the lab patch directory"); err != nil {
			return err
		}
		found := false
		for _, f := range r.FilesChanged {
			found = found || f == p
		}
		if !found {
			return bad("files_changed does not include the patch %s: the commit must be the one that adds it", p)
		}
		return r.validateText()
	}
	return bad("unknown target %q", target)
}

// validateRemoval checks a lab remediation that removes an introduced patch.
// The commit is held to exactly two files: the patch, deleted, and the
// manifest that listed it. The files are not checked for test paths: these
// two are neither, and nothing else is allowed.
func (r Remediation) validateRemoval() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalidRemediation, fmt.Sprintf(format, a...))
	}
	switch {
	case r.Patch != "":
		return bad("patch and removes_patch are two kinds of lab fix: adding a patch under %s, or removing an introduced one", LabPatchDir)
	case !patchName.MatchString(r.RemovesPatch) || len(r.RemovesPatch) > 64:
		return bad("removes_patch %q is not a lab manifest patch name", r.RemovesPatch)
	case !commitPattern.MatchString(r.ARTEXCommit):
		return bad("artex_commit %q is not a full lowercase object name: the lab is pinned to one ARTEX commit", r.ARTEXCommit)
	case !sha256Hex.MatchString(r.PatchSHA256):
		return bad("patch_sha256 %q is not a lowercase SHA-256 hex digest", r.PatchSHA256)
	case !commitPattern.MatchString(r.Commit):
		return bad("commit %q is not a full lowercase object name (40 or 64 hex characters)", r.Commit)
	}
	want := []string{ARTEXPatchDir + r.RemovesPatch + ".patch", LabManifestPath}
	got := append([]string(nil), r.FilesChanged...)
	sort.Strings(want)
	sort.Strings(got)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		return bad("files_changed is %v: removing patch %s changes exactly %s and %s", r.FilesChanged, r.RemovesPatch, want[0], want[1])
	}
	return r.validateText()
}

// Validate checks a remediation for an emulator finding against component.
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
	scope := ""
	if strings.Contains(component, "/") && path.Clean(component) == component && !strings.HasPrefix(component, "/") {
		scope = component + "/"
	}
	if err := r.validateFiles(scope, "the finding's component"); err != nil {
		return err
	}
	return r.validateText()
}

// validateFiles checks the commit and the files it changed. scope, when not
// empty, is a directory prefix every file must be under; scopeName says what
// it is in the refusal.
func (r Remediation) validateFiles(scope, scopeName string) error {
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
			return bad("%s is outside %s %s", f, scopeName, strings.TrimSuffix(scope, "/"))
		}
		seen[f] = true
	}
	return nil
}

func (r Remediation) validateText() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalidRemediation, fmt.Sprintf(format, a...))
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
