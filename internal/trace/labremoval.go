package trace

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/labmanifest"
)

// LabRemoval is the record for an ARTEX lab finding fixed by removing the
// introduced patch name (P9d, Demo 3). The ARTEX commit and the patch's hash
// come from before, the lab manifest as it was before this commit, not from
// whoever is submitting: the record says what was removed, as the
// repository had it.
func (c Commit) LabRemoval(before *labmanifest.Manifest, name string) (finding.Remediation, error) {
	p, ok := patchNamed(before, name)
	if !ok {
		return finding.Remediation{}, fmt.Errorf("the lab manifest before the commit has no patch %q", name)
	}
	r := c.Remediation()
	r.ARTEXCommit, r.PatchSHA256, r.RemovesPatch = before.ARTEXCommit, p.SHA256, name
	return r, nil
}

func patchNamed(m *labmanifest.Manifest, name string) (labmanifest.Patch, bool) {
	for _, p := range m.ARTEXPatches {
		if p.Name == name {
			return p, true
		}
	}
	return labmanifest.Patch{}, false
}

// CheckLabRemoval holds an ARTEX lab finding's latest remediation, a
// removal, against the commit and the lab manifest before and after it:
// the commit checks of Check; the patch and its hash as the manifest before
// pinned them; and the manifest after equal to the one before with that
// patch taken out and nothing else changed. The fix may not quietly change
// the lab's endpoints, limits, networks or authority on the way.
func CheckLabRemoval(f finding.Finding, c Commit, before, after *labmanifest.Manifest) []string {
	if f.Opened.TargetOf() != finding.TargetARTEXLab {
		return []string{fmt.Sprintf("finding %s is against %s, not the ARTEX lab", f.ID, f.Opened.TargetOf())}
	}
	problems := Check(f, c)
	r := f.LatestRemediation()
	if r == nil {
		return problems
	}
	if r.RemovesPatch == "" {
		return append(problems, "the record does not remove a lab patch")
	}
	p, ok := patchNamed(before, r.RemovesPatch)
	switch {
	case !ok:
		problems = append(problems, fmt.Sprintf("the lab manifest before the commit has no patch %s", r.RemovesPatch))
	case p.SHA256 != r.PatchSHA256:
		problems = append(problems, fmt.Sprintf("the manifest before the commit pins %s at %s; the record says %s", r.RemovesPatch, p.SHA256, r.PatchSHA256))
	}
	if before.ARTEXCommit != r.ARTEXCommit {
		problems = append(problems, fmt.Sprintf("the lab is pinned to ARTEX %s; the record says %s", before.ARTEXCommit, r.ARTEXCommit))
	}
	if _, still := patchNamed(after, r.RemovesPatch); still {
		problems = append(problems, fmt.Sprintf("the lab manifest after the commit still applies %s", r.RemovesPatch))
	} else if ok {
		if diff := manifestDiff(without(before, p), after); diff != "" {
			problems = append(problems, "the lab manifest after the commit is not the one before with "+r.RemovesPatch+" removed: "+diff)
		}
	}
	return problems
}

// without is m with patch p removed: its entry, and its name in the tags of
// the images it applied to.
func without(m *labmanifest.Manifest, p labmanifest.Patch) labmanifest.Manifest {
	out := *m
	out.ARTEXPatches = slices.DeleteFunc(slices.Clone(m.ARTEXPatches), func(q labmanifest.Patch) bool { return q.Name == p.Name })
	out.Images = map[string]string{}
	for img, tag := range m.Images {
		if slices.Contains(p.Images, img) {
			tag = strings.Replace(tag, "-"+p.Name, "", 1)
		}
		out.Images[img] = tag
	}
	return out
}

// manifestDiff names the fields in which two manifests differ, or "".
func manifestDiff(want labmanifest.Manifest, got *labmanifest.Manifest) string {
	var a, b map[string]json.RawMessage
	ja, _ := json.Marshal(want)
	jb, _ := json.Marshal(got)
	_ = json.Unmarshal(ja, &a)
	_ = json.Unmarshal(jb, &b)
	var fields []string
	for k := range a {
		if !reflect.DeepEqual(canonical(a[k]), canonical(b[k])) {
			fields = append(fields, k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			fields = append(fields, k)
		}
	}
	slices.Sort(fields)
	if len(fields) == 0 {
		return ""
	}
	return "it differs in " + strings.Join(fields, ", ")
}

func canonical(raw json.RawMessage) any {
	var v any
	_ = json.Unmarshal(raw, &v)
	return v
}

// LabFixed decides a lab finding's verification from a fresh run against
// the lab: Fixed's rules, and the run admitted by the lab manifest after the
// fix, so it ran against the lab without the patch.
func (r ScenarioRun) LabFixed(f finding.Finding, after *labmanifest.Manifest) (bool, string) {
	if r.LabManifestSHA256 != after.Digest() {
		return false, fmt.Sprintf("run %s was admitted by lab manifest %.16s, not the one after the fix, %.16s: it did not run against the fixed lab",
			r.RunID, r.LabManifestSHA256, after.Digest())
	}
	ok, why := r.Fixed(f)
	if ok {
		why += fmt.Sprintf(", admitted by the lab manifest after the fix, %.16s", after.Digest())
	}
	return ok, why
}
