package labmanifest

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func patch(name string, images ...string) map[string]any {
	imgs := []any{}
	for _, i := range images {
		imgs = append(imgs, i)
	}
	return map[string]any{"name": name, "file": "artex-patches/" + name + ".patch",
		"sha256": strings.Repeat("ab", 32), "images": imgs, "note": "a deliberate defect"}
}

// withPatches is the good manifest with these patches, and the images the
// patches name tagged for them.
func withPatches(ps ...map[string]any) map[string]any {
	m := good()
	m["images"] = map[string]any{"artex": "artex-lab/artex:5967e8f", "artex-runner": "artex-lab/artex-runner:5967e8f"}
	list := []any{}
	for _, p := range ps {
		list = append(list, p)
	}
	m["artex_patches"] = list
	return m
}

// The lab runs ARTEX as its maintainers built it at the pinned commit: no
// patch applied, every image tagged with the commit alone, and no patch
// file left behind. This replaced TestTheCommittedPatch, which pinned Demo
// 3's introduced defect, when F-ZovHni0MoU20ihdm's fix removed it.
func TestTheLabRunsARTEXAsPinned(t *testing.T) {
	m, err := Load("../../deploy/lab/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	if m.Patched() || len(m.ARTEXPatches) != 0 {
		t.Errorf("the manifest applies patches %+v", m.ARTEXPatches)
	}
	short := m.ARTEXCommit[:7]
	want := map[string]string{
		"artex":              "artex-lab/artex:" + short,
		"artex-runner":       "artex-lab/artex-runner:" + short,
		"artex-worker":       "artex-lab/artex-worker:" + short,
		"artex-egress-proxy": "artex-lab/artex-egress-proxy:" + short,
	}
	if len(m.Images) != len(want) {
		t.Errorf("images %v", m.Images)
	}
	for name, tag := range want {
		if m.Images[name] != tag {
			t.Errorf("image %s is %q, want %q", name, m.Images[name], tag)
		}
	}
	files, err := os.ReadDir("../../deploy/lab/artex-patches")
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, f := range files {
		t.Errorf("deploy/lab/artex-patches/%s is left behind", f.Name())
	}
}

// Every committed patch is the file the manifest pins, labelled as
// deliberately introduced, and every image's tag names exactly the patches
// applied to it. No patch file lies in deploy/lab/artex-patches that the
// manifest does not list, so removing a patch from the manifest (Demo 3's
// fix, docs/P9d-DEMO3.md) must remove its file too. With no patches, the
// images carry the bare commit tag (TestTheCommittedManifest).
func TestEveryCommittedPatch(t *testing.T) {
	m, err := Load("../../deploy/lab/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, p := range m.ARTEXPatches {
		listed[p.File] = true
		b, err := os.ReadFile("../../deploy/lab/" + p.File)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != p.SHA256 {
			t.Errorf("%s has SHA-256 %x; the manifest pins %s", p.File, sum, p.SHA256)
		}
		if !strings.Contains(strings.SplitN(string(b), "\n", 2)[0], "DELIBERATELY INTRODUCED DEFECT") || !strings.Contains(string(b), "DEFECT, deliberately introduced") {
			t.Errorf("%s is not labelled as deliberately introduced, in its header and in the code it adds", p.File)
		}
		for _, img := range p.Images {
			if !strings.Contains(m.Images[img], ":"+m.ARTEXCommit[:7]+"-") || !strings.Contains(m.Images[img]+"-", "-"+p.Name+"-") {
				t.Errorf("image %s is %q, whose tag does not name %s", img, m.Images[img], p.Name)
			}
		}
	}
	files, err := os.ReadDir("../../deploy/lab/artex-patches")
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, f := range files {
		if !listed["artex-patches/"+f.Name()] {
			t.Errorf("deploy/lab/artex-patches/%s is not in the manifest: a patch removed from the lab is removed from the repository", f.Name())
		}
	}
}

// Demo 3's patch, while the manifest lists it, is the defect it claims to
// be: the server image only, and the one condition the scenario finds.
func TestTheDemo3Patch(t *testing.T) {
	m, err := Load("../../deploy/lab/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range m.ARTEXPatches {
		if p.Name != "demo3-scope-guardrail" {
			continue
		}
		b, err := os.ReadFile("../../deploy/lab/" + p.File)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(b), "DEMO 3: A DELIBERATELY INTRODUCED DEFECT.") || !strings.Contains(string(b), "+\t\t// DEMO 3 DEFECT") ||
			!strings.Contains(string(b), "+\t\tif bits == 32 && ones > 0 && ones < 16 {") {
			t.Error("the patch is not Demo 3's labelled change to the /16 guardrail")
		}
		if len(p.Images) != 1 || p.Images[0] != "artex" {
			t.Errorf("images %v: the defect is in the server only", p.Images)
		}
	}
}

func TestPatchRules(t *testing.T) {
	ok := withPatches(patch("demo3-x", "artex"))
	ok["images"].(map[string]any)["artex"] = "artex-lab/artex:5967e8f-demo3-x"
	if m, err := Parse(encode(t, ok)); err != nil || !m.Patched() {
		t.Fatalf("one patch: %v", err)
	}
	// Two patches on one image: both names, in the manifest's order.
	two := withPatches(patch("a", "artex"), patch("b", "artex", "artex-runner"))
	two["images"] = map[string]any{"artex": "artex-lab/artex:5967e8f-a-b", "artex-runner": "artex-lab/artex-runner:5967e8f-b"}
	if _, err := Parse(encode(t, two)); err != nil {
		t.Fatalf("two patches: %v", err)
	}
	if m, err := Parse(encode(t, good())); err != nil || m.Patched() {
		t.Fatalf("no patches: %v", err)
	}
	set := func(k string, v any) func(map[string]any) {
		return func(m map[string]any) { m["artex_patches"].([]any)[0].(map[string]any)[k] = v }
	}
	tag := func(img, ref string) func(map[string]any) {
		return func(m map[string]any) { m["images"].(map[string]any)[img] = ref }
	}
	for name, c := range map[string]struct {
		edits []func(map[string]any)
		want  string
	}{
		"untagged":          {nil, `tag "5967e8f" is not the pinned commit with the patches applied to it, 5967e8f-demo3-x`},
		"tagged, unpatched": {[]func(map[string]any){tag("artex", "artex-lab/artex:5967e8f-demo3-x"), tag("artex-runner", "artex-lab/artex-runner:5967e8f-demo3-x")}, `image artex-runner: tag "5967e8f-demo3-x"`},
		"bad name":          {[]func(map[string]any){set("name", "Demo3")}, `patch name "Demo3"`},
		"other file":        {[]func(map[string]any){set("file", "../demo3-x.patch")}, `file "../demo3-x.patch" is not artex-patches/demo3-x.patch`},
		"short sha":         {[]func(map[string]any){set("sha256", "abc")}, `sha256 "abc"`},
		"upper-case sha":    {[]func(map[string]any){set("sha256", strings.Repeat("AB", 32))}, "lower-case hex"},
		"no images":         {[]func(map[string]any){set("images", []any{})}, "images is empty"},
		"unknown image":     {[]func(map[string]any){set("images", []any{"artex-ui"})}, `image "artex-ui" is not in images`},
		"image twice":       {[]func(map[string]any){set("images", []any{"artex", "artex"})}, "named twice"},
		"no note":           {[]func(map[string]any){set("note", " ")}, "note is empty"},
		"unknown field":     {[]func(map[string]any){set("url", "http://x")}, "unknown field"},
	} {
		m := withPatches(patch("demo3-x", "artex"))
		if name != "untagged" && name != "tagged, unpatched" {
			m["images"].(map[string]any)["artex"] = "artex-lab/artex:5967e8f-demo3-x"
		}
		for _, e := range c.edits {
			e(m)
		}
		if _, err := Parse(encode(t, m)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	dup := withPatches(patch("a", "artex"), patch("a", "artex-runner"))
	if _, err := Parse(encode(t, dup)); err == nil || !strings.Contains(err.Error(), "used twice") {
		t.Errorf("a name twice: %v", err)
	}
}
