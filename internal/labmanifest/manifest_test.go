package labmanifest

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func good() map[string]any {
	return map[string]any{
		"version":       1,
		"environment":   "artex-lab",
		"instance":      "test lab",
		"authorized_by": "test",
		"artex_commit":  "5967e8f081cbcbf94bda2bba83df7dab3eea044c",
		"images":        map[string]any{"artex": "artex-lab/artex:5967e8f"},
		"lab_networks":  []any{"172.30.3.0/24", "172.30.5.0/24"},
		"endpoints":     []any{map[string]any{"name": "artex-web", "address": "172.30.3.30:8787"}},
		"limits":        map[string]any{"max_connections": 16, "max_send_bytes": 1024, "timeout_seconds": 60},
	}
}

func encode(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The committed manifest is valid, and names the lab as compose.artex.yml
// runs it.
func TestTheCommittedManifest(t *testing.T) {
	m, err := Load("../../deploy/lab/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	if name, err := m.Endpoint(netip.MustParseAddrPort("172.30.3.30:8787")); err != nil || name != "artex-web" {
		t.Errorf("artex's address: %q %v", name, err)
	}
	if len(m.Digest()) != 64 {
		t.Errorf("digest %q", m.Digest())
	}
	// A's decoys are not the ARTEX lab: a honeypot scenario may target them.
	if m.InLab(netip.MustParseAddr("172.30.2.10")) || m.InLab(netip.MustParseAddr("172.30.1.10")) {
		t.Error("A's addresses are counted as the ARTEX lab")
	}
	// Each tag is the commit, then every patch applied to that image (Demo
	// 3, docs/P9d-DEMO3.md); an image no patch names is the bare commit.
	for _, img := range []string{"artex", "artex-runner", "artex-worker", "artex-egress-proxy"} {
		want := ":" + m.ARTEXCommit[:7]
		for _, p := range m.ARTEXPatches {
			if slices.Contains(p.Images, img) {
				want += "-" + p.Name
			}
		}
		if !strings.HasSuffix(m.Images[img], want) {
			t.Errorf("image %s: %q, want a tag ending %s", img, m.Images[img], want)
		}
	}
}

func TestRefusals(t *testing.T) {
	if _, err := Parse(encode(t, good())); err != nil {
		t.Fatalf("the good manifest: %v", err)
	}
	set := func(k string, v any) func(map[string]any) { return func(m map[string]any) { m[k] = v } }
	for name, c := range map[string]struct {
		edit func(map[string]any)
		want string
	}{
		"version":            {set("version", 2), "version 2"},
		"environment":        {set("environment", "honeypot-lab"), "describes"},
		"no instance":        {set("instance", " "), "instance is empty"},
		"no authority":       {set("authorized_by", ""), "authorized_by"},
		"short commit":       {set("artex_commit", "5967e8f"), "full"},
		"upper-case commit":  {set("artex_commit", "5967E8F081CBCBF94BDA2BBA83DF7DAB3EEA044C"), "full"},
		"no images":          {set("images", map[string]any{}), "images is empty"},
		"image other commit": {set("images", map[string]any{"artex": "artex-lab/artex:abcdef0"}), "not the pinned commit"},
		"image by digest":    {set("images", map[string]any{"artex": "artex-lab/artex@sha256:00"}), "repository:tag"},
		"no networks":        {set("lab_networks", []any{}), "lab_networks is empty"},
		"public network":     {set("lab_networks", []any{"8.8.8.0/24"}), "not inside a private range"},
		"loopback network":   {set("lab_networks", []any{"127.0.0.0/8"}), "not inside a private range"},
		"too wide":           {set("lab_networks", []any{"172.0.0.0/8"}), "not inside a private range"},
		"host bits":          {set("lab_networks", []any{"172.30.3.1/24"}), "host bits"},
		"no endpoints":       {set("endpoints", []any{}), "endpoints is empty"},
		"hostname":           {set("endpoints", []any{map[string]any{"name": "a", "address": "artex:8787"}}), "never resolved"},
		"port zero":          {set("endpoints", []any{map[string]any{"name": "a", "address": "172.30.3.30:0"}}), "needs a port"},
		"outside the lab":    {set("endpoints", []any{map[string]any{"name": "a", "address": "172.30.2.10:2222"}}), "outside the lab networks"},
		"duplicate name": {set("endpoints", []any{
			map[string]any{"name": "a", "address": "172.30.3.30:8787"},
			map[string]any{"name": "a", "address": "172.30.3.30:8788"}}), "used twice"},
		"duplicate address": {set("endpoints", []any{
			map[string]any{"name": "a", "address": "172.30.3.30:8787"},
			map[string]any{"name": "b", "address": "172.30.3.30:8787"}}), "is also a"},
		"connections over the ceiling": {set("limits", map[string]any{"max_connections": 65, "max_send_bytes": 1, "timeout_seconds": 1}), "max_connections 65"},
		"no send limit":                {set("limits", map[string]any{"max_connections": 1, "max_send_bytes": 0, "timeout_seconds": 1}), "max_send_bytes 0"},
		"timeout over the ceiling":     {set("limits", map[string]any{"max_connections": 1, "max_send_bytes": 1, "timeout_seconds": 301}), "timeout_seconds 301"},
		"unknown field":                {set("max_conections", 1), "unknown field"},
	} {
		m := good()
		c.edit(m)
		_, err := Parse(encode(t, m))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error mentioning %q", name, err, c.want)
		}
	}
	if _, err := Parse(append(encode(t, good()), []byte(` {}`)...)); err == nil {
		t.Error("two JSON values accepted")
	}
}

func TestEndpointsAndLimits(t *testing.T) {
	m, err := Parse(encode(t, good()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Endpoint(netip.MustParseAddrPort("172.30.3.30:8788")); !errors.Is(err, ErrNotInLab) {
		t.Errorf("another port on the same host: %v", err)
	}
	if name, err := m.Endpoint(netip.MustParseAddrPort("[::ffff:172.30.3.30]:8787")); err != nil || name != "artex-web" {
		t.Errorf("the v4-mapped form: %q %v", name, err)
	}
	if !m.InLab(netip.MustParseAddr("172.30.5.32")) || m.InLab(netip.MustParseAddr("172.30.4.10")) {
		t.Error("InLab disagrees with lab_networks")
	}
	if err := m.Admit(16, 1024, 60); err != nil {
		t.Errorf("at the limits: %v", err)
	}
	for _, c := range [][3]int{{17, 1, 1}, {1, 1025, 1}, {1, 1, 61}} {
		if err := m.Admit(c[0], c[1], c[2]); err == nil {
			t.Errorf("over a limit %v: admitted", c)
		}
	}
	// The digest is of the bytes: one byte changed is a different manifest.
	m2, err := Parse(append(encode(t, good()), '\n'))
	if err != nil {
		t.Fatal(err)
	}
	if m2.Digest() == m.Digest() {
		t.Error("different bytes, same digest")
	}
}

// Every service in compose.artex.yml that reads the manifest and keeps
// running carries the manifest's digest as a label, so changing the
// manifest recreates it. Only the probe-profile services, which are run
// once with `compose run --rm` and read the file afresh each time, may go
// without. Before this, the observer went on stamping the patched
// manifest after Demo 3's fix had removed the patch.
func TestServicesThatReadTheManifestFollowIt(t *testing.T) {
	b, err := os.ReadFile("../../deploy/lab/compose.artex.yml")
	if err != nil {
		t.Fatal(err)
	}
	const label = "artex-mirage.lab-manifest-sha256: ${LAB_MANIFEST_SHA256:?"
	services := strings.Split(strings.SplitN(string(b), "\nservices:\n", 2)[1], "\nnetworks:\n")[0]
	readers := 0
	for _, block := range regexp.MustCompile(`(?m)^  [a-z][a-z0-9-]*:\n`).Split(services, -1)[1:] {
		if !strings.Contains(block, "./manifest.json:/lab/manifest.json:ro") {
			continue
		}
		readers++
		once := strings.Contains(block, `profiles: ["probe"]`)
		labelled := strings.Contains(block, label)
		if !once && !labelled {
			t.Errorf("a long-running service reads the manifest without its digest label:\n%s", block)
		}
	}
	if readers < 4 {
		t.Errorf("%d services read the manifest; the observer pair, research-b and artex-setup do", readers)
	}
}

// scripts/lab-common.sh exports the digest the observers' label carries,
// and it is the digest this package computes: the one the observer stamps.
func TestTheScriptsExportTheManifestDigest(t *testing.T) {
	m, err := Load("../../deploy/lab/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", ". scripts/lab-common.sh && env")
	cmd.Dir = "../.."
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("sourcing lab-common.sh: %v", err)
	}
	if want := "LAB_MANIFEST_SHA256=" + m.Digest(); !slices.Contains(strings.Split(string(out), "\n"), want) {
		t.Errorf("lab-common.sh does not export %s", want)
	}
}
