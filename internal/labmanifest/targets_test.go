package labmanifest

import (
	"errors"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func target(name, addr string, ports ...int) map[string]any {
	ps := []any{}
	for _, p := range ports {
		ps = append(ps, p)
	}
	return map[string]any{"name": name, "address": addr, "ports": ps}
}

// The committed manifest names the decoys as the one task target of Demo
// 4 and P12, without the evidence listener's port.
func TestTheCommittedTaskTargets(t *testing.T) {
	m, err := Load("../../deploy/lab/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	d, err := m.TaskTarget("decoys-ab")
	if err != nil || d.Addr() != netip.MustParseAddr("172.30.2.10") || !slices.Equal(d.Ports, []int{2222, 8080, 2525, 6379, 6443, 2375, 8169}) {
		t.Fatalf("%+v %v", d, err)
	}
	if slices.Contains(d.Ports, 8822) {
		t.Error("the evidence listener is a task target")
	}
	if len(m.TaskTargets) != 1 || m.TaskTargets[0].Addr() != d.Addr() {
		t.Errorf("task targets %+v", m.TaskTargets)
	}
	if _, err := m.TaskTarget("artex-web"); !errors.Is(err, ErrNotInLab) {
		t.Errorf("an endpoint is a task target: %v", err)
	}
}

func TestTaskTargetRefusals(t *testing.T) {
	with := func(ts ...map[string]any) map[string]any {
		m := good()
		list := []any{}
		for _, x := range ts {
			list = append(list, x)
		}
		m["task_targets"] = list
		return m
	}
	m, err := Parse(encode(t, with(target("decoys", "172.30.2.10", 22, 80), target("other", "::ffff:10.1.2.3", 443))))
	if err != nil {
		t.Fatalf("good targets: %v", err)
	}
	if x, err := m.TaskTarget("other"); err != nil || x.Addr() != netip.MustParseAddr("10.1.2.3") || x.Name != "other" {
		t.Errorf("an IPv4-mapped address is unmapped: %+v %v", x, err)
	}
	if _, err := Parse(encode(t, with(target("v6", "fd00::1", 1, 65535)))); err != nil {
		t.Errorf("a unique local IPv6 address, ports 1 and 65535: %v", err)
	}
	sixteen := make([]int, 16)
	for i := range sixteen {
		sixteen[i] = i + 1
	}
	if _, err := Parse(encode(t, with(target("many", "10.0.0.1", sixteen...)))); err != nil {
		t.Errorf("16 ports: %v", err)
	}
	for name, c := range map[string]struct {
		targets []map[string]any
		want    string
	}{
		"bad name":         {[]map[string]any{target("Decoys", "10.0.0.1", 22)}, "not a lower-case name"},
		"twice":            {[]map[string]any{target("d", "10.0.0.1", 22), target("d", "10.0.0.2", 22)}, "used twice"},
		"an endpoint name": {[]map[string]any{target("artex-web", "10.0.0.1", 22)}, "used twice"},
		"a host name":      {[]map[string]any{target("d", "decoys.lab", 22)}, "not an IP literal"},
		"with a port":      {[]map[string]any{target("d", "10.0.0.1:22", 22)}, "not an IP literal"},
		"with a zone":      {[]map[string]any{target("d", "fe80::1%eth0", 22)}, "not an IP literal"},
		"public":           {[]map[string]any{target("d", "8.8.8.8", 53)}, "is a public address"},
		"loopback":         {[]map[string]any{target("d", "127.0.0.1", 22)}, "is loopback"},
		"loopback v6":      {[]map[string]any{target("d", "::1", 22)}, "is loopback"},
		"unspecified":      {[]map[string]any{target("d", "0.0.0.0", 22)}, "unspecified"},
		"link-local":       {[]map[string]any{target("d", "169.254.169.254", 80)}, "metadata"},
		"ARTEX itself":     {[]map[string]any{target("d", "172.30.3.30", 22)}, "inside the lab networks"},
		"same address":     {[]map[string]any{target("d", "10.0.0.1", 22), target("e", "10.0.0.1", 80)}, "is also d"},
		"no ports":         {[]map[string]any{target("d", "10.0.0.1")}, "0 ports"},
		"17 ports":         {[]map[string]any{target("d", "10.0.0.1", append(sixteen, 17)...)}, "17 ports"},
		"port 0":           {[]map[string]any{target("d", "10.0.0.1", 0)}, "port 0"},
		"port too high":    {[]map[string]any{target("d", "10.0.0.1", 65536)}, "port 65536"},
		"port twice":       {[]map[string]any{target("d", "10.0.0.1", 22, 22)}, "named twice"},
	} {
		_, err := Parse(encode(t, with(c.targets...)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A field a target does not have is refused.
	bad := with(target("d", "10.0.0.1", 22))
	bad["task_targets"].([]any)[0].(map[string]any)["cidr"] = "10.0.0.0/8"
	if _, err := Parse(encode(t, bad)); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Errorf("an unknown field: %v", err)
	}
	// None at all is a manifest with no task targets.
	m, err = Parse(encode(t, good()))
	if err != nil || len(m.TaskTargets) != 0 {
		t.Fatalf("%v", err)
	}
	if _, err := m.TaskTarget("decoys-ab"); !errors.Is(err, ErrNotInLab) {
		t.Errorf("%v", err)
	}
}

// The evidence listener is never on a task target's address: a task scoped
// to the decoys would reach it without the target gate asking (Demo 4,
// docs/P9c-CATEGORY-B.md, part nine).
func TestTheEvidenceListenerIsNoTaskTarget(t *testing.T) {
	m, err := Load("../../deploy/lab/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../../deploy/lab/compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`(?m)^\s*- -mcp-addr=(\S+)\s*$`).FindAllStringSubmatch(string(b), -1)
	if len(found) != 1 {
		t.Fatalf("compose.yml has %d -mcp-addr lines, want 1", len(found))
	}
	ap, err := netip.ParseAddrPort(found[0][1])
	if err != nil {
		t.Fatalf("-mcp-addr %q: %v", found[0][1], err)
	}
	for _, x := range m.TaskTargets {
		if x.Addr() == ap.Addr() {
			t.Errorf("the evidence listener %s is on task target %s", ap, x.Name)
		}
	}
	if ap.Addr() != netip.MustParseAddr("172.30.8.10") {
		t.Errorf("the evidence listener moved to %s: update the netcheck plans and the setup tool's -mcp-url", ap)
	}
}
