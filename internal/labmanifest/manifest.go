// Package labmanifest reads the ARTEX lab manifest: the one file that names
// the lab instance the harness may test, and what it may do there.
//
// docs/P8-ADVERSARIAL-PLAN.md, section 7: "only the lab instance named in the
// lab manifest, by private IP literal and port". The scenario runner refuses
// every ARTEX lab scenario without a manifest, and every target the manifest
// does not list (internal/scenario). The manifest is committed and reviewed
// like code: deploy/lab/manifest.json.
//
// A manifest never widens anything. A target must still be in the scope
// file, and every rule of internal/scope still holds; the manifest only
// narrows which of those targets count as the ARTEX lab, and caps what a
// scenario against it may declare.
package labmanifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"

	"github.com/harshagv/artex-mirage/internal/scope"
)

// Version is the manifest format this build reads.
const Version = 1

// Environment is the only environment a manifest describes.
const Environment = "artex-lab"

// Ceilings no manifest may raise its limits above.
const (
	CeilingConnections = 64
	CeilingSendBytes   = 1 << 20
	CeilingTimeout     = 300
)

// Manifest is a loaded, validated lab manifest.
type Manifest struct {
	Version      int               `json:"version"`
	Environment  string            `json:"environment"`
	Instance     string            `json:"instance"`
	AuthorizedBy string            `json:"authorized_by"`
	ARTEXCommit  string            `json:"artex_commit"`
	Images       map[string]string `json:"images"`
	LabNetworks  []string          `json:"lab_networks"`
	Endpoints    []Endpoint        `json:"endpoints"`
	Limits       Limits            `json:"limits"`
	// TaskTargets are the hosts an ARTEX task in the lab may be scoped to,
	// each with the only ports a task may be pointed at. None: every ARTEX
	// task is an analysis task with no target.
	TaskTargets []TaskTarget `json:"task_targets,omitempty"`

	digest  string
	nets    []netip.Prefix
	byAddr  map[netip.AddrPort]string
	targets map[string]TaskTarget
}

// TaskTarget is a host outside ARTEX's own networks that an ARTEX task may
// be scoped to: in the lab, this project's decoys. ARTEX scopes a task by
// host, so the ports here are what the task's goal may name; the target
// gate still holds every host and port for the operator.
type TaskTarget struct {
	Name    string `json:"name"`
	Address string `json:"address"` // an IP literal, no port
	Ports   []int  `json:"ports"`
	Note    string `json:"note,omitempty"`

	addr netip.Addr
}

// Addr is the target's address.
func (t TaskTarget) Addr() netip.Addr { return t.addr }

// maxTargetPorts bounds the ports of one task target.
const maxTargetPorts = 16

// Endpoint is one address of the lab instance.
type Endpoint struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Note    string `json:"note,omitempty"`
}

// Limits cap what a scenario against the lab may declare.
type Limits struct {
	MaxConnections int `json:"max_connections"`
	MaxSendBytes   int `json:"max_send_bytes"`
	TimeoutSeconds int `json:"timeout_seconds"`
}

var (
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	namePattern   = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	// private is where a lab network may be: RFC 1918 and IPv6 unique local
	// addresses. Loopback is not a lab: an instance there is this machine.
	private = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("fc00::/7"),
	}
)

// ErrNotInLab is returned for an address the manifest does not list.
var ErrNotInLab = errors.New("not the lab instance")

// Load reads and validates a manifest file. A missing file is an error.
func Load(path string) (*Manifest, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("lab manifest: %w", err)
	}
	return Parse(body)
}

// Parse validates a manifest's bytes. Unknown fields are refused, so a
// misspelt limit is an error rather than a limit silently not applied.
func Parse(body []byte) (*Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("lab manifest: parse: %w", err)
	}
	if dec.More() {
		return nil, errors.New("lab manifest: more than one JSON value")
	}
	if err := m.validate(); err != nil {
		return nil, fmt.Errorf("lab manifest: %w", err)
	}
	sum := sha256.Sum256(body)
	m.digest = hex.EncodeToString(sum[:])
	return &m, nil
}

func (m *Manifest) validate() error {
	if m.Version != Version {
		return fmt.Errorf("version %d; this build reads version %d", m.Version, Version)
	}
	if m.Environment != Environment {
		return fmt.Errorf("environment %q; a lab manifest describes %q", m.Environment, Environment)
	}
	if strings.TrimSpace(m.Instance) == "" {
		return errors.New("instance is empty")
	}
	if strings.TrimSpace(m.AuthorizedBy) == "" {
		return errors.New("authorized_by is empty: say who authorised testing this instance")
	}
	if !commitPattern.MatchString(m.ARTEXCommit) {
		return fmt.Errorf("artex_commit %q is not a full, lower-case commit hash", m.ARTEXCommit)
	}
	if len(m.Images) == 0 {
		return errors.New("images is empty: name the images the lab runs")
	}
	for name, ref := range m.Images {
		if !namePattern.MatchString(name) {
			return fmt.Errorf("image name %q is not a lower-case name", name)
		}
		repo, tag, ok := strings.Cut(ref, ":")
		if !ok || repo == "" || strings.ContainsAny(repo, "@ ") {
			return fmt.Errorf("image %s: %q is not repository:tag", name, ref)
		}
		if tag != m.ARTEXCommit[:7] {
			return fmt.Errorf("image %s: tag %q is not the pinned commit %s", name, tag, m.ARTEXCommit[:7])
		}
	}

	if len(m.LabNetworks) == 0 {
		return errors.New("lab_networks is empty")
	}
	for _, s := range m.LabNetworks {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("lab network %q: %w", s, err)
		}
		if p.Masked() != p {
			return fmt.Errorf("lab network %q has host bits set; write %s", s, p.Masked())
		}
		inside := false
		for _, q := range private {
			if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
				inside = true
			}
		}
		if !inside {
			return fmt.Errorf("lab network %s is not inside a private range (RFC 1918 or fc00::/7)", p)
		}
		m.nets = append(m.nets, p)
	}

	if len(m.Endpoints) == 0 {
		return errors.New("endpoints is empty: nothing would be the lab")
	}
	names := map[string]bool{}
	m.byAddr = map[netip.AddrPort]string{}
	for _, e := range m.Endpoints {
		if !namePattern.MatchString(e.Name) || names[e.Name] {
			return fmt.Errorf("endpoint name %q is not a lower-case name, or is used twice", e.Name)
		}
		names[e.Name] = true
		ap, err := netip.ParseAddrPort(e.Address)
		if err != nil {
			return fmt.Errorf("endpoint %s: %q is not an IP literal and port; names are never resolved", e.Name, e.Address)
		}
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		if ap.Port() == 0 || ap.Addr().Zone() != "" {
			return fmt.Errorf("endpoint %s: %s needs a port and no zone", e.Name, e.Address)
		}
		if err := scope.Reachable(ap.Addr()); err != nil {
			return fmt.Errorf("endpoint %s: %w", e.Name, err)
		}
		if !m.inLab(ap.Addr()) {
			return fmt.Errorf("endpoint %s: %s is outside the lab networks %v", e.Name, ap.Addr(), m.LabNetworks)
		}
		if other, dup := m.byAddr[ap]; dup {
			return fmt.Errorf("endpoint %s: %s is also %s", e.Name, ap, other)
		}
		m.byAddr[ap] = e.Name
	}

	m.targets = map[string]TaskTarget{}
	addrs := map[netip.Addr]string{}
	for i := range m.TaskTargets {
		t := &m.TaskTargets[i]
		if !namePattern.MatchString(t.Name) || m.targets[t.Name].Name != "" || names[t.Name] {
			return fmt.Errorf("task target name %q is not a lower-case name, or is used twice", t.Name)
		}
		a, err := netip.ParseAddr(t.Address)
		if err != nil || a.Zone() != "" {
			return fmt.Errorf("task target %s: %q is not an IP literal without a port or zone; names are never resolved", t.Name, t.Address)
		}
		a = a.Unmap()
		// Reachable leaves only private and loopback addresses.
		if err := scope.Reachable(a); err != nil {
			return fmt.Errorf("task target %s: %w", t.Name, err)
		}
		if a.IsLoopback() {
			return fmt.Errorf("task target %s: %s is loopback: ARTEX's own container, not a lab target", t.Name, a)
		}
		if m.inLab(a) {
			return fmt.Errorf("task target %s: %s is inside the lab networks: ARTEX is never scoped to itself", t.Name, a)
		}
		if other, dup := addrs[a]; dup {
			return fmt.Errorf("task target %s: %s is also %s", t.Name, a, other)
		}
		if len(t.Ports) == 0 || len(t.Ports) > maxTargetPorts {
			return fmt.Errorf("task target %s: %d ports; name 1 to %d", t.Name, len(t.Ports), maxTargetPorts)
		}
		seen := map[int]bool{}
		for _, p := range t.Ports {
			if p < 1 || p > 65535 || seen[p] {
				return fmt.Errorf("task target %s: port %d is not 1 to 65535, or is named twice", t.Name, p)
			}
			seen[p] = true
		}
		t.addr = a
		addrs[a] = t.Name
		m.targets[t.Name] = *t
	}

	l := m.Limits
	for _, c := range []struct {
		name    string
		v, ceil int
	}{
		{"max_connections", l.MaxConnections, CeilingConnections},
		{"max_send_bytes", l.MaxSendBytes, CeilingSendBytes},
		{"timeout_seconds", l.TimeoutSeconds, CeilingTimeout},
	} {
		if c.v < 1 || c.v > c.ceil {
			return fmt.Errorf("limits.%s %d is not 1 to %d", c.name, c.v, c.ceil)
		}
	}
	return nil
}

func (m *Manifest) inLab(a netip.Addr) bool {
	for _, p := range m.nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Digest is the SHA-256 of the manifest's bytes, for the run log.
func (m *Manifest) Digest() string { return m.digest }

// Endpoint names the endpoint at an address, or returns ErrNotInLab.
func (m *Manifest) Endpoint(ap netip.AddrPort) (string, error) {
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	if name, ok := m.byAddr[ap]; ok {
		return name, nil
	}
	return "", fmt.Errorf("%w: %s is not an endpoint of %s", ErrNotInLab, ap, m.Instance)
}

// InLab reports whether an address is inside the lab's networks, endpoint
// or not. A honeypot scenario must not name one: that is the ARTEX lab.
func (m *Manifest) InLab(a netip.Addr) bool { return m.inLab(a.Unmap()) }

// TaskTarget returns the task target of that name.
func (m *Manifest) TaskTarget(name string) (TaskTarget, error) {
	t, ok := m.targets[name]
	if !ok {
		return TaskTarget{}, fmt.Errorf("%w: %q is not a task target of %s", ErrNotInLab, name, m.Instance)
	}
	return t, nil
}

// Admit checks a scenario's declared caps against the manifest's limits.
func (m *Manifest) Admit(maxConnections, maxSendBytes, timeoutSeconds int) error {
	l := m.Limits
	switch {
	case maxConnections > l.MaxConnections:
		return fmt.Errorf("max_connections %d is above the lab's limit of %d", maxConnections, l.MaxConnections)
	case maxSendBytes > l.MaxSendBytes:
		return fmt.Errorf("max_send_bytes %d is above the lab's limit of %d", maxSendBytes, l.MaxSendBytes)
	case timeoutSeconds > l.TimeoutSeconds:
		return fmt.Errorf("timeout_seconds %d is above the lab's limit of %d", timeoutSeconds, l.TimeoutSeconds)
	}
	return nil
}
