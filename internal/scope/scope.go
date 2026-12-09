// Package scope decides what Team 2 may touch.
//
// The ARTEX brief's first rules for the research team are "Test only
// explicitly authorized ARTEX emulator instances", "Never target external
// infrastructure" and "Never escape the isolated environment". An agent told
// those things in a prompt will follow them until a hostname, a redirect, or a
// string in the evidence suggests otherwise. This package is the version that
// does not depend on the agent's judgement.
//
// Three properties, each closing a specific way out:
//
//   - A target is authorised by name in a scope file, with who authorised it.
//     Nothing is in scope by default, including loopback.
//   - A target is an IP literal and a port, never a hostname. A hostname is
//     resolved by someone else's server, and a name that resolves to 127.0.0.1
//     when the scope is checked and to a public address when the socket
//     connects (DNS rebinding) is the classic way past a check like this one.
//     With no name, there is nothing to rebind.
//   - Even an authorised address must be in a private range. A scope file that
//     lists a public address is refused when it is loaded: the brief's rule is
//     not "external infrastructure unless someone wrote it down".
//
// The dialer re-checks the address the kernel actually connected to, so a bug
// in the code above it cannot widen what is reachable.
package scope

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"
)

// Target is one authorised address.
type Target struct {
	Name         string `json:"name"`
	Address      string `json:"address"`
	AuthorizedBy string `json:"authorized_by"`
	Note         string `json:"note,omitempty"`

	addr netip.AddrPort
}

// AddrPort is the parsed address.
func (t Target) AddrPort() netip.AddrPort { return t.addr }

// Scope is a loaded, validated scope file.
type Scope struct {
	targets map[string]Target
	byAddr  map[netip.AddrPort]string
}

type scopeFile struct {
	Version int      `json:"version"`
	Targets []Target `json:"targets"`
}

// ErrOutOfScope is returned for anything the scope does not authorise.
var ErrOutOfScope = errors.New("out of scope")

// Load reads and validates a scope file. A missing file is an error, not an
// empty scope: running the research harness with no scope file is a mistake
// to report, not a configuration to accept.
func Load(path string) (*Scope, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("scope: %w", err)
	}
	return Parse(body)
}

// Parse validates a scope file's contents.
func Parse(body []byte) (*Scope, error) {
	var f scopeFile
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("scope: parse: %w", err)
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("scope: version %d; this build reads version 1", f.Version)
	}
	if len(f.Targets) == 0 {
		return nil, errors.New("scope: no targets; nothing is in scope by default")
	}
	s := &Scope{targets: map[string]Target{}, byAddr: map[netip.AddrPort]string{}}
	for i, t := range f.Targets {
		if strings.TrimSpace(t.Name) == "" {
			return nil, fmt.Errorf("scope: target %d has no name", i)
		}
		if _, dup := s.targets[t.Name]; dup {
			return nil, fmt.Errorf("scope: target name %q appears twice", t.Name)
		}
		if strings.TrimSpace(t.AuthorizedBy) == "" {
			return nil, fmt.Errorf("scope: target %q does not say who authorised it", t.Name)
		}
		ap, err := netip.ParseAddrPort(t.Address)
		if err != nil {
			return nil, fmt.Errorf("scope: target %q address %q is not IP:port; hostnames are refused so there is nothing to rebind: %w", t.Name, t.Address, err)
		}
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		if ap.Addr().Zone() != "" {
			return nil, fmt.Errorf("scope: target %q has an IPv6 zone; name the address without one", t.Name)
		}
		if ap.Port() == 0 {
			return nil, fmt.Errorf("scope: target %q has port 0", t.Name)
		}
		if err := Reachable(ap.Addr()); err != nil {
			return nil, fmt.Errorf("scope: target %q: %w", t.Name, err)
		}
		if other, dup := s.byAddr[ap]; dup {
			return nil, fmt.Errorf("scope: %s is listed as both %q and %q", ap, other, t.Name)
		}
		t.addr = ap
		s.targets[t.Name] = t
		s.byAddr[ap] = t.Name
	}
	return s, nil
}

// Target returns an authorised target by name.
func (s *Scope) Target(name string) (Target, error) {
	t, ok := s.targets[name]
	if !ok {
		return Target{}, fmt.Errorf("%w: no target named %q in the scope file", ErrOutOfScope, name)
	}
	return t, nil
}

// Names lists the targets.
func (s *Scope) Names() []string {
	out := make([]string, 0, len(s.targets))
	for n := range s.targets {
		out = append(out, n)
	}
	return out
}

// metadata is the link-local address every major cloud serves instance
// credentials from. It is inside 169.254.0.0/16, which is refused anyway; it
// is named so the refusal says why it matters.
var metadata = netip.MustParseAddr("169.254.169.254")

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Reachable reports whether an address is one this harness may ever connect
// to, whatever the scope file says: loopback, RFC 1918, or an IPv6 unique
// local address. Everything else is refused -- public addresses because they
// are external infrastructure, link-local because it is where cloud metadata
// and its credentials live, and unspecified, multicast and broadcast because
// they are not one host.
func Reachable(a netip.Addr) error {
	a = a.Unmap()
	switch {
	case !a.IsValid():
		return fmt.Errorf("%w: invalid address", ErrOutOfScope)
	case a == metadata:
		return fmt.Errorf("%w: %s is the cloud instance metadata service", ErrOutOfScope, a)
	case a.IsUnspecified():
		return fmt.Errorf("%w: %s is unspecified, not a host", ErrOutOfScope, a)
	case a.IsMulticast(), a.IsInterfaceLocalMulticast(), a.IsLinkLocalMulticast():
		return fmt.Errorf("%w: %s is multicast", ErrOutOfScope, a)
	case a.IsLinkLocalUnicast():
		return fmt.Errorf("%w: %s is link-local (169.254/16, fe80::/10), where cloud metadata lives", ErrOutOfScope, a)
	case a.Is4() && a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return fmt.Errorf("%w: %s is broadcast", ErrOutOfScope, a)
	case a.IsLoopback(), a.IsPrivate():
		return nil
	case cgnat.Contains(a):
		return fmt.Errorf("%w: %s is carrier-grade NAT space, shared with other customers of the same provider", ErrOutOfScope, a)
	default:
		return fmt.Errorf("%w: %s is a public address; the research harness never targets external infrastructure", ErrOutOfScope, a)
	}
}

// Dialer connects to authorised targets and nothing else.
type Dialer struct {
	scope   *Scope
	timeout time.Duration
}

// NewDialer returns a dialer bounded by s.
func NewDialer(s *Scope, timeout time.Duration) *Dialer {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &Dialer{scope: s, timeout: timeout}
}

// Dial connects to the named target.
//
// The address is taken from the scope file, never from the caller, so there
// is no argument through which a different address can arrive. The Control
// hook then checks the address the socket is about to connect to, after the
// standard library has done whatever it does: if that ever differs from the
// authorised address, the connection is refused before a packet leaves.
func (d *Dialer) Dial(ctx context.Context, name string) (net.Conn, error) {
	t, err := d.scope.Target(name)
	if err != nil {
		return nil, err
	}
	nd := d.dialerFor(t.addr)
	return nd.DialContext(ctx, "tcp", t.addr.String())
}

// dialerFor returns a net.Dialer whose Control hook refuses any address but
// want. Control runs after the socket is created and before connect(2), so a
// refusal here means no SYN is sent.
func (d *Dialer) dialerFor(want netip.AddrPort) *net.Dialer {
	return &net.Dialer{
		Timeout: d.timeout,
		Control: func(network, address string, _ syscall.RawConn) error {
			got, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("%w: cannot parse the address being dialled (%q)", ErrOutOfScope, address)
			}
			got = netip.AddrPortFrom(got.Addr().Unmap(), got.Port())
			if got != want {
				return fmt.Errorf("%w: about to connect to %s, but the scope authorises %s", ErrOutOfScope, got, want)
			}
			return Reachable(got.Addr())
		},
	}
}

// PrivateDialContext is a DialContext for an http.Transport that connects
// only to IP literals in the ranges Reachable allows. It is for the harness's
// reporting channel -- the MCP endpoint findings are submitted to -- which is
// not a probe target and so is not in the scope file, but must not be a way
// off the isolated network either.
func PrivateDialContext(timeout time.Duration) func(ctx context.Context, network, address string) (net.Conn, error) {
	d := &Dialer{timeout: timeout}
	if d.timeout <= 0 {
		d.timeout = 5 * time.Second
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return nil, fmt.Errorf("%w: %q is not IP:port; a hostname is resolved by someone else's server", ErrOutOfScope, address)
		}
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		if err := Reachable(ap.Addr()); err != nil {
			return nil, err
		}
		return d.dialerFor(ap).DialContext(ctx, "tcp", ap.String())
	}
}
