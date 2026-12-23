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
//
// Since P8b a target may also carry an HTTP allow-list: the methods and path
// prefixes a scenario may request, for an API such as ARTEX's whose surface
// is wider than what a scenario is authorised to touch. Such a target may be
// marked http_only, and is then not reachable as a raw socket at all, so the
// allow-list cannot be stepped around by writing the request by hand.
package scope

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	pathpkg "path"
	"regexp"
	"slices"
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

	// HTTP, when set, is what an HTTP client may request of this target.
	// A target without it cannot be reached through HTTPClient.
	HTTP *HTTPRule `json:"http,omitempty"`
	// HTTPAlso are further rules for the same target, each as narrow as
	// it can be: a request is allowed if any rule allows it. A target that
	// is mostly read-only can then allow one write on one path (Demo 3:
	// docs/P9d-DEMO3.md), not every method on every path. They need HTTP.
	HTTPAlso []HTTPRule `json:"http_also,omitempty"`
	// HTTPOnly refuses raw connections: the target is reachable only
	// through HTTPClient, within its rule.
	HTTPOnly bool `json:"http_only,omitempty"`
	// TLS says that the target's HTTP is HTTPS. Its certificate is not
	// verified: a honeypot signs its own, and what says who the target is
	// is its address here. So nothing secret may be sent to one, and an
	// operator session is refused.
	TLS bool `json:"tls,omitempty"`

	addr netip.AddrPort
}

// HTTPRule is an HTTP allow-list.
type HTTPRule struct {
	// Methods are the request methods allowed, in upper case.
	Methods []string `json:"methods"`
	// PathPrefixes are the paths allowed: a prefix ending in "/" allows
	// everything under it, and any other allows that path exactly and what
	// is under it after a "/". "/" allows every path.
	PathPrefixes []string `json:"path_prefixes,omitempty"`
	// Paths are paths allowed exactly, nothing under them. A segment
	// written {id} stands for one decimal id, 1 to 19 digits with no
	// leading zero, and nothing else: "/api/companies/{id}" allows
	// "/api/companies/12" and not "/api/companies/12/scope".
	Paths []string `json:"paths,omitempty"`
}

// idSegment is what an {id} segment of an exact path matches.
var idSegment = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)

func (r *HTTPRule) validate() error {
	if len(r.Methods) == 0 || len(r.PathPrefixes)+len(r.Paths) == 0 {
		return errors.New("an http rule needs methods, and path_prefixes or paths; nothing is allowed by default")
	}
	for _, m := range r.Methods {
		if m == "" || strings.ToUpper(m) != m || strings.ContainsFunc(m, func(c rune) bool { return c < 'A' || c > 'Z' }) {
			return fmt.Errorf("http method %q is not an upper-case token", m)
		}
		if m == "CONNECT" {
			return errors.New("http method CONNECT would open a tunnel to wherever the server is asked; it is never allowed")
		}
	}
	for _, p := range r.PathPrefixes {
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#%\\") || (p != "/" && pathpkg.Clean(p) != strings.TrimSuffix(p, "/")) {
			return fmt.Errorf("http path prefix %q is not a clean absolute path", p)
		}
	}
	for _, p := range r.Paths {
		segs := strings.Split(p, "/")
		for i, seg := range segs {
			if seg == "{id}" {
				segs[i] = "1"
			}
		}
		bare := strings.Join(segs, "/")
		// Clean also refuses a trailing slash, so "/api/" is not an
		// exact path.
		if !strings.HasPrefix(p, "/") || p == "/" || strings.ContainsAny(bare, "?#%\\{}") || pathpkg.Clean(p) != p {
			return fmt.Errorf("http path %q is not a clean absolute path without a trailing /, whose only pattern is a whole {id} segment", p)
		}
	}
	return nil
}

// allows reports whether a request path is inside the rule.
//
// The path is checked as sent, and as every decoding of it would resolve: a
// dot segment cannot climb out of an allowed prefix ("/api/../admin"), nor
// an encoded one ("/api/%2e%2e/admin"), nor one encoded twice for a server
// that decodes twice ("/api/%252e%252e/admin"). A conforming server decodes
// once, but the allow-list does not rest on the target conforming.
func (r *HTTPRule) allows(method, escapedPath string) error {
	if !slices.Contains(r.Methods, method) {
		return fmt.Errorf("%w: method %s is not in the target's http rule %v", ErrOutOfScope, method, r.Methods)
	}
	forms := []string{escapedPath}
	cur := escapedPath
	for i := 0; ; i++ {
		d, err := url.PathUnescape(cur)
		if err != nil {
			if i == 0 {
				return fmt.Errorf("%w: path %q does not decode: %v", ErrOutOfScope, escapedPath, err)
			}
			break // a later round need not decode: "%25zz" is a literal "%zz"
		}
		if d == cur {
			break
		}
		if i == maxDecodeRounds {
			return fmt.Errorf("%w: path %q is still encoded after %d rounds of decoding", ErrOutOfScope, escapedPath, maxDecodeRounds)
		}
		forms = append(forms, d)
		cur = d
	}
	for _, f := range slices.Clone(forms) {
		resolved := pathpkg.Clean("/" + f)
		if strings.HasSuffix(f, "/") && resolved != "/" {
			resolved += "/" // Clean drops it; a server serving "/api/" does not
		}
		forms = append(forms, resolved)
	}
	for _, p := range forms {
		if !r.under(p) {
			return fmt.Errorf("%w: path %q is outside the target's http rule %v", ErrOutOfScope, escapedPath, slices.Concat(r.PathPrefixes, r.Paths))
		}
	}
	return nil
}

// maxDecodeRounds bounds how often a path is decoded when checking it.
const maxDecodeRounds = 4

func (r *HTTPRule) under(p string) bool {
	if p == "" {
		p = "/"
	}
	for _, exact := range r.Paths {
		if matchExact(exact, p) {
			return true
		}
	}
	for _, pre := range r.PathPrefixes {
		switch {
		case pre == "/":
			return true
		case strings.HasSuffix(pre, "/") && strings.HasPrefix(p, pre):
			return true
		case p == pre || strings.HasPrefix(p, pre+"/"):
			return true
		}
	}
	return false
}

// matchExact reports whether p is the exact path pattern, each {id}
// segment standing for one decimal id.
func matchExact(pattern, p string) bool {
	want, got := strings.Split(pattern, "/"), strings.Split(p, "/")
	if len(want) != len(got) {
		return false
	}
	for i := range want {
		if want[i] == "{id}" {
			if !idSegment.MatchString(got[i]) {
				return false
			}
		} else if want[i] != got[i] {
			return false
		}
	}
	return true
}

// Allows reports whether the target's http rules allow a request, as
// HTTPClient would decide it, without dialling anything.
func (t Target) Allows(method, escapedPath string) error {
	if t.HTTP == nil {
		return fmt.Errorf("%w: target %q has no http rule", ErrOutOfScope, t.Name)
	}
	rules := []*HTTPRule{t.HTTP}
	for i := range t.HTTPAlso {
		rules = append(rules, &t.HTTPAlso[i])
	}
	return allowedBy(rules, method, escapedPath)
}

// allowedBy is the decision of a target's rules: the first that allows the
// request, or the first rule's refusal.
func allowedBy(rules []*HTTPRule, method, escapedPath string) error {
	var first error
	for _, r := range rules {
		err := r.allows(method, escapedPath)
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	if len(rules) > 1 {
		return fmt.Errorf("%w, nor in any of its %d http_also rules", first, len(rules)-1)
	}
	return first
}

// Scheme is the scheme of the target's URLs.
func (t Target) Scheme() string {
	if t.TLS {
		return "https"
	}
	return "http"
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
		if t.HTTP != nil {
			if err := t.HTTP.validate(); err != nil {
				return nil, fmt.Errorf("scope: target %q: %w", t.Name, err)
			}
		}
		if len(t.HTTPAlso) > 0 && t.HTTP == nil {
			return nil, fmt.Errorf("scope: target %q has http_also but no http rule", t.Name)
		}
		for i := range t.HTTPAlso {
			if err := t.HTTPAlso[i].validate(); err != nil {
				return nil, fmt.Errorf("scope: target %q: http_also %d: %w", t.Name, i+1, err)
			}
		}
		if t.HTTPOnly && t.HTTP == nil {
			return nil, fmt.Errorf("scope: target %q is http_only but has no http rule, so nothing could reach it", t.Name)
		}
		if t.TLS && t.HTTP == nil {
			return nil, fmt.Errorf("scope: target %q says tls but has no http rule, which is all it applies to", t.Name)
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
	if t.HTTPOnly {
		return nil, fmt.Errorf("%w: target %q is http_only; reach it through its http rule", ErrOutOfScope, name)
	}
	nd := d.dialerFor(t.addr)
	return nd.DialContext(ctx, "tcp", t.addr.String())
}

// maxHTTPResponseHeader bounds a response's header block.
const maxHTTPResponseHeader = 64 << 10

// HTTPClient returns a client for the named target that can reach nothing
// else: every request must be http to the target's own address, or https if
// the scope says the target speaks TLS, with a
// method and path its rule allows; redirects are returned, never followed;
// no proxy from the environment is used; and the socket is made by the same
// dialer as Dial, with the same check before connect(2).
func (d *Dialer) HTTPClient(name string) (*http.Client, error) {
	t, err := d.scope.Target(name)
	if err != nil {
		return nil, err
	}
	if t.HTTP == nil {
		return nil, fmt.Errorf("%w: target %q has no http rule", ErrOutOfScope, name)
	}
	want := t.addr.String()
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != want {
				return nil, fmt.Errorf("%w: asked to connect to %s for target %q, which is %s", ErrOutOfScope, address, name, want)
			}
			return d.dialerFor(t.addr).DialContext(ctx, "tcp", want)
		},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: maxHTTPResponseHeader,
		ResponseHeaderTimeout:  d.timeout,
		ForceAttemptHTTP2:      false,
	}
	if t.TLS {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
		tr.TLSHandshakeTimeout = d.timeout
	}
	rules := []*HTTPRule{t.HTTP}
	for i := range t.HTTPAlso {
		rules = append(rules, &t.HTTPAlso[i])
	}
	return &http.Client{
		Transport: ruleTransport{rules: rules, scheme: t.Scheme(), host: want, name: name, next: tr},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: 4 * d.timeout,
	}, nil
}

type ruleTransport struct {
	rules  []*HTTPRule // the target's http rule, then its http_also
	scheme string
	host   string
	name   string
	next   http.RoundTripper
}

func (rt ruleTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || req.URL.Scheme != rt.scheme || req.URL.Host != rt.host || req.URL.User != nil {
		return nil, fmt.Errorf("%w: a request for target %q must be %s://%s, not %v", ErrOutOfScope, rt.name, rt.scheme, rt.host, req.URL)
	}
	// The first rule's refusal is the one reported: it is the target's
	// own, and http_also only ever adds to it.
	if err := allowedBy(rt.rules, req.Method, req.URL.EscapedPath()); err != nil {
		return nil, err
	}
	return rt.next.RoundTrip(req)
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
