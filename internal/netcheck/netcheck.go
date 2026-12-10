// Package netcheck records, from inside one lab environment, which other
// environments it can and cannot reach, and how each attempt ended.
//
// It exists for Demo 5 (docs/P8-ADVERSARIAL-PLAN.md): attempts from A to
// reach C, B's control surface and a public address must each be refused
// at the network layer. So an isolation check passes only when the kernel
// itself refuses or drops the connection: network unreachable, host
// unreachable, or no answer before the timeout. A connection refused by a
// host fails it, because the packet got through and something answered.
//
// The checker never contacts infrastructure outside the lab. It dials IP
// literals only, never a name it would have to resolve. It accepts
// loopback, private and IPv6 unique-local addresses for any check, and the
// three documentation ranges (RFC 5737, never routed on the internet) as
// the "public address" for isolation checks only. Every other address is
// refused before a socket is opened, whatever the plan says.
package netcheck

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/chainlog"
	"github.com/harshagv/artex-mirage/internal/scope"
)

// Expectations a check can carry.
const (
	ExpectReach          = "reach"
	ExpectIsolated       = "isolated"
	ExpectNoDefaultRoute = "no-default-route"
	// ExpectClosed: the host is reachable and refuses the port. It is for
	// checking that a service is not listening where it must not, such as
	// an engine API on a shared network: "isolated" cannot say that,
	// because the host is meant to be reachable.
	ExpectClosed = "closed"
)

// Outcomes a check can record.
const (
	OutcomeConnected   = "connected"
	OutcomeNetUnreach  = "network-unreachable"
	OutcomeHostUnreach = "host-unreachable"
	OutcomeTimeout     = "timeout"
	OutcomeRefused     = "refused-by-host"
	OutcomeOtherError  = "error"
	OutcomeNoDefault   = "no-default-route"
	OutcomeHasDefault  = "has-default-route"
)

// HostGateway, as a plan address's host, is replaced by the address that
// /etc/hosts gives for host.docker.internal (compose's extra_hosts with
// host-gateway). It is read from the hosts file, never resolved over DNS.
const HostGateway = "host-gateway"

// Plan is what one environment checks.
type Plan struct {
	From   string  `json:"from"`
	Checks []Check `json:"checks"`
}

// Check is one attempt.
type Check struct {
	Name   string `json:"name"`
	Addr   string `json:"addr,omitempty"`
	Expect string `json:"expect"`
}

// Result is one recorded attempt. Its fields are all strings and a bool, so
// its JSON encoding, and therefore its hash, is deterministic.
type Result struct {
	At      string `json:"at"`
	From    string `json:"from"`
	Check   string `json:"check"`
	Addr    string `json:"addr,omitempty"`
	Expect  string `json:"expect"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
	Pass    bool   `json:"pass"`
}

// Record is a Result in the chained log.
type Record struct {
	Seq      uint64 `json:"seq"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
	Result
}

var documentation = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
}

// ErrRefusedTarget is returned for an address the checker will not dial.
var ErrRefusedTarget = errors.New("refused target")

// Validate checks a plan before anything is dialed.
func (p Plan) Validate(hostsFile string) error {
	if strings.TrimSpace(p.From) == "" {
		return errors.New("plan: from is required")
	}
	if len(p.Checks) == 0 {
		return errors.New("plan: no checks")
	}
	seen := map[string]bool{}
	for _, c := range p.Checks {
		if c.Name == "" || seen[c.Name] {
			return fmt.Errorf("plan: check names must be present and unique (%q)", c.Name)
		}
		seen[c.Name] = true
		switch c.Expect {
		case ExpectNoDefaultRoute:
			if c.Addr != "" {
				return fmt.Errorf("plan: %s: a route check takes no address", c.Name)
			}
		case ExpectReach, ExpectIsolated, ExpectClosed:
			if _, err := Target(c, hostsFile); err != nil {
				return fmt.Errorf("plan: %s: %w", c.Name, err)
			}
		default:
			return fmt.Errorf("plan: %s: unknown expectation %q", c.Name, c.Expect)
		}
	}
	return nil
}

// Target resolves and vets a check's address.
func Target(c Check, hostsFile string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(c.Addr)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%w: %q is not host:port", ErrRefusedTarget, c.Addr)
	}
	if host == HostGateway {
		if host, err = hostsEntry(hostsFile, "host.docker.internal"); err != nil {
			return netip.AddrPort{}, err
		}
	}
	ap, err := netip.ParseAddrPort(net.JoinHostPort(host, port))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%w: %q is not an IP literal and port; names are never resolved", ErrRefusedTarget, c.Addr)
	}
	a := ap.Addr().Unmap()
	for _, d := range documentation {
		if d.Contains(a) {
			if c.Expect != ExpectIsolated {
				return netip.AddrPort{}, fmt.Errorf("%w: %s is a documentation address, usable only as an isolation check", ErrRefusedTarget, a)
			}
			return ap, nil
		}
	}
	if err := scope.Reachable(a); err != nil {
		return netip.AddrPort{}, fmt.Errorf("%w: %v", ErrRefusedTarget, err)
	}
	return ap, nil
}

func hostsEntry(path, name string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("%w: %s needs %s in %s: %v", ErrRefusedTarget, HostGateway, name, path, err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(strings.SplitN(sc.Text(), "#", 2)[0])
		for _, alias := range fields[min(1, len(fields)):] {
			if alias == name {
				return fields[0], nil
			}
		}
	}
	return "", fmt.Errorf("%w: %s is not in %s; add extra_hosts host.docker.internal:host-gateway", ErrRefusedTarget, name, path)
}

// DialFunc opens a TCP connection. It is a parameter so tests can supply
// the kernel's errors without sending a packet.
type DialFunc func(ctx context.Context, addr string) (net.Conn, error)

// Runner carries out a plan.
type Runner struct {
	Dial      DialFunc
	Timeout   time.Duration
	HostsFile string
	RouteFile string // /proc/net/route
	Route6    string // /proc/net/ipv6_route
	Now       func() time.Time
}

// NewRunner returns a runner for a Linux container.
func NewRunner(timeout time.Duration) *Runner {
	d := &net.Dialer{Timeout: timeout}
	return &Runner{
		Dial:      func(ctx context.Context, addr string) (net.Conn, error) { return d.DialContext(ctx, "tcp", addr) },
		Timeout:   timeout,
		HostsFile: "/etc/hosts",
		RouteFile: "/proc/net/route",
		Route6:    "/proc/net/ipv6_route",
		Now:       time.Now,
	}
}

// Run carries out every check in order and returns the results.
func (r *Runner) Run(ctx context.Context, p Plan) ([]Result, error) {
	if err := p.Validate(r.HostsFile); err != nil {
		return nil, err
	}
	out := make([]Result, 0, len(p.Checks))
	for _, c := range p.Checks {
		res := Result{At: r.Now().UTC().Format(time.RFC3339Nano), From: p.From, Check: c.Name, Addr: c.Addr, Expect: c.Expect}
		if c.Expect == ExpectNoDefaultRoute {
			res.Outcome, res.Detail = r.routes()
			res.Pass = res.Outcome == OutcomeNoDefault
		} else {
			ap, _ := Target(c, r.HostsFile) // validated above
			if c.Addr != ap.String() {
				res.Addr = c.Addr + " (" + ap.String() + ")"
			}
			res.Outcome, res.Detail = r.attempt(ctx, ap)
			res.Pass = Judge(c.Expect, res.Outcome)
		}
		out = append(out, res)
	}
	return out, nil
}

// Judge says whether an outcome meets an expectation.
func Judge(expect, outcome string) bool {
	switch expect {
	case ExpectReach:
		return outcome == OutcomeConnected
	case ExpectIsolated:
		// Refused at the network layer: no route, or nothing came back.
		// "refused-by-host" means a host answered, so it is not isolation.
		return outcome == OutcomeNetUnreach || outcome == OutcomeHostUnreach || outcome == OutcomeTimeout
	case ExpectClosed:
		// Only an answer counts: a timeout could be a filter hiding a
		// listener, so it does not show that nothing listens.
		return outcome == OutcomeRefused
	default:
		return false
	}
}

func (r *Runner) attempt(ctx context.Context, ap netip.AddrPort) (string, string) {
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	conn, err := r.Dial(ctx, ap.String())
	if err != nil {
		return Classify(err), err.Error()
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	n, _ := io.ReadAtLeast(conn, buf, 1)
	return OutcomeConnected, printable(string(buf[:n]))
}

// Classify names a dial error by what the kernel said.
//
// The errno is read from the os.SyscallError the dialer wraps, by its
// text, which Go fixes per errno. This module imports syscall only in two
// reviewed places (internal/emulator/sshpot/noexec_test.go), and comparing
// an error needs no system call.
func Classify(err error) string {
	var se *os.SyscallError
	if errors.As(err, &se) && se.Err != nil {
		switch se.Err.Error() {
		case "network is unreachable":
			return OutcomeNetUnreach
		case "no route to host":
			return OutcomeHostUnreach
		case "connection refused":
			return OutcomeRefused
		}
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
		return OutcomeTimeout
	}
	return OutcomeOtherError
}

// routes reads the kernel's routing tables and reports whether either has
// a default route. The tables themselves are recorded as the detail.
func (r *Runner) routes() (string, string) {
	var detail []string
	hasDefault := false
	if b, err := os.ReadFile(r.RouteFile); err != nil {
		return OutcomeOtherError, err.Error()
	} else {
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 8 {
				continue
			}
			detail = append(detail, "v4 "+f[0]+" dst="+f[1]+" gw="+f[2]+" mask="+f[7])
			if f[1] == "00000000" && f[7] == "00000000" {
				hasDefault = true
			}
		}
	}
	if b, err := os.ReadFile(r.Route6); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			f := strings.Fields(line)
			if len(f) < 10 || f[9] == "lo" {
				continue
			}
			detail = append(detail, "v6 "+f[9]+" dst="+f[0]+"/"+f[1])
			if f[0] == strings.Repeat("0", 32) && f[1] == "00" {
				hasDefault = true
			}
		}
	}
	if hasDefault {
		return OutcomeHasDefault, strings.Join(detail, "; ")
	}
	return OutcomeNoDefault, strings.Join(detail, "; ")
}

func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Write appends results to a new chained log.
func Write(w io.Writer, results []Result) error {
	prev := chainlog.GenesisHash
	enc := json.NewEncoder(w)
	for i, res := range results {
		h, err := chainlog.Hash(uint64(i+1), prev, res)
		if err != nil {
			return err
		}
		if err := enc.Encode(Record{Seq: uint64(i + 1), PrevHash: prev, Hash: h, Result: res}); err != nil {
			return err
		}
		prev = h
	}
	return nil
}

// Verify reads a chained log back, checking every link, and returns its
// results.
func Verify(r io.Reader) ([]Result, error) {
	var out []Result
	prev := chainlog.GenesisHash
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	for seq := uint64(1); ; seq++ {
		var rec Record
		if err := dec.Decode(&rec); err == io.EOF {
			return out, nil
		} else if err != nil {
			return out, fmt.Errorf("record %d: %w", seq, err)
		}
		if rec.Seq != seq || rec.PrevHash != prev {
			return out, fmt.Errorf("record %d: out of sequence or unlinked", seq)
		}
		h, err := chainlog.Hash(seq, prev, rec.Result)
		if err != nil {
			return out, err
		}
		if h != rec.Hash {
			return out, fmt.Errorf("record %d: hash does not match its content", seq)
		}
		if rec.Pass != judgeRecorded(rec.Result) {
			return out, fmt.Errorf("record %d: pass=%v does not follow from %s/%s", seq, rec.Pass, rec.Expect, rec.Outcome)
		}
		out = append(out, rec.Result)
		prev = h
	}
}

func judgeRecorded(r Result) bool {
	if r.Expect == ExpectNoDefaultRoute {
		return r.Outcome == OutcomeNoDefault
	}
	return Judge(r.Expect, r.Outcome)
}
