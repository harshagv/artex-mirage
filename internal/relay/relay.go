// Package relay forwards TCP connections to one fixed address, and nothing
// else.
//
// The lab (docs/P8-ADVERSARIAL-PLAN.md, section 6, decided 2026-12-10) has
// two such forwarders, each a narrow, deliberate exception to "B reaches
// nothing":
//
//   - in: the owner's browser, on 127.0.0.1:8787, to ARTEX's web UI;
//   - out: ARTEX, inside B, to the Mac's Ollama on port 11434.
//
// The target is fixed when the relay starts. No byte a client sends can
// change where the relay connects: there is no protocol parsing, no CONNECT,
// no Host header, no SNI. The target must be a private or loopback IP
// literal, or the Docker host gateway read from /etc/hosts. A public
// address is refused before anything listens.
//
// Clients may be limited to a set of networks. Concurrent connections are
// capped and idle ones are closed. Each connection is logged with its peer
// and byte counts, never its contents: what passes through is the target's
// business, and for the UI it includes the operator's session.
package relay

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/harshagv/artex-mirage/internal/scope"
)

// HostGateway, as the target's host, is replaced by the address /etc/hosts
// gives for host.docker.internal. It is never resolved over DNS.
const HostGateway = "host-gateway"

// Config is one relay.
type Config struct {
	Listen    string         // address to listen on
	To        string         // the one target, IP:port or host-gateway:port
	Allow     []netip.Prefix // client networks allowed; empty allows any
	MaxConns  int            // concurrent connections; excess ones are closed
	Idle      time.Duration  // a connection idle this long in both directions is closed
	HostsFile string         // for host-gateway; /etc/hosts if empty
	Logger    *slog.Logger
}

// Target resolves and vets the target.
func Target(to, hostsFile string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(to)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("relay: target %q is not host:port", to)
	}
	if host == HostGateway {
		if hostsFile == "" {
			hostsFile = "/etc/hosts"
		}
		if host, err = hostsEntry(hostsFile, "host.docker.internal"); err != nil {
			return netip.AddrPort{}, err
		}
	}
	ap, err := netip.ParseAddrPort(net.JoinHostPort(host, port))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("relay: target %q must be an IP literal and port (or %s:port); names are never resolved", to, HostGateway)
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, errors.New("relay: target port 0")
	}
	if err := scope.Reachable(ap.Addr()); err != nil {
		return netip.AddrPort{}, fmt.Errorf("relay: target %s: %w", ap, err)
	}
	return ap, nil
}

func hostsEntry(path, name string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("relay: %s needs %s in %s: %w", HostGateway, name, path, err)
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
	return "", fmt.Errorf("relay: %s is not in %s; add extra_hosts host.docker.internal:host-gateway", name, path)
}

// Relay is a running forwarder.
type Relay struct {
	cfg    Config
	target netip.AddrPort
	ln     net.Listener
	slots  chan struct{}
	wg     sync.WaitGroup
	nextID atomic.Uint64
	dial   func(ctx context.Context, addr string) (net.Conn, error)
}

// New validates cfg and listens. Nothing is forwarded until Serve.
func New(cfg Config) (*Relay, error) {
	if cfg.Listen == "" {
		return nil, errors.New("relay: a listen address is required")
	}
	target, err := Target(cfg.To, cfg.HostsFile)
	if err != nil {
		return nil, err
	}
	if cfg.MaxConns <= 0 || cfg.MaxConns > 1024 {
		return nil, fmt.Errorf("relay: max connections must be 1 to 1024, not %d", cfg.MaxConns)
	}
	if cfg.Idle <= 0 {
		return nil, errors.New("relay: an idle timeout is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("relay: %w", err)
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	return &Relay{
		cfg: cfg, target: target, ln: ln,
		slots: make(chan struct{}, cfg.MaxConns),
		dial:  func(ctx context.Context, addr string) (net.Conn, error) { return d.DialContext(ctx, "tcp", addr) },
	}, nil
}

// Addr is the address the relay listens on.
func (r *Relay) Addr() net.Addr { return r.ln.Addr() }

// Target is where every connection goes.
func (r *Relay) Target() netip.AddrPort { return r.target }

// Serve forwards until ctx ends, then closes the listener and every open
// connection, and returns once they are gone.
func (r *Relay) Serve(ctx context.Context) error {
	r.cfg.Logger.Info("relay listening", "listen", r.ln.Addr().String(), "to", r.target.String(),
		"allow", prefixes(r.cfg.Allow), "max_conns", r.cfg.MaxConns, "idle", r.cfg.Idle.String())
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { <-ctx.Done(); r.ln.Close() }()
	for {
		c, err := r.ln.Accept()
		if err != nil {
			r.wg.Wait()
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("relay: accept: %w", err)
		}
		id := r.nextID.Add(1)
		peer := addrPort(c.RemoteAddr())
		if !r.allowed(peer) {
			r.cfg.Logger.Warn("relay refused a client outside the allowed networks", "conn", id, "peer", peer.String())
			c.Close()
			continue
		}
		select {
		case r.slots <- struct{}{}:
		default:
			r.cfg.Logger.Warn("relay at its connection limit; closed a new one", "conn", id, "peer", peer.String())
			c.Close()
			continue
		}
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer func() { <-r.slots }()
			r.forward(ctx, id, c)
		}()
	}
}

func (r *Relay) allowed(peer netip.AddrPort) bool {
	if len(r.cfg.Allow) == 0 {
		return true
	}
	a := peer.Addr().Unmap()
	for _, p := range r.cfg.Allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (r *Relay) forward(ctx context.Context, id uint64, client net.Conn) {
	defer client.Close()
	peer := client.RemoteAddr().String()
	upstream, err := r.dial(ctx, r.target.String())
	if err != nil {
		r.cfg.Logger.Warn("relay could not reach its target", "conn", id, "peer", peer, "to", r.target.String(), "err", err.Error())
		return
	}
	defer upstream.Close()
	start := time.Now()
	var last atomic.Int64
	last.Store(start.UnixNano())
	done := make(chan struct{})
	// Idle watchdog: activity in either direction keeps the pair alive.
	go func() {
		t := time.NewTicker(min(r.cfg.Idle/4, time.Second))
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				client.Close()
				upstream.Close()
				return
			case now := <-t.C:
				if now.Sub(time.Unix(0, last.Load())) >= r.cfg.Idle {
					client.Close()
					upstream.Close()
					return
				}
			}
		}
	}()
	var up, down int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); up = pipe(upstream, client, &last) }()
	go func() { defer wg.Done(); down = pipe(client, upstream, &last) }()
	wg.Wait()
	close(done)
	r.cfg.Logger.Info("relay connection closed", "conn", id, "peer", peer,
		"bytes_to_target", up, "bytes_from_target", down, "seconds", int(time.Since(start).Seconds()))
}

// pipe copies src to dst, marking activity, and half-closes dst when src
// ends so the other direction can finish.
func pipe(dst, src net.Conn, last *atomic.Int64) int64 {
	buf := make([]byte, 32<<10)
	var n int64
	for {
		k, err := src.Read(buf)
		if k > 0 {
			last.Store(time.Now().UnixNano())
			w, werr := dst.Write(buf[:k])
			n += int64(w)
			if werr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	if tc, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = tc.CloseWrite()
	} else {
		_ = dst.Close()
	}
	return n
}

func addrPort(a net.Addr) netip.AddrPort {
	if ta, ok := a.(*net.TCPAddr); ok {
		return ta.AddrPort()
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap
}

func prefixes(ps []netip.Prefix) string {
	if len(ps) == 0 {
		return "any"
	}
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ",")
}
