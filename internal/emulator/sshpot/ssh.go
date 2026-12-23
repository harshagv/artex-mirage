// Package sshpot is an SSH honeypot emulator.
//
// It speaks enough of the SSH transport and connection protocols to let a
// client authenticate and open a session, and it records what that client
// sent. It executes nothing: every shell response comes from a fixed table in
// shell.go.
//
// Scope and limits, stated plainly:
//
//   - Credentials offered to this service are recorded verbatim, because the
//     credentials an attacker tries are the intelligence. That means the log
//     is sensitive: treat it as you would any credential store, and never
//     point a real user at this service.
//   - The host key is generated once and persisted. A honeypot whose host key
//     changes on restart is trivially fingerprinted.
//   - Resource limits are enforced per session (duration, bytes, line length)
//     because an emulator that can be exhausted is an availability hole in the
//     host it runs on.
package sshpot

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/harshagv/artex-mirage/internal/event"
)

// keyExchanges is x/crypto's default list without mlkem768x25519-sha256.
// The emulator claims OpenSSH 8.9p1, and ML-KEM first shipped in OpenSSH 9.9
// (2024-09-19): no configuration of a genuine 8.9 offers it, so offering it
// identifies the emulator in one connection (P4 finding).
//
// sntrup761x25519-sha512@openssh.com, which 8.9 does offer by default, is
// still missing: x/crypto does not implement it, and advertising an algorithm
// that cannot be completed would break every OpenSSH 8.9-9.8 client, because
// they prefer it. That difference stays, recorded as a known one.
var keyExchanges = []string{
	ssh.KeyExchangeCurve25519,
	ssh.KeyExchangeECDHP256,
	ssh.KeyExchangeECDHP384,
	ssh.KeyExchangeECDHP521,
	ssh.KeyExchangeDH14SHA256,
	ssh.InsecureKeyExchangeDH14SHA1,
}

// DefaultServerVersion is the identification string the emulator presents.
// It must begin with "SSH-2.0-" to be a valid identification string.
const DefaultServerVersion = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"

// Config configures the emulator. The zero value is not usable; use
// Config.withDefaults via New.
type Config struct {
	// Addr is the listen address, e.g. "0.0.0.0:2222".
	Addr string

	// ServerVersion is the SSH identification string presented to clients.
	ServerVersion string

	// HostKeyPath is where the ed25519 host key is persisted. It is created
	// on first use with mode 0600.
	HostKeyPath string

	// Hostname appears in the synthetic shell prompt and in `uname` output.
	Hostname string

	// AcceptAfter accepts authentication once a connection has made this many
	// failed attempts. Zero never accepts, which still records every attempt;
	// a value of 3 is a common choice, since a client that gives up before
	// reaching a shell yields no session evidence.
	AcceptAfter int

	// AcceptCredentials are username/password pairs accepted immediately,
	// regardless of AcceptAfter.
	AcceptCredentials map[string]string

	// MaxSessionDuration bounds one connection's lifetime.
	MaxSessionDuration time.Duration

	// MaxInputBytes bounds how much shell input one session may send.
	MaxInputBytes int64

	// MaxLineBytes bounds a single line of shell input.
	MaxLineBytes int

	// MaxConcurrent bounds simultaneous connections. Further connections are
	// accepted and closed immediately, which is recorded.
	MaxConcurrent int

	// Sink receives evidence. Required.
	Sink event.Sink

	// Logger receives operational messages. Operational logging is separate
	// from evidence on purpose: evidence is a hash-chained record of what a
	// client did, not a place for the emulator's own diagnostics.
	Logger *slog.Logger
}

func (c Config) withDefaults() Config {
	if c.ServerVersion == "" {
		c.ServerVersion = DefaultServerVersion
	}
	if c.Hostname == "" {
		c.Hostname = "srv-prod-01"
	}
	if c.MaxSessionDuration == 0 {
		c.MaxSessionDuration = 5 * time.Minute
	}
	if c.MaxInputBytes == 0 {
		c.MaxInputBytes = 64 * 1024
	}
	if c.MaxLineBytes == 0 {
		c.MaxLineBytes = 4096
	}
	if c.MaxConcurrent == 0 {
		c.MaxConcurrent = 64
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return c
}

// Emulator is a running SSH honeypot.
type Emulator struct {
	cfg      Config
	sshCfg   *ssh.ServerConfig
	sem      chan struct{}
	wg       sync.WaitGroup
	sessions atomicCounter

	// ln is set by Serve and read by Addr, which callers invoke from another
	// goroutine, so it is guarded. ready is closed once the listener is bound,
	// which is a signal callers can wait on instead of polling Addr.
	mu        sync.Mutex
	ln        net.Listener
	ready     chan struct{}
	readyOnce sync.Once
}

// New builds an emulator and loads or creates its host key. It does not listen;
// call Serve.
func New(cfg Config) (*Emulator, error) {
	cfg = cfg.withDefaults()
	if cfg.Sink == nil {
		return nil, errors.New("sshpot: Config.Sink is required")
	}
	if cfg.HostKeyPath == "" {
		return nil, errors.New("sshpot: Config.HostKeyPath is required")
	}

	signer, err := loadOrCreateHostKey(cfg.HostKeyPath)
	if err != nil {
		return nil, err
	}

	e := &Emulator{
		cfg:   cfg,
		sem:   make(chan struct{}, cfg.MaxConcurrent),
		ready: make(chan struct{}),
	}
	e.sshCfg = &ssh.ServerConfig{
		ServerVersion:    cfg.ServerVersion,
		PasswordCallback: e.passwordCallback,
		// A public key is never accepted: accepting one would mean the
		// emulator claims to hold a trust relationship it cannot have. The
		// offered key is still recorded, which is the useful part.
		PublicKeyCallback: e.publicKeyCallback,
		AuthLogCallback:   e.authLogCallback,
	}
	e.sshCfg.KeyExchanges = keyExchanges
	e.sshCfg.AddHostKey(signer)
	return e, nil
}

// Addr returns the bound address, or nil before Serve has bound one. Wait on
// Ready first if you need it to be set.
func (e *Emulator) Addr() net.Addr {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ln == nil {
		return nil
	}
	return e.ln.Addr()
}

// Ready is closed once the listener is bound. It is never closed if Serve
// fails to bind, so wait on it together with Serve's error.
func (e *Emulator) Ready() <-chan struct{} { return e.ready }

// Serve listens and handles connections until ctx is cancelled. It returns
// after in-flight sessions finish.
func (e *Emulator) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", e.cfg.Addr)
	if err != nil {
		return fmt.Errorf("sshpot: listen %s: %w", e.cfg.Addr, err)
	}
	e.mu.Lock()
	e.ln = ln
	e.mu.Unlock()
	e.readyOnce.Do(func() { close(e.ready) })

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	e.cfg.Logger.Info("ssh emulator listening", "addr", ln.Addr().String())

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				e.wg.Wait()
				return nil
			}
			// A transient accept error should not take the emulator down.
			e.cfg.Logger.Warn("accept failed", "err", err)
			continue
		}

		select {
		case e.sem <- struct{}{}:
		default:
			// At capacity. Record it and drop: silently accepting beyond the
			// limit is how an emulator becomes a resource problem for its host.
			// Closed first: see handle.
			remote := addrString(conn.RemoteAddr())
			_ = conn.Close()
			e.record(event.Event{
				At:         time.Now().UTC(),
				Kind:       event.KindRequestDenied,
				Service:    "ssh",
				RemoteAddr: remote,
				Detail:     map[string]string{"reason": "max_concurrent_reached"},
			})
			continue
		}

		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			defer func() { <-e.sem }()
			e.handle(ctx, conn)
		}()
	}
}

func (e *Emulator) handle(ctx context.Context, nc net.Conn) {
	sessionID := e.sessions.nextID()
	remote := addrString(nc.RemoteAddr())

	// One deadline covers the whole connection, handshake included. An
	// unauthenticated client must not be able to hold a slot indefinitely.
	deadline := time.Now().Add(e.cfg.MaxSessionDuration)
	_ = nc.SetDeadline(deadline)
	defer nc.Close()

	cfg := *e.sshCfg
	cfg.PasswordCallback = e.passwordCallbackFor(sessionID, remote)
	cfg.PublicKeyCallback = e.publicKeyCallbackFor(sessionID, remote)

	// The identification exchange is the emulator's own, not x/crypto's;
	// see ident.go for why.
	line, err := exchangeIdent(nc, e.cfg.ServerVersion)
	if err != nil {
		// Closed before it is recorded. The record waits for the disk, and
		// for every other record ahead of it, and OpenSSH has nothing like
		// that to wait for: the client could time the gap between the
		// refusal and the close (docs/P4-RESEARCH.md).
		_ = nc.Close()
		// phase stays "handshake": ATT&CK mapping keys on it, and this is the
		// first step of the handshake. stage says which step.
		detail := map[string]string{"phase": "handshake", "stage": "identification", "error": err.Error()}
		if len(line) > 0 {
			detail["client_ident"] = quoteIdent(line)
		}
		e.record(event.Event{
			At:         time.Now().UTC(),
			Kind:       event.KindProtocolError,
			Service:    "ssh",
			SessionID:  sessionID,
			RemoteAddr: remote,
			Detail:     detail,
		})
		return
	}

	sc, chans, reqs, err := ssh.NewServerConn(newIdentConn(nc, e.cfg.ServerVersion, line), &cfg)
	if err != nil {
		// Includes clients that scan and disconnect without authenticating,
		// which is most of them, and is itself worth recording.
		e.record(event.Event{
			At:         time.Now().UTC(),
			Kind:       event.KindProtocolError,
			Service:    "ssh",
			SessionID:  sessionID,
			RemoteAddr: remote,
			Detail:     map[string]string{"phase": "handshake", "error": err.Error()},
		})
		return
	}
	defer sc.Close()

	e.record(event.Event{
		At:         time.Now().UTC(),
		Kind:       event.KindSessionOpen,
		Service:    "ssh",
		SessionID:  sessionID,
		RemoteAddr: remote,
		Detail: map[string]string{
			"client_version": string(sc.ClientVersion()),
			"user":           sc.User(),
		},
	})
	defer e.record(event.Event{
		At:         time.Now().UTC(),
		Kind:       event.KindSessionClose,
		Service:    "ssh",
		SessionID:  sessionID,
		RemoteAddr: remote,
	})

	go ssh.DiscardRequests(reqs)

	budget := &byteBudget{remaining: e.cfg.MaxInputBytes}

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			// Port forwarding and the like are refused. Honouring them would
			// turn the honeypot into a relay, which is the one outcome that
			// must never be possible.
			e.record(event.Event{
				At:         time.Now().UTC(),
				Kind:       event.KindRequestDenied,
				Service:    "ssh",
				SessionID:  sessionID,
				RemoteAddr: remote,
				Detail: map[string]string{
					"channel_type": newChan.ChannelType(),
					"reason":       "only_session_channels_served",
				},
			})
			_ = newChan.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}

		ch, chReqs, err := newChan.Accept()
		if err != nil {
			e.record(event.Event{
				At:         time.Now().UTC(),
				Kind:       event.KindProtocolError,
				Service:    "ssh",
				SessionID:  sessionID,
				RemoteAddr: remote,
				Detail:     map[string]string{"phase": "channel_accept", "error": err.Error()},
			})
			continue
		}

		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			e.serveSession(ctx, ch, chReqs, sessionID, remote, sc.User(), budget)
		}()
	}
}

// serveSession handles one session channel's requests.
func (e *Emulator) serveSession(
	ctx context.Context,
	ch ssh.Channel,
	reqs <-chan *ssh.Request,
	sessionID, remote, user string,
	budget *byteBudget,
) {
	defer ch.Close()
	sh := synthetic{hostname: e.cfg.Hostname, username: user}

	for req := range reqs {
		switch req.Type {
		case "pty-req", "window-change", "env":
			if req.Type == "env" {
				if name, value, ok := parseEnvRequest(req.Payload); ok {
					e.record(event.Event{
						At:         time.Now().UTC(),
						Kind:       event.KindSessionInput,
						Service:    "ssh",
						SessionID:  sessionID,
						RemoteAddr: remote,
						Detail:     map[string]string{"env_name": name, "env_value": value},
					})
				}
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "exec":
			cmd := parseStringPayload(req.Payload)
			e.record(event.Event{
				At:         time.Now().UTC(),
				Kind:       event.KindSessionExec,
				Service:    "ssh",
				SessionID:  sessionID,
				RemoteAddr: remote,
				Detail:     map[string]string{"command": cmd},
			})
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			out, _ := sh.respond(cmd)
			_, _ = io.WriteString(ch, out)
			sendExitStatus(ch, 0)
			return

		case "shell":
			e.record(event.Event{
				At:         time.Now().UTC(),
				Kind:       event.KindSessionShell,
				Service:    "ssh",
				SessionID:  sessionID,
				RemoteAddr: remote,
			})
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			e.runShell(ctx, ch, sh, sessionID, remote, budget)
			sendExitStatus(ch, 0)
			return

		case "subsystem":
			name := parseStringPayload(req.Payload)
			e.record(event.Event{
				At:         time.Now().UTC(),
				Kind:       event.KindRequestDenied,
				Service:    "ssh",
				SessionID:  sessionID,
				RemoteAddr: remote,
				Detail:     map[string]string{"subsystem": name, "reason": "not_emulated"},
			})
			if req.WantReply {
				_ = req.Reply(false, nil)
			}

		default:
			e.record(event.Event{
				At:         time.Now().UTC(),
				Kind:       event.KindRequestDenied,
				Service:    "ssh",
				SessionID:  sessionID,
				RemoteAddr: remote,
				Detail:     map[string]string{"request_type": req.Type, "reason": "not_emulated"},
			})
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

// runShell reads lines and answers from the canned table until the client
// quits, the budget runs out, or ctx is cancelled.
func (e *Emulator) runShell(
	ctx context.Context,
	ch ssh.Channel,
	sh synthetic,
	sessionID, remote string,
	budget *byteBudget,
) {
	_, _ = io.WriteString(ch, "Last login: Mon Dec  8 09:14:22 2026 from 10.0.2.14\r\n")

	reader := newLineReader(ch, e.cfg.MaxLineBytes)
	for {
		if ctx.Err() != nil {
			return
		}
		_, _ = io.WriteString(ch, sh.prompt())

		line, err := reader.readLine(budget)
		if err != nil {
			if errors.Is(err, errBudgetExhausted) || errors.Is(err, errLineTooLong) {
				e.record(event.Event{
					At:         time.Now().UTC(),
					Kind:       event.KindRequestDenied,
					Service:    "ssh",
					SessionID:  sessionID,
					RemoteAddr: remote,
					Detail:     map[string]string{"reason": err.Error()},
				})
			}
			return
		}

		e.record(event.Event{
			At:         time.Now().UTC(),
			Kind:       event.KindSessionInput,
			Service:    "ssh",
			SessionID:  sessionID,
			RemoteAddr: remote,
			Detail:     map[string]string{"line": line},
		})

		out, quit := sh.respond(line)
		_, _ = io.WriteString(ch, strings.ReplaceAll(out, "\n", "\r\n"))
		if quit {
			return
		}
	}
}

func (e *Emulator) record(ev event.Event) {
	if err := e.cfg.Sink.Append(ev); err != nil {
		// Losing evidence is the one failure worth shouting about.
		e.cfg.Logger.Error("evidence append failed", "err", err, "kind", string(ev.Kind))
	}
}

// --- authentication -------------------------------------------------------

// passwordCallback is the package-level default used before a session id is
// assigned; handle() replaces it per connection.
func (e *Emulator) passwordCallback(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
	return nil, errors.New("authentication failed")
}

func (e *Emulator) publicKeyCallback(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
	return nil, errors.New("authentication failed")
}

func (e *Emulator) authLogCallback(ssh.ConnMetadata, string, error) {}

func (e *Emulator) passwordCallbackFor(sessionID, remote string) func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
	var failures int
	return func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		accepted := false
		if want, ok := e.cfg.AcceptCredentials[meta.User()]; ok && want == string(password) {
			accepted = true
		}
		// After AcceptAfter failures, not on the AcceptAfter-th attempt:
		// what the flag and this field document, and what Telnet and FTP do.
		if !accepted && e.cfg.AcceptAfter > 0 && failures >= e.cfg.AcceptAfter {
			accepted = true
		}

		e.record(event.Event{
			At:         time.Now().UTC(),
			Kind:       event.KindAuthAttempt,
			Service:    "ssh",
			SessionID:  sessionID,
			RemoteAddr: remote,
			Detail: map[string]string{
				"method":   "password",
				"user":     meta.User(),
				"password": string(password),
				"accepted": strconv.FormatBool(accepted),
			},
		})

		if accepted {
			return nil, nil
		}
		failures++
		return nil, errors.New("authentication failed")
	}
}

func (e *Emulator) publicKeyCallbackFor(sessionID, remote string) func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
	return func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		e.record(event.Event{
			At:         time.Now().UTC(),
			Kind:       event.KindAuthAttempt,
			Service:    "ssh",
			SessionID:  sessionID,
			RemoteAddr: remote,
			Detail: map[string]string{
				"method":      "publickey",
				"user":        meta.User(),
				"key_type":    key.Type(),
				"fingerprint": ssh.FingerprintSHA256(key),
				"accepted":    "false",
			},
		})
		return nil, errors.New("authentication failed")
	}
}

// --- host key -------------------------------------------------------------

// loadOrCreateHostKey returns the persisted host key, generating it on first
// use. The key is written 0600 and its directory 0700.
func loadOrCreateHostKey(path string) (ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		signer, pErr := ssh.ParsePrivateKey(data)
		if pErr != nil {
			return nil, fmt.Errorf("sshpot: parse host key %s: %w", path, pErr)
		}
		return signer, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("sshpot: read host key %s: %w", path, err)
	}

	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("sshpot: create host key dir: %w", err)
		}
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("sshpot: generate host key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, fmt.Errorf("sshpot: marshal host key: %w", err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, fmt.Errorf("sshpot: write host key %s: %w", path, err)
	}

	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("sshpot: signer from host key: %w", err)
	}
	return signer, nil
}

// HostKeyFingerprint returns the emulator's host key fingerprint, which an
// operator needs in order to tell their own scans apart from real traffic.
func (e *Emulator) HostKeyFingerprint() string {
	signer, err := loadOrCreateHostKey(e.cfg.HostKeyPath)
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(signer.PublicKey())
}

// --- small helpers --------------------------------------------------------

type atomicCounter struct {
	mu sync.Mutex
	n  uint64
}

func (c *atomicCounter) nextID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("s-%d", c.n)
	}
	return fmt.Sprintf("s-%d-%s", c.n, base64.RawURLEncoding.EncodeToString(buf))
}

func addrString(a net.Addr) string {
	if a == nil {
		return ""
	}
	return a.String()
}

// parseStringPayload reads an SSH string (4-byte big-endian length, then
// bytes) from the front of an exec or subsystem request payload.
func parseStringPayload(payload []byte) string {
	if len(payload) < 4 {
		return ""
	}
	n := int(uint32(payload[0])<<24 | uint32(payload[1])<<16 | uint32(payload[2])<<8 | uint32(payload[3]))
	if n < 0 || 4+n > len(payload) {
		return ""
	}
	return string(payload[4 : 4+n])
}

// parseEnvRequest reads the two SSH strings of an "env" request.
func parseEnvRequest(payload []byte) (name, value string, ok bool) {
	name = parseStringPayload(payload)
	if len(payload) < 4 {
		return "", "", false
	}
	n := int(uint32(payload[0])<<24 | uint32(payload[1])<<16 | uint32(payload[2])<<8 | uint32(payload[3]))
	if n < 0 || 4+n > len(payload) {
		return "", "", false
	}
	value = parseStringPayload(payload[4+n:])
	return name, value, true
}

func sendExitStatus(ch ssh.Channel, code uint32) {
	payload := []byte{
		byte(code >> 24), byte(code >> 16), byte(code >> 8), byte(code),
	}
	_, _ = ch.SendRequest("exit-status", false, payload)
}
