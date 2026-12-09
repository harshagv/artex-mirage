// Package telnetpot emulates a Telnet login on the shared persona: the
// option negotiation, the login and password prompts, and after a login, the
// same synthetic shell the SSH emulator serves.
//
// It records what a client offers -- credentials, its terminal type, and the
// environment variables it sends with NEW-ENVIRON, which is how
// CVE-2026-24061 reached login(1) with USER="-f root" -- and executes none of
// it. The shell is persona's lookup table.
package telnetpot

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/persona"
	"github.com/harshagv/artex-mirage/internal/emulator/potnet"
	"github.com/harshagv/artex-mirage/internal/event"
)

// Service is the name in every record.
const Service = "telnet"

// Issue is /etc/issue.net, matching the SSH emulator's claimed
// OpenSSH_8.9p1 Ubuntu-3ubuntu0.10: both say Ubuntu 22.04.
const Issue = "Ubuntu 22.04.5 LTS"

// Config configures the emulator.
type Config struct {
	Addr     string
	Hostname string

	// AcceptAfter and AcceptCredentials mean what they mean for SSH: accept
	// once a connection has failed this many times (0 never), or at once for
	// these user/password pairs.
	AcceptAfter       int
	AcceptCredentials map[string]string

	// MaxAttempts closes the connection after this many failed logins, as
	// login(1) does at LOGIN_RETRIES. Default 5.
	MaxAttempts int
	// FailDelay is login(1)'s pause after a wrong password (FAIL_DELAY).
	// Default 3s. Answering at once is a fingerprint; tests set it tiny.
	FailDelay time.Duration
	// LoginTimeout ends a connection that has not logged in by then, as
	// login(1)'s LOGIN_TIMEOUT does. Default 60s.
	LoginTimeout time.Duration

	MaxSessionDuration time.Duration
	MaxInputBytes      int64
	MaxLineBytes       int
	MaxConcurrent      int

	Sink   event.Sink
	Logger *slog.Logger
}

func (c Config) withDefaults() Config {
	if c.Hostname == "" {
		c.Hostname = "srv-prod-01"
	}
	if c.MaxAttempts == 0 {
		c.MaxAttempts = 5
	}
	if c.FailDelay == 0 {
		c.FailDelay = 3 * time.Second
	}
	if c.LoginTimeout == 0 {
		c.LoginTimeout = 60 * time.Second
	}
	if c.MaxLineBytes == 0 {
		c.MaxLineBytes = 4096
	}
	return c
}

// Emulator is a running Telnet honeypot.
type Emulator struct {
	cfg Config
	*potnet.Server
}

// New builds the emulator. It does not listen; call Serve.
func New(cfg Config) (*Emulator, error) {
	cfg = cfg.withDefaults()
	e := &Emulator{cfg: cfg}
	srv, err := potnet.New(potnet.Config{
		Service:            Service,
		Addr:               cfg.Addr,
		MaxSessionDuration: cfg.MaxSessionDuration,
		MaxInputBytes:      cfg.MaxInputBytes,
		MaxConcurrent:      cfg.MaxConcurrent,
		Sink:               cfg.Sink,
		Logger:             cfg.Logger,
	}, e.handle)
	if err != nil {
		return nil, err
	}
	e.Server = srv
	return e, nil
}

var errLineTooLong = errors.New("session_input_line_too_long")

func (e *Emulator) handle(ctx context.Context, s *potnet.Session) {
	t := newConn(s, e.cfg.MaxLineBytes)
	user, err := e.login(t)
	if err != nil {
		s.CloseReason(reason(err))
		return
	}
	s.Record(event.KindSessionShell, map[string]string{"user": user})
	err = e.shell(t, user)
	s.CloseReason(reason(err))
}

// errLoginTimeout, errTooManyTries: login(1)'s two ways of giving up.
var (
	errLoginTimeout = errors.New("login_timeout")
	errTooManyTries = errors.New("login_retries_exceeded")
)

func (e *Emulator) login(t *conn) (string, error) {
	// netkit telnetd's opening: ask for the terminal type, speed, X display
	// and environment before login(1) runs, then take over echoing.
	t.negotiate(
		cmd(doOpt, optTTYPE), cmd(doOpt, optTSPEED), cmd(doOpt, optXDISPLOC), cmd(doOpt, optNewEnviron),
		cmd(will, optEcho), cmd(will, optSGA),
	)
	timer := time.AfterFunc(e.cfg.LoginTimeout, func() { t.expire(e.cfg.LoginTimeout) })
	defer timer.Stop()

	if err := t.write("\r\n" + Issue + "\r\n"); err != nil {
		return "", err
	}
	failures := 0
	for {
		if err := t.write(e.cfg.Hostname + " login: "); err != nil {
			return "", t.loginErr(err)
		}
		user, err := t.readLine(true)
		if err != nil {
			return "", t.loginErr(err)
		}
		if user == "" {
			continue // login(1) asks again, and so does this
		}
		if err := t.write("Password: "); err != nil {
			return "", t.loginErr(err)
		}
		password, err := t.readLine(false)
		if err != nil {
			// An attempt cut off before the password is still an attempt,
			// and the username is the useful half.
			t.s.Record(event.KindAuthAttempt, map[string]string{
				"method": "password", "user": user, "accepted": "false", "incomplete": "true",
			})
			return "", t.loginErr(err)
		}
		_ = t.write("\r\n")

		want, listed := e.cfg.AcceptCredentials[user]
		accepted := (listed && want == password) || (e.cfg.AcceptAfter > 0 && failures >= e.cfg.AcceptAfter)
		t.s.Record(event.KindAuthAttempt, map[string]string{
			"method": "password", "user": user, "password": password,
			"accepted": strconv.FormatBool(accepted),
		})
		if accepted {
			if !t.phase.CompareAndSwap(phaseLogin, phaseShell) {
				return "", errLoginTimeout // the timer won the race
			}
			return user, nil
		}
		failures++
		time.Sleep(e.cfg.FailDelay)
		if failures >= e.cfg.MaxAttempts {
			_ = t.write("Login incorrect\r\nMaximum number of tries exceeded (" + strconv.Itoa(e.cfg.MaxAttempts) + ")\r\n")
			return "", errTooManyTries
		}
		if err := t.write("Login incorrect\r\n"); err != nil {
			return "", t.loginErr(err)
		}
	}
}

const motd = "Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.15.0-125-generic x86_64)\r\n\r\n" +
	" * Documentation:  https://help.ubuntu.com\r\n" +
	" * Management:     https://landscape.canonical.com\r\n" +
	" * Support:        https://ubuntu.com/pro\r\n\r\n"

func (e *Emulator) shell(t *conn, user string) error {
	sh := persona.Shell{Hostname: e.cfg.Hostname, Username: user}
	if err := t.write(motd); err != nil {
		return err
	}
	for {
		if err := t.write(sh.Prompt()); err != nil {
			return err
		}
		line, err := t.readLine(true)
		if err != nil {
			return err
		}
		t.s.Record(event.KindSessionInput, map[string]string{"line": line})
		out, quit := sh.Respond(line)
		if err := t.write(strings.ReplaceAll(out, "\n", "\r\n")); err != nil {
			return err
		}
		if quit {
			return nil
		}
	}
}

func reason(err error) string {
	switch {
	case err == nil:
		return "logout"
	case errors.Is(err, errLoginTimeout), errors.Is(err, errTooManyTries), errors.Is(err, errLineTooLong), errors.Is(err, errInterrupt):
		return err.Error()
	}
	return potnet.ReasonFor(err)
}

// --- the Telnet layer -----------------------------------------------------

// Commands and options (RFC 854, 855, 857, 858, 1091, 1572, 1079, 1096).
const (
	se    = 240
	nop   = 241
	ip    = 244
	sb    = 250
	will  = 251
	wont  = 252
	doOpt = 253
	dont  = 254
	iac   = 255

	optEcho       = 1
	optSGA        = 3
	optTTYPE      = 24
	optTSPEED     = 32
	optXDISPLOC   = 35
	optNewEnviron = 39

	sbIS   = 0
	sbSEND = 1

	envVar     = 0
	envValue   = 1
	envEsc     = 2
	envUserVar = 3

	maxSubneg  = 1024
	maxEnvVars = 32
)

func cmd(verb, opt byte) []byte { return []byte{iac, verb, opt} }

var errInterrupt = errors.New("client_interrupt")

// wire is what the Telnet layer needs from a connection. potnet.Session
// provides it; the fuzz target provides a fake.
type wire interface {
	io.Reader
	io.Writer
	WriteString(string) error
	Record(event.Kind, map[string]string)
	Expire()
}

// conn is one Telnet connection: the option state machine under the line
// reader. Every byte goes through readByte, which consumes commands, answers
// negotiation, and hands back only data.
type conn struct {
	s       wire
	r       *bufio.Reader
	maxLine int

	// us: options this side has agreed to (WILL accepted by DO). them:
	// options the client has agreed to. asked: our DO/WILL awaiting a reply,
	// so the client's answer is not answered again (RFC 854's loop rule).
	us, them     [256]bool
	askedUs      [256]bool
	askedThem    [256]bool
	phase        atomic.Int32 // phaseLogin, then phaseShell or phaseExpired
	pendingCR    bool
	envRecorded  int
	ttypeAsked   bool
	environAsked bool
}

func newConn(s wire, maxLine int) *conn {
	return &conn{s: s, r: bufio.NewReaderSize(s, 512), maxLine: maxLine}
}

const (
	phaseLogin int32 = iota
	phaseShell
	phaseExpired
)

func (t *conn) write(s string) error { return t.s.WriteString(s) }

func (t *conn) negotiate(cmds ...[]byte) {
	var b []byte
	for _, c := range cmds {
		switch c[1] {
		case doOpt:
			t.askedThem[c[2]] = true
		case will:
			t.askedUs[c[2]] = true
		}
		b = append(b, c...)
	}
	_, _ = t.s.Write(b)
}

// expire is the login timer firing: login(1) prints its message and exits.
// It runs on the timer's goroutine, so it touches nothing the handler owns:
// the phase is atomic, and the connection's methods are goroutine-safe.
func (t *conn) expire(after time.Duration) {
	if !t.phase.CompareAndSwap(phaseLogin, phaseExpired) {
		return // logged in first
	}
	_ = t.write("\r\nLogin timed out after " + strconv.Itoa(int(after.Seconds())) + " seconds.\r\n")
	t.s.Expire()
}

// loginErr names a failure during login: a read cut off by the login timer
// is the timeout, not a generic deadline.
func (t *conn) loginErr(err error) error {
	if t.phase.Load() == phaseExpired {
		return errLoginTimeout
	}
	return err
}

// readLine returns one line of data, without its terminator. With echo, the
// client sees what it typed, as it would from a real login prompt; the
// password is read without.
func (t *conn) readLine(echo bool) (string, error) {
	var line []byte
	for {
		c, err := t.readByte()
		if err != nil {
			if len(line) > 0 && errors.Is(err, io.EOF) {
				return string(line), nil
			}
			return "", err
		}
		switch c {
		case '\r', '\n':
			if echo && t.us[optEcho] {
				_ = t.write("\r\n")
			}
			return string(line), nil
		case 0x7f, 0x08:
			if len(line) > 0 {
				line = line[:len(line)-1]
				if echo && t.us[optEcho] {
					_ = t.write("\b \b")
				}
			}
		case 0x03:
			return "", errInterrupt
		case 0x04:
			return "", io.EOF
		case 0:
			// A NUL outside CR NUL carries nothing.
		default:
			if len(line) >= t.maxLine {
				return "", errLineTooLong
			}
			line = append(line, c)
			if echo && t.us[optEcho] && c >= 0x20 && c < 0x7f {
				_, _ = t.s.Write([]byte{c})
			}
		}
	}
}

// readByte returns the next data byte. CR LF and CR NUL arrive as one CR
// (RFC 854); a bare LF is passed through as a line end too.
func (t *conn) readByte() (byte, error) {
	for {
		c, err := t.r.ReadByte()
		if err != nil {
			return 0, err
		}
		if t.pendingCR {
			t.pendingCR = false
			if c == '\n' || c == 0 {
				continue
			}
		}
		if c == '\r' {
			t.pendingCR = true
			return c, nil
		}
		if c != iac {
			return c, nil
		}
		verb, err := t.r.ReadByte()
		if err != nil {
			return 0, err
		}
		switch verb {
		case iac:
			return iac, nil // an escaped 0xFF is data
		case will, wont, doOpt, dont:
			opt, err := t.r.ReadByte()
			if err != nil {
				return 0, err
			}
			t.option(verb, opt)
		case sb:
			if err := t.subnegotiation(); err != nil {
				return 0, err
			}
		case ip:
			return 0, errInterrupt
		default:
			// NOP, AYT, GA, EC, EL, DM, BRK: nothing to emulate.
		}
	}
}

// option answers one negotiation (RFC 854's rules, with RFC 1143's point
// that a reply to our own request is not answered again).
func (t *conn) option(verb, opt byte) {
	switch verb {
	case will: // the client offers to do opt
		if t.them[opt] {
			return
		}
		if t.askedThem[opt] {
			t.askedThem[opt] = false
			t.them[opt] = true
			t.requestSubneg(opt)
			return
		}
		_, _ = t.s.Write(cmd(dont, opt))
	case wont:
		wasOn := t.them[opt]
		t.them[opt], t.askedThem[opt] = false, false
		if wasOn {
			_, _ = t.s.Write(cmd(dont, opt))
		}
	case doOpt: // the client asks this side to do opt
		if t.us[opt] {
			return
		}
		if opt == optEcho || opt == optSGA {
			if !t.askedUs[opt] {
				_, _ = t.s.Write(cmd(will, opt))
			}
			t.askedUs[opt] = false
			t.us[opt] = true
			return
		}
		_, _ = t.s.Write(cmd(wont, opt))
	case dont:
		wasOn := t.us[opt]
		t.us[opt], t.askedUs[opt] = false, false
		if wasOn {
			_, _ = t.s.Write(cmd(wont, opt))
		}
	}
}

func (t *conn) requestSubneg(opt byte) {
	switch {
	case opt == optTTYPE && !t.ttypeAsked:
		t.ttypeAsked = true
		_, _ = t.s.Write([]byte{iac, sb, optTTYPE, sbSEND, iac, se})
	case opt == optNewEnviron && !t.environAsked:
		t.environAsked = true
		_, _ = t.s.Write([]byte{iac, sb, optNewEnviron, sbSEND, iac, se})
	}
}

// subnegotiation reads to IAC SE. Over maxSubneg bytes the rest is read and
// dropped, so an endless subnegotiation costs the client its budget, not
// this side its memory.
func (t *conn) subnegotiation() error {
	var buf []byte
	truncated := false
	for {
		c, err := t.r.ReadByte()
		if err != nil {
			return err
		}
		if c == iac {
			n, err := t.r.ReadByte()
			if err != nil {
				return err
			}
			if n == se {
				break
			}
			if n != iac {
				// Malformed: a command inside a subnegotiation. Keep the
				// byte; the parse below is defensive anyway.
				c = n
			}
		}
		if len(buf) < maxSubneg {
			buf = append(buf, c)
		} else {
			truncated = true
		}
	}
	if len(buf) < 2 || buf[1] != sbIS {
		return nil
	}
	switch buf[0] {
	case optTTYPE:
		detail := map[string]string{"terminal_type": string(buf[2:])}
		if truncated {
			detail["truncated"] = "true"
		}
		t.s.Record(event.KindSessionInput, detail)
	case optNewEnviron:
		t.environ(buf[2:], truncated)
	}
	return nil
}

// environ records each variable NEW-ENVIRON IS carries (RFC 1572), the way
// the SSH emulator records an env request.
func (t *conn) environ(b []byte, truncated bool) {
	type pair struct {
		name, value []byte
		user, hasV  bool
	}
	var (
		pairs []pair
		cur   *pair
		dst   *[]byte
	)
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch c {
		case envVar, envUserVar:
			pairs = append(pairs, pair{user: c == envUserVar})
			cur = &pairs[len(pairs)-1]
			dst = &cur.name
			continue
		case envValue:
			if cur != nil {
				cur.hasV = true
				dst = &cur.value
			}
			continue
		case envEsc:
			if i+1 < len(b) {
				i++
				c = b[i]
			}
		}
		if dst != nil {
			*dst = append(*dst, c)
		}
	}
	for _, p := range pairs {
		if t.envRecorded >= maxEnvVars {
			t.s.Record(event.KindRequestDenied, map[string]string{"reason": "env_limit_reached", "protocol": "new-environ"})
			return
		}
		t.envRecorded++
		detail := map[string]string{"env_name": string(p.name), "protocol": "new-environ"}
		if p.hasV {
			detail["env_value"] = string(p.value)
		}
		if p.user {
			detail["env_kind"] = "uservar"
		}
		if truncated {
			detail["truncated"] = "true"
		}
		t.s.Record(event.KindSessionInput, detail)
	}
}
