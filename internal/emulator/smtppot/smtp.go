// Package smtppot emulates Postfix 3.6.4 as Ubuntu 22.04 ships it, on the
// shared persona: its host name, its users.
//
// Three rules make an SMTP honeypot safe, and they shape this file:
//
//   - It never relays and never delivers. A recipient outside the persona's
//     own domains is refused at RCPT ("Relay access denied") and recorded as
//     a relay attempt; there is no code path that sends mail anywhere, and
//     no DNS lookup is ever made. A message to a local user is accepted,
//     hashed, and discarded.
//   - It never accepts a login. AUTH is offered, because credential spraying
//     against SMTP is common and its credentials are the intelligence, and
//     every attempt fails. An accepted login is what makes a mail server a
//     relay for whoever holds it.
//   - Everything is bounded: line length, message size, recipients and
//     messages per session, errors per session, and the session's input
//     budget and deadline from potnet.
package smtppot

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"strconv"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/persona"
	"github.com/harshagv/artex-mirage/internal/emulator/potnet"
	"github.com/harshagv/artex-mirage/internal/event"
)

// Service is the name in every record.
const Service = "smtp"

// AdvertisedSize is Postfix's default message_size_limit, which EHLO
// advertises. The emulator reads far less than this (MaxMessageBytes).
const AdvertisedSize = 10240000

const (
	maxCommandLine = 2048 // Postfix's line_length_limit
	recordValue    = 512
	headerScan     = 16 << 10
)

// Config configures the emulator.
type Config struct {
	Addr     string
	Hostname string

	// TLS, when set, makes EHLO offer STARTTLS, as Ubuntu's default
	// snakeoil configuration does. See Snakeoil.
	TLS *tls.Config
	// DisableAuth stops EHLO offering AUTH. By default AUTH PLAIN and LOGIN
	// are offered, as a Postfix with Dovecot SASL does, and always fail.
	DisableAuth bool
	// AuthFailDelay is the pause before a failed AUTH is answered, as
	// Dovecot's auth_failure_delay. Default 2s.
	AuthFailDelay time.Duration
	// MaxErrors closes the session after this many error replies, as
	// Postfix's smtpd_hard_error_limit. Default 20.
	MaxErrors int
	// MaxMessageBytes is how much of one message is read and hashed. A
	// larger message is refused with 552 after its end. Default 512KiB.
	MaxMessageBytes int64
	// MaxMessages and MaxRecipients bound one session. Defaults 16 and 100.
	MaxMessages   int
	MaxRecipients int
	// CommandTimeout is how long the server waits for each command, as
	// Postfix's smtpd_timeout. Default 300s.
	CommandTimeout time.Duration

	MaxSessionDuration time.Duration
	// MaxInputBytes bounds a whole session, TLS included. Default 2MiB.
	MaxInputBytes int64
	MaxConcurrent int

	Sink   event.Sink
	Logger *slog.Logger
}

func (c Config) withDefaults() Config {
	if c.Hostname == "" {
		c.Hostname = "srv-prod-01"
	}
	if c.AuthFailDelay == 0 {
		c.AuthFailDelay = 2 * time.Second
	}
	if c.MaxErrors == 0 {
		c.MaxErrors = 20
	}
	if c.MaxMessageBytes == 0 {
		c.MaxMessageBytes = 512 << 10
	}
	if c.MaxMessages == 0 {
		c.MaxMessages = 16
	}
	if c.MaxRecipients == 0 {
		c.MaxRecipients = 100
	}
	if c.CommandTimeout == 0 {
		c.CommandTimeout = 300 * time.Second
	}
	if c.MaxInputBytes == 0 {
		c.MaxInputBytes = 2 << 20
	}
	return c
}

// Emulator is a running SMTP honeypot.
type Emulator struct {
	cfg   Config
	users map[string]bool
	*potnet.Server
}

// New builds the emulator. It does not listen; call Serve.
func New(cfg Config) (*Emulator, error) {
	cfg = cfg.withDefaults()
	if cfg.MaxMessageBytes < 0 || cfg.MaxErrors < 0 || cfg.MaxMessages < 0 || cfg.MaxRecipients < 0 {
		return nil, errors.New("smtppot: limits must not be negative")
	}
	e := &Emulator{cfg: cfg, users: map[string]bool{"postmaster": true}}
	for _, u := range persona.LocalUsers() {
		e.users[u] = true
	}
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

// --- one session ------------------------------------------------------------

type conn struct {
	e    *Emulator
	s    *potnet.Session
	r    *bufio.Reader
	tls  bool
	helo string

	from      string
	inMail    bool
	rcpts     []string
	bdat      *message // a BDAT transfer in progress
	messages  int
	errors    int
	closeWith string // set when the session must end after this reply
}

var errLineTooLong = errors.New("line too long")

func (e *Emulator) handle(_ context.Context, s *potnet.Session) {
	c := &conn{e: e, s: s, r: bufio.NewReaderSize(s, 4096)}
	if err := c.reply("220 " + e.cfg.Hostname + " ESMTP Postfix (Ubuntu)"); err != nil {
		s.CloseReason(potnet.ReasonFor(err))
		return
	}
	for {
		s.ReadWithin(e.cfg.CommandTimeout)
		line, err := readLine(c.r, maxCommandLine)
		if errors.Is(err, errLineTooLong) {
			s.Record(event.KindProtocolError, map[string]string{"phase": "command", "error": "line_too_long"})
			if err := c.fail("500 5.5.2 Error: bad syntax"); err != nil || c.closeWith != "" {
				c.end(err)
				return
			}
			continue
		}
		if err != nil {
			s.CloseReason(potnet.ReasonFor(err))
			return
		}
		if err := c.command(line); err != nil || c.closeWith != "" {
			c.end(err)
			return
		}
	}
}

func (c *conn) end(err error) {
	if err != nil {
		c.s.CloseReason(potnet.ReasonFor(err))
		return
	}
	c.s.CloseReason(c.closeWith)
}

func (c *conn) reply(line string) error { return c.s.WriteString(line + "\r\n") }

// fail sends an error reply and counts it. At the limit the session ends,
// as Postfix's smtpd_hard_error_limit ends it.
func (c *conn) fail(line string) error {
	if err := c.reply(line); err != nil {
		return err
	}
	c.errors++
	if c.errors >= c.e.cfg.MaxErrors {
		c.closeWith = "too_many_errors"
		return c.reply("421 4.7.0 " + c.e.cfg.Hostname + " Error: too many errors")
	}
	return nil
}

func (c *conn) resetMail() {
	c.from, c.inMail, c.rcpts, c.bdat = "", false, nil, nil
}

// readLine reads one line, ending at LF (Postfix accepts a bare LF), without
// its line ending. A line longer than max is consumed to its end and
// reported as too long.
func readLine(r *bufio.Reader, max int) (string, error) {
	var b []byte
	long := false
	for {
		piece, err := r.ReadSlice('\n')
		if len(b)+len(piece) > max+2 {
			long = true
		} else {
			b = append(b, piece...)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return "", err
		}
		if long {
			return "", errLineTooLong
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (c *conn) command(line string) error {
	verb, arg, _ := strings.Cut(line, " ")
	verb = strings.ToUpper(verb)
	arg = strings.TrimSpace(arg)

	if verb == "AUTH" {
		// The initial response is a credential: it goes to the auth record,
		// not into the input record.
		mech, _, _ := strings.Cut(arg, " ")
		c.s.Record(event.KindSessionInput, map[string]string{"line": clip("AUTH "+strings.ToUpper(mech), recordValue), "command": verb})
		return c.auth(arg)
	}
	if verb != "STARTTLS" {
		c.s.Record(event.KindSessionInput, map[string]string{"line": clip(line, recordValue), "command": clip(verb, 32)})
	}

	switch verb {
	case "EHLO", "HELO":
		if arg == "" {
			return c.fail("501 Syntax: " + verb + " hostname")
		}
		c.helo = arg
		c.resetMail()
		if verb == "HELO" {
			return c.reply("250 " + c.e.cfg.Hostname)
		}
		return c.reply(c.ehlo())
	case "MAIL":
		return c.mail(arg)
	case "RCPT":
		return c.rcpt(arg)
	case "DATA":
		return c.data(arg)
	case "BDAT":
		return c.bdatCmd(arg)
	case "RSET":
		c.resetMail()
		return c.reply("250 2.0.0 Ok")
	case "NOOP":
		return c.reply("250 2.0.0 Ok")
	case "QUIT":
		c.closeWith = "client_quit"
		return c.reply("221 2.0.0 Bye")
	case "VRFY":
		return c.vrfy(arg)
	case "ETRN":
		if c.helo == "" {
			return c.fail("503 Error: send HELO/EHLO first")
		}
		if arg == "" {
			return c.fail("500 Syntax: ETRN domain")
		}
		return c.fail("459 4.7.1 <" + clip(arg, 255) + ">: service unavailable")
	case "STARTTLS":
		return c.startTLS(arg)
	case "CONNECT", "GET", "POST":
		// smtpd_forbidden_commands: an HTTP client talking to port 25.
		c.closeWith = "forbidden_command"
		return c.reply("221 2.7.0 Error: I can break rules, too. Goodbye.")
	}
	return c.fail("502 5.5.2 Error: command not recognized")
}

func (c *conn) ehlo() string {
	lines := []string{c.e.cfg.Hostname, "PIPELINING", "SIZE " + strconv.Itoa(AdvertisedSize), "VRFY", "ETRN"}
	if c.e.cfg.TLS != nil && !c.tls {
		lines = append(lines, "STARTTLS")
	}
	if !c.e.cfg.DisableAuth {
		lines = append(lines, "AUTH PLAIN LOGIN")
	}
	lines = append(lines, "ENHANCEDSTATUSCODES", "8BITMIME", "DSN", "SMTPUTF8", "CHUNKING")
	var b strings.Builder
	for i, l := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		b.WriteString("250" + sep + l)
		if i < len(lines)-1 {
			b.WriteString("\r\n")
		}
	}
	return b.String()
}

// --- addresses --------------------------------------------------------------

// parsePath takes "FROM:<addr> PARAMS" (or TO:) and returns the address and
// the parameters. Postfix's strict_rfc821_envelopes is off, so the angle
// brackets are optional.
func parsePath(arg, keyword string) (addr string, params []string, ok bool) {
	if len(arg) < len(keyword) || !strings.EqualFold(arg[:len(keyword)], keyword) {
		return "", nil, false
	}
	rest := strings.TrimLeft(arg[len(keyword):], " ")
	if strings.HasPrefix(rest, "<") {
		end := strings.IndexByte(rest, '>')
		if end < 0 {
			return "", nil, false
		}
		addr, rest = rest[1:end], rest[end+1:]
	} else {
		addr, rest, _ = strings.Cut(rest, " ")
	}
	if len(addr) > 255 || strings.ContainsAny(addr, " \t<>\"\\,;") || strings.Count(addr, "@") > 1 {
		return "", nil, false
	}
	return addr, strings.Fields(rest), true
}

func (c *conn) localDomain(d string) bool {
	d = strings.ToLower(d)
	return d == "" || d == strings.ToLower(c.e.cfg.Hostname) || d == "localhost" || d == "localhost.localdomain"
}

// recipient decides a recipient as Postfix's default restrictions do:
// a foreign domain is relaying; a local one must name a local user.
// A relay attempt is recorded when relay is set (RCPT); VRFY asks about an
// address without trying to send to it.
func (c *conn) recipient(addr string, relay bool) (reply string, accepted bool) {
	local, domain, _ := strings.Cut(addr, "@")
	if !c.localDomain(domain) {
		if relay {
			c.s.Record(event.KindRequestDenied, map[string]string{"reason": "smtp_relay_denied", "recipient": clip(addr, recordValue)})
		}
		return "554 5.7.1 <" + addr + ">: Relay access denied", false
	}
	if !c.e.users[strings.ToLower(local)] {
		return "550 5.1.1 <" + addr + ">: Recipient address rejected: User unknown in local recipient table", false
	}
	return "", true
}

func (c *conn) mail(arg string) error {
	if c.inMail {
		return c.fail("503 5.5.1 Error: nested MAIL command")
	}
	addr, params, ok := parsePath(arg, "FROM:")
	if !ok {
		if !strings.HasPrefix(strings.ToUpper(arg), "FROM:") {
			return c.fail("501 5.5.4 Syntax: MAIL FROM:<address>")
		}
		return c.fail("501 5.1.7 Bad sender address syntax")
	}
	for _, p := range params {
		name, val, _ := strings.Cut(p, "=")
		switch strings.ToUpper(name) {
		case "SIZE":
			if n, err := strconv.ParseInt(val, 10, 64); err != nil || n < 0 {
				return c.fail("501 5.5.4 Bad message size syntax")
			} else if n > AdvertisedSize {
				return c.fail("552 5.3.4 Message size exceeds fixed limit")
			}
		case "BODY", "SMTPUTF8", "RET", "ENVID", "AUTH":
		default:
			return c.fail("555 5.5.4 Unsupported option: " + clip(p, 64))
		}
	}
	if c.messages >= c.e.cfg.MaxMessages {
		c.closeWith = "message_limit"
		return c.reply("421 4.7.0 " + c.e.cfg.Hostname + " Error: too many messages from " + hostOf(c.s.Remote))
	}
	c.from, c.inMail = addr, true
	return c.reply("250 2.1.0 Ok")
}

func hostOf(remote string) string {
	if i := strings.LastIndexByte(remote, ':'); i > 0 {
		return strings.Trim(remote[:i], "[]")
	}
	return remote
}

func (c *conn) rcpt(arg string) error {
	if !c.inMail {
		return c.fail("503 5.5.1 Error: need MAIL command")
	}
	addr, params, ok := parsePath(arg, "TO:")
	if !ok || addr == "" {
		if !strings.HasPrefix(strings.ToUpper(arg), "TO:") {
			return c.fail("501 5.5.4 Syntax: RCPT TO:<address>")
		}
		return c.fail("501 5.1.3 Bad recipient address syntax")
	}
	for _, p := range params {
		name, _, _ := strings.Cut(p, "=")
		switch strings.ToUpper(name) {
		case "NOTIFY", "ORCPT":
		default:
			return c.fail("555 5.5.4 Unsupported option: " + clip(p, 64))
		}
	}
	if len(c.rcpts) >= c.e.cfg.MaxRecipients {
		return c.fail("452 4.5.3 Error: too many recipients")
	}
	if reply, ok := c.recipient(addr, true); !ok {
		return c.fail(reply)
	}
	c.rcpts = append(c.rcpts, addr)
	return c.reply("250 2.1.5 Ok")
}

func (c *conn) vrfy(arg string) error {
	addr := strings.Trim(arg, "<>")
	if addr == "" {
		return c.fail("501 5.5.4 Syntax: VRFY address")
	}
	if reply, ok := c.recipient(addr, false); !ok {
		return c.fail(reply)
	}
	return c.reply("252 2.0.0 " + addr)
}

// --- messages ---------------------------------------------------------------

// message accumulates one message's hash, size and leading headers.
type message struct {
	transport string
	h         hashWriter
	header    bytes.Buffer
	inHeader  bool
	bytes     int64
	truncated bool
	bareLF    bool
}

type hashWriter interface {
	io.Writer
	Sum([]byte) []byte
}

func newMessage(transport string) *message {
	return &message{transport: transport, h: sha256.New(), inHeader: true}
}

// add takes the next bytes of the message, keeping at most max of them.
func (m *message) add(b []byte, max int64) {
	if m.inHeader && m.header.Len() < headerScan {
		room := headerScan - m.header.Len()
		m.header.Write(b[:min(room, len(b))])
		if i := bytes.Index(m.header.Bytes(), []byte("\n\r\n")); i >= 0 {
			m.header.Truncate(i + 1)
			m.inHeader = false
		} else if i := bytes.Index(m.header.Bytes(), []byte("\n\n")); i >= 0 {
			m.header.Truncate(i + 1)
			m.inHeader = false
		}
	}
	if room := max - m.bytes; room > 0 {
		take := int64(len(b))
		if take > room {
			take, m.truncated = room, true
		}
		m.h.Write(b[:take])
		m.bytes += take
	} else if len(b) > 0 {
		m.truncated = true
	}
}

// headers picks the few headers worth recording, unfolded and capped.
func (m *message) headers(detail map[string]string) {
	want := map[string]bool{"subject": true, "from": true, "to": true, "date": true, "message-id": true, "x-mailer": true, "reply-to": true}
	var name string
	for _, line := range strings.Split(strings.ReplaceAll(m.header.String(), "\r\n", "\n"), "\n") {
		if line == "" {
			break
		}
		if (line[0] == ' ' || line[0] == '\t') && name != "" {
			detail["header."+name] = clip(detail["header."+name]+" "+strings.TrimSpace(line), recordValue)
			continue
		}
		n, v, ok := strings.Cut(line, ":")
		name = strings.ToLower(strings.TrimSpace(n))
		if !ok || !want[name] {
			name = ""
			continue
		}
		if _, seen := detail["header."+name]; seen {
			name = ""
			continue
		}
		detail["header."+name] = clip(strings.TrimSpace(v), recordValue)
	}
}

func (c *conn) data(arg string) error {
	switch {
	case c.bdat != nil:
		return c.fail("503 5.5.1 Error: DATA command not allowed after BDAT")
	case !c.inMail:
		return c.fail("503 5.5.1 Error: need MAIL command")
	case len(c.rcpts) == 0:
		return c.fail("503 5.5.1 Error: need RCPT command")
	case arg != "":
		return c.fail("501 5.5.4 Syntax: DATA")
	}
	if err := c.reply("354 End data with <CR><LF>.<CR><LF>"); err != nil {
		return err
	}
	m := newMessage("DATA")
	if err := c.readData(m); err != nil {
		return err
	}
	return c.finish(m)
}

// readData reads to the line holding a single dot, undoing dot-stuffing.
// Postfix 3.6 also ends the data at "." on a line ended by a bare LF; that
// is the shape of SMTP smuggling (CVE-2023-51764), so it is accepted, as
// Ubuntu's Postfix does, and recorded.
func (c *conn) readData(m *message) error {
	atStart := true
	for {
		piece, err := c.r.ReadSlice('\n')
		full := err == nil
		if err != nil && err != bufio.ErrBufferFull {
			if errors.Is(err, io.EOF) {
				c.s.Record(event.KindProtocolError, map[string]string{"phase": "data", "error": "data_incomplete"})
			}
			return err
		}
		if atStart && full && (string(piece) == ".\r\n" || string(piece) == ".\n") {
			m.bareLF = string(piece) == ".\n"
			return nil
		}
		if atStart && len(piece) > 0 && piece[0] == '.' {
			piece = piece[1:]
		}
		m.add(piece, c.e.cfg.MaxMessageBytes)
		atStart = full
	}
}

func (c *conn) bdatCmd(arg string) error {
	f := strings.Fields(arg)
	if len(f) == 0 || len(f) > 2 || (len(f) == 2 && !strings.EqualFold(f[1], "LAST")) {
		return c.fail("501 5.5.4 Syntax: BDAT count [LAST]")
	}
	n, err := strconv.ParseInt(f[0], 10, 64)
	if err != nil || n < 0 {
		return c.fail("501 5.5.4 Syntax: BDAT count [LAST]")
	}
	if !c.inMail || len(c.rcpts) == 0 {
		// The chunk is still on the wire; read past it to stay in step.
		if _, err := io.CopyN(io.Discard, c.r, n); err != nil {
			return err
		}
		if !c.inMail {
			return c.fail("503 5.5.1 Error: need MAIL command")
		}
		return c.fail("503 5.5.1 Error: need RCPT command")
	}
	if c.bdat == nil {
		c.bdat = newMessage("BDAT")
	}
	m := c.bdat
	buf := make([]byte, 32<<10)
	for left := n; left > 0; {
		k := int64(len(buf))
		if k > left {
			k = left
		}
		got, err := io.ReadFull(c.r, buf[:k])
		m.add(buf[:got], c.e.cfg.MaxMessageBytes)
		left -= int64(got)
		if err != nil {
			return err
		}
	}
	if len(f) == 1 {
		return c.reply("250 2.0.0 Ok: " + strconv.FormatInt(n, 10) + " bytes")
	}
	return c.finish(m)
}

// finish records a complete message and answers it. It is never relayed or
// delivered: the record is all that is kept.
func (c *conn) finish(m *message) error {
	queueID := fmt.Sprintf("%010X", rand.Uint64()&0xFFFFFFFFFF)
	detail := map[string]string{
		"transport":  m.transport,
		"mail_from":  clip(c.from, recordValue),
		"rcpt_to":    clip(strings.Join(c.rcpts, ","), 4*recordValue),
		"rcpt_count": strconv.Itoa(len(c.rcpts)),
		"bytes":      strconv.FormatInt(m.bytes, 10),
		"sha256":     hex.EncodeToString(m.h.Sum(nil)),
	}
	if m.truncated {
		detail["truncated"] = "true"
	} else {
		detail["queue_id"] = queueID
	}
	if m.bareLF {
		detail["bare_lf_terminator"] = "true"
	}
	m.headers(detail)
	c.s.Record(event.KindMailMessage, detail)
	c.messages++
	c.resetMail()
	if m.truncated {
		return c.fail("552 5.3.4 Message size exceeds fixed limit")
	}
	return c.reply("250 2.0.0 Ok: queued as " + queueID)
}

// --- AUTH -------------------------------------------------------------------

func (c *conn) auth(arg string) error {
	switch {
	case c.e.cfg.DisableAuth:
		return c.fail("503 5.5.1 Error: authentication not enabled")
	case c.helo == "":
		return c.fail("503 5.5.1 Error: send HELO/EHLO first")
	case c.inMail:
		return c.fail("503 5.5.1 Error: MAIL transaction in progress")
	case arg == "":
		return c.fail("501 5.5.4 Syntax: AUTH mechanism")
	}
	mech, initial, _ := strings.Cut(arg, " ")
	mech = strings.ToUpper(mech)
	initial = strings.TrimSpace(initial)

	d := map[string]string{"method": "password", "accepted": "false"}
	switch mech {
	case "PLAIN":
		d["scheme"] = "smtp-plain"
		resp := initial
		if resp == "" {
			var ok bool
			var err error
			if resp, ok, err = c.challenge(""); err != nil || !ok {
				return err
			}
		} else if resp == "=" {
			resp = ""
		}
		raw, err := base64.StdEncoding.DecodeString(resp)
		parts := strings.Split(string(raw), "\x00")
		if err != nil || len(parts) != 3 {
			d["malformed"] = "true"
			d["credentials_raw"] = clip(resp, recordValue)
		} else {
			d["user"], d["password"] = parts[1], parts[2]
			if parts[0] != "" && parts[0] != parts[1] {
				d["authzid"] = clip(parts[0], recordValue)
			}
		}
	case "LOGIN":
		d["scheme"] = "smtp-login"
		user := initial
		if user == "" {
			var ok bool
			var err error
			if user, ok, err = c.challenge("VXNlcm5hbWU6"); err != nil || !ok {
				return err
			}
		}
		pass, ok, err := c.challenge("UGFzc3dvcmQ6")
		if err != nil || !ok {
			return err
		}
		u, uerr := base64.StdEncoding.DecodeString(user)
		p, perr := base64.StdEncoding.DecodeString(pass)
		if uerr != nil || perr != nil {
			d["malformed"] = "true"
			d["credentials_raw"] = clip(user+" "+pass, recordValue)
		} else {
			d["user"], d["password"] = string(u), string(p)
		}
	default:
		return c.fail("535 5.7.8 Error: authentication failed: Invalid authentication mechanism")
	}
	c.s.Record(event.KindAuthAttempt, d)
	c.pause(c.e.cfg.AuthFailDelay)
	return c.fail("535 5.7.8 Error: authentication failed: authentication failure")
}

// challenge sends a 334 prompt and reads the client's answer. ok is false
// when the exchange ended without one (aborted or undecodable), in which
// case the reply has been sent.
func (c *conn) challenge(prompt string) (string, bool, error) {
	if err := c.reply("334 " + prompt); err != nil {
		return "", false, err
	}
	line, err := readLine(c.r, maxCommandLine)
	if errors.Is(err, errLineTooLong) {
		return "", false, c.fail("500 5.5.6 Authentication Exchange line is too long")
	}
	if err != nil {
		return "", false, err
	}
	line = strings.TrimSpace(line)
	if line == "*" {
		return "", false, c.fail("501 5.7.0 Authentication aborted")
	}
	if _, err := base64.StdEncoding.DecodeString(line); err != nil {
		return "", false, c.fail("501 5.5.2 Cannot decode response")
	}
	return line, true, nil
}

// pause waits d, or until the session's deadline, whichever comes first.
func (c *conn) pause(d time.Duration) {
	if left := time.Until(c.s.Deadline()); left < d {
		d = left
	}
	if d > 0 {
		time.Sleep(d)
	}
}

// --- STARTTLS ---------------------------------------------------------------

func (c *conn) startTLS(arg string) error {
	switch {
	case c.e.cfg.TLS == nil:
		c.s.Record(event.KindSessionInput, map[string]string{"line": "STARTTLS", "command": "STARTTLS"})
		return c.fail("502 5.5.2 Error: command not recognized")
	case arg != "":
		c.s.Record(event.KindSessionInput, map[string]string{"line": clip("STARTTLS "+arg, recordValue), "command": "STARTTLS"})
		return c.fail("501 5.5.4 Syntax: STARTTLS")
	case c.tls:
		c.s.Record(event.KindSessionInput, map[string]string{"line": "STARTTLS", "command": "STARTTLS"})
		return c.fail("554 5.5.1 Error: TLS already active")
	case c.inMail:
		c.s.Record(event.KindSessionInput, map[string]string{"line": "STARTTLS", "command": "STARTTLS"})
		return c.fail("503 5.5.1 Error: MAIL transaction in progress")
	}
	if err := c.reply("220 2.0.0 Ready to start TLS"); err != nil {
		return err
	}
	// Anything the client sent after STARTTLS and before the handshake is
	// plaintext an attacker hoped would be read as if it came over TLS --
	// the STARTTLS command-injection bug. RFC 3207 says discard it.
	if n := c.r.Buffered(); n > 0 {
		sample, _ := c.r.Peek(min(n, 256))
		c.s.Record(event.KindRequestDenied, map[string]string{
			"reason": "starttls_pipelined_input_discarded", "bytes": strconv.Itoa(n), "sample": string(sample),
		})
	}
	st, err := c.s.StartTLS(c.e.cfg.TLS)
	if err != nil {
		c.s.Record(event.KindProtocolError, map[string]string{"phase": "tls", "error": clip(err.Error(), recordValue)})
		c.closeWith = "tls_failed"
		return nil
	}
	c.s.Record(event.KindSessionInput, map[string]string{
		"line": "STARTTLS", "command": "STARTTLS", "tls": "established",
		"tls_version": tls.VersionName(st.Version), "cipher": tls.CipherSuiteName(st.CipherSuite),
		"sni": clip(st.ServerName, recordValue),
	})
	c.r = bufio.NewReaderSize(c.s, 4096)
	c.tls, c.helo = true, ""
	c.resetMail()
	return nil
}
