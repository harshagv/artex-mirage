// Package ftppot emulates vsftpd 3.0.5 as Ubuntu 22.04 ships it, on the
// shared persona: the same users, the same home directory.
//
// Three rules make an FTP honeypot safe, and they are the reason this file
// looks the way it does:
//
//   - It never connects out. Active mode (PORT, EPRT) asks the server to dial
//     an address the client chooses -- the FTP bounce. The request is
//     recorded and refused, as vsftpd refuses a foreign or privileged
//     address; to the client's own address it is accepted and then fails to
//     connect, as it would behind a firewall. Nothing is ever dialled.
//   - Passive mode opens one listener at a time, for one connection, from
//     the control connection's own IP, and never past the session's deadline.
//   - An upload is hashed and discarded. Its SHA-256 and size are
//     intelligence; its bytes on this host would be a liability.
package ftppot

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/persona"
	"github.com/harshagv/artex-mirage/internal/emulator/potnet"
	"github.com/harshagv/artex-mirage/internal/event"
)

// Service is the name in every record.
const Service = "ftp"

// Banner is vsftpd 3.0.5's greeting, the version Ubuntu 22.04 ships.
const Banner = "220 (vsFTPd 3.0.5)"

// Config configures the emulator.
type Config struct {
	Addr     string
	Hostname string

	AcceptAfter       int
	AcceptCredentials map[string]string

	// MaxLoginFails closes the connection after this many wrong passwords,
	// as vsftpd's max_login_fails does. Default 3.
	MaxLoginFails int
	// FailDelay is vsftpd's delay_failed_login. Default 1s.
	FailDelay time.Duration

	// PasvAddress is the IPv4 address PASV advertises: the address clients
	// reach the honeypot on, when that is not the address it listens on
	// (NAT, a container). Default: the control connection's local address.
	PasvAddress string
	// PasvMinPort and PasvMaxPort bound passive listeners to a range, so a
	// firewall or a container can publish exactly those ports. Zero means
	// any ephemeral port.
	PasvMinPort, PasvMaxPort int
	// DataTimeout bounds the wait for a passive connection. Default 30s.
	DataTimeout time.Duration
	// MaxUploadBytes is how much of one upload is read and hashed. The rest
	// is refused. Default 1MiB.
	MaxUploadBytes int64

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
	if c.MaxLoginFails == 0 {
		c.MaxLoginFails = 3
	}
	if c.FailDelay == 0 {
		c.FailDelay = time.Second
	}
	if c.DataTimeout == 0 {
		c.DataTimeout = 30 * time.Second
	}
	if c.MaxUploadBytes == 0 {
		c.MaxUploadBytes = 1 << 20
	}
	if c.MaxLineBytes == 0 {
		c.MaxLineBytes = 512
	}
	return c
}

// Emulator is a running FTP honeypot.
type Emulator struct {
	cfg  Config
	pasv netip.Addr
	*potnet.Server
}

// New builds the emulator. It does not listen; call Serve.
func New(cfg Config) (*Emulator, error) {
	cfg = cfg.withDefaults()
	e := &Emulator{cfg: cfg}
	if cfg.PasvAddress != "" {
		a, err := netip.ParseAddr(cfg.PasvAddress)
		if err != nil || !a.Unmap().Is4() {
			return nil, fmt.Errorf("ftppot: PasvAddress %q is not an IPv4 address", cfg.PasvAddress)
		}
		e.pasv = a.Unmap()
	}
	if cfg.PasvMinPort < 0 || cfg.PasvMaxPort > 65535 || cfg.PasvMinPort > cfg.PasvMaxPort ||
		(cfg.PasvMinPort == 0) != (cfg.PasvMaxPort == 0) {
		return nil, fmt.Errorf("ftppot: passive port range %d-%d is not a range", cfg.PasvMinPort, cfg.PasvMaxPort)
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

// maxUploads bounds uploads per session. The data channel is outside
// potnet's input budget, so without it a client could feed the hasher
// MaxUploadBytes at a time until its deadline.
const maxUploads = 16

var (
	errLineTooLong = errors.New("session_input_line_too_long")
	errLoginFails  = errors.New("login_fails_exceeded")
	errQuit        = errors.New("quit")
)

// session is one control connection's state.
type session struct {
	e      *Emulator
	s      *potnet.Session
	r      *bufio.Reader
	peer   netip.Addr // the control connection's remote IP
	local  netip.Addr // the address the client reached
	user   string     // from USER, before PASS
	authed string     // the logged-in user
	fails  int
	cwd    string
	binary bool

	pasv     *passive
	active   bool // PORT/EPRT to the client's own address: accepted, never dialled
	uploads  []persona.Entry
	attempts int // uploads attempted, including refused and truncated ones
}

func (e *Emulator) handle(ctx context.Context, s *potnet.Session) {
	ss := &session{e: e, s: s, r: bufio.NewReaderSize(s, 512)}
	if ap, err := netip.ParseAddrPort(s.Remote); err == nil {
		ss.peer = ap.Addr().Unmap()
	}
	if ta, ok := s.LocalAddr().(*net.TCPAddr); ok {
		if a, ok := netip.AddrFromSlice(ta.IP); ok {
			ss.local = a.Unmap()
		}
	}
	defer ss.closeData()

	if err := ss.reply(Banner); err != nil {
		s.CloseReason(potnet.ReasonFor(err))
		return
	}
	for {
		line, err := ss.readLine()
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				_ = ss.reply("500 Input line too long.")
				s.CloseReason(err.Error())
				return
			}
			s.CloseReason(potnet.ReasonFor(err))
			return
		}
		if err := ss.command(line); err != nil {
			switch {
			case errors.Is(err, errQuit):
				s.CloseReason("quit")
			case errors.Is(err, errLoginFails):
				s.CloseReason(err.Error())
			default:
				s.CloseReason(potnet.ReasonFor(err))
			}
			return
		}
	}
}

func (ss *session) reply(lines ...string) error {
	return ss.s.WriteString(strings.Join(lines, "\r\n") + "\r\n")
}

// readLine reads one command. A Telnet IAC sequence on the control
// connection (RFC 959 allows it) is skipped rather than kept.
func (ss *session) readLine() (string, error) {
	var b []byte
	for {
		c, err := ss.r.ReadByte()
		if err != nil {
			if len(b) > 0 && errors.Is(err, io.EOF) {
				return string(b), nil
			}
			return "", err
		}
		switch c {
		case '\n':
			return strings.TrimSuffix(string(b), "\r"), nil
		case 0xff:
			if v, err := ss.r.ReadByte(); err == nil && v >= 251 && v <= 254 {
				_, _ = ss.r.ReadByte()
			}
			continue
		}
		if len(b) >= ss.e.cfg.MaxLineBytes {
			return "", errLineTooLong
		}
		b = append(b, c)
	}
}

// command answers one line. Each is recorded as a session.input line except
// PASS, whose content is recorded as the auth attempt it is.
func (ss *session) command(line string) error {
	verb, arg, _ := strings.Cut(line, " ")
	verb = strings.ToUpper(strings.TrimSpace(verb))
	if verb != "PASS" {
		ss.s.Record(event.KindSessionInput, map[string]string{"line": line})
	}

	// Allowed before login, as vsftpd allows them.
	switch verb {
	case "QUIT":
		_ = ss.reply("221 Goodbye.")
		return errQuit
	case "USER":
		return ss.cmdUser(arg)
	case "PASS":
		return ss.cmdPass(arg)
	case "FEAT":
		return ss.reply("211-Features:", " EPRT", " EPSV", " MDTM", " PASV", " REST STREAM", " SIZE", " TVFS", " UTF8", "211 End")
	case "OPTS":
		if strings.EqualFold(strings.TrimSpace(arg), "UTF8 ON") {
			return ss.reply("200 Always in UTF8 mode.")
		}
		return ss.reply("501 Option not understood.")
	case "NOOP":
		return ss.reply("200 NOOP ok.")
	}
	if ss.authed == "" {
		return ss.reply("530 Please login with USER and PASS.")
	}

	switch verb {
	case "SYST":
		return ss.reply("215 UNIX Type: L8")
	case "PWD", "XPWD":
		return ss.reply(fmt.Sprintf(`257 "%s" is the current directory`, ss.cwd))
	case "CWD", "XCWD":
		return ss.cmdCwd(arg)
	case "CDUP", "XCUP":
		return ss.cmdCwd("..")
	case "TYPE":
		switch strings.ToUpper(strings.TrimSpace(arg)) {
		case "A", "A N":
			ss.binary = false
			return ss.reply("200 Switching to ASCII mode.")
		case "I", "L 8":
			ss.binary = true
			return ss.reply("200 Switching to Binary mode.")
		}
		return ss.reply("500 Unrecognised TYPE command.")
	case "MODE":
		if strings.EqualFold(strings.TrimSpace(arg), "S") {
			return ss.reply("200 Mode set to S.")
		}
		return ss.reply("504 Bad MODE command.")
	case "STRU":
		if strings.EqualFold(strings.TrimSpace(arg), "F") {
			return ss.reply("200 Structure set to F.")
		}
		return ss.reply("504 Bad STRU command.")
	case "PASV":
		return ss.cmdPasv(false)
	case "EPSV":
		return ss.cmdPasv(true)
	case "PORT":
		return ss.cmdPort(arg, false)
	case "EPRT":
		return ss.cmdPort(arg, true)
	case "LIST", "NLST":
		return ss.cmdList(verb == "NLST")
	case "RETR":
		return ss.cmdRetr(arg)
	case "STOR", "STOU", "APPE":
		return ss.cmdStor(arg)
	case "SIZE":
		if e, ok := ss.lookup(arg); ok && !e.Dir {
			return ss.reply("213 " + strconv.FormatInt(e.Size, 10))
		}
		return ss.reply("550 Could not get file size.")
	case "MDTM":
		if e, ok := ss.lookup(arg); ok && !e.Dir {
			return ss.reply("213 " + e.ModTime.UTC().Format("20060102150405"))
		}
		return ss.reply("550 Could not get file modification time.")
	case "REST":
		n, err := strconv.ParseInt(strings.TrimSpace(arg), 10, 64)
		if err != nil || n < 0 {
			n = 0
		}
		return ss.reply(fmt.Sprintf("350 Restart position accepted (%d).", n))
	case "ABOR":
		ss.closeData()
		return ss.reply("225 No transfer to ABOR.")
	case "MKD", "XMKD":
		return ss.reply("550 Create directory operation failed.")
	case "DELE", "RMD", "XRMD", "RNFR", "RNTO", "SITE", "CHMOD":
		return ss.reply("550 Permission denied.")
	case "HELP":
		return ss.reply("214-The following commands are recognized.",
			" ABOR ACCT ALLO APPE CDUP CWD  DELE EPRT EPSV FEAT HELP LIST MDTM MKD",
			" MODE NLST NOOP OPTS PASS PASV PORT PWD  QUIT REIN REST RETR RMD  RNFR",
			" RNTO SITE SIZE SMNT STAT STOR STOU STRU SYST TYPE USER XCUP XCWD XMKD",
			" XPWD XRMD",
			"214 Help OK.")
	}
	return ss.reply("500 Unknown command.")
}

// --- login --------------------------------------------------------------

func (ss *session) cmdUser(arg string) error {
	if ss.authed != "" {
		return ss.reply("530 Can't change to another user.")
	}
	ss.user = arg
	return ss.reply("331 Please specify the password.")
}

func (ss *session) cmdPass(password string) error {
	if ss.authed != "" {
		return ss.reply("230 Already logged in.")
	}
	if ss.user == "" {
		return ss.reply("503 Login with USER first.")
	}
	user := ss.user
	ss.user = ""
	cfg := ss.e.cfg
	want, listed := cfg.AcceptCredentials[user]
	// anonymous_enable=NO, as Ubuntu ships it: an anonymous login is
	// recorded and refused like any other wrong password.
	anonymous := user == "anonymous" || user == "ftp"
	accepted := !anonymous && ((listed && want == password) || (cfg.AcceptAfter > 0 && ss.fails >= cfg.AcceptAfter))
	ss.s.Record(event.KindAuthAttempt, map[string]string{
		"method": "password", "user": user, "password": password,
		"accepted": strconv.FormatBool(accepted),
	})
	if accepted {
		ss.authed = user
		ss.cwd = home(user)
		return ss.reply("230 Login successful.")
	}
	ss.fails++
	time.Sleep(cfg.FailDelay)
	if err := ss.reply("530 Login incorrect."); err != nil {
		return err
	}
	if ss.fails >= cfg.MaxLoginFails {
		return errLoginFails
	}
	return nil
}

func home(user string) string {
	if user == "root" {
		return "/root"
	}
	return "/home/" + user
}

// --- the file system: the persona's home, and nothing else ----------------

func (ss *session) resolve(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ss.cwd
	}
	if !strings.HasPrefix(p, "/") {
		p = ss.cwd + "/" + p
	}
	return path.Clean(p)
}

func (ss *session) cmdCwd(arg string) error {
	dir := ss.resolve(arg)
	h := home(ss.authed)
	switch {
	case dir == "/" || dir == "/home" || dir == h:
	case path.Dir(dir) == h:
		if e, ok := ss.lookup(dir); !ok || !e.Dir {
			return ss.reply("550 Failed to change directory.")
		}
	default:
		return ss.reply("550 Failed to change directory.")
	}
	ss.cwd = dir
	return ss.reply("250 Directory successfully changed.")
}

// entries is what the current directory holds: the persona's home, plus
// whatever this session uploaded there.
func (ss *session) entries() []persona.Entry {
	if ss.cwd != home(ss.authed) {
		return nil
	}
	return append(persona.HomeEntries(), ss.uploads...)
}

func (ss *session) lookup(arg string) (persona.Entry, bool) {
	p := ss.resolve(arg)
	if path.Dir(p) != home(ss.authed) {
		return persona.Entry{}, false
	}
	for _, e := range append(persona.HomeEntries(), ss.uploads...) {
		if e.Name == path.Base(p) {
			return e, true
		}
	}
	return persona.Entry{}, false
}

// listLine is one line of vsftpd's LIST, ls -l style with numeric ids.
func listLine(e persona.Entry, now time.Time) string {
	mode, links := "-rw-r--r--", 1
	if e.Dir {
		mode, links = "drwxr-xr-x", 2
	}
	stamp := e.ModTime.Format("Jan 02 15:04")
	if now.Sub(e.ModTime) > 182*24*time.Hour || e.ModTime.After(now) {
		stamp = e.ModTime.Format("Jan 02  2006")
	}
	return fmt.Sprintf("%s %4d %-8s %-8s %12d %s %s", mode, links, "1000", "1000", e.Size, stamp, e.Name)
}

// --- the data channel -------------------------------------------------------

// passive is one PASV listener: one connection, from the control
// connection's own IP, before DataTimeout and the session's deadline.
type passive struct {
	ln   net.Listener
	conn chan net.Conn
	done chan struct{}
}

func (ss *session) closeData() {
	if ss.pasv != nil {
		_ = ss.pasv.ln.Close()
		<-ss.pasv.done
		select {
		case c := <-ss.pasv.conn:
			_ = c.Close()
		default:
		}
		ss.pasv = nil
	}
	ss.active = false
}

func (ss *session) listen() (net.Listener, error) {
	cfg := ss.e.cfg
	host := ss.local.String()
	if cfg.PasvMinPort == 0 {
		return net.Listen("tcp", net.JoinHostPort(host, "0"))
	}
	span := cfg.PasvMaxPort - cfg.PasvMinPort + 1
	first := rand.IntN(span)
	var lastErr error
	for i := 0; i < span; i++ {
		port := cfg.PasvMinPort + (first+i)%span
		ln, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err == nil {
			return ln, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (ss *session) cmdPasv(extended bool) error {
	ss.closeData()
	advertise := ss.e.pasv
	if !advertise.IsValid() {
		advertise = ss.local
	}
	if !extended && !advertise.Is4() {
		return ss.reply("425 Can't open passive connection.")
	}
	ln, err := ss.listen()
	if err != nil {
		ss.e.cfg.Logger.Warn("ftp passive listen failed", "err", err)
		return ss.reply("425 Can't open passive connection.")
	}
	limit := time.Now().Add(ss.e.cfg.DataTimeout)
	if d := ss.s.Deadline(); d.Before(limit) {
		limit = d
	}
	if tl, ok := ln.(*net.TCPListener); ok {
		_ = tl.SetDeadline(limit)
	}
	p := &passive{ln: ln, conn: make(chan net.Conn, 1), done: make(chan struct{})}
	go ss.acceptData(p)
	ss.pasv = p

	port := ln.Addr().(*net.TCPAddr).Port
	if extended {
		return ss.reply(fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", port))
	}
	a := advertise.As4()
	return ss.reply(fmt.Sprintf("227 Entering Passive Mode (%d,%d,%d,%d,%d,%d).", a[0], a[1], a[2], a[3], port>>8, port&0xff))
}

// acceptData takes the first connection from the control connection's IP.
// Anyone else is recorded and turned away: a data channel taken by a third
// party is how a passive transfer is hijacked.
func (ss *session) acceptData(p *passive) {
	defer close(p.done)
	defer p.ln.Close()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		from := netip.Addr{}
		if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok {
			from, _ = netip.AddrFromSlice(ta.IP)
		}
		if from.Unmap() != ss.peer {
			ss.s.Record(event.KindRequestDenied, map[string]string{
				"reason": "pasv_foreign_peer", "peer": c.RemoteAddr().String(),
			})
			_ = c.Close()
			continue
		}
		_ = c.SetDeadline(ss.s.Deadline())
		p.conn <- c
		return
	}
}

// cmdPort records an active-mode request. Nothing is dialled, ever.
func (ss *session) cmdPort(arg string, extended bool) error {
	ss.closeData()
	target, ok := parsePort(strings.TrimSpace(arg), extended)
	if !ok {
		if extended {
			return ss.reply("500 Bad EPRT command.")
		}
		return ss.reply("500 Illegal PORT command.")
	}
	bounce := target.Addr().Unmap() != ss.peer
	reason := "active_mode_not_dialed"
	if bounce {
		reason = "ftp_bounce"
	}
	detail := map[string]string{"reason": reason, "target": target.String(), "command": map[bool]string{false: "PORT", true: "EPRT"}[extended]}
	ss.s.Record(event.KindRequestDenied, detail)
	// vsftpd (port_promiscuous=NO) refuses a foreign or privileged address.
	if bounce || target.Port() < 1024 {
		return ss.reply("500 Illegal PORT command.")
	}
	ss.active = true
	if extended {
		return ss.reply("200 EPRT command successful. Consider using EPSV.")
	}
	return ss.reply("200 PORT command successful. Consider using PASV.")
}

func parsePort(arg string, extended bool) (netip.AddrPort, bool) {
	if extended {
		// |1|192.0.2.1|5282| or |2|2001:db8::1|5282|; any delimiter 33-126.
		if len(arg) < 7 {
			return netip.AddrPort{}, false
		}
		parts := strings.Split(arg, arg[:1])
		if len(parts) != 5 || parts[0] != "" || parts[4] != "" || (parts[1] != "1" && parts[1] != "2") {
			return netip.AddrPort{}, false
		}
		a, err := netip.ParseAddr(parts[2])
		p, perr := strconv.ParseUint(parts[3], 10, 16)
		if err != nil || perr != nil || p == 0 || a.Is4() != (parts[1] == "1") {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(a, uint16(p)), true
	}
	f := strings.Split(arg, ",")
	if len(f) != 6 {
		return netip.AddrPort{}, false
	}
	var b [6]byte
	for i, s := range f {
		n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 8)
		if err != nil {
			return netip.AddrPort{}, false
		}
		b[i] = byte(n)
	}
	port := uint16(b[4])<<8 | uint16(b[5])
	if port == 0 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3]}), port), true
}

// dataConn returns the data connection for a transfer, or the reply that
// says why there is none.
func (ss *session) dataConn() (net.Conn, string) {
	switch {
	case ss.active:
		ss.active = false
		return nil, "425 Failed to establish connection."
	case ss.pasv == nil:
		return nil, "425 Use PORT or PASV first."
	}
	p := ss.pasv
	ss.pasv = nil
	select {
	case c := <-p.conn:
		return c, ""
	case <-p.done:
		select {
		case c := <-p.conn:
			return c, ""
		default:
		}
		return nil, "425 Failed to establish connection."
	}
}

func (ss *session) cmdList(names bool) error {
	c, fail := ss.dataConn()
	if c == nil {
		return ss.reply(fail)
	}
	defer c.Close()
	if err := ss.reply("150 Here comes the directory listing."); err != nil {
		return err
	}
	now := time.Now()
	var b strings.Builder
	for _, e := range ss.entries() {
		if names {
			b.WriteString(e.Name + "\r\n")
		} else {
			b.WriteString(listLine(e, now) + "\r\n")
		}
	}
	_, _ = io.WriteString(c, b.String())
	return ss.reply("226 Directory send OK.")
}

func (ss *session) cmdRetr(arg string) error {
	e, ok := ss.lookup(arg)
	if !ok || e.Dir {
		ss.closeData()
		return ss.reply("550 Failed to open file.")
	}
	c, fail := ss.dataConn()
	if c == nil {
		return ss.reply(fail)
	}
	defer c.Close()
	mode := "BINARY"
	if !ss.binary {
		mode = "ASCII"
	}
	if err := ss.reply(fmt.Sprintf("150 Opening %s mode data connection for %s (%d bytes).", mode, e.Name, e.Size)); err != nil {
		return err
	}
	_, _ = io.WriteString(c, e.Content)
	return ss.reply("226 Transfer complete.")
}

// cmdStor reads an upload into a hash, up to MaxUploadBytes, and keeps
// nothing else of it.
func (ss *session) cmdStor(arg string) error {
	name := path.Base(ss.resolve(arg))
	if strings.TrimSpace(arg) == "" || path.Dir(ss.resolve(arg)) != home(ss.authed) {
		ss.closeData()
		return ss.reply("553 Could not create file.")
	}
	if ss.attempts >= maxUploads {
		ss.closeData()
		ss.s.Record(event.KindRequestDenied, map[string]string{"reason": "upload_limit_reached", "file": arg})
		return ss.reply("552 Requested file action aborted. Exceeded storage allocation.")
	}
	c, fail := ss.dataConn()
	if c == nil {
		return ss.reply(fail)
	}
	defer c.Close()
	ss.attempts++
	if err := ss.reply("150 Ok to send data."); err != nil {
		return err
	}
	h := sha256.New()
	limit := ss.e.cfg.MaxUploadBytes
	n, err := io.Copy(h, io.LimitReader(c, limit+1))
	truncated := n > limit
	if truncated {
		// The hash covers the first MaxUploadBytes+1 bytes read; it is
		// labelled so nobody compares it to a full-file hash.
		n = limit + 1
	}
	detail := map[string]string{
		"file":   arg,
		"bytes":  strconv.FormatInt(n, 10),
		"sha256": hex.EncodeToString(h.Sum(nil)),
	}
	if truncated {
		detail["truncated"] = "true"
	}
	if err != nil && !truncated {
		detail["error"] = potnet.ReasonFor(err)
	}
	ss.s.Record(event.KindFileUpload, detail)
	if truncated {
		return ss.reply("552 Requested file action aborted. Exceeded storage allocation.")
	}
	ss.uploads = append(ss.uploads, persona.Entry{Name: name, Size: n, ModTime: time.Now()})
	return ss.reply("226 Transfer complete.")
}
