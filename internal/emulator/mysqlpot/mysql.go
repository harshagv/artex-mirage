// Package mysqlpot emulates the login of MySQL 8.0, as Ubuntu 22.04 ships
// it, reachable from the network: its handshake, TLS with the certificates
// MySQL generates for itself, and caching_sha2_password.
//
// Every login fails with MySQL's own "Access denied". Before it does, the
// exchange runs as it does on a real server for an account whose password
// is not in the cache: the server asks for full authentication, and the
// client sends the password itself -- in clear over TLS, or encrypted with
// the server's RSA key without it. Either way the server, and so this
// emulator, reads it. The password a client was going to give to MySQL is
// what is recorded, and no protocol step is invented to get it.
//
// There is no SQL. Nothing logs in, so no query is ever read.
package mysqlpot

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/harshagv/artex-mirage/internal/emulator/potnet"
	"github.com/harshagv/artex-mirage/internal/event"
)

// Service is the name in every record.
const Service = "mysql"

const (
	baseVersion = "8.0.40"
	// Version is the string the handshake sends: Ubuntu 22.04's package.
	Version = baseVersion + "-0ubuntu0.22.04.1"

	pluginCachingSHA2 = "caching_sha2_password"
	recordValue       = 256
	maxAttrs          = 32
)

// Capability flags, from MySQL's include/mysql_com.h.
const (
	clientConnectWithDB    = 0x00000008
	clientProtocol41       = 0x00000200
	clientSSL              = 0x00000800
	clientSecureConnection = 0x00008000
	clientPluginAuth       = 0x00080000
	clientConnectAttrs     = 0x00100000
	clientPluginAuthLenenc = 0x00200000

	// What 8.0 advertises: everything in the low half, 0xdfff in the high.
	serverCapabilities = 0xdfffffff
)

// Config configures the emulator.
type Config struct {
	Addr string

	// Keys holds the TLS configuration and the RSA key for password
	// exchange. Nil Keys: no TLS is offered, and a client that asks for
	// the RSA key is refused, as a server without them refuses it.
	Keys *Keys

	// ConnectTimeout bounds each read, as connect_timeout bounds the
	// login. Default 10s, MySQL's default.
	ConnectTimeout time.Duration
	// MaxPacket bounds one client packet. Default 16KiB; a login needs a
	// few hundred bytes.
	MaxPacket int
	// MaxInputBytes bounds a whole session, TLS handshake included.
	// Default 64KiB.
	MaxInputBytes      int64
	MaxSessionDuration time.Duration
	MaxConcurrent      int

	// AcceptLogins lets every login in once its password has been
	// obtained, and answers queries from a canned, read-only catalogue
	// (see query.go). Nothing is executed. Off by default: every login is
	// denied.
	AcceptLogins bool
	// AcceptCredentials lets these users in the same way with their own
	// passwords, which are planted elsewhere for an attacker to find.
	AcceptCredentials map[string]string
	// Hostname is what @@hostname answers. Default srv-prod-01.
	Hostname string
	// MaxQueries bounds the commands of a logged-in session. Default 500.
	MaxQueries int

	Sink   event.Sink
	Logger *slog.Logger
}

func (c Config) withDefaults() Config {
	if c.ConnectTimeout == 0 {
		c.ConnectTimeout = 10 * time.Second
	}
	if c.MaxPacket == 0 {
		c.MaxPacket = 16 << 10
	}
	if c.MaxInputBytes == 0 {
		c.MaxInputBytes = 64 << 10
		if c.AcceptLogins || len(c.AcceptCredentials) > 0 {
			c.MaxInputBytes = 1 << 20
		}
	}
	if c.Hostname == "" {
		c.Hostname = "srv-prod-01"
	}
	if c.MaxQueries == 0 {
		c.MaxQueries = 500
	}
	return c
}

// Emulator is a running MySQL honeypot.
type Emulator struct {
	cfg    Config
	connID atomic.Uint32
	*potnet.Server
}

// New builds the emulator. It does not listen; call Serve.
func New(cfg Config) (*Emulator, error) {
	cfg = cfg.withDefaults()
	if cfg.MaxPacket < 64 {
		return nil, errors.New("mysqlpot: MaxPacket must be at least 64")
	}
	e := &Emulator{cfg: cfg}
	var b [2]byte
	_, _ = rand.Read(b[:])
	e.connID.Store(uint32(binary.LittleEndian.Uint16(b[:])%4000) + 800)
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

// --- packets ----------------------------------------------------------------

// mysqlError is an ERR packet the server sends before it closes.
type mysqlError struct {
	code  uint16
	state string
	msg   string
}

var (
	errBadHandshake = mysqlError{1043, "08S01", "Bad handshake"}
	errOutOfOrder   = mysqlError{1156, "08S01", "Got packets out of order"}
	errTooLarge     = mysqlError{1153, "08S01", "Got a packet bigger than 'max_allowed_packet' bytes"}
)

type conn struct {
	e   *Emulator
	s   *potnet.Session
	seq byte
	tls bool

	// After the handshake: who the client is, for the replies that name
	// them, and what it can read.
	id   uint32
	user string
	db   string
	caps uint32
}

func (c *conn) write(payload []byte) error {
	h := []byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), c.seq}
	c.seq++
	_, err := c.s.Write(append(h, payload...))
	return err
}

func (c *conn) writeErr(m mysqlError) error {
	p := []byte{0xff, byte(m.code), byte(m.code >> 8), '#'}
	p = append(p, m.state...)
	return c.write(append(p, m.msg...))
}

// errPacket is a client packet the protocol does not allow here.
type errPacket struct{ m mysqlError }

func (e *errPacket) Error() string { return e.m.msg }

func (c *conn) read() ([]byte, error) {
	c.s.ReadWithin(c.e.cfg.ConnectTimeout)
	var h [4]byte
	if _, err := io.ReadFull(c.s, h[:]); err != nil {
		return nil, err
	}
	n := int(h[0]) | int(h[1])<<8 | int(h[2])<<16
	if h[3] != c.seq {
		return nil, &errPacket{errOutOfOrder}
	}
	if n > c.e.cfg.MaxPacket {
		return nil, &errPacket{errTooLarge}
	}
	c.seq++
	p := make([]byte, n)
	if _, err := io.ReadFull(c.s, p); err != nil {
		return nil, err
	}
	return p, nil
}

// --- the handshake ----------------------------------------------------------

// nonce is 20 bytes as MySQL makes them: 7-bit, never NUL or '$'.
func nonce() []byte {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] &= 0x7f
		if b[i] == 0 || b[i] == '$' {
			b[i] = 'a' + b[i]%26
		}
	}
	return b
}

func (e *Emulator) greeting(id uint32, n []byte) []byte {
	caps := uint32(serverCapabilities)
	if e.cfg.Keys == nil {
		caps &^= clientSSL
	}
	p := []byte{10}
	p = append(p, Version...)
	p = append(p, 0)
	p = binary.LittleEndian.AppendUint32(p, id)
	p = append(p, n[:8]...)
	p = append(p, 0)
	p = binary.LittleEndian.AppendUint16(p, uint16(caps))
	p = append(p, 255) // utf8mb4_0900_ai_ci
	p = binary.LittleEndian.AppendUint16(p, 0x0002)
	p = binary.LittleEndian.AppendUint16(p, uint16(caps>>16))
	p = append(p, 21)
	p = append(p, make([]byte, 10)...)
	p = append(p, n[8:]...)
	p = append(p, 0)
	p = append(p, pluginCachingSHA2...)
	return append(p, 0)
}

// response is a parsed HandshakeResponse41.
type response struct {
	caps    uint32
	charset byte
	user    string
	auth    []byte
	db      string
	plugin  string
	attrs   [][2]string
}

func cstring(b []byte) (string, []byte, bool) {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return "", nil, false
	}
	return string(b[:i]), b[i+1:], true
}

func lenenc(b []byte) (uint64, []byte, bool) {
	if len(b) == 0 {
		return 0, nil, false
	}
	switch c := b[0]; {
	case c < 0xfb:
		return uint64(c), b[1:], true
	case c == 0xfc && len(b) >= 3:
		return uint64(binary.LittleEndian.Uint16(b[1:])), b[3:], true
	case c == 0xfd && len(b) >= 4:
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, b[4:], true
	case c == 0xfe && len(b) >= 9:
		return binary.LittleEndian.Uint64(b[1:]), b[9:], true
	}
	return 0, nil, false
}

func lenencBytes(b []byte) ([]byte, []byte, bool) {
	n, rest, ok := lenenc(b)
	if !ok || n > uint64(len(rest)) {
		return nil, nil, false
	}
	return rest[:n], rest[n:], true
}

func parseResponse(p []byte) (*response, bool) {
	if len(p) < 32 {
		return nil, false
	}
	r := &response{caps: binary.LittleEndian.Uint32(p), charset: p[8]}
	if r.caps&clientProtocol41 == 0 {
		return nil, false
	}
	b := p[32:]
	var ok bool
	if r.user, b, ok = cstring(b); !ok {
		return nil, false
	}
	switch {
	case r.caps&clientPluginAuthLenenc != 0:
		if r.auth, b, ok = lenencBytes(b); !ok {
			return nil, false
		}
	case r.caps&clientSecureConnection != 0:
		if len(b) < 1 || int(b[0]) > len(b)-1 {
			return nil, false
		}
		r.auth, b = b[1:1+int(b[0])], b[1+int(b[0]):]
	default:
		var s string
		if s, b, ok = cstring(b); !ok {
			return nil, false
		}
		r.auth = []byte(s)
	}
	if r.caps&clientConnectWithDB != 0 && len(b) > 0 {
		if r.db, b, ok = cstring(b); !ok {
			return nil, false
		}
	}
	if r.caps&clientPluginAuth != 0 && len(b) > 0 {
		if r.plugin, b, ok = cstring(b); !ok {
			// Some clients end the plugin name with the packet.
			r.plugin, b = string(b), nil
		}
	}
	if r.caps&clientConnectAttrs != 0 && len(b) > 0 {
		all, _, ok := lenencBytes(b)
		if !ok {
			return nil, false
		}
		for len(all) > 0 && len(r.attrs) < maxAttrs {
			var k, v []byte
			if k, all, ok = lenencBytes(all); !ok {
				return nil, false
			}
			if v, all, ok = lenencBytes(all); !ok {
				return nil, false
			}
			r.attrs = append(r.attrs, [2]string{string(k), string(v)})
		}
	}
	return r, true
}

// --- one session ------------------------------------------------------------

// attempt is the login being recorded. It is recorded once, when the
// session ends, with whatever the client got as far as sending.
type attempt struct {
	user, db, plugin string
	nonce            []byte
	native, sha2     []byte // scrambles, when no password was obtained
	password         string
	source           string // tls_cleartext, rsa
	malformed        string // hex of what could not be read
	stage            string // how far the client went
	hadPassword      bool
	accepted         bool
	recorded         bool
}

func (c *conn) recordAttempt(a *attempt) {
	if a.recorded {
		return
	}
	a.recorded = true
	d := map[string]string{
		"method": "password", "scheme": "mysql-" + pluginCachingSHA2, "user": clip(a.user, recordValue),
		"accepted": strconv.FormatBool(a.accepted), "stage": a.stage,
	}
	if a.db != "" {
		d["database"] = clip(a.db, recordValue)
	}
	if a.plugin != "" {
		d["client_plugin"] = clip(a.plugin, 64)
	}
	switch {
	case a.source != "":
		d["password"], d["password_source"] = a.password, a.source
	case !a.hadPassword:
		d["password"], d["password_source"] = "", "empty"
	default:
		// No password: what the client sent can still be checked
		// against a word list offline. These are the inputs.
		d["nonce"] = hex.EncodeToString(a.nonce)
		if a.sha2 != nil {
			d["scramble_caching_sha2"] = hex.EncodeToString(a.sha2)
		}
		if a.native != nil {
			d["scramble_native"] = hex.EncodeToString(a.native)
		}
	}
	if a.malformed != "" {
		d["malformed"] = a.malformed
	}
	c.s.Record(event.KindAuthAttempt, d)
}

func clip(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.ToValidUTF8(s, "�")
}

func remoteIP(s *potnet.Session) string {
	if h, _, err := net.SplitHostPort(s.Remote); err == nil {
		return h
	}
	return s.Remote
}

func (e *Emulator) handle(_ context.Context, s *potnet.Session) {
	c := &conn{e: e, s: s}
	reason := c.login()
	s.CloseReason(reason)
}

// fail ends the session with an error packet for a protocol violation.
func (c *conn) fail(err error, phase string) string {
	var p *errPacket
	if errors.As(err, &p) {
		c.s.Record(event.KindProtocolError, map[string]string{"phase": phase, "error": p.m.msg})
		_ = c.writeErr(p.m)
		return "protocol_error"
	}
	return potnet.ReasonFor(err)
}

func (c *conn) login() string {
	n := nonce()
	id := c.e.connID.Add(1)
	if err := c.write(c.e.greeting(id, n)); err != nil {
		return potnet.ReasonFor(err)
	}

	p, err := c.read()
	if err != nil {
		return c.fail(err, "handshake")
	}
	// An SSLRequest is the response's first 32 bytes, alone.
	if len(p) == 32 && len(p) >= 4 && binary.LittleEndian.Uint32(p)&clientSSL != 0 {
		if c.e.cfg.Keys == nil {
			c.s.Record(event.KindProtocolError, map[string]string{"phase": "tls", "error": "ssl requested, not offered"})
			_ = c.writeErr(errBadHandshake)
			return "protocol_error"
		}
		st, err := c.s.StartTLS(c.e.cfg.Keys.TLS)
		if err != nil {
			c.s.Record(event.KindProtocolError, map[string]string{"phase": "tls", "error": clip(err.Error(), recordValue)})
			return "tls_failed"
		}
		c.tls = true
		c.s.Record(event.KindSessionInput, map[string]string{
			"tls": "true", "tls_version": tls.VersionName(st.Version), "cipher": tls.CipherSuiteName(st.CipherSuite),
			"sni": clip(st.ServerName, recordValue),
		})
		if p, err = c.read(); err != nil {
			return c.fail(err, "handshake")
		}
	}
	c.id = id
	r, ok := parseResponse(p)
	if !ok {
		c.s.Record(event.KindProtocolError, map[string]string{"phase": "handshake", "error": "bad handshake", "sample": hex.EncodeToString(p[:min(len(p), 64)])})
		_ = c.writeErr(errBadHandshake)
		return "protocol_error"
	}

	in := map[string]string{
		"phase": "handshake_response", "user": clip(r.user, recordValue), "client_flags": "0x" + strconv.FormatUint(uint64(r.caps), 16),
		"charset": strconv.Itoa(int(r.charset)), "tls": strconv.FormatBool(c.tls),
	}
	if r.db != "" {
		in["database"] = clip(r.db, recordValue)
	}
	if r.plugin != "" {
		in["client_plugin"] = clip(r.plugin, 64)
	}
	// Connection attributes name the client: _client_name, program_name,
	// _os. The best fingerprint of the tool that a login carries.
	for _, kv := range r.attrs {
		in["attr."+clip(kv[0], 64)] = clip(kv[1], recordValue)
	}
	c.s.Record(event.KindSessionInput, in)

	c.user, c.db, c.caps = r.user, r.db, r.caps
	a := &attempt{user: r.user, db: r.db, plugin: r.plugin, nonce: n, stage: "response", hadPassword: len(r.auth) > 0}
	defer c.recordAttempt(a)

	auth := r.auth
	if r.plugin != pluginCachingSHA2 {
		// A client speaking another plugin (mysql_native_password, or
		// none) is switched to the server's default, as 8.0 switches it.
		if r.plugin == "mysql_native_password" && len(auth) == 20 {
			a.native = auth
		}
		sw := append([]byte{0xfe}, pluginCachingSHA2...)
		sw = append(append(append(sw, 0), n...), 0)
		if err := c.write(sw); err != nil {
			return potnet.ReasonFor(err)
		}
		a.stage = "auth_switch"
		if auth, err = c.read(); err != nil {
			return c.fail(err, "auth_switch")
		}
		a.hadPassword = len(auth) > 0
	}
	if len(auth) == 0 {
		// An empty password is answered at once.
		return c.finish(a, false)
	}
	if len(auth) == 32 {
		a.sha2 = auth
	}

	// The account is not in the cache: full authentication.
	if err := c.write([]byte{0x01, 0x04}); err != nil {
		return potnet.ReasonFor(err)
	}
	a.stage = "full_auth"
	p, err = c.read()
	if err != nil {
		return c.fail(err, "full_auth")
	}
	switch {
	case c.tls:
		a.password, a.source = strings.TrimSuffix(string(p), "\x00"), "tls_cleartext"
		if !utf8.ValidString(a.password) {
			a.password, a.source, a.malformed = "", "", hex.EncodeToString(p[:min(len(p), 128)])
		}
	case len(p) == 1 && p[0] == 0x02:
		if c.e.cfg.Keys == nil {
			// No key pair to send: the login cannot go on.
			return c.finish(a, true)
		}
		if err := c.write(append([]byte{0x01}, c.e.cfg.Keys.PublicPEM...)); err != nil {
			return potnet.ReasonFor(err)
		}
		a.stage = "public_key"
		if p, err = c.read(); err != nil {
			return c.fail(err, "public_key")
		}
		c.decrypt(a, p)
	default:
		// A client that already had a key, perhaps ours from before.
		c.decrypt(a, p)
	}
	return c.finish(a, true)
}

// decrypt reads a password sent without TLS: RSA-OAEP (SHA-1) over the
// password, NUL-terminated, XORed with the nonce.
func (c *conn) decrypt(a *attempt, ct []byte) {
	a.stage = "password"
	if c.e.cfg.Keys == nil {
		a.malformed = hex.EncodeToString(ct[:min(len(ct), 128)])
		return
	}
	pt, err := rsa.DecryptOAEP(sha1.New(), nil, c.e.cfg.Keys.RSA, ct, nil)
	if err != nil {
		// Clients before 8.0.5 used PKCS#1 v1.5.
		if pt, err = rsa.DecryptPKCS1v15(nil, c.e.cfg.Keys.RSA, ct); err != nil {
			a.malformed = hex.EncodeToString(ct[:min(len(ct), 128)])
			return
		}
	}
	for i := range pt {
		pt[i] ^= a.nonce[i%len(a.nonce)]
	}
	pw := strings.TrimSuffix(string(pt), "\x00")
	if !utf8.ValidString(pw) {
		a.malformed = hex.EncodeToString(pt[:min(len(pt), 128)])
		return
	}
	a.password, a.source = pw, "rsa"
}

// finish ends the login: denied, or, by AcceptLogins or a planted password, let in to the
// canned command phase. The attempt is recorded before any query is.
func (c *conn) finish(a *attempt, withPassword bool) string {
	planted := a.password != "" && a.password == c.e.cfg.AcceptCredentials[a.user]
	if !c.e.cfg.AcceptLogins && !planted {
		return c.deny(a, withPassword)
	}
	a.stage, a.accepted = "accepted", true
	c.recordAttempt(a)
	if err := c.write(okPacket()); err != nil {
		return potnet.ReasonFor(err)
	}
	return c.commandPhase()
}

func (c *conn) deny(a *attempt, withPassword bool) string {
	a.stage = "denied"
	using := "NO"
	if withPassword {
		using = "YES"
	}
	_ = c.writeErr(mysqlError{1045, "28000", fmt.Sprintf("Access denied for user '%s'@'%s' (using password: %s)", clip(a.user, 64), remoteIP(c.s), using)})
	return "auth_failed"
}
