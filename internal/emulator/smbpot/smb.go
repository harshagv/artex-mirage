// Package smbpot is an SMB tripwire: it answers SMB negotiation as Samba
// 4.15 (Ubuntu 22.04's) does, records what the client is from how it
// negotiates, and refuses every session.
//
// It is detection, not credential capture. Session setup is refused at
// once with STATUS_ACCESS_DENIED, and its security token is never parsed:
// only its size and outer form are recorded. Nothing past negotiation
// exists -- no share, no file, no pipe.
//
// What a negotiation shows is still worth having: the dialects a client
// offers, its GUID, capabilities and negotiate contexts identify the tool
// (smbclient, impacket, Windows, a worm), and a client that offers only
// SMB1 is the shape of an MS17-010 (EternalBlue) sweep.
package smbpot

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/potnet"
	"github.com/harshagv/artex-mirage/internal/event"
)

// Service is the name in every record.
const Service = "smb"

// SMB2 commands and statuses, from MS-SMB2.
const (
	cmdNegotiate    = 0x0000
	cmdSessionSetup = 0x0001
	cmdEcho         = 0x000d

	statusSuccess            = 0x00000000
	statusAccessDenied       = 0xc0000022
	statusUserSessionDeleted = 0xc0000203
	statusNotSupported       = 0xc00000bb
	statusInvalidParameter   = 0xc000000d

	headerLen   = 64
	maxDialects = 64
)

// Dialects Samba 4.15 serves, lowest first.
var serverDialects = []uint16{0x0202, 0x0210, 0x0300, 0x0302, 0x0311}

// Config configures the emulator.
type Config struct {
	Addr string

	// ServerGUID is the server's identity in every negotiate response. A
	// real server's is fixed for its life; LoadOrCreateGUID keeps one.
	ServerGUID [16]byte

	// ReadTimeout bounds each read. Default 60s.
	ReadTimeout time.Duration
	// MaxMessage bounds one message. Default 64KiB.
	MaxMessage int
	// MaxSessionSetups refused before the connection is closed. Default 8.
	MaxSessionSetups   int
	MaxInputBytes      int64 // default 256KiB
	MaxSessionDuration time.Duration
	MaxConcurrent      int

	Sink   event.Sink
	Logger *slog.Logger
}

func (c Config) withDefaults() Config {
	if c.ReadTimeout == 0 {
		c.ReadTimeout = 60 * time.Second
	}
	if c.MaxMessage == 0 {
		c.MaxMessage = 64 << 10
	}
	if c.MaxSessionSetups == 0 {
		c.MaxSessionSetups = 8
	}
	if c.MaxInputBytes == 0 {
		c.MaxInputBytes = 256 << 10
	}
	return c
}

// Emulator is a running SMB tripwire.
type Emulator struct {
	cfg Config
	*potnet.Server
}

// New builds the emulator. It does not listen; call Serve.
func New(cfg Config) (*Emulator, error) {
	cfg = cfg.withDefaults()
	if cfg.MaxMessage < headerLen+64 {
		return nil, errors.New("smbpot: MaxMessage too small")
	}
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

// LoadOrCreateGUID reads the server GUID kept at path, or makes and keeps
// one (mode 0600), as Samba keeps its own in secrets.tdb.
func LoadOrCreateGUID(path string) ([16]byte, error) {
	var g [16]byte
	if b, err := os.ReadFile(path); err == nil {
		d, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(d) != 16 {
			return g, errors.New("smbpot: " + path + " does not hold a GUID")
		}
		copy(g[:], d)
		return g, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return g, err
	}
	_, _ = rand.Read(g[:])
	g[7] = g[7]&0x0f | 0x40 // version 4
	g[8] = g[8]&0x3f | 0x80
	tmp, err := os.CreateTemp(filepath.Dir(path), ".smb-guid-*")
	if err != nil {
		return g, err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return g, err
	}
	if _, err := tmp.WriteString(hex.EncodeToString(g[:]) + "\n"); err != nil {
		tmp.Close()
		return g, err
	}
	if err := tmp.Close(); err != nil {
		return g, err
	}
	return g, os.Rename(tmp.Name(), path)
}

// --- framing ----------------------------------------------------------------

type conn struct {
	e       *Emulator
	s       *potnet.Session
	dialect uint16 // 0 until negotiated
	setups  int
}

// errFraming is input that is not direct-TCP SMB.
var errFraming = errors.New("framing")

// read reads one direct-TCP message: a zero byte, a 24-bit big-endian
// length, the message.
func (c *conn) read() ([]byte, error) {
	c.s.ReadWithin(c.e.cfg.ReadTimeout)
	var h [4]byte
	if _, err := io.ReadFull(c.s, h[:]); err != nil {
		return nil, err
	}
	if h[0] != 0 {
		// 0x81 is a NetBIOS session request, which port 445 does not take.
		c.s.Record(event.KindProtocolError, map[string]string{"phase": "framing", "error": "not a session message", "type": "0x" + strconv.FormatUint(uint64(h[0]), 16)})
		return nil, errFraming
	}
	n := int(h[1])<<16 | int(h[2])<<8 | int(h[3])
	if n > c.e.cfg.MaxMessage {
		c.s.Record(event.KindProtocolError, map[string]string{"phase": "framing", "error": "message too large", "bytes": strconv.Itoa(n)})
		return nil, errFraming
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(c.s, p); err != nil {
		return nil, err
	}
	return p, nil
}

func (c *conn) write(p []byte) error {
	h := []byte{0, byte(len(p) >> 16), byte(len(p) >> 8), byte(len(p))}
	_, err := c.s.Write(append(h, p...))
	return err
}

// header builds a response header for the request req.
func header(req []byte, status uint32, sessionID uint64) []byte {
	h := make([]byte, headerLen)
	copy(h, []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(h[4:], headerLen)
	var charge, credits uint16 = 0, 1
	var cmd uint16
	if len(req) >= headerLen {
		charge = binary.LittleEndian.Uint16(req[6:])
		cmd = binary.LittleEndian.Uint16(req[12:])
		if r := binary.LittleEndian.Uint16(req[18:]); r > 1 {
			credits = min(r, 64)
		}
		copy(h[24:40], req[24:40]) // MessageId, ProcessId, TreeId
	}
	binary.LittleEndian.PutUint16(h[6:], charge)
	binary.LittleEndian.PutUint32(h[8:], status)
	binary.LittleEndian.PutUint16(h[12:], cmd)
	binary.LittleEndian.PutUint16(h[14:], credits)
	binary.LittleEndian.PutUint32(h[16:], 0x00000001) // SERVER_TO_REDIR
	binary.LittleEndian.PutUint64(h[40:], sessionID)
	return h
}

// errorResponse is the SMB2 ERROR body that carries a failure status.
func errorResponse(req []byte, status uint32) []byte {
	return append(header(req, status, 0), 0x09, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0)
}

// --- the session ------------------------------------------------------------

func (e *Emulator) handle(_ context.Context, s *potnet.Session) {
	c := &conn{e: e, s: s}
	s.CloseReason(c.serve())
}

func (c *conn) serve() string {
	for {
		p, err := c.read()
		if errors.Is(err, errFraming) {
			return "protocol_error"
		}
		if err != nil {
			return potnet.ReasonFor(err)
		}
		switch {
		case len(p) >= 5 && bytes.Equal(p[:4], []byte{0xff, 'S', 'M', 'B'}) && p[4] == 0x72 && c.dialect == 0:
			if reason := c.smb1Negotiate(p); reason != "" {
				return reason
			}
		case len(p) >= headerLen && bytes.Equal(p[:4], []byte{0xfe, 'S', 'M', 'B'}):
			if reason := c.smb2(p); reason != "" {
				return reason
			}
		default:
			sample := p[:min(len(p), 32)]
			c.s.Record(event.KindProtocolError, map[string]string{"phase": "command", "error": "not smb", "sample": hex.EncodeToString(sample)})
			return "protocol_error"
		}
	}
}

// smb1Negotiate answers an SMB1 NEGOTIATE. A client that offers an SMB2
// dialect gets the SMB2 response Samba sends; one that offers only SMB1
// is refused, as Samba 4.15 (server min protocol = SMB2_02) refuses it.
func (c *conn) smb1Negotiate(p []byte) string {
	var dialects []string
	if len(p) >= 35 {
		wc := int(p[32])
		at := 33 + 2*wc
		if at+2 <= len(p) {
			data := p[at+2:]
			data = data[:min(len(data), int(binary.LittleEndian.Uint16(p[at:])))]
			for len(data) > 1 && data[0] == 0x02 && len(dialects) < maxDialects {
				end := bytes.IndexByte(data[1:], 0)
				if end < 0 {
					break
				}
				dialects = append(dialects, string(data[1:1+end]))
				data = data[2+end:]
			}
		}
	}
	joined := strings.Join(dialects, ",")
	c.s.Record(event.KindSessionInput, map[string]string{"command": "negotiate", "smb_version": "1", "dialects": clip(joined, 512)})
	var d uint16
	for _, name := range dialects {
		switch name {
		case "SMB 2.???":
			d = 0x02ff
		case "SMB 2.002":
			if d == 0 {
				d = 0x0202
			}
		}
	}
	if d == 0 {
		c.s.Record(event.KindRequestDenied, map[string]string{"reason": "smb1_only", "dialects": clip(joined, 512)})
		return "smb1_refused"
	}
	if d == 0x0202 {
		c.dialect = d
	}
	// The response to an SMB1 negotiate has MessageId 0 and no contexts.
	if err := c.write(c.negotiateResponse(nil, d, nil)); err != nil {
		return potnet.ReasonFor(err)
	}
	return ""
}

func (c *conn) smb2(p []byte) string {
	cmd := binary.LittleEndian.Uint16(p[12:])
	if binary.LittleEndian.Uint32(p[20:]) != 0 {
		// Compounded requests before a session are not something a
		// client sends; refuse rather than half-handle them.
		c.s.Record(event.KindProtocolError, map[string]string{"phase": "command", "error": "compound request"})
		return "protocol_error"
	}
	if c.dialect == 0 && cmd != cmdNegotiate {
		c.s.Record(event.KindProtocolError, map[string]string{"phase": "command", "error": "command before negotiate", "command": strconv.Itoa(int(cmd))})
		return "protocol_error"
	}
	switch cmd {
	case cmdNegotiate:
		if c.dialect != 0 {
			c.s.Record(event.KindProtocolError, map[string]string{"phase": "negotiate", "error": "second negotiate"})
			return "protocol_error"
		}
		return c.negotiate(p)
	case cmdSessionSetup:
		c.setups++
		d := map[string]string{"command": "session_setup"}
		if len(p) >= headerLen+16 {
			off := int(binary.LittleEndian.Uint16(p[headerLen+12:]))
			n := int(binary.LittleEndian.Uint16(p[headerLen+14:]))
			d["security_buffer_bytes"] = strconv.Itoa(n)
			if off >= headerLen && off+n <= len(p) && n > 0 {
				d["token_form"] = tokenForm(p[off : off+n])
			}
		}
		// Recorded as a refused session, not as a login: the token, which
		// could carry credential material, is never read.
		c.s.Record(event.KindSessionInput, d)
		c.s.Record(event.KindRequestDenied, map[string]string{"reason": "smb_session_refused", "attempt": strconv.Itoa(c.setups)})
		if err := c.write(errorResponse(p, statusAccessDenied)); err != nil {
			return potnet.ReasonFor(err)
		}
		if c.setups >= c.e.cfg.MaxSessionSetups {
			return "session_setup_limit"
		}
	case cmdEcho:
		if err := c.write(append(header(p, statusSuccess, 0), 0x04, 0x00, 0x00, 0x00)); err != nil {
			return potnet.ReasonFor(err)
		}
	default:
		// Everything else needs a session, and none exists.
		c.s.Record(event.KindSessionInput, map[string]string{"command": "0x" + strconv.FormatUint(uint64(cmd), 16)})
		if err := c.write(errorResponse(p, statusUserSessionDeleted)); err != nil {
			return potnet.ReasonFor(err)
		}
	}
	return ""
}

// tokenForm names a security token's outer wrapping from its first bytes,
// without parsing it.
func tokenForm(b []byte) string {
	switch {
	case b[0] == 0x60:
		return "spnego_init"
	case b[0] == 0xa1:
		return "spnego_response"
	case bytes.HasPrefix(b, []byte("NTLMSSP\x00")):
		return "raw_ntlmssp"
	}
	return "other"
}

func (c *conn) negotiate(p []byte) string {
	if len(p) < headerLen+36 {
		c.s.Record(event.KindProtocolError, map[string]string{"phase": "negotiate", "error": "short"})
		return "protocol_error"
	}
	b := p[headerLen:]
	count := int(binary.LittleEndian.Uint16(b[2:]))
	if count == 0 || count > maxDialects || 36+2*count > len(b) {
		_ = c.write(errorResponse(p, statusInvalidParameter))
		return "protocol_error"
	}
	offered := make([]uint16, count)
	names := make([]string, count)
	for i := range offered {
		offered[i] = binary.LittleEndian.Uint16(b[36+2*i:])
		names[i] = "0x" + strconv.FormatUint(uint64(offered[i]), 16)
	}
	guid := b[12:28]
	d := map[string]string{
		"command": "negotiate", "smb_version": "2", "dialects": strings.Join(names, ","),
		"client_guid": hex.EncodeToString(guid), "security_mode": "0x" + strconv.FormatUint(uint64(binary.LittleEndian.Uint16(b[4:])), 16),
		"capabilities": "0x" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[8:])), 16),
	}
	var best uint16
	for _, s := range serverDialects {
		for _, o := range offered {
			if o == s {
				best = s
			}
		}
	}
	var ciphers []uint16
	preauth := false
	if best == 0x0311 {
		var types []string
		off := int(binary.LittleEndian.Uint32(b[28:]))
		n := int(binary.LittleEndian.Uint16(b[32:]))
		for i := 0; i < n && off+8 <= len(p); i++ {
			t := binary.LittleEndian.Uint16(p[off:])
			l := int(binary.LittleEndian.Uint16(p[off+2:]))
			if off+8+l > len(p) {
				break
			}
			data := p[off+8 : off+8+l]
			types = append(types, strconv.Itoa(int(t)))
			switch t {
			case 1:
				if len(data) >= 4 {
					hc := int(binary.LittleEndian.Uint16(data))
					for j := 0; j < hc && 4+2*j+2 <= len(data); j++ {
						if binary.LittleEndian.Uint16(data[4+2*j:]) == 0x0001 {
							preauth = true
						}
					}
				}
			case 2:
				if len(data) >= 2 {
					cc := int(binary.LittleEndian.Uint16(data))
					for j := 0; j < cc && 2+2*j+2 <= len(data); j++ {
						ciphers = append(ciphers, binary.LittleEndian.Uint16(data[2+2*j:]))
					}
				}
			}
			off += 8 + (l+7)&^7
		}
		d["negotiate_contexts"] = strings.Join(types, ",")
	}
	c.s.Record(event.KindSessionInput, d)
	if best == 0 {
		_ = c.write(errorResponse(p, statusNotSupported))
		return "no_common_dialect"
	}
	if best == 0x0311 && !preauth {
		_ = c.write(errorResponse(p, statusInvalidParameter))
		return "protocol_error"
	}
	c.dialect = best
	if err := c.write(c.negotiateResponse(p, best, ciphers)); err != nil {
		return potnet.ReasonFor(err)
	}
	return ""
}

// spnegoInit is the security blob of the negotiate response: SPNEGO
// offering NTLMSSP, with Samba's negHints. It is an advertisement only;
// no exchange it begins is ever carried on.
var spnegoInit = der(0x60,
	der(0x06, []byte{0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}),
	der(0xa0, der(0x30,
		der(0xa0, der(0x30, der(0x06, []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}))),
		der(0xa3, der(0x30, der(0xa0, der(0x1b, []byte("not_defined_in_RFC4178@please_ignore"))))),
	)))

func der(tag byte, parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	out := []byte{tag}
	switch n := len(body); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, body...)
}

func filetime(t time.Time) uint64 { return uint64(t.UnixNano()/100) + 116444736000000000 }

func (c *conn) negotiateResponse(req []byte, dialect uint16, ciphers []uint16) []byte {
	h := header(req, statusSuccess, 0)
	if req == nil {
		binary.LittleEndian.PutUint16(h[12:], cmdNegotiate)
	}
	b := make([]byte, 64)
	binary.LittleEndian.PutUint16(b[0:], 65)
	binary.LittleEndian.PutUint16(b[2:], 0x0001) // signing enabled, not required
	binary.LittleEndian.PutUint16(b[4:], dialect)
	copy(b[8:24], c.e.cfg.ServerGUID[:])
	var caps uint32 = 0x01 // DFS
	if dialect != 0x0202 && dialect != 0x02ff {
		caps |= 0x02 | 0x04 // LEASING, LARGE_MTU
	}
	if dialect == 0x0300 || dialect == 0x0302 {
		caps |= 0x40 // ENCRYPTION
	}
	binary.LittleEndian.PutUint32(b[24:], caps)
	for _, at := range []int{28, 32, 36} {
		binary.LittleEndian.PutUint32(b[at:], 8388608)
	}
	binary.LittleEndian.PutUint64(b[40:], filetime(time.Now()))
	binary.LittleEndian.PutUint16(b[56:], headerLen+64)
	binary.LittleEndian.PutUint16(b[58:], uint16(len(spnegoInit)))
	msg := append(append(h, b...), spnegoInit...)
	if dialect != 0x0311 {
		return msg
	}
	// SMB 3.1.1: the preauth integrity and encryption contexts.
	for len(msg)%8 != 0 {
		msg = append(msg, 0)
	}
	binary.LittleEndian.PutUint32(msg[headerLen+60:], uint32(len(msg)))
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	pre := append([]byte{1, 0, 32, 0, 1, 0}, salt...)
	cipher := uint16(0)
	for _, want := range []uint16{0x0002, 0x0001, 0x0004, 0x0003} { // AES-128-GCM, -CCM, AES-256-GCM, -CCM
		for _, got := range ciphers {
			if got == want && cipher == 0 {
				cipher = want
			}
		}
	}
	enc := []byte{1, 0, byte(cipher), byte(cipher >> 8)}
	count := 1
	msg = appendContext(msg, 1, pre)
	if len(ciphers) > 0 {
		for len(msg)%8 != 0 {
			msg = append(msg, 0)
		}
		msg = appendContext(msg, 2, enc)
		count++
	}
	binary.LittleEndian.PutUint16(msg[headerLen+6:], uint16(count))
	return msg
}

func appendContext(msg []byte, typ uint16, data []byte) []byte {
	msg = binary.LittleEndian.AppendUint16(msg, typ)
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(data)))
	msg = append(msg, 0, 0, 0, 0)
	return append(msg, data...)
}

func clip(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.ToValidUTF8(s, "�")
}
