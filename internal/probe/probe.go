// Package probe is Team 2's instrument: a fixed battery of SSH protocol probes
// and a differential against a reference server.
//
// The question it answers is the one a deception product lives or dies by:
// can a scanner tell this emulator from a real sshd? Each probe sends fixed
// bytes -- malformed identification strings, an HTTP request on the SSH port,
// a key exchange offering nothing in common -- and records what comes back,
// normalised to properties that do not depend on the server's version. The
// same battery against a real OpenSSH gives the reference; every property
// that differs is something a scanner could key on.
//
// The battery is code, not input. The brief says "Never execute uncontrolled
// attacker payloads"; there is no flag, file or argument through which a
// probe's bytes can be supplied, so there is no way to turn this into a
// general-purpose sender. Every connection goes through internal/scope.
package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Probe is one fixed exchange.
type Probe struct {
	ID          string `json:"id"`
	Description string `json:"description"`

	// send is written after the server's identification line arrives, or
	// immediately when the server has sent nothing within the wait. nil sends
	// nothing.
	send []byte
	// rfc names what the probe exercises, so a difference can be read
	// against the standard rather than only against one implementation.
	RFC string `json:"rfc,omitempty"`
}

const probeIdent = "SSH-2.0-mirage_probe"

// Battery is every probe, in the order they run. Unexported fields keep the
// bytes out of reach of anything outside this package, and each call builds
// them afresh, so nothing can change what the next run sends.
func Battery() []Probe {
	return []Probe{
		{ID: "silent", Description: "connect and send nothing", RFC: "RFC 4253 4.2: both sides MUST send an identification string"},
		{ID: "valid-ident", Description: "a well-formed identification string", send: []byte(probeIdent + "\r\n"), RFC: "RFC 4253 4.2"},
		{ID: "ident-lf-only", Description: "identification ending LF, not CR LF", send: []byte(probeIdent + "\n"), RFC: "RFC 4253 4.2: MUST be terminated by CR LF"},
		{ID: "http-request", Description: "an HTTP request on the SSH port", send: []byte("GET / HTTP/1.1\r\nHost: probe\r\n\r\n")},
		{ID: "ssh1-ident", Description: "protocol version 1.5", send: []byte("SSH-1.5-mirage_probe\r\n"), RFC: "RFC 4253 5: SSH 1 is not this protocol"},
		{ID: "ssh199-ident", Description: "protocol version 1.99 from the client", send: []byte("SSH-1.99-mirage_probe\r\n"), RFC: "RFC 4253 5.1: 1.99 is a server compatibility marker"},
		{ID: "oversize-ident", Description: "a 310-byte identification line", send: []byte("SSH-2.0-" + strings.Repeat("A", 300) + "\r\n"), RFC: "RFC 4253 4.2: maximum 255 characters including CR LF"},
		{ID: "nul-in-ident", Description: "a NUL inside the identification string", send: []byte("SSH-2.0-mirage\x00probe\r\n"), RFC: "RFC 4253 4.2: MUST NOT contain null characters"},
		{ID: "lines-before-ident", Description: "the client sends a line before its identification", send: []byte("hello\r\n" + probeIdent + "\r\n"), RFC: "RFC 4253 4.2: only the server may send lines first"},
		{ID: "bad-packet-length", Description: "a valid identification, then a packet claiming 4 GiB", send: append([]byte(probeIdent+"\r\n"), bytes.Repeat([]byte{0xff}, 64)...), RFC: "RFC 4253 6.1: MUST handle packets of 35000 bytes; may reject larger"},
		{ID: "kexinit-no-common", Description: "a key exchange offering no algorithm in common", send: append([]byte(probeIdent+"\r\n"), noCommonKexinit()...), RFC: "RFC 4253 7.1: no common algorithm MUST be a disconnect"},

		// Added in P5, after the identification exchange was remediated, so
		// the fix is measured on cases it was not written against: a fix that
		// only satisfies the probes that found the problem is overfitted.
		{ID: "ident-no-software", Description: "an identification with no software version", send: []byte("SSH-2.0\r\n"), RFC: "RFC 4253 4.2: SSH-protoversion-softwareversion"},
		{ID: "ident-empty-software", Description: "an identification with an empty software version", send: []byte("SSH-2.0-\r\n"), RFC: "RFC 4253 4.2"},
		{ID: "ssh3-ident", Description: "protocol version 3.0", send: []byte("SSH-3.0-mirage_probe\r\n"), RFC: "RFC 4253 5"},
		{ID: "lowercase-ident", Description: "an identification in lower case", send: []byte("ssh-2.0-mirage_probe\r\n"), RFC: "RFC 4253 4.2"},
		{ID: "ident-with-comment", Description: "an identification with a comment", send: []byte(probeIdent + " a comment\r\n"), RFC: "RFC 4253 4.2: SP comments"},
		{ID: "control-in-ident", Description: "a control character inside the identification string", send: []byte("SSH-2.0-mirage\x01probe\r\n"), RFC: "RFC 4253 4.2: printable US-ASCII"},
		{ID: "high-byte-in-ident", Description: "a non-ASCII byte inside the identification string", send: []byte("SSH-2.0-mirage\xffprobe\r\n"), RFC: "RFC 4253 4.2: printable US-ASCII"},
		{ID: "empty-line-before-ident", Description: "an empty line before the identification", send: []byte("\r\n" + probeIdent + "\r\n"), RFC: "RFC 4253 4.2"},
	}
}

// noCommonKexinit builds a KEXINIT whose ten name-lists contain only an
// algorithm nobody implements.
func noCommonKexinit() []byte {
	var payload bytes.Buffer
	payload.WriteByte(msgKexinit)
	payload.Write(make([]byte, 16)) // cookie
	for i := 0; i < 10; i++ {
		writeString(&payload, "mirage-none@probe.invalid")
	}
	payload.WriteByte(0)           // first_kex_packet_follows
	payload.Write(make([]byte, 4)) // reserved
	return packet(payload.Bytes())
}

func writeString(b *bytes.Buffer, s string) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s)))
	b.Write(n[:])
	b.WriteString(s)
}

// packet frames a payload as an unencrypted binary packet: block size 8,
// at least 4 bytes of padding.
func packet(payload []byte) []byte {
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	var b bytes.Buffer
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(1+len(payload)+pad))
	b.Write(n[:])
	b.WriteByte(byte(pad))
	b.Write(payload)
	b.Write(make([]byte, pad))
	return b.Bytes()
}

const (
	msgDisconnect = 1
	msgIgnore     = 2
	msgKexinit    = 20
)

// Observation is what one probe saw, normalised.
type Observation struct {
	ProbeID string `json:"probe"`

	// IdentPrefix is the server identification's protocol part
	// ("SSH-2.0"), not its software version, which is expected to differ.
	IdentPrefix string `json:"ident_prefix"`
	IdentCRLF   bool   `json:"ident_crlf"`
	// Ident is the full line, kept for the report and never compared.
	Ident string `json:"ident"`

	// Text is any plain-text line the server sent after its identification,
	// such as "Invalid SSH identification string." Compared exactly.
	Text []string `json:"text"`
	// Messages are the SSH message numbers of the unencrypted packets that
	// followed, in order. KEXINIT is 20, DISCONNECT is 1.
	Messages []int `json:"messages"`
	// DisconnectReason is the reason code of a DISCONNECT, 0 if none.
	DisconnectReason uint32 `json:"disconnect_reason,omitempty"`
	// KexAlgorithms is the server's first KEXINIT kex list. Observed and
	// reported, never compared: it depends on the version.
	KexAlgorithms []string `json:"kex_algorithms,omitempty"`

	// Closed is whether the server closed the connection within the window.
	Closed bool `json:"closed"`
	// Unparsed counts bytes that were neither a text line nor a well-formed
	// packet; nonzero means the normalisation lost something.
	Unparsed int    `json:"unparsed,omitempty"`
	Bytes    int    `json:"bytes"`
	Err      string `json:"error,omitempty"`

	// Values holds, for each compared property, every value seen across
	// repeated runs. The fields above are the first run's, for display.
	//
	// A server's answer to the same bytes is not always the same -- the
	// emulator run in-process sent a KEXINIT after a malformed first packet in
	// 5 of 10 runs -- so one run is one draw, and comparing draws reports
	// chance as a gap.
	//
	// Repeating probes has a cost on a real server: OpenSSH 9.8+ penalises a
	// source whose connections never attempt authentication
	// (PerSourcePenalties) and then refuses it with "Not allowed at this
	// time", before its banner. A reference recorded without disabling that
	// records the rate limiter, not the protocol behaviour -- which is what
	// the first 20-run recording did.
	Values map[string][]string `json:"values,omitempty"`
	// Varies is set when any property took more than one value.
	Varies   bool `json:"varies,omitempty"`
	Variants int  `json:"variants,omitempty"`
	Runs     int  `json:"runs,omitempty"`
}

// Compared are the properties Compare looks at. The identification's
// software version, the algorithm lists and the byte count are left out: they
// depend on the version, and the reference is not the version the emulator
// claims.
var Compared = []string{"ident_prefix", "ident_crlf", "text", "messages", "disconnect_reason", "closed"}

// properties renders the compared properties of one run.
func (o Observation) properties() map[string]string {
	return map[string]string{
		"ident_prefix":      o.IdentPrefix,
		"ident_crlf":        fmt.Sprint(o.IdentCRLF),
		"text":              quoteAll(o.Text),
		"messages":          msgNames(o.Messages),
		"disconnect_reason": fmt.Sprint(o.DisconnectReason),
		"closed":            fmt.Sprint(o.Closed),
	}
}

// values returns the values seen for a property: from repeated runs when
// recorded, otherwise the one run's.
func (o Observation) values(prop string) []string {
	if vs, ok := o.Values[prop]; ok && len(vs) > 0 {
		return vs
	}
	return []string{o.properties()[prop]}
}

// Dialer is what the battery connects through. internal/scope.Dialer
// satisfies it; nothing else in this module does.
type Dialer interface {
	Dial(ctx context.Context, target string) (net.Conn, error)
}

// Options bound a run.
type Options struct {
	// Window is how long to read after the probe's bytes are sent.
	Window time.Duration
	// MaxBytes caps what is read per probe.
	MaxBytes int
	// Pause separates probes, so a run is not mistaken for -- and does not
	// behave like -- a flood.
	Pause time.Duration
	// Repeat runs each probe this many times to detect a response that
	// varies. 1 means once.
	Repeat int
}

func (o Options) withDefaults() Options {
	if o.Window <= 0 {
		o.Window = 1500 * time.Millisecond
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = 64 << 10
	}
	if o.Pause < 0 {
		o.Pause = 0
	}
	if o.Repeat < 1 {
		o.Repeat = 1
	}
	if o.Repeat > 20 {
		o.Repeat = 20
	}
	return o
}

// Run sends the battery to one target, one probe at a time.
func Run(ctx context.Context, d Dialer, target string, opt Options) ([]Observation, error) {
	opt = opt.withDefaults()
	var out []Observation
	for i, p := range Battery() {
		if i > 0 && opt.Pause > 0 {
			select {
			case <-ctx.Done():
				return out, ctx.Err()
			case <-time.After(opt.Pause):
			}
		}
		var first Observation
		seen := map[string]bool{}
		values := map[string]map[string]bool{}
		for r := 0; r < opt.Repeat; r++ {
			if r > 0 && opt.Pause > 0 {
				select {
				case <-ctx.Done():
					return out, ctx.Err()
				case <-time.After(opt.Pause):
				}
			}
			obs, err := runOne(ctx, d, target, p, opt)
			if err != nil {
				return out, fmt.Errorf("probe %s: %w", p.ID, err)
			}
			if r == 0 {
				first = obs
			}
			props := obs.properties()
			sig := ""
			for _, k := range Compared {
				if values[k] == nil {
					values[k] = map[string]bool{}
				}
				values[k][props[k]] = true
				sig += props[k] + "\x00"
			}
			seen[sig] = true
		}
		first.Runs = opt.Repeat
		first.Values = map[string][]string{}
		for k, set := range values {
			for v := range set {
				first.Values[k] = append(first.Values[k], v)
			}
			slices.Sort(first.Values[k])
		}
		if len(seen) > 1 {
			first.Varies, first.Variants = true, len(seen)
		}
		out = append(out, first)
	}
	return out, nil
}

func runOne(ctx context.Context, d Dialer, target string, p Probe, opt Options) (Observation, error) {
	conn, err := d.Dial(ctx, target)
	if err != nil {
		return Observation{}, err
	}
	defer conn.Close()

	buf := &bytes.Buffer{}
	closed := false
	readUntil := func(deadline time.Time, stopAtIdent bool) {
		chunk := make([]byte, 4096)
		for buf.Len() < opt.MaxBytes {
			_ = conn.SetReadDeadline(deadline)
			n, err := conn.Read(chunk)
			if n > 0 {
				room := opt.MaxBytes - buf.Len()
				if n > room {
					n = room
				}
				buf.Write(chunk[:n])
			}
			if err != nil {
				// A timeout is the window ending with the connection open.
				// Anything else -- EOF, a reset -- is the server gone.
				var ne net.Error
				closed = !(errors.As(err, &ne) && ne.Timeout())
				return
			}
			if stopAtIdent && bytes.Contains(buf.Bytes(), []byte("\n")) && identLine(buf.Bytes()) != "" {
				return
			}
		}
	}

	// Wait for the server's identification, as a client would, then send.
	readUntil(time.Now().Add(opt.Window), true)
	if !closed && p.send != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(opt.Window))
		if _, err := conn.Write(p.send); err != nil {
			closed = true
		}
	}
	if !closed {
		readUntil(time.Now().Add(opt.Window), false)
	}

	obs := Normalise(buf.Bytes())
	obs.ProbeID = p.ID
	obs.Closed = closed
	return obs, nil
}

// identLine returns the server identification line, if a complete one is
// present: the first line starting "SSH-".
func identLine(b []byte) string {
	for _, line := range bytes.SplitAfter(b, []byte("\n")) {
		if !bytes.HasSuffix(line, []byte("\n")) {
			return ""
		}
		if bytes.HasPrefix(line, []byte("SSH-")) {
			return string(line)
		}
	}
	return ""
}

// Normalise reduces a server's bytes to the properties the differential
// compares. It is exported for its fuzz target: these bytes come from the
// server under test, which is the thing being distrusted.
func Normalise(b []byte) Observation {
	obs := Observation{Bytes: len(b), Text: []string{}, Messages: []int{}}

	// Lines before and including the identification. RFC 4253 allows the
	// server to send other lines first.
	rest := b
	for len(rest) > 0 {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			break
		}
		line := rest[:i+1]
		rest = rest[i+1:]
		if bytes.HasPrefix(line, []byte("SSH-")) {
			obs.IdentCRLF = bytes.HasSuffix(line, []byte("\r\n"))
			ident := strings.TrimRight(string(line), "\r\n")
			obs.Ident = printable(ident, 255)
			if j := strings.IndexByte(ident[4:], '-'); j >= 0 {
				obs.IdentPrefix = ident[:4+j]
			} else {
				obs.IdentPrefix = printable(ident, 16)
			}
			break
		}
		obs.Text = append(obs.Text, printable(strings.TrimRight(string(line), "\r\n"), 200))
	}
	if obs.Ident == "" {
		// No identification at all: everything is text or noise.
		rest = b
		obs.Text = obs.Text[:0]
	}

	// After the identification: binary packets, or plain text such as
	// OpenSSH's "Invalid SSH identification string."
	for len(rest) > 0 {
		if pl, payload, ok := nextPacket(rest); ok {
			if len(payload) > 0 {
				obs.Messages = append(obs.Messages, int(payload[0]))
				switch payload[0] {
				case msgKexinit:
					if obs.KexAlgorithms == nil {
						obs.KexAlgorithms = kexList(payload)
					}
				case msgDisconnect:
					if len(payload) >= 5 && obs.DisconnectReason == 0 {
						obs.DisconnectReason = binary.BigEndian.Uint32(payload[1:5])
					}
				}
			}
			rest = rest[4+pl:]
			continue
		}
		if i := bytes.IndexByte(rest, '\n'); i >= 0 && looksLikeText(rest[:i]) {
			obs.Text = append(obs.Text, printable(strings.TrimRight(string(rest[:i]), "\r"), 200))
			rest = rest[i+1:]
			continue
		}
		obs.Unparsed += len(rest)
		break
	}
	return obs
}

// nextPacket parses one unencrypted binary packet if b starts with one.
func nextPacket(b []byte) (int, []byte, bool) {
	if len(b) < 5 {
		return 0, nil, false
	}
	pl := int(binary.BigEndian.Uint32(b[:4]))
	if pl < 5 || pl > 35000 || 4+pl > len(b) {
		return 0, nil, false
	}
	pad := int(b[4])
	if pad < 4 || pad >= pl {
		return 0, nil, false
	}
	return pl, b[5 : 4+pl-pad], true
}

// kexList returns the kex_algorithms name-list of a KEXINIT payload.
func kexList(payload []byte) []string {
	if len(payload) < 1+16+4 {
		return nil
	}
	p := payload[17:]
	n := int(binary.BigEndian.Uint32(p[:4]))
	if n < 0 || 4+n > len(p) {
		return nil
	}
	list := string(p[4 : 4+n])
	if list == "" {
		return []string{}
	}
	names := strings.Split(list, ",")
	for i, s := range names {
		names[i] = printable(s, 64)
	}
	return names
}

func looksLikeText(b []byte) bool {
	if len(b) == 0 || len(b) > 1024 || !utf8.Valid(b) {
		return false
	}
	for _, c := range b {
		if c < 0x20 && c != '\t' && c != '\r' {
			return false
		}
	}
	return true
}

// printable makes server-supplied text safe to put in a report or a finding:
// control characters escaped, length bounded. This text came from the server
// under test and will be read by agents.
func printable(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= max {
			b.WriteString("...")
			break
		}
		switch {
		case r == utf8.RuneError:
			b.WriteString(`�`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
