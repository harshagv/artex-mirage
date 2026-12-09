package smbpot

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/event"
)

type memSink struct {
	mu  sync.Mutex
	evs []event.Event
}

func (m *memSink) Append(e event.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.evs = append(m.evs, e)
	return nil
}

func (m *memSink) kind(k event.Kind) []event.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []event.Event
	for _, e := range m.evs {
		if e.Kind == k {
			out = append(out, e)
		}
	}
	return out
}

func (m *memSink) closed(t *testing.T) event.Event {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if c := m.kind(event.KindSessionClose); len(c) > 0 {
			return c[0]
		}
	}
	t.Fatal("no close recorded")
	return event.Event{}
}

var testGUID = [16]byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

func start(t testing.TB, cfg Config) (*Emulator, *memSink) {
	t.Helper()
	sink := &memSink{}
	cfg.Sink, cfg.Addr, cfg.ServerGUID = sink, "127.0.0.1:0", testGUID
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.Serve(ctx) }()
	<-e.Ready()
	t.Cleanup(func() { cancel(); <-done })
	return e, sink
}

type client struct {
	t   *testing.T
	c   net.Conn
	mid uint64
}

func dial(t *testing.T, e *Emulator) *client {
	t.Helper()
	c, err := net.Dial("tcp", e.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return &client{t: t, c: c}
}

func frame(p []byte) []byte {
	return append([]byte{0, byte(len(p) >> 16), byte(len(p) >> 8), byte(len(p))}, p...)
}

func (cl *client) send(p []byte) {
	cl.t.Helper()
	if _, err := cl.c.Write(frame(p)); err != nil {
		cl.t.Fatal(err)
	}
}

func (cl *client) recv() []byte {
	cl.t.Helper()
	var h [4]byte
	if _, err := io.ReadFull(cl.c, h[:]); err != nil {
		cl.t.Fatalf("recv: %v", err)
	}
	p := make([]byte, int(h[1])<<16|int(h[2])<<8|int(h[3]))
	if _, err := io.ReadFull(cl.c, p); err != nil {
		cl.t.Fatal(err)
	}
	return p
}

// eof reports whether the server closed the connection without replying.
// A server that closes with unread input still queued resets instead.
func (cl *client) eof() bool {
	_ = cl.c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := cl.c.Read(make([]byte, 1))
	return err == io.EOF || errors.Is(err, syscall.ECONNRESET)
}

// smb2 builds a request header plus body.
func (cl *client) smb2(cmd uint16, body []byte) []byte {
	h := make([]byte, headerLen)
	copy(h, []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(h[4:], headerLen)
	binary.LittleEndian.PutUint16(h[12:], cmd)
	binary.LittleEndian.PutUint16(h[18:], 31)
	binary.LittleEndian.PutUint64(h[24:], cl.mid)
	cl.mid++
	return append(h, body...)
}

func status(p []byte) uint32 { return binary.LittleEndian.Uint32(p[8:]) }

// negotiate builds an SMB2 NEGOTIATE; with 3.1.1 it carries the preauth
// context (if preauth) and an encryption context offering ciphers.
func (cl *client) negotiate(dialects []uint16, preauth bool, ciphers ...uint16) []byte {
	b := make([]byte, 36)
	binary.LittleEndian.PutUint16(b[0:], 36)
	binary.LittleEndian.PutUint16(b[2:], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(b[4:], 1)
	binary.LittleEndian.PutUint32(b[8:], 0x7f)
	copy(b[12:28], []byte("client-guid-0001"))
	for _, d := range dialects {
		b = binary.LittleEndian.AppendUint16(b, d)
	}
	var ctxs [][]byte
	if preauth {
		ctxs = append(ctxs, appendContext(nil, 1, append([]byte{1, 0, 32, 0, 1, 0}, make([]byte, 32)...)))
	}
	if len(ciphers) > 0 {
		data := binary.LittleEndian.AppendUint16(nil, uint16(len(ciphers)))
		for _, c := range ciphers {
			data = binary.LittleEndian.AppendUint16(data, c)
		}
		ctxs = append(ctxs, appendContext(nil, 2, data))
	}
	if len(ctxs) > 0 {
		for (headerLen+len(b))%8 != 0 {
			b = append(b, 0)
		}
		binary.LittleEndian.PutUint32(b[28:], uint32(headerLen+len(b)))
		binary.LittleEndian.PutUint16(b[32:], uint16(len(ctxs)))
		for i, cx := range ctxs {
			if i > 0 {
				for (headerLen+len(b))%8 != 0 {
					b = append(b, 0)
				}
			}
			b = append(b, cx...)
		}
	}
	return cl.smb2(cmdNegotiate, b)
}

func smb1Negotiate(dialects ...string) []byte {
	h := make([]byte, 32)
	copy(h, []byte{0xff, 'S', 'M', 'B', 0x72})
	var data []byte
	for _, d := range dialects {
		data = append(append(append(data, 0x02), d...), 0)
	}
	p := append(h, 0) // WordCount 0
	p = binary.LittleEndian.AppendUint16(p, uint16(len(data)))
	return append(p, data...)
}

// contexts returns the negotiate response's contexts by type.
func contexts(t *testing.T, r []byte) map[uint16][]byte {
	t.Helper()
	out := map[uint16][]byte{}
	n := int(binary.LittleEndian.Uint16(r[headerLen+6:]))
	off := int(binary.LittleEndian.Uint32(r[headerLen+60:]))
	for i := 0; i < n; i++ {
		if off%8 != 0 {
			t.Fatalf("context %d at %d, not 8-aligned", i, off)
		}
		typ := binary.LittleEndian.Uint16(r[off:])
		l := int(binary.LittleEndian.Uint16(r[off+2:]))
		out[typ] = r[off+8 : off+8+l]
		off += 8 + (l+7)&^7
	}
	return out
}

func TestNegotiate311LikeSamba415(t *testing.T) {
	e, sink := start(t, Config{})
	cl := dial(t, e)
	cl.send(cl.negotiate([]uint16{0x0202, 0x0210, 0x0300, 0x0302, 0x0311}, true, 0x0001, 0x0002))
	r := cl.recv()
	if status(r) != statusSuccess || binary.LittleEndian.Uint16(r[12:]) != cmdNegotiate || binary.LittleEndian.Uint32(r[16:])&1 == 0 {
		t.Fatalf("header: %x", r[:64])
	}
	b := r[headerLen:]
	if got := binary.LittleEndian.Uint16(b[4:]); got != 0x0311 {
		t.Errorf("dialect %#x", got)
	}
	if !bytes.Equal(b[8:24], testGUID[:]) {
		t.Errorf("server GUID %x", b[8:24])
	}
	if caps := binary.LittleEndian.Uint32(b[24:]); caps != 0x07 {
		t.Errorf("capabilities %#x", caps)
	}
	if binary.LittleEndian.Uint16(b[2:]) != 1 {
		t.Error("signing should be enabled and not required")
	}
	blob := r[binary.LittleEndian.Uint16(b[56:]):][:binary.LittleEndian.Uint16(b[58:])]
	if blob[0] != 0x60 || !bytes.Contains(blob, []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}) || !bytes.Contains(blob, []byte("not_defined_in_RFC4178@please_ignore")) {
		t.Errorf("security blob %x", blob)
	}
	ft := binary.LittleEndian.Uint64(b[40:])
	if now := filetime(time.Now()); ft > now || now-ft > 10*1e7 {
		t.Errorf("system time %d, now %d", ft, now)
	}
	ctx := contexts(t, r)
	if p := ctx[1]; len(p) != 38 || binary.LittleEndian.Uint16(p[4:]) != 1 || binary.LittleEndian.Uint16(p[2:]) != 32 {
		t.Errorf("preauth context %x", p)
	}
	if c := ctx[2]; !bytes.Equal(c, []byte{1, 0, 2, 0}) {
		t.Errorf("encryption context %x: want AES-128-GCM chosen", c)
	}
	in := sink.kind(event.KindSessionInput)
	if len(in) != 1 || in[0].Detail["dialects"] != "0x202,0x210,0x300,0x302,0x311" || in[0].Detail["client_guid"] != hex.EncodeToString([]byte("client-guid-0001")) || in[0].Detail["negotiate_contexts"] != "1,2" {
		t.Errorf("record: %v", in)
	}
}

func TestNegotiateOlderDialects(t *testing.T) {
	for _, c := range []struct {
		offer []uint16
		want  uint16
		caps  uint32
	}{
		{[]uint16{0x0202}, 0x0202, 0x01},
		{[]uint16{0x0202, 0x0210}, 0x0210, 0x07},
		{[]uint16{0x0300, 0x0302}, 0x0302, 0x47},
	} {
		e, _ := start(t, Config{})
		cl := dial(t, e)
		cl.send(cl.negotiate(c.offer, false))
		r := cl.recv()
		b := r[headerLen:]
		if d := binary.LittleEndian.Uint16(b[4:]); d != c.want || binary.LittleEndian.Uint32(b[24:]) != c.caps || binary.LittleEndian.Uint16(b[6:]) != 0 {
			t.Errorf("%x: dialect %#x caps %#x contexts %d", c.offer, d, binary.LittleEndian.Uint32(b[24:]), binary.LittleEndian.Uint16(b[6:]))
		}
	}
}

func TestNegotiateRefusals(t *testing.T) {
	t.Run("3.1.1 without preauth", func(t *testing.T) {
		e, _ := start(t, Config{})
		cl := dial(t, e)
		cl.send(cl.negotiate([]uint16{0x0311}, false, 0x0002))
		if s := status(cl.recv()); s != statusInvalidParameter {
			t.Errorf("%#x", s)
		}
	})
	t.Run("no common dialect", func(t *testing.T) {
		e, sink := start(t, Config{})
		cl := dial(t, e)
		cl.send(cl.negotiate([]uint16{0x0201, 0x0400}, false))
		if s := status(cl.recv()); s != statusNotSupported {
			t.Errorf("%#x", s)
		}
		if c := sink.closed(t); c.Detail["reason"] != "no_common_dialect" {
			t.Errorf("close %v", c.Detail)
		}
	})
	t.Run("second negotiate", func(t *testing.T) {
		e, _ := start(t, Config{})
		cl := dial(t, e)
		cl.send(cl.negotiate([]uint16{0x0210}, false))
		cl.recv()
		cl.send(cl.negotiate([]uint16{0x0210}, false))
		if !cl.eof() {
			t.Error("not closed")
		}
	})
	t.Run("command before negotiate", func(t *testing.T) {
		e, sink := start(t, Config{})
		cl := dial(t, e)
		cl.send(cl.smb2(cmdSessionSetup, make([]byte, 24)))
		if !cl.eof() {
			t.Error("not closed")
		}
		if c := sink.closed(t); c.Detail["reason"] != "protocol_error" {
			t.Errorf("close %v", c.Detail)
		}
	})
}

// A client that also speaks SMB2 starts with SMB1 and is moved up, as
// Windows and smbclient do.
func TestSMB1NegotiateUpgradesToSMB2(t *testing.T) {
	e, sink := start(t, Config{})
	cl := dial(t, e)
	cl.send(smb1Negotiate("NT LM 0.12", "SMB 2.002", "SMB 2.???"))
	r := cl.recv()
	if !bytes.HasPrefix(r, []byte{0xfe, 'S', 'M', 'B'}) || binary.LittleEndian.Uint16(r[headerLen+4:]) != 0x02ff || binary.LittleEndian.Uint64(r[24:]) != 0 {
		t.Fatalf("response %x", r[:72])
	}
	cl.mid = 1
	cl.send(cl.negotiate([]uint16{0x0202, 0x0210, 0x0300}, false))
	if d := binary.LittleEndian.Uint16(cl.recv()[headerLen+4:]); d != 0x0300 {
		t.Errorf("dialect %#x", d)
	}
	if in := sink.kind(event.KindSessionInput); in[0].Detail["dialects"] != "NT LM 0.12,SMB 2.002,SMB 2.???" || in[0].Detail["smb_version"] != "1" {
		t.Errorf("record %v", in[0].Detail)
	}
}

// A client offering only SMB1 is the shape of an MS17-010 sweep: refused
// without a reply, and recorded.
func TestSMB1OnlyIsRefusedAndFlagged(t *testing.T) {
	e, sink := start(t, Config{})
	cl := dial(t, e)
	cl.send(smb1Negotiate("PC NETWORK PROGRAM 1.0", "LANMAN1.0", "Windows for Workgroups 3.1a", "LM1.2X002", "LANMAN2.1", "NT LM 0.12"))
	if !cl.eof() {
		t.Error("an SMB1-only client got a reply")
	}
	if c := sink.closed(t); c.Detail["reason"] != "smb1_refused" {
		t.Errorf("close %v", c.Detail)
	}
	d := sink.kind(event.KindRequestDenied)
	if len(d) != 1 || d[0].Detail["reason"] != "smb1_only" || !strings.HasSuffix(d[0].Detail["dialects"], "NT LM 0.12") {
		t.Errorf("record %v", d)
	}
}

// Every session is refused, and the security token -- which could carry
// credential material -- is never read into a record.
func TestSessionsAreRefusedAndTokensNotRecorded(t *testing.T) {
	e, sink := start(t, Config{MaxSessionSetups: 3})
	cl := dial(t, e)
	cl.send(cl.negotiate([]uint16{0x0210}, false))
	cl.recv()
	token := der(0x60, der(0x06, []byte{0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}), []byte("NTLMSSP\x00\x01\x00\x00\x00SECRETMARKER-0123456789"))
	setup := func() []byte {
		b := make([]byte, 24)
		binary.LittleEndian.PutUint16(b[0:], 25)
		binary.LittleEndian.PutUint16(b[12:], headerLen+24)
		binary.LittleEndian.PutUint16(b[14:], uint16(len(token)))
		return cl.smb2(cmdSessionSetup, append(b, token...))
	}
	for i := 0; i < 3; i++ {
		cl.send(setup())
		r := cl.recv()
		if status(r) != statusAccessDenied || binary.LittleEndian.Uint64(r[40:]) != 0 || binary.LittleEndian.Uint16(r[headerLen:]) != 9 {
			t.Fatalf("setup %d: status %#x, body %x", i, status(r), r[headerLen:])
		}
	}
	if !cl.eof() {
		t.Error("not closed at the limit")
	}
	if c := sink.closed(t); c.Detail["reason"] != "session_setup_limit" {
		t.Errorf("close %v", c.Detail)
	}
	if n := len(sink.kind(event.KindRequestDenied)); n != 3 {
		t.Errorf("%d refusals recorded", n)
	}
	if len(sink.kind(event.KindAuthAttempt)) != 0 {
		t.Error("a refused session recorded as a login attempt")
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	for _, ev := range sink.evs {
		for k, v := range ev.Detail {
			if strings.Contains(v, "SECRETMARKER") || strings.Contains(v, hex.EncodeToString([]byte("SECRETMARKER"))) || strings.Contains(v, "NTLMSSP") {
				t.Errorf("%s record holds token content in %s: %q", ev.Kind, k, v)
			}
			if ev.Detail["command"] == "session_setup" && ev.Detail["token_form"] != "spnego_init" {
				t.Errorf("token form %q", ev.Detail["token_form"])
			}
		}
	}
}

func TestOtherCommands(t *testing.T) {
	e, _ := start(t, Config{})
	cl := dial(t, e)
	cl.send(cl.negotiate([]uint16{0x0210}, false))
	cl.recv()
	cl.send(cl.smb2(cmdEcho, []byte{4, 0, 0, 0}))
	if r := cl.recv(); status(r) != statusSuccess || binary.LittleEndian.Uint16(r[headerLen:]) != 4 {
		t.Errorf("echo %x", r)
	}
	cl.send(cl.smb2(0x0003, make([]byte, 8))) // TREE_CONNECT
	if r := cl.recv(); status(r) != statusUserSessionDeleted || binary.LittleEndian.Uint64(r[24:]) != cl.mid-1 {
		t.Errorf("tree connect: %#x", status(r))
	}
}

func TestFraming(t *testing.T) {
	t.Run("netbios session request", func(t *testing.T) {
		e, sink := start(t, Config{})
		cl := dial(t, e)
		_, _ = cl.c.Write([]byte{0x81, 0, 0, 4, 1, 2, 3, 4})
		if !cl.eof() {
			t.Error("not closed")
		}
		if c := sink.closed(t); c.Detail["reason"] != "protocol_error" {
			t.Errorf("close %v", c.Detail)
		}
	})
	t.Run("too large", func(t *testing.T) {
		e, sink := start(t, Config{MaxMessage: 1024})
		cl := dial(t, e)
		_, _ = cl.c.Write([]byte{0, 0, 0x04, 0x01})
		if !cl.eof() {
			t.Error("not closed")
		}
		if p := sink.kind(event.KindProtocolError); len(p) != 1 || p[0].Detail["error"] != "message too large" {
			t.Errorf("record %v", p)
		}
	})
	t.Run("not smb", func(t *testing.T) {
		e, _ := start(t, Config{})
		cl := dial(t, e)
		cl.send([]byte("GET / HTTP/1.1\r\n\r\n"))
		if !cl.eof() {
			t.Error("not closed")
		}
	})
}

func TestGUIDPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "smb-server-guid")
	a, err := LoadOrCreateGUID(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreateGUID(path)
	if err != nil || a != b {
		t.Fatalf("GUID changed across a restart: %x %x %v", a, b, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	if a[7]>>4 != 4 {
		t.Errorf("not a version 4 GUID: %x", a)
	}
	_ = os.WriteFile(path, []byte("nonsense"), 0o600)
	if _, err := LoadOrCreateGUID(path); err == nil {
		t.Error("a corrupt GUID file was accepted")
	}
}

// TestThereIsNoWayToReachOut fails if the package gains anything that could
// open a connection, resolve a name or run a process.
func TestThereIsNoWayToReachOut(t *testing.T) {
	forbiddenImports := map[string]bool{"os/exec": true, "net/http": true, "plugin": true, "syscall": true, "unsafe": true}
	forbidden := regexp.MustCompile(`\b(Dial[A-Za-z]*|Lookup[A-Za-z]*|ResolveTCPAddr|Resolver|Listen[A-Za-z]*)\b`)
	files, _ := filepath.Glob("*.go")
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), f, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); forbiddenImports[p] {
				t.Errorf("%s imports %s", f, p)
			}
		}
		code := regexp.MustCompile(`(?m)//.*$`).ReplaceAllString(string(src), "")
		if m := forbidden.FindString(code); m != "" {
			t.Errorf("%s uses %s", f, m)
		}
		checked++
	}
	if checked < 1 {
		t.Fatal("nothing checked")
	}
}

// FuzzMessages sends arbitrary frames to a running emulator. A panic in a
// session goroutine fails the run.
func FuzzMessages(f *testing.F) {
	cl := &client{}
	f.Add(cl.negotiate([]uint16{0x0311}, true, 2))
	f.Add(smb1Negotiate("NT LM 0.12", "SMB 2.???"))
	f.Add(cl.smb2(cmdSessionSetup, make([]byte, 30)))
	e, _ := start(f, Config{ReadTimeout: 50 * time.Millisecond})
	f.Fuzz(func(t *testing.T, msg []byte) {
		c, err := net.Dial("tcp", e.Addr().String())
		if err != nil {
			t.Skip(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = c.Write(frame(msg))
		_, _ = io.Copy(io.Discard, c)
	})
}
