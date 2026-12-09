package sshpot

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/event"
)

// Team 1's tests for the remediation of the P4/P5 identification findings.
// The expected outcomes are OpenSSH 10.5p1's, as recorded in
// internal/probe/testdata/reference-openssh-10.5.json (20 runs each), not the
// RFC's: the emulator has to look like the server.

type identCase struct {
	in    string
	want  string // "accept", or the reply line, or "too long"
	probe string // the battery probe that measured it, if one did
}

var identCases = []identCase{
	{"SSH-2.0-mirage_probe\r\n", "accept", "valid-ident"},
	{"SSH-2.0-mirage_probe\n", "accept", "ident-lf-only"},
	{"GET / HTTP/1.1\r\nHost: probe\r\n\r\n", identInvalid, "http-request"},
	{"SSH-1.5-mirage_probe\r\n", identMajorMismatch, "ssh1-ident"},
	{"SSH-1.99-mirage_probe\r\n", "accept", "ssh199-ident"},
	{"SSH-2.0-mirage\x00probe\r\n", identInvalid, "nul-in-ident"},
	{"hello\r\nSSH-2.0-mirage_probe\r\n", identInvalid, "lines-before-ident"},
	{"SSH-2.0\r\n", identInvalid, "ident-no-software"},
	{"SSH-2.0-\r\n", identInvalid, "ident-empty-software"},
	{"SSH-3.0-mirage_probe\r\n", identMajorMismatch, "ssh3-ident"},
	{"ssh-2.0-mirage_probe\r\n", identInvalid, "lowercase-ident"},
	{"SSH-2.0-mirage_probe a comment\r\n", "accept", "ident-with-comment"},
	{"SSH-2.0-mirage\x01probe\r\n", "accept", "control-in-ident"},
	{"SSH-2.0-mirage\xffprobe\r\n", "accept", "high-byte-in-ident"},
	{"\r\nSSH-2.0-mirage_probe\r\n", identInvalid, "empty-line-before-ident"},

	// The one known difference: OpenSSH accepts this and x/crypto cannot.
	{"SSH-2.0-" + strings.Repeat("A", 300) + "\r\n", "too long", "oversize-ident"},

	// Not measured by the battery; the emulator's own rules.
	{"SSH-2.0-x\ry\r\n", identInvalid, ""},
	{"SSH-\r\n", identInvalid, ""},
	{"SSH-2.x-y\r\n", identInvalid, ""},
	{"SSH-.0-y\r\n", identInvalid, ""},
	{"SSH-2.0-" + strings.Repeat("A", identMaxLine-len("SSH-2.0-")) + "\r\n", "accept", ""},
	{"SSH-2.0-" + strings.Repeat("A", identMaxLine-len("SSH-2.0-")+1) + "\r\n", "too long", ""},
}

func TestIdentificationRulesMatchTheReference(t *testing.T) {
	for _, c := range identCases {
		line, err := readIdentLine(strings.NewReader(c.in))
		if err == nil {
			err = judgeIdent(line)
		}
		var got string
		var rej *identRejection
		switch {
		case err == nil:
			got = "accept"
		case errors.As(err, &rej):
			got = rej.Reply
		case errors.Is(err, errIdentTooLong):
			got = "too long"
		default:
			got = "error: " + err.Error()
		}
		if got != c.want {
			t.Errorf("%q (probe %q): %s; want %s", c.in, c.probe, got, c.want)
		}
	}
}

func TestTheIdentLineIsReadWithoutConsumingWhatFollows(t *testing.T) {
	r := strings.NewReader("SSH-2.0-x\r\n\x00\x00\x00\x0cREST")
	line, err := readIdentLine(r)
	if err != nil || string(line) != "SSH-2.0-x" {
		t.Fatalf("line %q, %v", line, err)
	}
	rest, _ := io.ReadAll(r)
	if string(rest) != "\x00\x00\x00\x0cREST" {
		t.Errorf("rest = %q: bytes after the line belong to x/crypto", rest)
	}
}

func TestIdentConnSwallowsReplaysAndGates(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	const banner = DefaultServerVersion
	ic := newIdentConn(server, banner, []byte("SSH-2.0-client"))

	// x/crypto's identification write is swallowed: the client already has it.
	if n, err := ic.Write([]byte(banner + "\r\n")); err != nil || n != len(banner)+2 {
		t.Fatalf("Write(banner) = %d, %v", n, err)
	}
	// The client line is replayed for x/crypto to read.
	buf := make([]byte, 64)
	var replay []byte
	for len(replay) < len("SSH-2.0-client\r\n") {
		n, err := ic.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		replay = append(replay, buf[:n]...)
	}
	if string(replay) != "SSH-2.0-client\r\n" {
		t.Fatalf("replay = %q", replay)
	}

	// The client's next bytes are held until the server has written.
	go func() { _, _ = client.Write([]byte("PKT")) }()
	got := make(chan string, 1)
	go func() {
		n, _ := ic.Read(buf)
		got <- string(buf[:n])
	}()
	select {
	case s := <-got:
		t.Fatalf("client bytes %q delivered before KEXINIT was written", s)
	case <-time.After(150 * time.Millisecond):
	}
	go func() { _, _ = io.ReadAll(client) }()
	if _, err := ic.Write([]byte("KEXINIT")); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-got:
		if s != "PKT" {
			t.Errorf("read %q after the gate opened", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the gate did not open after the server wrote")
	}
}

func TestIdentConnRefusesAnUnexpectedFirstWrite(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	ic := newIdentConn(server, DefaultServerVersion, []byte("SSH-2.0-c"))
	if _, err := ic.Write([]byte("SSH-2.0-Go\r\n")); err == nil {
		t.Fatal("a second, different identification would have been sent")
	}
}

// dialIdent connects, reads the banner, sends payload, and returns the reader.
func dialIdent(t *testing.T, addr, payload string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	banner, err := br.ReadString('\n')
	if err != nil || banner != DefaultServerVersion+"\r\n" {
		t.Fatalf("banner %q, %v", banner, err)
	}
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	return conn, br
}

func TestARejectedIdentificationGetsOpenSSHsReplyAndIsRecorded(t *testing.T) {
	_, rec, addr := start(t, nil)
	_, br := dialIdent(t, addr, "GET / HTTP/1.1\r\n")
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(rest) != identInvalid+"\r\n" {
		t.Errorf("after the banner: %q; want OpenSSH's reply and a close", rest)
	}
	rec.waitFor(t, "the identification rejection", func(evs []event.Event) bool {
		for _, e := range find(evs, event.KindProtocolError) {
			if e.Detail["phase"] == "handshake" && e.Detail["stage"] == "identification" &&
				e.Detail["client_ident"] == `"GET / HTTP/1.1"` {
				return true
			}
		}
		return false
	})
}

// readPacketType reads one unencrypted packet and returns its message number
// and payload.
func readPacketType(br *bufio.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	if n < 2 || n > 35000 {
		return 0, nil, errors.New("implausible packet length")
	}
	body := make([]byte, n-1)
	if _, err := io.ReadFull(br, body); err != nil {
		return 0, nil, err
	}
	payload := body[:len(body)-int(hdr[4])]
	return payload[0], payload, nil
}

// TestKEXINITAlwaysPrecedesAMalformedPacket is the regression test for the
// intermittent finding. Before the fix, in-process, KEXINIT arrived in 5 of
// 10 runs without -race and 0 of 10 with it.
func TestKEXINITAlwaysPrecedesAMalformedPacket(t *testing.T) {
	_, _, addr := start(t, nil)
	const runs = 30
	for i := 0; i < runs; i++ {
		_, br := dialIdent(t, addr, "SSH-2.0-mirage_probe\r\n"+strings.Repeat("\xff", 64))
		mt, _, err := readPacketType(br)
		if err != nil || mt != 20 {
			t.Fatalf("run %d of %d: first message %d, %v; want KEXINIT (20) every time", i+1, runs, mt, err)
		}
	}
}

func TestTheKeyExchangeDoesNotOfferWhatTheClaimedVersionLacked(t *testing.T) {
	_, _, addr := start(t, nil)
	_, br := dialIdent(t, addr, "SSH-2.0-mirage_probe\r\n")
	mt, payload, err := readPacketType(br)
	if err != nil || mt != 20 {
		t.Fatalf("message %d, %v", mt, err)
	}
	// msg byte, 16-byte cookie, then the kex name-list.
	if len(payload) < 21 {
		t.Fatal("short KEXINIT")
	}
	n := binary.BigEndian.Uint32(payload[17:21])
	if int(n) > len(payload)-21 {
		t.Fatal("kex list overruns the packet")
	}
	kex := strings.Split(string(payload[21:21+n]), ",")
	for _, k := range kex {
		if strings.HasPrefix(k, "mlkem") {
			t.Errorf("offers %s; the claimed OpenSSH 8.9 predates ML-KEM (first in 9.9)", k)
		}
	}
	if !bytes.Contains(payload[21:21+n], []byte("curve25519-sha256")) {
		t.Errorf("kex %v lacks curve25519-sha256, which 8.9 offers first", kex)
	}
}

var acceptable = regexp.MustCompile(`^SSH-([0-9]{1,6})\.([0-9]{1,6})-(?s:.+)$`)

// FuzzIdentNeverAcceptsAnInvalidLine: whatever bytes arrive, the exchange
// either refuses them or hands x/crypto a line it can take, of the shape
// OpenSSH accepts.
func FuzzIdentNeverAcceptsAnInvalidLine(f *testing.F) {
	for _, c := range identCases {
		f.Add([]byte(c.in))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		line, err := readIdentLine(bytes.NewReader(in))
		if err != nil {
			return
		}
		if err := judgeIdent(line); err != nil {
			var rej *identRejection
			if !errors.As(err, &rej) {
				t.Fatalf("judgeIdent returned a non-rejection: %v", err)
			}
			return
		}
		m := acceptable.FindSubmatch(line)
		switch {
		case len(line) > identMaxLine:
			t.Fatalf("accepted %d bytes; x/crypto reads at most %d", len(line), identMaxLine)
		case bytes.ContainsAny(line, "\x00\r\n"):
			t.Fatalf("accepted a line containing NUL, CR or LF: %q", line)
		case m == nil:
			t.Fatalf("accepted %q, which is not SSH-<digits>.<digits>-<software>", line)
		}
		major, _ := strconv.Atoi(string(m[1]))
		minor, _ := strconv.Atoi(string(m[2]))
		if major != 2 && !(major == 1 && minor == 99) {
			t.Fatalf("accepted protocol %d.%d", major, minor)
		}
	})
}
