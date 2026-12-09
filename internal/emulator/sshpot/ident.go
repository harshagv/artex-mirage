package sshpot

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// The identification exchange (RFC 4253 4.2) is done here, before
// golang.org/x/crypto/ssh sees the connection, because x/crypto's own is
// deliberately lenient and cannot be configured. It skips any client line not
// starting "SSH-" ("Contrary to the RFC ... to make the library usable with
// nonconforming servers"), accepts any protocol version, and accepts NULs.
// OpenSSH refuses all of those, with a text line a scanner can read, and P4
// measured each of them as a way to tell the emulator from OpenSSH.
//
// The rules below are OpenSSH's, as measured against a real sshd by the P4
// probe battery rather than as described in the RFC: where the two disagree,
// a honeypot has to look like the server, not the standard.

// identMaxLine is the longest client identification that can be handed on.
// x/crypto's readVersion reads at most 255 bytes, newline included, and its
// limit is a constant. OpenSSH accepts far longer lines; matching it would
// mean passing x/crypto a shortened line, and the line is part of the key
// exchange hash, so the client's signature check would then fail. The
// difference stays, and is recorded as a known one.
const identMaxLine = 255 - len("\r\n")

const (
	identInvalid       = "Invalid SSH identification string."
	identMajorMismatch = "Protocol major versions differ."
)

// errIdentTooLong is a client identification x/crypto cannot accept.
var errIdentTooLong = errors.New("client identification longer than the SSH library accepts")

// identRejection is a client identification OpenSSH refuses. Reply is the
// line OpenSSH sends before closing.
type identRejection struct {
	Reply  string
	Reason string
}

func (r *identRejection) Error() string { return r.Reason }

// exchangeIdent sends the server identification, reads one client line, and
// judges it. On success it returns the line without its terminator. On a
// rejection it has already sent OpenSSH's reply.
func exchangeIdent(c io.ReadWriter, serverVersion string) ([]byte, error) {
	if _, err := io.WriteString(c, serverVersion+"\r\n"); err != nil {
		return nil, err
	}
	line, err := readIdentLine(c)
	if err == nil {
		err = judgeIdent(line)
	}
	var rej *identRejection
	if errors.As(err, &rej) {
		_, _ = io.WriteString(c, rej.Reply+"\r\n")
	}
	return line, err
}

// readIdentLine reads one line a byte at a time: whatever follows it belongs
// to x/crypto, so nothing past the newline may be consumed.
func readIdentLine(r io.Reader) ([]byte, error) {
	var (
		line     []byte
		b        [1]byte
		expectNL bool
	)
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return line, err
		}
		switch {
		case b[0] == '\n':
			return line, nil
		case expectNL:
			return line, &identRejection{identInvalid, "carriage return not followed by line feed"}
		case b[0] == '\r':
			expectNL = true
		case b[0] == 0:
			return line, &identRejection{identInvalid, "NUL in identification"}
		default:
			if len(line) == identMaxLine {
				return line, errIdentTooLong
			}
			line = append(line, b[0])
		}
	}
}

// judgeIdent applies OpenSSH's rules to a complete line.
func judgeIdent(line []byte) error {
	// A server may send lines before its identification; a client may not.
	// "SSH-" alone is not an identification either.
	if len(line) <= 4 || !bytes.HasPrefix(line, []byte("SSH-")) {
		return &identRejection{identInvalid, "client sent a line that is not an identification"}
	}
	major, minor, ok := parseProtoVersion(line[4:])
	if !ok {
		return &identRejection{identInvalid, "identification is not SSH-protoversion-softwareversion"}
	}
	// 1.99 is how a server says it speaks both 1 and 2; OpenSSH accepts it
	// from a client too, and so does the emulator.
	if major != 2 && !(major == 1 && minor == 99) {
		return &identRejection{identMajorMismatch, fmt.Sprintf("protocol version %d.%d", major, minor)}
	}
	return nil
}

// parseProtoVersion parses "<major>.<minor>-<software>", requiring a
// non-empty software part.
func parseProtoVersion(s []byte) (major, minor int, ok bool) {
	dot := bytes.IndexByte(s, '.')
	if dot <= 0 {
		return 0, 0, false
	}
	dash := bytes.IndexByte(s[dot+1:], '-')
	if dash <= 0 {
		return 0, 0, false
	}
	dash += dot + 1
	if dash == len(s)-1 {
		return 0, 0, false // no software version
	}
	maj, ok1 := digits(s[:dot])
	min, ok2 := digits(s[dot+1 : dash])
	return maj, min, ok1 && ok2
}

// digits parses a run of ASCII digits, nothing else: no sign, no space.
func digits(b []byte) (int, bool) {
	if len(b) == 0 || len(b) > 6 {
		return 0, false
	}
	n := 0
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// kexGateTimeout bounds how long client bytes are held back waiting for the
// server's KEXINIT. x/crypto sends it unprompted at once, so this only
// matters if that ever stops being true.
const kexGateTimeout = 5 * time.Second

// identConn is the connection x/crypto is given once the identification
// exchange is done. It swallows x/crypto's own identification write (already
// sent), replays the client line x/crypto expects to read, and holds back the
// client's next bytes until x/crypto has sent its KEXINIT.
//
// That last part fixes a race. x/crypto writes KEXINIT from one goroutine and
// reads the client from another, so a malformed first packet sometimes kills
// the connection before KEXINIT goes out. OpenSSH sends KEXINIT first every
// time. A scanner that repeats the probe could tell them apart.
type identConn struct {
	net.Conn
	banner []byte

	mu        sync.Mutex
	swallowed bool
	replay    []byte

	kexSent  chan struct{}
	kexOnce  sync.Once
	gateOnce sync.Once
}

func newIdentConn(nc net.Conn, serverVersion string, clientLine []byte) *identConn {
	replay := make([]byte, 0, len(clientLine)+2)
	replay = append(append(replay, clientLine...), '\r', '\n')
	return &identConn{
		Conn:    nc,
		banner:  []byte(serverVersion + "\r\n"),
		replay:  replay,
		kexSent: make(chan struct{}),
	}
}

func (c *identConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	first := !c.swallowed
	c.swallowed = true
	c.mu.Unlock()
	if first {
		// x/crypto writes its identification in one call. Anything else
		// means the library changed under us, and sending the client a
		// second identification would be worse than failing.
		if !bytes.Equal(p, c.banner) {
			return 0, errors.New("sshpot: x/crypto's first write was not its identification")
		}
		return len(p), nil
	}
	n, err := c.Conn.Write(p)
	c.kexOnce.Do(func() { close(c.kexSent) })
	return n, err
}

func (c *identConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.replay) > 0 {
		n := copy(p, c.replay)
		c.replay = c.replay[n:]
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	c.gateOnce.Do(func() {
		t := time.NewTimer(kexGateTimeout)
		defer t.Stop()
		select {
		case <-c.kexSent:
		case <-t.C:
		}
	})
	return c.Conn.Read(p)
}

// quoteIdent renders an untrusted identification line for the evidence log:
// bounded, and with every non-printable byte escaped.
func quoteIdent(line []byte) string {
	const max = 256
	if len(line) > max {
		return strconv.QuoteToASCII(string(line[:max])) + "..."
	}
	return strconv.QuoteToASCII(string(line))
}
