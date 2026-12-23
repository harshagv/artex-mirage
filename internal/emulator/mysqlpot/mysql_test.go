package mysqlpot

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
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

// closed waits for the session to end and returns its close record.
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

// auth returns the one auth.attempt, after the session has closed.
func (m *memSink) auth(t *testing.T) map[string]string {
	t.Helper()
	m.closed(t)
	a := m.kind(event.KindAuthAttempt)
	if len(a) != 1 {
		t.Fatalf("%d auth records", len(a))
	}
	return a[0].Detail
}

var (
	keysOnce sync.Once
	keys     *Keys
	keysErr  error
)

// testKeys generates the keys once for the whole package's tests.
func testKeys(t *testing.T) *Keys {
	t.Helper()
	keysOnce.Do(func() {
		var b []byte
		if b, keysErr = generateKeys(time.Now()); keysErr == nil {
			keys, keysErr = parseKeys(b)
		}
	})
	if keysErr != nil {
		t.Fatal(keysErr)
	}
	return keys
}

func start(t *testing.T, cfg Config) (*Emulator, *memSink) {
	t.Helper()
	sink := &memSink{}
	cfg.Sink, cfg.Addr = sink, "127.0.0.1:0"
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

// client is a MySQL client written from the protocol documentation, as
// libmysqlclient and the Go and Python drivers behave.
type client struct {
	t     *testing.T
	c     net.Conn
	seq   byte
	nonce []byte
	caps  uint32
	ver   string
	id    uint32
}

func dial(t *testing.T, e *Emulator) *client {
	t.Helper()
	c, err := net.Dial("tcp", e.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	cl := &client{t: t, c: c}
	g := cl.read()
	if g[0] != 10 {
		t.Fatalf("protocol %d", g[0])
	}
	i := bytes.IndexByte(g, 0)
	cl.ver = string(g[1:i])
	b := g[i+1:]
	cl.id = binary.LittleEndian.Uint32(b)
	cl.nonce = append([]byte{}, b[4:12]...)
	cl.caps = uint32(binary.LittleEndian.Uint16(b[13:]))
	cl.caps |= uint32(binary.LittleEndian.Uint16(b[18:])) << 16
	authLen := int(b[20])
	rest := b[31:]
	cl.nonce = append(cl.nonce, rest[:authLen-8-1]...)
	if rest[authLen-8-1] != 0 {
		t.Fatalf("nonce not NUL-terminated")
	}
	if plugin := string(rest[authLen-8 : len(rest)-1]); plugin != "caching_sha2_password" {
		t.Fatalf("plugin %q", plugin)
	}
	return cl
}

func (cl *client) read() []byte {
	cl.t.Helper()
	var h [4]byte
	if _, err := io.ReadFull(cl.c, h[:]); err != nil {
		cl.t.Fatalf("read: %v", err)
	}
	if h[3] != cl.seq {
		cl.t.Fatalf("server sequence %d, want %d", h[3], cl.seq)
	}
	cl.seq++
	p := make([]byte, int(h[0])|int(h[1])<<8|int(h[2])<<16)
	if _, err := io.ReadFull(cl.c, p); err != nil {
		cl.t.Fatal(err)
	}
	return p
}

func (cl *client) write(p []byte) {
	cl.t.Helper()
	h := []byte{byte(len(p)), byte(len(p) >> 8), byte(len(p) >> 16), cl.seq}
	cl.seq++
	if _, err := cl.c.Write(append(h, p...)); err != nil {
		cl.t.Fatal(err)
	}
}

// errText renders an ERR packet as "1045 28000 message".
func errText(p []byte) string {
	if len(p) < 9 || p[0] != 0xff {
		return "not an error: " + hex.EncodeToString(p)
	}
	return strconv.Itoa(int(binary.LittleEndian.Uint16(p[1:]))) + " " + string(p[4:9]) + " " + string(p[9:])
}

const (
	clientCaps = clientProtocol41 | clientSecureConnection | clientPluginAuth | clientPluginAuthLenenc | clientConnectAttrs | clientConnectWithDB
)

func scrambleSHA2(pw string, nonce []byte) []byte {
	h1 := sha256.Sum256([]byte(pw))
	h2 := sha256.Sum256(h1[:])
	h3 := sha256.Sum256(append(h2[:], nonce...))
	out := make([]byte, 32)
	for i := range out {
		out[i] = h1[i] ^ h3[i]
	}
	return out
}

func scrambleNative(pw string, nonce []byte) []byte {
	h1 := sha1.Sum([]byte(pw))
	h2 := sha1.Sum(h1[:])
	h3 := sha1.Sum(append(append([]byte{}, nonce...), h2[:]...))
	out := make([]byte, 20)
	for i := range out {
		out[i] = h1[i] ^ h3[i]
	}
	return out
}

func lenencStr(s string) []byte { return append([]byte{byte(len(s))}, s...) }

func (cl *client) response(caps uint32, user, plugin string, auth []byte, attrs ...string) []byte {
	p := binary.LittleEndian.AppendUint32(nil, caps)
	p = binary.LittleEndian.AppendUint32(p, 16<<20)
	p = append(p, 255)
	p = append(p, make([]byte, 23)...)
	p = append(append(p, user...), 0)
	p = append(p, byte(len(auth)))
	p = append(p, auth...)
	p = append(append(p, "appdb"...), 0)
	p = append(append(p, plugin...), 0)
	var a []byte
	for _, s := range attrs {
		a = append(a, lenencStr(s)...)
	}
	return append(append(p, byte(len(a))), a...)
}

func (cl *client) startTLS(t *testing.T) *tls.ConnectionState {
	t.Helper()
	ssl := binary.LittleEndian.AppendUint32(nil, clientCaps|clientSSL)
	ssl = binary.LittleEndian.AppendUint32(ssl, 16<<20)
	ssl = append(append(ssl, 255), make([]byte, 23)...)
	cl.write(ssl)
	tc := tls.Client(cl.c, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	cl.c = tc
	st := tc.ConnectionState()
	return &st
}

func TestGreetingIsUbuntuMySQL80(t *testing.T) {
	e, _ := start(t, Config{Keys: testKeys(t)})
	a, b := dial(t, e), dial(t, e)
	if a.ver != "8.0.40-0ubuntu0.22.04.1" {
		t.Errorf("version %q", a.ver)
	}
	if a.caps != 0xdfffffff {
		t.Errorf("capabilities %#x", a.caps)
	}
	if b.id != a.id+1 {
		t.Errorf("connection ids %d, %d", a.id, b.id)
	}
	if len(a.nonce) != 20 || bytes.Equal(a.nonce, b.nonce) {
		t.Errorf("nonces %x %x", a.nonce, b.nonce)
	}
	for _, c := range a.nonce {
		if c == 0 || c == '$' || c > 0x7f {
			t.Errorf("nonce byte %#x", c)
		}
	}
	// Without keys there is no TLS to offer.
	e2, _ := start(t, Config{})
	if c := dial(t, e2); c.caps&clientSSL != 0 {
		t.Error("CLIENT_SSL offered without keys")
	}
}

// Over TLS, full authentication sends the password in clear: what the
// mysql client does by default, since it prefers TLS.
func TestPasswordOverTLS(t *testing.T) {
	e, sink := start(t, Config{Keys: testKeys(t)})
	cl := dial(t, e)
	st := cl.startTLS(t)
	if st.Version < tls.VersionTLS12 {
		t.Errorf("TLS version %x", st.Version)
	}
	if cn := st.PeerCertificates[0].Subject.CommonName; cn != "MySQL_Server_8.0.40_Auto_Generated_Server_Certificate" {
		t.Errorf("certificate CN %q", cn)
	}
	if len(st.PeerCertificates) != 2 || st.PeerCertificates[1].Subject.CommonName != "MySQL_Server_8.0.40_Auto_Generated_CA_Certificate" {
		t.Errorf("chain: %d certificates", len(st.PeerCertificates))
	}
	cl.write(cl.response(clientCaps|clientSSL, "root", "caching_sha2_password", scrambleSHA2("Winter2026!", cl.nonce),
		"_client_name", "libmysql", "_client_version", "8.0.40", "program_name", "mysql"))
	if got := cl.read(); !bytes.Equal(got, []byte{0x01, 0x04}) {
		t.Fatalf("want perform_full_authentication, got %x", got)
	}
	cl.write([]byte("Winter2026!\x00"))
	if got := errText(cl.read()); got != "1045 28000 Access denied for user 'root'@'127.0.0.1' (using password: YES)" {
		t.Errorf("%q", got)
	}
	d := sink.auth(t)
	if d["user"] != "root" || d["password"] != "Winter2026!" || d["password_source"] != "tls_cleartext" || d["accepted"] != "false" || d["database"] != "appdb" || d["stage"] != "denied" {
		t.Errorf("auth record: %v", d)
	}
	var hs map[string]string
	for _, in := range sink.kind(event.KindSessionInput) {
		if in.Detail["phase"] == "handshake_response" {
			hs = in.Detail
		}
	}
	if hs["attr.program_name"] != "mysql" || hs["attr._client_name"] != "libmysql" || hs["tls"] != "true" {
		t.Errorf("handshake record: %v", hs)
	}
	if c := sink.closed(t); c.Detail["reason"] != "auth_failed" {
		t.Errorf("close: %v", c.Detail)
	}
}

// Without TLS, the client asks for the server's RSA key and sends the
// password encrypted with it: what the Go and Python drivers do.
func TestPasswordOverRSA(t *testing.T) {
	k := testKeys(t)
	e, sink := start(t, Config{Keys: k})
	cl := dial(t, e)
	cl.write(cl.response(clientCaps, "admin", "caching_sha2_password", scrambleSHA2("p@ss w0rd", cl.nonce)))
	if got := cl.read(); !bytes.Equal(got, []byte{0x01, 0x04}) {
		t.Fatalf("%x", got)
	}
	cl.write([]byte{0x02})
	got := cl.read()
	if got[0] != 0x01 {
		t.Fatalf("%x", got[:4])
	}
	blk, _ := pem.Decode(got[1:])
	if blk == nil || blk.Type != "PUBLIC KEY" {
		t.Fatalf("not a public key: %q", got[1:40])
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pt := []byte("p@ss w0rd\x00")
	for i := range pt {
		pt[i] ^= cl.nonce[i%len(cl.nonce)]
	}
	ct, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub.(*rsa.PublicKey), pt, nil)
	if err != nil {
		t.Fatal(err)
	}
	cl.write(ct)
	if got := errText(cl.read()); got != "1045 28000 Access denied for user 'admin'@'127.0.0.1' (using password: YES)" {
		t.Errorf("%q", got)
	}
	if d := sink.auth(t); d["password"] != "p@ss w0rd" || d["password_source"] != "rsa" {
		t.Errorf("auth record: %v", d)
	}
}

// A client that speaks mysql_native_password (older tools, many brute
// forcers) is switched to caching_sha2_password, as 8.0 switches it.
func TestNativeClientIsSwitched(t *testing.T) {
	e, sink := start(t, Config{Keys: testKeys(t)})
	cl := dial(t, e)
	native := scrambleNative("123456", cl.nonce)
	cl.write(cl.response(clientCaps, "root", "mysql_native_password", native))
	sw := cl.read()
	if sw[0] != 0xfe || !bytes.HasPrefix(sw[1:], []byte("caching_sha2_password\x00")) || !bytes.Equal(sw[23:43], cl.nonce) {
		t.Fatalf("auth switch: %x", sw)
	}
	// A client that cannot do caching_sha2 gives up here.
	cl.c.Close()
	d := sink.auth(t)
	if d["scramble_native"] != hex.EncodeToString(native) || d["nonce"] != hex.EncodeToString(cl.nonce) || d["stage"] != "auth_switch" || d["password"] != "" {
		t.Errorf("auth record: %v", d)
	}
	// The scramble and nonce are enough to test a guess offline.
	if !bytes.Equal(scrambleNative("123456", cl.nonce), native) {
		t.Error("the recorded inputs do not check the password")
	}
}

// A client that gives up after the scramble leaves the scramble, which is
// enough to test guesses against offline.
func TestAbandonedLoginKeepsTheScramble(t *testing.T) {
	e, sink := start(t, Config{Keys: testKeys(t)})
	cl := dial(t, e)
	s := scrambleSHA2("letmein", cl.nonce)
	cl.write(cl.response(clientCaps, "root", "caching_sha2_password", s))
	cl.read()
	cl.c.Close()
	d := sink.auth(t)
	if d["scramble_caching_sha2"] != hex.EncodeToString(s) || d["stage"] != "full_auth" {
		t.Errorf("auth record: %v", d)
	}
}

func TestEmptyPassword(t *testing.T) {
	e, sink := start(t, Config{Keys: testKeys(t)})
	cl := dial(t, e)
	cl.write(cl.response(clientCaps, "root", "caching_sha2_password", nil))
	if got := errText(cl.read()); got != "1045 28000 Access denied for user 'root'@'127.0.0.1' (using password: NO)" {
		t.Errorf("%q", got)
	}
	if d := sink.auth(t); d["password_source"] != "empty" || d["password"] != "" {
		t.Errorf("auth record: %v", d)
	}
}

func TestProtocolErrors(t *testing.T) {
	t.Run("not mysql", func(t *testing.T) {
		e, sink := start(t, Config{Keys: testKeys(t)})
		cl := dial(t, e)
		cl.write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n.........."))
		if got := errText(cl.read()); got != "1043 08S01 Bad handshake" {
			t.Errorf("%q", got)
		}
		if c := sink.closed(t); c.Detail["reason"] != "protocol_error" {
			t.Errorf("close: %v", c.Detail)
		}
		if len(sink.kind(event.KindAuthAttempt)) != 0 {
			t.Error("a non-login recorded as a login")
		}
	})
	t.Run("out of order", func(t *testing.T) {
		e, _ := start(t, Config{Keys: testKeys(t)})
		cl := dial(t, e)
		cl.seq = 5
		cl.write(cl.response(clientCaps, "root", "caching_sha2_password", nil))
		cl.seq = 1 // the server's next: the bad packet was never accepted
		if got := errText(cl.read()); got != "1156 08S01 Got packets out of order" {
			t.Errorf("%q", got)
		}
	})
	t.Run("too large", func(t *testing.T) {
		e, _ := start(t, Config{Keys: testKeys(t), MaxPacket: 128})
		cl := dial(t, e)
		cl.write(make([]byte, 129))
		cl.seq = 1
		if got := errText(cl.read()); !strings.HasPrefix(got, "1153 08S01 ") {
			t.Errorf("%q", got)
		}
	})
	t.Run("ssl not offered", func(t *testing.T) {
		e, _ := start(t, Config{})
		cl := dial(t, e)
		ssl := binary.LittleEndian.AppendUint32(nil, clientCaps|clientSSL)
		cl.write(append(ssl, make([]byte, 28)...))
		if got := errText(cl.read()); got != "1043 08S01 Bad handshake" {
			t.Errorf("%q", got)
		}
	})
	t.Run("silent", func(t *testing.T) {
		e, sink := start(t, Config{Keys: testKeys(t), ConnectTimeout: 100 * time.Millisecond})
		dial(t, e)
		if c := sink.closed(t); c.Detail["reason"] != "deadline" {
			t.Errorf("close: %v", c.Detail)
		}
	})
	t.Run("input budget", func(t *testing.T) {
		e, sink := start(t, Config{Keys: testKeys(t), MaxInputBytes: 200})
		cl := dial(t, e)
		_, _ = cl.c.Write(append([]byte{0xff, 0x00, 0x00, 1}, make([]byte, 255)...))
		if c := sink.closed(t); c.Detail["reason"] != "session_input_budget_exhausted" {
			t.Errorf("close: %v", c.Detail)
		}
	})
}

func TestKeysPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mysql-keys.pem")
	a, err := LoadOrCreateKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	b, err := LoadOrCreateKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.PublicPEM, b.PublicPEM) || !bytes.Equal(a.TLS.Certificates[0].Certificate[0], b.TLS.Certificates[0].Certificate[0]) {
		t.Error("keys changed across a restart")
	}
	cert, _ := x509.ParseCertificate(a.TLS.Certificates[0].Certificate[0])
	if cert.SerialNumber.Int64() != 2 || cert.NotAfter.Sub(cert.NotBefore) < 9*365*24*time.Hour || time.Since(cert.NotBefore) < 30*24*time.Hour {
		t.Errorf("certificate: serial %v, %v to %v", cert.SerialNumber, cert.NotBefore, cert.NotAfter)
	}
	if err := os.WriteFile(path, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKeys(path); err == nil {
		t.Error("a corrupt key file was accepted")
	}
}

// TestThereIsNoWayToReachOut fails if the package gains anything that could
// open a connection, resolve a name, run a process or speak SQL.
func TestThereIsNoWayToReachOut(t *testing.T) {
	forbiddenImports := map[string]bool{"os/exec": true, "net/http": true, "database/sql": true, "plugin": true, "syscall": true, "unsafe": true}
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
	if checked < 2 {
		t.Fatalf("checked %d files", checked)
	}
}

func FuzzParseResponse(f *testing.F) {
	cl := &client{}
	f.Add(cl.response(clientCaps, "root", "caching_sha2_password", make([]byte, 32), "_os", "Linux"))
	f.Add(cl.response(clientProtocol41|clientSecureConnection, "u", "", make([]byte, 20)))
	f.Add(make([]byte, 32))
	f.Fuzz(func(t *testing.T, p []byte) {
		r, ok := parseResponse(p)
		if !ok {
			return
		}
		if len(r.attrs) > maxAttrs {
			t.Fatalf("%d attributes", len(r.attrs))
		}
		if len(r.auth) > len(p) || len(r.user) > len(p) {
			t.Fatal("parsed more than was sent")
		}
	})
}

// login runs the TLS login and returns the client positioned for commands.
func login(t *testing.T, e *Emulator, caps uint32) *client {
	t.Helper()
	cl := dial(t, e)
	cl.startTLS(t)
	cl.write(cl.response(caps|clientSSL, "root", "caching_sha2_password", scrambleSHA2("toor", cl.nonce)))
	if got := cl.read(); !bytes.Equal(got, []byte{0x01, 0x04}) {
		t.Fatalf("%x", got)
	}
	cl.write([]byte("toor\x00"))
	if got := cl.read(); got[0] != 0x00 {
		t.Fatalf("login not accepted: %s", errText(got))
	}
	return cl
}

func lenencRead(b []byte) (string, []byte, bool) {
	if b[0] == 0xfb {
		return "", b[1:], false
	}
	n := int(b[0])
	return string(b[1 : 1+n]), b[1+n:], true
}

// command sends one command and renders the reply: "OK", "ERR <code>
// <message>", or the rows as "a|b;c|d" after the column names "x,y:".
func (cl *client) command(cmd byte, arg string, deprecateEOF bool) string {
	cl.t.Helper()
	cl.seq = 0
	cl.write(append([]byte{cmd}, arg...))
	p := cl.read()
	switch p[0] {
	case 0x00:
		return "OK"
	case 0xff:
		return "ERR " + errText(p)
	}
	n := int(p[0])
	var cols []string
	for i := 0; i < n; i++ {
		def := cl.read()
		var s string
		// catalog, schema, table, org_table, then name.
		for j := 0; j < 4; j++ {
			_, def, _ = lenencRead(def)
		}
		s, _, _ = lenencRead(def)
		cols = append(cols, s)
	}
	if !deprecateEOF {
		if e := cl.read(); e[0] != 0xfe {
			cl.t.Fatalf("no EOF after columns: %x", e)
		}
	}
	var rows []string
	for {
		r := cl.read()
		if r[0] == 0xfe && len(r) < 9 {
			if deprecateEOF != (len(r) == 7) {
				cl.t.Fatalf("result-set terminator %x for deprecateEOF=%v", r, deprecateEOF)
			}
			break
		}
		var vals []string
		for len(r) > 0 {
			v, rest, ok := lenencRead(r)
			if !ok {
				v = "NULL"
			}
			vals, r = append(vals, v), rest
		}
		rows = append(rows, strings.Join(vals, "|"))
	}
	return strings.Join(cols, ",") + ":" + strings.Join(rows, ";")
}

func TestAcceptedLoginAnswersFromTheCatalogue(t *testing.T) {
	e, sink := start(t, Config{Keys: testKeys(t), AcceptLogins: true})
	cl := login(t, e, clientCaps)
	checks := []struct{ q, want string }{
		{"select @@version_comment limit 1", "@@version_comment:(Ubuntu)"},
		{"SELECT VERSION(), USER(), DATABASE()", "VERSION(),USER(),DATABASE():8.0.40-0ubuntu0.22.04.1|root@127.0.0.1|appdb"},
		{"SELECT @@session.auto_increment_increment AS auto_increment_increment, @@hostname", "auto_increment_increment,@@hostname:1|srv-prod-01"},
		{"show databases", "Database:information_schema;appdb;mysql;performance_schema;sys"},
		{"show tables", "Tables_in_appdb:customers;invoices;orders;sessions;users"},
		{"show variables like 'secure_file%'", "Variable_name,Value:secure_file_priv|/var/lib/mysql-files/"},
		{"show grants", "Grants for root@%:GRANT USAGE ON *.* TO `root`@`%`;GRANT SELECT, INSERT, UPDATE, DELETE ON `appdb`.* TO `root`@`%`"},
		{"select * from users", "ERR 1142 42000 SELECT command denied to user 'root'@'127.0.0.1' for table 'users'"},
		{"SELECT user, authentication_string FROM mysql.user", "ERR 1142 42000 SELECT command denied to user 'root'@'127.0.0.1' for table 'user'"},
		{"insert into users values (1)", "ERR 1044 42000 Access denied for user 'root'@'127.0.0.1' to database 'appdb'"},
		{"select nosuch", "ERR 1054 42S22 Unknown column 'nosuch' in 'field list'"},
		{"selec 1", "ERR 1064 42000 You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near 'selec 1' at line 1"},
		{"use nosuch", "ERR 1049 42000 Unknown database 'nosuch'"},
		{"use mysql", "OK"},
		{"select database()", "database():mysql"},
		{"SET NAMES utf8mb4", "OK"},
	}
	for _, c := range checks {
		if got := cl.command(comQuery, c.q, false); got != c.want {
			t.Errorf("%q:\n got %q\nwant %q", c.q, got, c.want)
		}
	}
	if got := cl.command(comPing, "", false); got != "OK" {
		t.Errorf("ping: %q", got)
	}
	if got := cl.command(comInitDB, "appdb", false); got != "OK" {
		t.Errorf("init db: %q", got)
	}
	cl.seq = 0
	cl.write([]byte{comQuit})
	if c := sink.closed(t); c.Detail["reason"] != "client_quit" {
		t.Errorf("close: %v", c.Detail)
	}
	a := sink.kind(event.KindAuthAttempt)
	if len(a) != 1 || a[0].Detail["accepted"] != "true" || a[0].Detail["password"] != "toor" || a[0].Detail["stage"] != "accepted" {
		t.Fatalf("auth: %v", a)
	}
	// The login is recorded before any query.
	var queries int
	seenAuth := false
	sink.mu.Lock()
	for _, ev := range sink.evs {
		switch {
		case ev.Kind == event.KindAuthAttempt:
			seenAuth = true
		case ev.Kind == event.KindSessionInput && ev.Detail["command"] == "query":
			queries++
			if !seenAuth {
				t.Errorf("query %q recorded before the login", ev.Detail["query"])
			}
		}
	}
	sink.mu.Unlock()
	if queries != len(checks) {
		t.Errorf("%d queries recorded, want %d", queries, len(checks))
	}
}

// A password planted elsewhere lets in who found it, and nobody else.
func TestAPlantedPasswordIsLetIn(t *testing.T) {
	for _, c := range []struct {
		user, pw string
		ok       bool
	}{{"app", "the-planted-one", true}, {"app", "another", false}, {"app", "", false}, {"root", "the-planted-one", false}, {"none", "", false}} {
		e, sink := start(t, Config{Keys: testKeys(t), AcceptCredentials: map[string]string{"app": "the-planted-one", "none": ""}})
		if e.cfg.MaxInputBytes != 1<<20 {
			t.Errorf("%d bytes for one who may log in", e.cfg.MaxInputBytes)
		}
		cl := dial(t, e)
		cl.startTLS(t)
		var scramble []byte
		if c.pw != "" {
			scramble = scrambleSHA2(c.pw, cl.nonce)
		}
		cl.write(cl.response(clientCaps, c.user, pluginCachingSHA2, scramble))
		p := cl.read()
		if c.pw != "" {
			cl.write(append([]byte(c.pw), 0))
			p = cl.read()
		}
		if ok := p[0] == 0; ok != c.ok {
			t.Errorf("%s %q: %v", c.user, c.pw, p)
		}
		if c.ok {
			if got := cl.command(comQuery, "select user()", false); got != "user():app@127.0.0.1" {
				t.Errorf("logged in as %q", got)
			}
		}
		cl.c.Close()
		if got := sink.auth(t); got["accepted"] != strconv.FormatBool(c.ok) {
			t.Errorf("record: %v", got)
		}
	}
}

// A client can say that it has a password and then send an empty one.
func TestAnEmptyPasswordIsNeverAPlantedOne(t *testing.T) {
	e, _ := start(t, Config{Keys: testKeys(t), AcceptCredentials: map[string]string{"none": ""}})
	for _, user := range []string{"none", "unlisted"} {
		cl := dial(t, e)
		cl.startTLS(t)
		cl.write(cl.response(clientCaps, user, pluginCachingSHA2, scrambleSHA2("x", cl.nonce)))
		cl.read()
		cl.write([]byte{0})
		if p := cl.read(); p[0] != 0xff {
			t.Errorf("%s is let in: %v", user, p)
		}
	}
}

func TestDeprecateEOFClients(t *testing.T) {
	e, _ := start(t, Config{Keys: testKeys(t), AcceptLogins: true})
	cl := login(t, e, clientCaps|clientDeprecateEOF)
	if got := cl.command(comQuery, "select 1, 'a', NULL", true); got != "1,'a',NULL:1|a|NULL" {
		t.Errorf("%q", got)
	}
}

// What attackers do once in: write a web shell or a UDF library, call or
// create a UDF, read files. Refused as a server with secure_file_priv and
// no UDF library refuses it, and recorded with what it aimed at.
func TestAttackerStatementsAreRecordedAndRefused(t *testing.T) {
	e, sink := start(t, Config{Keys: testKeys(t), AcceptLogins: true})
	cl := login(t, e, clientCaps)
	cases := []struct{ q, want, reason, key, value string }{
		{"select '<?php system($_GET[c]); ?>' into outfile '/var/www/html/c.php'", "ERR 1290 HY000 The MySQL server is running with the --secure-file-priv option so it cannot execute this statement", "mysql_webroot_write", "path", "/var/www/html/c.php"},
		{"select 0x7f454c46 into dumpfile '/usr/lib/mysql/plugin/udf.so'", "ERR 1290 HY000 The MySQL server is running with the --secure-file-priv option so it cannot execute this statement", "mysql_file_write", "path", "/usr/lib/mysql/plugin/udf.so"},
		{"create function sys_exec returns integer soname 'udf.so'", "ERR 1126 HY000 Can't open shared library 'udf.so' (errno: 2 cannot open shared object file: No such file or directory)", "mysql_udf", "library", "udf.so"},
		{"select sys_exec('id')", "ERR 1305 42000 FUNCTION appdb.sys_exec does not exist", "mysql_udf", "function", "sys_exec"},
		{"select load_file('/etc/shadow')", "load_file('/etc/shadow'):NULL", "mysql_file_read", "path", "/etc/shadow"},
		{"load data local infile '/etc/passwd' into table t", "ERR 3948 42000 Loading local data is disabled; this must be enabled on both the client and server sides", "mysql_file_read", "path", "/etc/passwd"},
	}
	for _, c := range cases {
		if got := cl.command(comQuery, c.q, false); got != c.want {
			t.Errorf("%q:\n got %q\nwant %q", c.q, got, c.want)
		}
	}
	denied := sink.kind(event.KindRequestDenied)
	if len(denied) != len(cases) {
		t.Fatalf("%d denials, want %d", len(denied), len(cases))
	}
	for i, c := range cases {
		if d := denied[i].Detail; d["reason"] != c.reason || d[c.key] != c.value {
			t.Errorf("%q recorded as %v", c.q, d)
		}
	}
}

func TestQueryLimit(t *testing.T) {
	e, sink := start(t, Config{Keys: testKeys(t), AcceptLogins: true, MaxQueries: 3})
	cl := login(t, e, clientCaps)
	for i := 0; i < 3; i++ {
		cl.command(comPing, "", false)
	}
	if got := cl.command(comPing, "", false); got != "ERR 1040 08004 Too many connections" {
		t.Errorf("%q", got)
	}
	if c := sink.closed(t); c.Detail["reason"] != "query_limit" {
		t.Errorf("close: %v", c.Detail)
	}
}
