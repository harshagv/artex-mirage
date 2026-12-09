package smtppot

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"go/parser"
	"go/token"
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

func start(t *testing.T, cfg Config) (*Emulator, *memSink) {
	t.Helper()
	sink := &memSink{}
	cfg.Sink, cfg.Addr = sink, "127.0.0.1:0"
	if cfg.AuthFailDelay == 0 {
		cfg.AuthFailDelay = time.Millisecond
	}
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
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func connect(t *testing.T, e *Emulator) *client {
	t.Helper()
	c, err := net.Dial("tcp", e.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	cl := &client{t, c, bufio.NewReader(c)}
	if g := cl.reply(); g != "220 srv-prod-01 ESMTP Postfix (Ubuntu)" {
		t.Fatalf("greeting %q", g)
	}
	return cl
}

// reply reads one reply, joining a multi-line one with "|".
func (cl *client) reply() string {
	cl.t.Helper()
	var lines []string
	for {
		l, err := cl.r.ReadString('\n')
		if err != nil {
			cl.t.Fatalf("reading reply after %q: %v", lines, err)
		}
		l = strings.TrimRight(l, "\r\n")
		lines = append(lines, l)
		if len(l) < 4 || l[3] != '-' {
			return strings.Join(lines, "|")
		}
	}
}

func (cl *client) send(s string) {
	cl.t.Helper()
	if _, err := cl.c.Write([]byte(s)); err != nil {
		cl.t.Fatal(err)
	}
}

func (cl *client) do(cmd string) string {
	cl.t.Helper()
	cl.send(cmd + "\r\n")
	return cl.reply()
}

func (cl *client) expectClosed() bool {
	_ = cl.c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := cl.r.ReadByte()
	return err != nil
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestDialogueLikeUbuntuPostfix(t *testing.T) {
	e, sink := start(t, Config{})
	cl := connect(t, e)
	want := "250-srv-prod-01|250-PIPELINING|250-SIZE 10240000|250-VRFY|250-ETRN|250-AUTH PLAIN LOGIN|250-ENHANCEDSTATUSCODES|250-8BITMIME|250-DSN|250-SMTPUTF8|250 CHUNKING"
	if got := cl.do("EHLO scanner.example"); got != want {
		t.Errorf("EHLO without TLS:\n got %s\nwant %s", got, want)
	}
	for cmd, want := range map[string]string{
		"HELO":                          "501 Syntax: HELO hostname",
		"HELO x":                        "250 srv-prod-01",
		"NOOP":                          "250 2.0.0 Ok",
		"RSET":                          "250 2.0.0 Ok",
		"EXPN root":                     "502 5.5.2 Error: command not recognized",
		"HELP":                          "502 5.5.2 Error: command not recognized",
		"RCPT TO:<root>":                "503 5.5.1 Error: need MAIL command",
		"DATA":                          "503 5.5.1 Error: need MAIL command",
		"VRFY root":                     "252 2.0.0 root",
		"VRFY <deploy@srv-prod-01>":     "252 2.0.0 deploy@srv-prod-01",
		"VRFY nosuch":                   "550 5.1.1 <nosuch>: Recipient address rejected: User unknown in local recipient table",
		"VRFY":                          "501 5.5.4 Syntax: VRFY address",
		"STARTTLS":                      "502 5.5.2 Error: command not recognized", // no TLS configured
		"ETRN example.com":              "459 4.7.1 <example.com>: service unavailable",
		"MAIL FROM:<a@b> SIZE=99999999": "552 5.3.4 Message size exceeds fixed limit",
		"MAIL FROM:<a@b> FOO=1":         "555 5.5.4 Unsupported option: FOO=1",
		"MAIL TO:<a@b>":                 "501 5.5.4 Syntax: MAIL FROM:<address>",
	} {
		if got := cl.do(cmd); got != want {
			t.Errorf("%q: %q, want %q", cmd, got, want)
		}
	}
	if got := cl.do("QUIT"); got != "221 2.0.0 Bye" || !cl.expectClosed() {
		t.Errorf("QUIT: %q", got)
	}
	if r := sink.closed(t).Detail["reason"]; r != "client_quit" {
		t.Errorf("close reason %q", r)
	}

	// An HTTP client that found port 25.
	cl = connect(t, e)
	if got := cl.do("GET / HTTP/1.1"); got != "221 2.7.0 Error: I can break rules, too. Goodbye." || !cl.expectClosed() {
		t.Errorf("GET: %q", got)
	}
}

func TestLocalMailIsHashedAndRelayIsRefused(t *testing.T) {
	e, sink := start(t, Config{})
	cl := connect(t, e)
	cl.do("EHLO x")
	if got := cl.do("MAIL FROM:<attacker@203.0.113.9>"); got != "250 2.1.0 Ok" {
		t.Fatalf("MAIL: %q", got)
	}
	if got := cl.do("MAIL FROM:<x@y>"); got != "503 5.5.1 Error: nested MAIL command" {
		t.Errorf("nested MAIL: %q", got)
	}
	// In order: the recorded recipients and relay attempts follow it.
	for _, tc := range [][2]string{
		{"<victim@example.com>", "554 5.7.1 <victim@example.com>: Relay access denied"},
		{"<nobody@srv-prod-01>", "550 5.1.1 <nobody@srv-prod-01>: Recipient address rejected: User unknown in local recipient table"},
		{"<root@srv-prod-01>", "250 2.1.5 Ok"},
		{"postmaster@localhost", "250 2.1.5 Ok"}, // brackets optional; postmaster is an alias
		{"<a b@c>", "501 5.1.3 Bad recipient address syntax"},
		{"<deploy@[198.51.100.1]>", "554 5.7.1 <deploy@[198.51.100.1]>: Relay access denied"},
	} {
		if got := cl.do("RCPT TO:" + tc[0]); got != tc[1] {
			t.Errorf("RCPT %s: %q, want %q", tc[0], got, tc[1])
		}
	}
	body := "Subject: urgent\r\nFrom: ceo@srv-prod-01\r\nX-Mailer: spam-o-matic\r\n\r\n..leading dot\r\nhello\r\n"
	unstuffed := "Subject: urgent\r\nFrom: ceo@srv-prod-01\r\nX-Mailer: spam-o-matic\r\n\r\n.leading dot\r\nhello\r\n"
	if got := cl.do("DATA"); got != "354 End data with <CR><LF>.<CR><LF>" {
		t.Fatalf("DATA: %q", got)
	}
	cl.send(body + ".\r\n")
	got := cl.reply()
	if !regexp.MustCompile(`^250 2\.0\.0 Ok: queued as [0-9A-F]{10}$`).MatchString(got) {
		t.Fatalf("end of data: %q", got)
	}
	msgs := sink.kind(event.KindMailMessage)
	if len(msgs) != 1 {
		t.Fatalf("%d messages recorded", len(msgs))
	}
	sum := sha256.Sum256([]byte(unstuffed))
	d := msgs[0].Detail
	if d["sha256"] != hex.EncodeToString(sum[:]) || d["bytes"] != strconv.Itoa(len(unstuffed)) {
		t.Errorf("hash %s bytes %s; want the dot-unstuffed message", d["sha256"], d["bytes"])
	}
	if d["header.subject"] != "urgent" || d["header.x-mailer"] != "spam-o-matic" || d["rcpt_to"] != "root@srv-prod-01,postmaster@localhost" ||
		d["mail_from"] != "attacker@203.0.113.9" || d["queue_id"] != strings.TrimPrefix(got, "250 2.0.0 Ok: queued as ") || d["transport"] != "DATA" {
		t.Errorf("message record: %v", d)
	}
	if _, ok := d["body"]; ok {
		t.Error("the message body was kept")
	}
	relays := sink.kind(event.KindRequestDenied)
	if len(relays) != 2 || relays[0].Detail["reason"] != "smtp_relay_denied" || relays[0].Detail["recipient"] != "victim@example.com" {
		t.Errorf("relay records: %v", relays)
	}
	// VRFY on a foreign address asks; it does not try to relay.
	cl.do("VRFY someone@example.org")
	if n := len(sink.kind(event.KindRequestDenied)); n != 2 {
		t.Errorf("VRFY recorded as relay (%d records)", n)
	}
}

// TestThereIsNoWayToSendMail holds "never relays, never delivers" in the
// source: the package has no code that opens a connection or resolves a
// name. A relay would need one of these.
func TestThereIsNoWayToSendMail(t *testing.T) {
	forbiddenImports := map[string]bool{"net/smtp": true, "net/http": true, "os/exec": true}
	forbidden := regexp.MustCompile(`\b(Dial[A-Za-z]*|Lookup[A-Za-z]*|ResolveTCPAddr|Resolver)\b`)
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

func TestBareLFTerminatorIsRecorded(t *testing.T) {
	e, sink := start(t, Config{})
	cl := connect(t, e)
	cl.do("MAIL FROM:<>") // null sender, no HELO needed (smtpd_helo_required=no)
	cl.do("RCPT TO:<root>")
	cl.do("DATA")
	cl.send("Subject: s\r\n\r\nbody\n.\n")
	if got := cl.reply(); !strings.HasPrefix(got, "250 2.0.0 Ok: queued as ") {
		t.Fatalf("%q", got)
	}
	if d := sink.kind(event.KindMailMessage)[0].Detail; d["bare_lf_terminator"] != "true" || d["mail_from"] != "" {
		t.Errorf("record: %v", d)
	}
}

func TestMessageSizeIsCapped(t *testing.T) {
	e, sink := start(t, Config{MaxMessageBytes: 1000})
	cl := connect(t, e)
	cl.do("MAIL FROM:<a@b>")
	cl.do("RCPT TO:<root>")
	cl.do("DATA")
	cl.send(strings.Repeat("x", 3000) + "\r\n.\r\n")
	if got := cl.reply(); got != "552 5.3.4 Message size exceeds fixed limit" {
		t.Fatalf("%q", got)
	}
	d := sink.kind(event.KindMailMessage)[0].Detail
	if d["truncated"] != "true" || d["bytes"] != "1000" || d["queue_id"] != "" {
		t.Errorf("record: %v", d)
	}
	// The session is still in step: a new transaction works.
	if got := cl.do("MAIL FROM:<a@b>"); got != "250 2.1.0 Ok" {
		t.Errorf("after 552: %q", got)
	}
}

func TestBDAT(t *testing.T) {
	e, sink := start(t, Config{})
	cl := connect(t, e)
	cl.send("BDAT 5\r\nhello")
	if got := cl.reply(); got != "503 5.5.1 Error: need MAIL command" {
		t.Errorf("BDAT first: %q", got)
	}
	// The refused chunk was read past: the next command is a command.
	cl.do("MAIL FROM:<a@b>")
	cl.do("RCPT TO:<deploy>")
	cl.send("BDAT 7\r\nSubject")
	if got := cl.reply(); got != "250 2.0.0 Ok: 7 bytes" {
		t.Fatalf("chunk: %q", got)
	}
	cl.send("BDAT 8 LAST\r\n: hi\r\n\r\n")
	if got := cl.reply(); !strings.HasPrefix(got, "250 2.0.0 Ok: queued as ") {
		t.Fatalf("last: %q", got)
	}
	sum := sha256.Sum256([]byte("Subject: hi\r\n\r\n"))
	d := sink.kind(event.KindMailMessage)[0].Detail
	if d["sha256"] != hex.EncodeToString(sum[:]) || d["transport"] != "BDAT" || d["header.subject"] != "hi" {
		t.Errorf("record: %v", d)
	}
	if got := cl.do("BDAT x"); got != "501 5.5.4 Syntax: BDAT count [LAST]" {
		t.Errorf("bad BDAT: %q", got)
	}
}

func TestAuthIsRecordedAndAlwaysFails(t *testing.T) {
	e, sink := start(t, Config{})
	cl := connect(t, e)
	if got := cl.do("AUTH PLAIN " + b64("\x00admin\x00Winter2026!")); got != "503 5.5.1 Error: send HELO/EHLO first" {
		t.Errorf("AUTH before EHLO: %q", got)
	}
	cl.do("EHLO x")
	fail := "535 5.7.8 Error: authentication failed: authentication failure"
	if got := cl.do("AUTH PLAIN " + b64("\x00admin\x00Winter2026!")); got != fail {
		t.Errorf("PLAIN: %q", got)
	}
	if got := cl.do("AUTH PLAIN"); got != "334 " {
		t.Fatalf("PLAIN challenge: %q", got)
	}
	if got := cl.do(b64("boss\x00info\x00hunter2")); got != fail {
		t.Errorf("PLAIN continued: %q", got)
	}
	if got := cl.do("AUTH LOGIN"); got != "334 VXNlcm5hbWU6" {
		t.Fatalf("LOGIN: %q", got)
	}
	if got := cl.do(b64("mailer")); got != "334 UGFzc3dvcmQ6" {
		t.Fatalf("LOGIN user: %q", got)
	}
	if got := cl.do(b64("p@ss")); got != fail {
		t.Errorf("LOGIN: %q", got)
	}
	cl.do("AUTH LOGIN")
	if got := cl.do("*"); got != "501 5.7.0 Authentication aborted" {
		t.Errorf("abort: %q", got)
	}
	cl.do("AUTH LOGIN")
	if got := cl.do("!!!"); got != "501 5.5.2 Cannot decode response" {
		t.Errorf("bad base64: %q", got)
	}
	if got := cl.do("AUTH CRAM-MD5"); got != "535 5.7.8 Error: authentication failed: Invalid authentication mechanism" {
		t.Errorf("CRAM-MD5: %q", got)
	}
	cl.do("AUTH PLAIN " + b64("only-one-part"))

	a := sink.kind(event.KindAuthAttempt)
	if len(a) != 4 {
		t.Fatalf("%d auth records", len(a))
	}
	for i, want := range [][3]string{{"smtp-plain", "admin", "Winter2026!"}, {"smtp-plain", "info", "hunter2"}, {"smtp-login", "mailer", "p@ss"}} {
		d := a[i].Detail
		if d["scheme"] != want[0] || d["user"] != want[1] || d["password"] != want[2] || d["accepted"] != "false" {
			t.Errorf("auth %d: %v", i, d)
		}
	}
	if a[1].Detail["authzid"] != "boss" {
		t.Errorf("authzid: %v", a[1].Detail)
	}
	if a[3].Detail["malformed"] != "true" {
		t.Errorf("malformed: %v", a[3].Detail)
	}
	// Credentials never land in an input record.
	for _, ev := range sink.kind(event.KindSessionInput) {
		for _, v := range ev.Detail {
			if strings.Contains(v, b64("\x00admin\x00Winter2026!")) || strings.Contains(v, "Winter2026") || strings.Contains(v, b64("p@ss")) {
				t.Errorf("credential in an input record: %v", ev.Detail)
			}
		}
	}
}

func TestDisableAuth(t *testing.T) {
	e, _ := start(t, Config{DisableAuth: true})
	cl := connect(t, e)
	if got := cl.do("EHLO x"); strings.Contains(got, "AUTH") {
		t.Errorf("AUTH offered: %s", got)
	}
	if got := cl.do("AUTH PLAIN AAAA"); got != "503 5.5.1 Error: authentication not enabled" {
		t.Errorf("%q", got)
	}
}

func TestStartTLS(t *testing.T) {
	cfg, err := Snakeoil("", "srv-prod-01")
	if err != nil {
		t.Fatal(err)
	}
	e, sink := start(t, Config{TLS: cfg})
	cl := connect(t, e)
	if got := cl.do("EHLO x"); !strings.Contains(got, "|250-STARTTLS|250-AUTH PLAIN LOGIN|") {
		t.Errorf("EHLO: %s", got)
	}
	if got := cl.do("STARTTLS now"); got != "501 5.5.4 Syntax: STARTTLS" {
		t.Errorf("STARTTLS with argument: %q", got)
	}
	// The injection: a command pipelined after STARTTLS, in plaintext.
	cl.send("STARTTLS\r\nRSET\r\n")
	if got := cl.reply(); got != "220 2.0.0 Ready to start TLS" {
		t.Fatalf("STARTTLS: %q", got)
	}
	tc := tls.Client(cl.c, &tls.Config{InsecureSkipVerify: true, ServerName: "mail.target"})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if cn := tc.ConnectionState().PeerCertificates[0].Subject.CommonName; cn != "srv-prod-01" {
		t.Errorf("certificate CN %q", cn)
	}
	cl.c, cl.r = tc, bufio.NewReader(tc)
	// The pipelined RSET was discarded, not executed over TLS: the first
	// reply on the TLS channel answers EHLO.
	got := cl.do("EHLO x")
	if !strings.HasPrefix(got, "250-srv-prod-01") || strings.Contains(got, "STARTTLS") {
		t.Errorf("EHLO over TLS: %s", got)
	}
	if got := cl.do("STARTTLS"); got != "554 5.5.1 Error: TLS already active" {
		t.Errorf("second STARTTLS: %q", got)
	}
	cl.do("AUTH PLAIN " + b64("\x00it\x00overtls"))

	var inj []event.Event
	for _, ev := range sink.kind(event.KindRequestDenied) {
		if ev.Detail["reason"] == "starttls_pipelined_input_discarded" {
			inj = append(inj, ev)
		}
	}
	if len(inj) != 1 || inj[0].Detail["sample"] != "RSET\r\n" || inj[0].Detail["bytes"] != "6" {
		t.Errorf("injection record: %v", inj)
	}
	var est event.Event
	for _, ev := range sink.kind(event.KindSessionInput) {
		if ev.Detail["tls"] == "established" {
			est = ev
		}
		if ev.Detail["command"] == "RSET" {
			t.Error("the pipelined RSET was executed")
		}
	}
	if est.Detail["sni"] != "mail.target" || !strings.HasPrefix(est.Detail["tls_version"], "TLS 1.") || est.Detail["cipher"] == "" {
		t.Errorf("TLS record: %v", est.Detail)
	}
	if a := sink.kind(event.KindAuthAttempt); len(a) != 1 || a[0].Detail["password"] != "overtls" {
		t.Errorf("auth over TLS: %v", a)
	}

	// A client that says STARTTLS and then sends no TLS.
	cl2 := connect(t, e)
	cl2.do("STARTTLS")
	cl2.send("this is not a ClientHello\r\n")
	if !cl2.expectClosed() {
		t.Error("a failed handshake left the session open")
	}
}

func TestLimits(t *testing.T) {
	if _, err := New(Config{Addr: "127.0.0.1:0", MaxErrors: -1}); err == nil {
		t.Error("negative limit accepted")
	}
	e, sink := start(t, Config{MaxErrors: 3, MaxRecipients: 2, MaxMessages: 1})
	cl := connect(t, e)
	cl.do("MAIL FROM:<a@b>")
	cl.do("RCPT TO:<root>")
	cl.do("RCPT TO:<deploy>")
	if got := cl.do("RCPT TO:<bin>"); got != "452 4.5.3 Error: too many recipients" {
		t.Errorf("recipients: %q", got)
	}
	cl.do("DATA")
	cl.send("x\r\n.\r\n")
	cl.reply()
	if got := cl.do("MAIL FROM:<a@b>"); got != "421 4.7.0 srv-prod-01 Error: too many messages from 127.0.0.1" || !cl.expectClosed() {
		t.Errorf("messages: %q", got)
	}

	cl = connect(t, e)
	cl.do("BOGUS1")
	cl.do("BOGUS2")
	if got := cl.do("BOGUS3"); got != "502 5.5.2 Error: command not recognized|421 4.7.0 srv-prod-01 Error: too many errors" {
		// The 421 arrives as its own reply line after the 502.
		if got != "502 5.5.2 Error: command not recognized" || cl.reply() != "421 4.7.0 srv-prod-01 Error: too many errors" {
			t.Errorf("errors: %q", got)
		}
	}
	if !cl.expectClosed() {
		t.Error("not closed after the error limit")
	}
	reasons := map[string]bool{}
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end) && len(reasons) < 2; time.Sleep(10 * time.Millisecond) {
		for _, c := range sink.kind(event.KindSessionClose) {
			reasons[c.Detail["reason"]] = true
		}
	}
	if !reasons["message_limit"] || !reasons["too_many_errors"] {
		t.Errorf("close reasons %v", reasons)
	}

	// An over-long line is refused and the session goes on.
	e2, sink2 := start(t, Config{})
	cl = connect(t, e2)
	if got := cl.do("NOOP " + strings.Repeat("a", 5000)); got != "500 5.5.2 Error: bad syntax" {
		t.Errorf("long line: %q", got)
	}
	if got := cl.do("NOOP"); got != "250 2.0.0 Ok" {
		t.Errorf("after a long line: %q", got)
	}
	if pe := sink2.kind(event.KindProtocolError); len(pe) != 1 || pe[0].Detail["error"] != "line_too_long" {
		t.Errorf("protocol errors: %v", pe)
	}
}

func TestSnakeoilPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "smtp-snakeoil.pem")
	a, err := Snakeoil(path, "mx-host")
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("file %v, mode %v", err, st.Mode())
	}
	b, err := Snakeoil(path, "mx-host")
	if err != nil {
		t.Fatal(err)
	}
	if string(a.Certificates[0].Certificate[0]) != string(b.Certificates[0].Certificate[0]) {
		t.Error("the certificate changed between loads")
	}
	cert, err := x509.ParseCertificate(a.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "mx-host" || cert.Issuer.CommonName != "mx-host" ||
		!cert.NotBefore.Before(time.Now().AddDate(0, 0, -30)) || cert.NotAfter.Sub(cert.NotBefore) < 9*365*24*time.Hour {
		t.Errorf("certificate: subject %v, %v to %v", cert.Subject, cert.NotBefore, cert.NotAfter)
	}
	if err := os.WriteFile(path, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Snakeoil(path, "mx-host"); err == nil {
		t.Error("a corrupt certificate file was accepted")
	}
}

func FuzzParsePath(f *testing.F) {
	for _, s := range []string{"FROM:<a@b> SIZE=1", "TO:root", "FROM:<>", "TO:<a b@c>", "from:  <x@[1.2.3.4]> BODY=8BITMIME"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, arg string) {
		for _, kw := range []string{"FROM:", "TO:"} {
			addr, _, ok := parsePath(arg, kw)
			if ok && (len(addr) > 255 || strings.ContainsAny(addr, " \t<>\"\\,;") || strings.Count(addr, "@") > 1) {
				t.Fatalf("parsePath(%q) accepted %q", arg, addr)
			}
		}
	})
}
