package telnetpot

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/persona"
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

func (m *memSink) all() []event.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]event.Event(nil), m.evs...)
}

func (m *memSink) kind(k event.Kind) []event.Event {
	var out []event.Event
	for _, e := range m.all() {
		if e.Kind == k {
			out = append(out, e)
		}
	}
	return out
}

func (m *memSink) closed(t *testing.T) event.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c := m.kind(event.KindSessionClose); len(c) > 0 {
			return c[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no close recorded: %+v", m.all())
	return event.Event{}
}

func start(t *testing.T, cfg Config) (*Emulator, *memSink) {
	t.Helper()
	sink := &memSink{}
	cfg.Sink, cfg.Addr = sink, "127.0.0.1:0"
	if cfg.FailDelay == 0 {
		cfg.FailDelay = time.Millisecond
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

// client is a minimal Telnet client: it splits what the server sends into
// commands and text, and answers nothing unless told to.
type client struct {
	t    *testing.T
	c    net.Conn
	text bytes.Buffer
	cmds [][]byte
	raw  []byte
}

func connect(t *testing.T, e *Emulator) *client {
	t.Helper()
	c, err := net.Dial("tcp", e.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &client{t: t, c: c}
}

func (cl *client) send(b ...string) {
	cl.t.Helper()
	if _, err := cl.c.Write([]byte(strings.Join(b, ""))); err != nil {
		cl.t.Fatal(err)
	}
}

// expect reads until the text seen so far contains s, and returns the text
// up to and including it.
func (cl *client) expect(s string) string {
	cl.t.Helper()
	_ = cl.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 512)
	for !strings.Contains(cl.text.String(), s) {
		n, err := cl.c.Read(buf)
		cl.feed(buf[:n])
		if err != nil {
			cl.t.Fatalf("waiting for %q: %v; have %q", s, err, cl.text.String())
		}
	}
	all := cl.text.String()
	i := strings.Index(all, s) + len(s)
	cl.text.Reset()
	cl.text.WriteString(all[i:])
	return all[:i]
}

// rest reads until the server closes.
func (cl *client) rest() string {
	cl.t.Helper()
	_ = cl.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(cl.c)
	cl.feed(b)
	return cl.text.String()
}

func (cl *client) feed(b []byte) {
	cl.raw = append(cl.raw, b...)
	for len(cl.raw) > 0 {
		if cl.raw[0] != iac {
			cl.text.WriteByte(cl.raw[0])
			cl.raw = cl.raw[1:]
			continue
		}
		if len(cl.raw) < 2 {
			return
		}
		switch cl.raw[1] {
		case will, wont, doOpt, dont:
			if len(cl.raw) < 3 {
				return
			}
			cl.cmds = append(cl.cmds, append([]byte(nil), cl.raw[:3]...))
			cl.raw = cl.raw[3:]
		case sb:
			end := bytes.Index(cl.raw, []byte{iac, se})
			if end < 0 {
				return
			}
			cl.cmds = append(cl.cmds, append([]byte(nil), cl.raw[:end+2]...))
			cl.raw = cl.raw[end+2:]
		default:
			cl.cmds = append(cl.cmds, append([]byte(nil), cl.raw[:2]...))
			cl.raw = cl.raw[2:]
		}
	}
}

func (cl *client) sawCmd(c []byte) bool {
	for _, x := range cl.cmds {
		if bytes.Equal(x, c) {
			return true
		}
	}
	return false
}

func s(b ...byte) string { return string(b) }

func TestTheOpeningLooksLikeNetkitTelnetdOnUbuntu(t *testing.T) {
	e, _ := start(t, Config{})
	cl := connect(t, e)
	cl.expect("srv-prod-01 login: ")
	want := [][]byte{
		cmd(doOpt, optTTYPE), cmd(doOpt, optTSPEED), cmd(doOpt, optXDISPLOC), cmd(doOpt, optNewEnviron),
		cmd(will, optEcho), cmd(will, optSGA),
	}
	if len(cl.cmds) != len(want) {
		t.Fatalf("opening commands %v; want %v", cl.cmds, want)
	}
	for i := range want {
		if !bytes.Equal(cl.cmds[i], want[i]) {
			t.Errorf("command %d = %v; want %v", i, cl.cmds[i], want[i])
		}
	}
}

func TestALoginReachesTheSharedPersonaShell(t *testing.T) {
	e, sink := start(t, Config{AcceptCredentials: map[string]string{"deploy": "Winter2026!"}})
	cl := connect(t, e)
	cl.expect("login: ")
	cl.send("deploy\r\n")
	cl.expect("Password: ")
	cl.send("guess\r\n")
	cl.expect("Login incorrect\r\nsrv-prod-01 login: ")
	cl.send("deploy\r\n")
	cl.expect("Password: ")
	cl.send("Winter2026!\r\n")
	cl.expect("Welcome to Ubuntu 22.04.5 LTS")
	cl.expect("deploy@srv-prod-01:~$ ")
	cl.send("cat /etc/passwd\r\n")
	got := cl.expect("deploy@srv-prod-01:~$ ")
	want, _ := persona.Shell{Hostname: "srv-prod-01", Username: "deploy"}.Respond("cat /etc/passwd")
	if !strings.Contains(got, strings.ReplaceAll(want, "\n", "\r\n")) {
		t.Errorf("cat /etc/passwd over telnet:\n%q\nwant the persona's\n%q", got, want)
	}
	cl.send("exit\r\n")
	cl.rest()

	auth := sink.kind(event.KindAuthAttempt)
	if len(auth) != 2 || auth[0].Detail["password"] != "guess" || auth[0].Detail["accepted"] != "false" ||
		auth[1].Detail["password"] != "Winter2026!" || auth[1].Detail["accepted"] != "true" || auth[1].Detail["user"] != "deploy" {
		t.Errorf("auth records: %+v", auth)
	}
	if sh := sink.kind(event.KindSessionShell); len(sh) != 1 || sh[0].Detail["user"] != "deploy" {
		t.Errorf("shell records: %+v", sh)
	}
	lines := sink.kind(event.KindSessionInput)
	if len(lines) != 2 || lines[0].Detail["line"] != "cat /etc/passwd" || lines[1].Detail["line"] != "exit" {
		t.Errorf("input records: %+v", lines)
	}
	if c := sink.closed(t); c.Detail["reason"] != "logout" || c.Service != Service {
		t.Errorf("close: %+v", c)
	}
	for _, ev := range sink.all() {
		if ev.Service != "telnet" || ev.SessionID != auth[0].SessionID {
			t.Errorf("record outside the session: %+v", ev)
		}
	}
}

func TestAcceptAfterAndMaxAttempts(t *testing.T) {
	e, sink := start(t, Config{AcceptAfter: 2})
	cl := connect(t, e)
	for i := 0; i < 2; i++ {
		cl.expect("login: ")
		cl.send("root\r\n")
		cl.expect("Password: ")
		cl.send("123456\r\n")
	}
	cl.expect("login: ")
	cl.send("root\r\n")
	cl.expect("Password: ")
	cl.send("admin\r\n")
	cl.expect("root@srv-prod-01:~$ ")
	if a := sink.kind(event.KindAuthAttempt); len(a) != 3 || a[2].Detail["accepted"] != "true" {
		t.Errorf("auth: %+v", a)
	}

	e2, sink2 := start(t, Config{MaxAttempts: 2})
	cl2 := connect(t, e2)
	for i := 0; i < 2; i++ {
		cl2.expect("login: ")
		cl2.send("admin\r\n")
		cl2.expect("Password: ")
		cl2.send("admin\r\n")
	}
	if out := cl2.rest(); !strings.Contains(out, "Maximum number of tries exceeded (2)") {
		t.Errorf("after the last try: %q", out)
	}
	if c := sink2.closed(t); c.Detail["reason"] != "login_retries_exceeded" {
		t.Errorf("close: %+v", c.Detail)
	}
	if sh := sink2.kind(event.KindSessionShell); len(sh) != 0 {
		t.Errorf("AcceptAfter 0 let someone in: %+v", sh)
	}
}

func TestTheLoginTimesOut(t *testing.T) {
	e, sink := start(t, Config{LoginTimeout: time.Second})
	cl := connect(t, e)
	cl.expect("login: ")
	if out := cl.rest(); !strings.Contains(out, "Login timed out after 1 seconds.") {
		t.Errorf("timeout text: %q", out)
	}
	if c := sink.closed(t); c.Detail["reason"] != "login_timeout" {
		t.Errorf("close: %+v", c.Detail)
	}
}

// TestTheEnvironmentIsRecordedNotObeyed: CVE-2026-24061 logged in as root
// by sending USER="-f root" through NEW-ENVIRON, which inetutils telnetd
// handed to login(1). The emulator records the attempt and still asks for a
// password.
func TestTheEnvironmentIsRecordedNotObeyed(t *testing.T) {
	e, sink := start(t, Config{})
	cl := connect(t, e)
	cl.expect("login: ")
	cl.send(s(iac, will, optNewEnviron), s(iac, will, optTTYPE))
	cl.send(s(iac, sb, optNewEnviron, sbIS, envVar), "USER", s(envValue), "-f root",
		s(envUserVar), "X", s(envEsc, envValue), "Y", s(envValue), "1", s(iac, se))
	cl.send(s(iac, sb, optTTYPE, sbIS), "XTERM-256COLOR", s(iac, se))
	cl.send("\r\n")
	cl.expect("login: ")
	if !cl.sawCmd([]byte{iac, sb, optNewEnviron, sbSEND, iac, se}) || !cl.sawCmd([]byte{iac, sb, optTTYPE, sbSEND, iac, se}) {
		t.Errorf("the server did not ask for the environment and terminal: %v", cl.cmds)
	}
	in := sink.kind(event.KindSessionInput)
	var user, x, term bool
	for _, ev := range in {
		switch {
		case ev.Detail["env_name"] == "USER" && ev.Detail["env_value"] == "-f root" && ev.Detail["protocol"] == "new-environ":
			user = true
		case ev.Detail["env_name"] == "X\x01Y" && ev.Detail["env_value"] == "1" && ev.Detail["env_kind"] == "uservar":
			x = true
		case ev.Detail["terminal_type"] == "XTERM-256COLOR":
			term = true
		}
	}
	if !user || !x || !term {
		t.Errorf("USER=%v escaped-uservar=%v ttype=%v in %+v", user, x, term, in)
	}
	if sh := sink.kind(event.KindSessionShell); len(sh) != 0 {
		t.Fatalf("USER=-f root logged in: %+v", sh)
	}
}

func TestNegotiationIsAnsweredOnceAndRefusedOtherwise(t *testing.T) {
	e, _ := start(t, Config{})
	cl := connect(t, e)
	cl.expect("login: ")
	before := len(cl.cmds)
	const optLinemode = 34
	cl.send(s(iac, doOpt, optEcho), s(iac, doOpt, optSGA), // replies to our WILLs: no answer
		s(iac, doOpt, optEcho),     // already agreed: no answer
		s(iac, doOpt, optLinemode), // not offered: WONT
		s(iac, will, optLinemode),  // not asked for: DONT
		s(iac, wont, optTTYPE),     // declining our DO: no answer
		s(iac, nop), s(iac, 246))   // NOP and AYT: nothing
	cl.send("x\r\n")
	echoed := cl.expect("Password: ")
	got := cl.cmds[before:]
	want := [][]byte{cmd(wont, optLinemode), cmd(dont, optLinemode)}
	if len(got) != len(want) || !bytes.Equal(got[0], want[0]) || !bytes.Equal(got[1], want[1]) {
		t.Errorf("replies %v; want exactly %v", got, want)
	}
	// With ECHO agreed, the username was echoed back before the prompt.
	if echoed != "x\r\nPassword: " {
		t.Errorf("after the username the server sent %q; want the echo, then the prompt", echoed)
	}
	cl.send(s(iac, dont, optEcho))
	cl.send("y\r\n")
	cl.expect("Login incorrect")
	if !cl.sawCmd(cmd(wont, optEcho)) {
		t.Errorf("DONT ECHO after agreeing was not acknowledged: %v", cl.cmds)
	}
}

func TestBytesThatAreNotTextSurviveIntoTheRecord(t *testing.T) {
	e, sink := start(t, Config{})
	cl := connect(t, e)
	cl.expect("login: ")
	// CR NUL ends a line (RFC 854); IAC IAC is a literal 0xFF; BS edits.
	cl.send("roo", s(0x08), "ot", "\r", s(0))
	cl.expect("Password: ")
	cl.send("p", s(iac, iac), "w\xfe", "\r\n")
	cl.expect("Login incorrect")
	a := sink.kind(event.KindAuthAttempt)
	if len(a) != 1 || a[0].Detail["user"] != "root" || a[0].Detail["password"] != "p\xffw\xfe" {
		t.Errorf("auth: %+v", a)
	}
}

func TestLimitsEndTheSession(t *testing.T) {
	for name, c := range map[string]struct {
		cfg    Config
		send   string
		reason string
	}{
		"line too long": {Config{MaxLineBytes: 16}, strings.Repeat("a", 64) + "\r\n", "session_input_line_too_long"},
		"budget":        {Config{MaxInputBytes: 256}, strings.Repeat("a", 1000), "session_input_budget_exhausted"},
		"ctrl-c":        {Config{}, "ro" + s(0x03), "client_interrupt"},
		"telnet IP":     {Config{}, "ro" + s(iac, ip), "client_interrupt"},
		"ctrl-d":        {Config{}, s(0x04), "client_closed"},
		"endless subnegotiation": {Config{MaxInputBytes: 8192},
			s(iac, sb, optTTYPE, sbIS) + strings.Repeat("Z", 10000), "session_input_budget_exhausted"},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			e, sink := start(t, c.cfg)
			cl := connect(t, e)
			cl.expect("login: ")
			cl.send(c.send)
			cl.rest()
			if got := sink.closed(t).Detail["reason"]; got != c.reason {
				t.Errorf("reason %q; want %q", got, c.reason)
			}
			if sh := sink.kind(event.KindSessionShell); len(sh) != 0 {
				t.Errorf("logged in: %+v", sh)
			}
		})
	}
}

func TestAPasswordCutOffIsStillRecorded(t *testing.T) {
	e, sink := start(t, Config{})
	cl := connect(t, e)
	cl.expect("login: ")
	cl.send("oracle\r\n")
	cl.expect("Password: ")
	cl.c.Close()
	sink.closed(t)
	a := sink.kind(event.KindAuthAttempt)
	if len(a) != 1 || a[0].Detail["user"] != "oracle" || a[0].Detail["incomplete"] != "true" {
		t.Errorf("auth: %+v", a)
	}
	if _, has := a[0].Detail["password"]; has {
		t.Errorf("an incomplete attempt carries a password: %+v", a[0].Detail)
	}
}

// fakeWire drives the Telnet layer without a socket.
type fakeWire struct {
	in  *bytes.Reader
	out bytes.Buffer
	n   int
}

func (f *fakeWire) Read(p []byte) (int, error)           { return f.in.Read(p) }
func (f *fakeWire) Write(p []byte) (int, error)          { return f.out.Write(p) }
func (f *fakeWire) WriteString(s string) error           { f.out.WriteString(s); return nil }
func (f *fakeWire) Record(event.Kind, map[string]string) { f.n++ }
func (f *fakeWire) Expire()                              {}

// FuzzTelnetLayer: any byte stream ends in a line or an error, never a panic
// or a hang, and never more records than the caps allow.
func FuzzTelnetLayer(f *testing.F) {
	for _, seed := range []string{
		"root\r\n",
		"a\r\x00b\n",
		s(iac, iac, 'x', '\n'),
		s(iac, will, optNewEnviron, iac, sb, optNewEnviron, sbIS, envVar) + "USER" + s(envValue) + "-f root" + s(iac, se) + "\n",
		s(iac, sb, optTTYPE, sbIS) + "vt100" + s(iac, se, '\r', '\n'),
		s(iac, sb, optNewEnviron, sbIS, envEsc),
		s(iac, sb, iac, iac, iac),
		s(iac, doOpt, 1, iac, dont, 1, iac, will, 99, iac, wont, 99),
		s(iac),
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		w := &fakeWire{in: bytes.NewReader(b)}
		c := newConn(w, 256)
		c.askedThem[optTTYPE], c.askedThem[optNewEnviron] = true, true
		for i := 0; i < len(b)+1; i++ {
			line, err := c.readLine(i%2 == 0)
			if len(line) > 256 {
				t.Fatalf("line of %d bytes past a 256-byte cap", len(line))
			}
			if err != nil {
				break
			}
		}
		if w.n > maxEnvVars+1+len(b) {
			t.Fatalf("%d records from %d bytes", w.n, len(b))
		}
	})
}

// TestThePasswordIsNotEchoed: with ECHO agreed the server echoes what the
// client types -- except the password, as login(1) does.
func TestThePasswordIsNotEchoed(t *testing.T) {
	e, _ := start(t, Config{})
	cl := connect(t, e)
	cl.expect("login: ")
	cl.send(s(iac, doOpt, optEcho), s(iac, doOpt, optSGA))
	cl.send("admin\r\n")
	if got := cl.expect("Password: "); got != "admin\r\nPassword: " {
		t.Fatalf("after the username: %q", got)
	}
	cl.send("hunter2\r\n")
	if got := cl.expect("Login incorrect"); strings.Contains(got, "hunter2") || got != "\r\nLogin incorrect" {
		t.Errorf("after the password the server sent %q", got)
	}
}
