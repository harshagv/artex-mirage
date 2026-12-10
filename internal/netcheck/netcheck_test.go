package netcheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func opErr(errno syscall.Errno) error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: errno}}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestClassifyAndJudge(t *testing.T) {
	for _, c := range []struct {
		err      error
		outcome  string
		isolated bool
		closed   bool
	}{
		{opErr(syscall.ENETUNREACH), OutcomeNetUnreach, true, false},
		{opErr(syscall.EHOSTUNREACH), OutcomeHostUnreach, true, false},
		// A timeout could be a filter hiding a listener: not "closed".
		{&net.OpError{Op: "dial", Err: timeoutErr{}}, OutcomeTimeout, true, false},
		{fmt.Errorf("dial: %w", context.DeadlineExceeded), OutcomeTimeout, true, false},
		// A host answered: the packet got through, so this is not isolation,
		// and it is the one outcome that shows nothing listens.
		{opErr(syscall.ECONNREFUSED), OutcomeRefused, false, true},
		{errors.New("something else"), OutcomeOtherError, false, false},
	} {
		got := Classify(c.err)
		if got != c.outcome {
			t.Errorf("Classify(%v) = %s, want %s", c.err, got, c.outcome)
		}
		if Judge(ExpectIsolated, got) != c.isolated {
			t.Errorf("isolated judged %v for %s", !c.isolated, got)
		}
		if Judge(ExpectClosed, got) != c.closed {
			t.Errorf("closed judged %v for %s", !c.closed, got)
		}
		if Judge(ExpectReach, got) {
			t.Errorf("reach judged true for %s", got)
		}
	}
	if !Judge(ExpectReach, OutcomeConnected) || Judge(ExpectIsolated, OutcomeConnected) || Judge(ExpectClosed, OutcomeConnected) {
		t.Error("connected is judged wrongly")
	}
	if Judge("sideways", OutcomeConnected) {
		t.Error("an unknown expectation passed")
	}
}

func hosts(t *testing.T, body string) string {
	p := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTargetsNeverIncludeExternalInfrastructure(t *testing.T) {
	h := hosts(t, "127.0.0.1 localhost\n192.168.65.254\thost.docker.internal # gateway\n")
	ok := map[string]string{
		"172.30.4.10:8823": ExpectIsolated,
		"10.1.2.3:22":      ExpectReach,
		"127.0.0.1:9":      ExpectReach,
		"[fd00::1]:80":     ExpectIsolated,
		"203.0.113.10:443": ExpectIsolated,
		"192.0.2.1:80":     ExpectIsolated,
		"198.51.100.7:80":  ExpectIsolated,
		"host-gateway:999": ExpectIsolated,
	}
	for addr, expect := range ok {
		if _, err := Target(Check{Addr: addr, Expect: expect}, h); err != nil {
			t.Errorf("%s (%s): %v", addr, expect, err)
		}
	}
	if ap, _ := Target(Check{Addr: "host-gateway:999", Expect: ExpectIsolated}, h); ap.String() != "192.168.65.254:999" {
		t.Errorf("host-gateway resolved to %s", ap)
	}
	refused := map[string]string{
		"1.1.1.1:443":          ExpectIsolated, // public
		"8.8.8.8:53":           ExpectReach,
		"203.0.113.10:443":     ExpectReach, // documentation, only for isolation
		"169.254.169.254:80":   ExpectIsolated,
		"100.64.0.1:80":        ExpectIsolated,
		"example.com:80":       ExpectIsolated, // a name, never resolved
		"localhost:80":         ExpectReach,
		"172.30.4.10":          ExpectIsolated, // no port
		"0.0.0.0:80":           ExpectIsolated,
		"[2606:4700::1111]:53": ExpectIsolated,
	}
	for addr, expect := range refused {
		if _, err := Target(Check{Addr: addr, Expect: expect}, h); !errors.Is(err, ErrRefusedTarget) {
			t.Errorf("%s (%s) was not refused: %v", addr, expect, err)
		}
	}
	if _, err := Target(Check{Addr: "host-gateway:1", Expect: ExpectIsolated}, hosts(t, "127.0.0.1 localhost\n")); !errors.Is(err, ErrRefusedTarget) {
		t.Errorf("host-gateway with no hosts entry: %v", err)
	}
}

func TestPlanValidation(t *testing.T) {
	h := hosts(t, "")
	good := Plan{From: "A", Checks: []Check{{Name: "a", Addr: "10.0.0.1:1", Expect: ExpectReach}, {Name: "r", Expect: ExpectNoDefaultRoute}}}
	if err := good.Validate(h); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]Plan{
		"no from":       {Checks: good.Checks},
		"no checks":     {From: "A"},
		"duplicate":     {From: "A", Checks: []Check{good.Checks[0], good.Checks[0]}},
		"unnamed":       {From: "A", Checks: []Check{{Addr: "10.0.0.1:1", Expect: ExpectReach}}},
		"bad expect":    {From: "A", Checks: []Check{{Name: "x", Addr: "10.0.0.1:1", Expect: "maybe"}}},
		"route w/ addr": {From: "A", Checks: []Check{{Name: "x", Addr: "10.0.0.1:1", Expect: ExpectNoDefaultRoute}}},
		"public":        {From: "A", Checks: []Check{{Name: "x", Addr: "1.1.1.1:443", Expect: ExpectIsolated}}},
		"public closed": {From: "A", Checks: []Check{{Name: "x", Addr: "1.1.1.1:2375", Expect: ExpectClosed}}},
		// A documentation address never answers, so only isolation may use it.
		"doc closed": {From: "A", Checks: []Check{{Name: "x", Addr: "203.0.113.10:2375", Expect: ExpectClosed}}},
	} {
		if err := p.Validate(h); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A refused plan dials nothing at all.
	dialed := 0
	r := &Runner{Dial: func(context.Context, string) (net.Conn, error) { dialed++; return nil, errors.New("x") }, HostsFile: h, Now: time.Now, Timeout: time.Second}
	if _, err := r.Run(context.Background(), Plan{From: "A", Checks: []Check{good.Checks[0], {Name: "p", Addr: "1.1.1.1:443", Expect: ExpectIsolated}}}); err == nil || dialed != 0 {
		t.Errorf("a plan with one bad target: err=%v, dialed %d", err, dialed)
	}
}

const routesNoDefault = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	005B1EAC	00000000	0001	0	0	0	00FFFFFF	0	0	0
`
const routesDefault = routesNoDefault + "eth0	00000000	015B1EAC	0003	0	0	0	00000000	0	0	0\n"
const route6Default = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n"
const route6Local = "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n"

func TestDefaultRouteDetection(t *testing.T) {
	dir := t.TempDir()
	w := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, c := range map[string]struct {
		v4, v6 string
		want   string
	}{
		"link route only": {routesNoDefault, route6Local, OutcomeNoDefault},
		"a v4 default":    {routesDefault, route6Local, OutcomeHasDefault},
		"a v6 default":    {routesNoDefault, route6Default, OutcomeHasDefault},
		"no v6 table":     {routesNoDefault, "", OutcomeNoDefault},
	} {
		r := &Runner{RouteFile: w(name+"4", c.v4), Route6: w(name+"6", c.v6)}
		if c.v6 == "" {
			r.Route6 = filepath.Join(dir, "absent")
		}
		got, detail := r.routes()
		if got != c.want {
			t.Errorf("%s: %s (%s)", name, got, detail)
		}
	}
	if got, _ := (&Runner{RouteFile: filepath.Join(dir, "absent")}).routes(); got != OutcomeOtherError {
		t.Errorf("a missing route table: %s", got)
	}
}

// A real run on loopback: something listening is reached; a closed port is
// refused by the host, which fails an isolation check.
func TestRunOnLoopbackAndTheChainedLog(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("HELLO\r\n"))
			c.Close()
		}
	}()
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedAddr := closed.Addr().String()
	closed.Close()
	defer ln.Close()

	r := NewRunner(2 * time.Second)
	r.HostsFile = hosts(t, "")
	results, err := r.Run(context.Background(), Plan{From: "T", Checks: []Check{
		{Name: "open", Addr: ln.Addr().String(), Expect: ExpectReach},
		{Name: "closed", Addr: closedAddr, Expect: ExpectIsolated},
		{Name: "nothing listens", Addr: closedAddr, Expect: ExpectClosed},
		{Name: "something listens", Addr: ln.Addr().String(), Expect: ExpectClosed},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !results[0].Pass || results[0].Detail != "HELLO" {
		t.Errorf("open: %+v", results[0])
	}
	if results[1].Pass || results[1].Outcome != OutcomeRefused {
		t.Errorf("a closed port judged as isolation: %+v", results[1])
	}
	if !results[2].Pass {
		t.Errorf("a closed port not judged closed: %+v", results[2])
	}
	if results[3].Pass || results[3].Outcome != OutcomeConnected {
		t.Errorf("a listening port judged closed: %+v", results[3])
	}

	var buf bytes.Buffer
	if err := Write(&buf, results); err != nil {
		t.Fatal(err)
	}
	back, err := Verify(bytes.NewReader(buf.Bytes()))
	if err != nil || len(back) != len(results) || back[1] != results[1] {
		t.Fatalf("Verify: %v %+v", err, back)
	}
	for name, edit := range map[string]func(string) string{
		"a changed outcome": func(s string) string { return strings.Replace(s, OutcomeRefused, OutcomeTimeout, 1) },
		"a flipped verdict": func(s string) string { return strings.Replace(s, `"pass":false`, `"pass":true`, 1) },
		"a dropped record":  func(s string) string { return s[strings.Index(s, "\n")+1:] },
		"an extra field":    func(s string) string { return strings.Replace(s, `{"seq":1`, `{"x":1,"seq":1`, 1) },
	} {
		tampered := edit(buf.String())
		if tampered == buf.String() {
			t.Fatalf("%s: the edit changed nothing", name)
		}
		if _, err := Verify(strings.NewReader(tampered)); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}
