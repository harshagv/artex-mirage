package scope

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func scopeWith(t *testing.T, targets string) *Scope {
	t.Helper()
	s, err := Parse([]byte(`{"version":1,"targets":[` + targets + `]}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return s
}

func TestReachableAllowsOnlyPrivateRanges(t *testing.T) {
	ok := []string{"127.0.0.1", "127.8.8.8", "::1", "10.0.0.5", "172.16.0.1", "172.31.255.254", "192.168.1.10", "fd00::1", "::ffff:127.0.0.1", "::ffff:10.1.2.3"}
	for _, s := range ok {
		if err := Reachable(netip.MustParseAddr(s)); err != nil {
			t.Errorf("%s refused: %v", s, err)
		}
	}
	refused := map[string]string{
		"8.8.8.8":         "public",
		"1.1.1.1":         "public",
		"172.32.0.1":      "public",
		"2606:4700::1111": "public",
		"::ffff:8.8.8.8":  "public", // IPv4-mapped form of a public address
		"169.254.169.254": "metadata",
		"169.254.1.1":     "link-local",
		"fe80::1":         "link-local",
		"0.0.0.0":         "unspecified",
		"::":              "unspecified",
		"224.0.0.1":       "multicast",
		"ff02::1":         "multicast",
		"255.255.255.255": "broadcast",
		"100.64.0.1":      "carrier-grade",
	}
	for s, why := range refused {
		err := Reachable(netip.MustParseAddr(s))
		if err == nil {
			t.Errorf("%s (%s) was reachable", s, why)
			continue
		}
		if !errors.Is(err, ErrOutOfScope) || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: error %q does not say %q", s, err, why)
		}
	}
}

func TestParseRefusesEverythingThatWouldWidenTheScope(t *testing.T) {
	cases := map[string]string{
		"no targets":     `{"version":1,"targets":[]}`,
		"wrong version":  `{"version":2,"targets":[{"name":"a","address":"127.0.0.1:22","authorized_by":"human:x"}]}`,
		"hostname":       `{"version":1,"targets":[{"name":"a","address":"localhost:22","authorized_by":"human:x"}]}`,
		"rebinding name": `{"version":1,"targets":[{"name":"a","address":"127.0.0.1.nip.io:22","authorized_by":"human:x"}]}`,
		"public address": `{"version":1,"targets":[{"name":"a","address":"93.184.216.34:22","authorized_by":"human:x"}]}`,
		"metadata":       `{"version":1,"targets":[{"name":"a","address":"169.254.169.254:80","authorized_by":"human:x"}]}`,
		"no port":        `{"version":1,"targets":[{"name":"a","address":"127.0.0.1","authorized_by":"human:x"}]}`,
		"port zero":      `{"version":1,"targets":[{"name":"a","address":"127.0.0.1:0","authorized_by":"human:x"}]}`,
		"cidr":           `{"version":1,"targets":[{"name":"a","address":"10.0.0.0/8:22","authorized_by":"human:x"}]}`,
		"no authoriser":  `{"version":1,"targets":[{"name":"a","address":"127.0.0.1:22","authorized_by":""}]}`,
		"no name":        `{"version":1,"targets":[{"name":"","address":"127.0.0.1:22","authorized_by":"human:x"}]}`,
		"duplicate name": `{"version":1,"targets":[{"name":"a","address":"127.0.0.1:22","authorized_by":"h"},{"name":"a","address":"127.0.0.1:23","authorized_by":"h"}]}`,
		"duplicate addr": `{"version":1,"targets":[{"name":"a","address":"127.0.0.1:22","authorized_by":"h"},{"name":"b","address":"[::ffff:127.0.0.1]:22","authorized_by":"h"}]}`,
		"zone":           `{"version":1,"targets":[{"name":"a","address":"[fd00::1%en0]:22","authorized_by":"h"}]}`,
		"unknown field":  `{"version":1,"targets":[{"name":"a","address":"127.0.0.1:22","authorized_by":"h","cidr":"0.0.0.0/0"}]}`,
		"not json":       `{`,
	}
	for name, body := range cases {
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadRefusesAMissingFile(t *testing.T) {
	if _, err := Load(t.TempDir() + "/absent.json"); err == nil {
		t.Error("a missing scope file was accepted as an empty scope")
	}
}

func TestATargetIsFoundOnlyByName(t *testing.T) {
	s := scopeWith(t, `{"name":"emu","address":"127.0.0.1:2222","authorized_by":"human:x"}`)
	if _, err := s.Target("emu"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Target("127.0.0.1:2222"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("an address was accepted where a scope name is required: %v", err)
	}
}

// listen starts a loopback listener that accepts and holds connections.
func listen(t *testing.T) (netip.AddrPort, func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan struct{}, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return netip.MustParseAddrPort(ln.Addr().String()), func() int { return len(accepted) }
}

func TestDialReachesAnAuthorisedTarget(t *testing.T) {
	ap, _ := listen(t)
	s := scopeWith(t, `{"name":"emu","address":"`+ap.String()+`","authorized_by":"human:x"}`)
	c, err := NewDialer(s, time.Second).Dial(context.Background(), "emu")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	_ = c.Close()
}

func TestDialRefusesAnUnknownName(t *testing.T) {
	ap, accepted := listen(t)
	s := scopeWith(t, `{"name":"emu","address":"`+ap.String()+`","authorized_by":"human:x"}`)
	if _, err := NewDialer(s, time.Second).Dial(context.Background(), "other"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("err = %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if accepted() != 0 {
		t.Error("a connection was made for an out-of-scope name")
	}
}

// TestTheControlHookRefusesBeforeAnyPacketLeaves tampers with a target's
// parsed address after loading, standing in for a bug in the code above the
// dialer. The hook must refuse, and the listener must never see a connection.
func TestTheControlHookRefusesBeforeAnyPacketLeaves(t *testing.T) {
	authorised, _ := listen(t)
	elsewhere, accepted := listen(t)
	s := scopeWith(t, `{"name":"emu","address":"`+authorised.String()+`","authorized_by":"human:x"}`)

	// The bug being simulated: the hook is given the authorised address,
	// and something dials a different one.
	nd := NewDialer(s, time.Second).dialerFor(authorised)
	_, err := nd.DialContext(context.Background(), "tcp", elsewhere.String())
	if !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("dial to an address the hook was not given: err = %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if accepted() != 0 {
		t.Error("the refused address received a connection: the check ran after connect, not before")
	}
}

func TestPrivateDialContextRefusesHostnamesAndPublicAddresses(t *testing.T) {
	ap, _ := listen(t)
	dial := PrivateDialContext(time.Second)
	c, err := dial(context.Background(), "tcp", ap.String())
	if err != nil {
		t.Fatalf("loopback refused: %v", err)
	}
	_ = c.Close()
	for _, addr := range []string{"localhost:80", "example.com:443", "8.8.8.8:53", "169.254.169.254:80", "[2606:4700::1111]:443"} {
		if _, err := dial(context.Background(), "tcp", addr); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("%s: err = %v; want out of scope, before any connection", addr, err)
		}
	}
}
