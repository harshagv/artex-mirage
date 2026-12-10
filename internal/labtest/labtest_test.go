package labtest

import (
	"net"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/evidence"
)

// The lab starts every emulator, names each in its scope by the address it
// listens on, records to its evidence log, and stops cleanly.
func TestTheLabStartsRecordsAndStops(t *testing.T) {
	l, err := Start(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ssh", "http", "redis", "smtp"} {
		addr := l.Addrs[name]
		target, err := l.Scope.Target(name)
		if err != nil || target.Address != addr {
			t.Errorf("%s: scope has %+v, lab listens on %s", name, target, addr)
		}
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		c.Close()
	}
	if _, err := l.Scope.Target("closed"); err != nil {
		t.Error("no closed target to test refusals against")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		n, _, err := evidence.HeadOf(l.Evidence)
		if err != nil {
			t.Fatal(err)
		}
		if n >= 4 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d evidence records for 4 connections", n)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err == nil {
		t.Error("a second Close succeeded")
	}
	if c, err := net.DialTimeout("tcp", l.Addrs["ssh"], 500*time.Millisecond); err == nil {
		c.Close()
		t.Error("the SSH emulator still listens after Close")
	}
}

func TestStartRefusesADirectoryThatIsNotThere(t *testing.T) {
	if _, err := Start(t.TempDir() + "/missing"); err == nil {
		t.Error("started in a directory that does not exist")
	}
}
