package labtest

import (
	"net"
	"os"
	"path/filepath"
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

func TestTheCloudLabStartsAndStops(t *testing.T) {
	l, err := StartCloud(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ssh", "http", "kubernetes", "docker", "metadata"} {
		if target, err := l.Scope.Target(name); err != nil || target.Address != l.Addrs[name] {
			t.Errorf("%s: scope has %+v (%v), lab listens on %s", name, target, err, l.Addrs[name])
		}
	}
	if len(l.Planted) != 14 {
		t.Errorf("%d planted credentials", len(l.Planted))
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := StartCloud(t.TempDir() + "/missing"); err == nil {
		t.Error("started in a directory that does not exist")
	}
}

// A lab whose files are damaged does not start with new ones in their place.
func TestTheCloudLabRefusesDamagedFiles(t *testing.T) {
	for _, name := range []string{"web.json", "kubernetes.pem", "docker.json", "metadata.json", "key", "evidence.jsonl"} {
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("damaged\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if l, err := StartCloud(dir); err == nil {
			l.Close()
			t.Errorf("started with a damaged %s", name)
		}
		if b, _ := os.ReadFile(path); string(b) != "damaged\n" {
			t.Errorf("%s was replaced", name)
		}
	}
}
