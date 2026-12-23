package sshpot

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/event"
)

// stalled is an evidence log whose disk does not answer until it is told to.
type stalled struct {
	*recorder
	release chan struct{}
}

func (s stalled) Append(e event.Event) error {
	<-s.release
	return s.recorder.Append(e)
}

// OpenSSH closes at once after it refuses. The emulator has a record to
// write, and a client must not be able to time that.
func TestARefusedClientDoesNotWaitForTheEvidence(t *testing.T) {
	sink := stalled{release: make(chan struct{})}
	_, rec, addr := start(t, func(c *Config) {
		sink.recorder = c.Sink.(*recorder)
		c.Sink, c.MaxConcurrent = sink, 1
	})
	dial := func(send string) (string, error) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprint(c, send)
		all, err := io.ReadAll(bufio.NewReader(c)) // to the close, or the deadline
		return string(all), err
	}
	got, err := dial("GET / HTTP/1.0\r\n")
	if want := DefaultServerVersion + "\r\n" + identInvalid + "\r\n"; err != nil || got != want {
		t.Errorf("a refused greeting: %q, %v; want %q and the close", got, err, want)
	}
	// The first connection's record still holds the only slot.
	if got, err := dial(""); err != nil || got != "" {
		t.Errorf("a connection beyond the cap: %q, %v; want the close alone", got, err)
	}
	if evs := rec.snapshot(); len(evs) != 0 {
		t.Fatalf("the log was not stalled, so this tests nothing: %+v", evs)
	}
	close(sink.release)
	rec.waitFor(t, "both records", func(evs []event.Event) bool {
		return len(find(evs, event.KindProtocolError)) == 1 && len(find(evs, event.KindRequestDenied)) == 1
	})
	for _, e := range rec.snapshot() {
		if e.RemoteAddr == "" {
			t.Errorf("a record with no address: %+v", e)
		}
	}
}
