package potnet

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/event"
)

// A client dropped at the cap must not be able to time the evidence log.
func TestADroppedClientDoesNotWaitForTheEvidence(t *testing.T) {
	mem, stall, held := &memSink{}, make(chan struct{}), make(chan struct{})
	srv, err := New(Config{Service: "test", Addr: "127.0.0.1:0", MaxConcurrent: 1, Sink: event.SinkFunc(func(e event.Event) error {
		if e.Kind == event.KindRequestDenied {
			<-stall
		}
		return mem.Append(e)
	})}, func(context.Context, *Session) { <-held })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx)
	<-srv.Ready()
	defer close(held)
	_ = dial(t, srv)
	mem.waitFor(t, "first open", func(e []event.Event) bool { return len(e) == 1 })
	second := dial(t, srv)
	_ = second.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := second.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("the dropped connection reads %v; want EOF", err)
	}
	if n := len(mem.all()); n != 1 {
		t.Fatalf("%d records: the log was not stalled, so this tests nothing", n)
	}
	close(stall)
	evs := mem.waitFor(t, "denial", func(e []event.Event) bool { return len(e) == 2 })
	if evs[1].RemoteAddr != second.LocalAddr().String() {
		t.Errorf("recorded for %q, from %v", evs[1].RemoteAddr, second.LocalAddr())
	}
}
