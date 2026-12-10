// Package labtest runs the honeypot lab in one process, for tests: real
// emulators (SSH, HTTP, Redis, SMTP) on loopback, writing to a real
// evidence log, named in a real scope.
//
// The correlation's end-to-end test (Demo 1 in one process) uses it. It
// mirrors the lab in internal/scenario's tests, which keep their own copy:
// moving that one here would reduce its assertions, and that needs QA's
// ruling, not the author's. Nothing outside tests imports this package.
package labtest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/httppot"
	"github.com/harshagv/artex-mirage/internal/emulator/redispot"
	"github.com/harshagv/artex-mirage/internal/emulator/smtppot"
	"github.com/harshagv/artex-mirage/internal/emulator/sshpot"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/scope"
)

// AcceptAfter is the SSH emulator's setting in the lab, as in deceptiond's
// default.
const AcceptAfter = 3

// Lab is a running lab. Close it when done.
type Lab struct {
	Dir      string
	Evidence string // the evidence log's path
	Scope    *scope.Scope
	Addrs    map[string]string // scope target name -> listening address

	cancel context.CancelFunc
	done   chan struct{}
	store  *evidence.Store
	n      int
}

type sink struct{ s *evidence.Store }

func (k sink) Append(e event.Event) error { _, err := k.s.Append(e); return err }

// Start starts the lab in dir, which must exist.
func Start(dir string) (*Lab, error) {
	ev := filepath.Join(dir, "evidence.jsonl")
	store, err := evidence.Open(ev)
	if err != nil {
		return nil, err
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	ssh, err := sshpot.New(sshpot.Config{Addr: "127.0.0.1:0", HostKeyPath: filepath.Join(dir, "key"), AcceptAfter: AcceptAfter, Sink: sink{store}, Logger: quiet})
	if err != nil {
		store.Close()
		return nil, err
	}
	web, err := httppot.New(httppot.Config{Addr: "127.0.0.1:0", Sink: sink{store}, Logger: quiet})
	if err != nil {
		store.Close()
		return nil, err
	}
	red, err := redispot.New(redispot.Config{Addr: "127.0.0.1:0", Sink: sink{store}, Logger: quiet})
	if err != nil {
		store.Close()
		return nil, err
	}
	mail, err := smtppot.New(smtppot.Config{Addr: "127.0.0.1:0", Hostname: "srv-prod-01", Sink: sink{store}, Logger: quiet})
	if err != nil {
		store.Close()
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	l := &Lab{Dir: dir, Evidence: ev, cancel: cancel, done: make(chan struct{}, 4), store: store}
	type named struct {
		name string
		e    interface {
			Serve(context.Context) error
			Ready() <-chan struct{}
		}
		addr func() string
	}
	for _, e := range []named{
		{"ssh", ssh, func() string { return ssh.Addr().String() }},
		{"http", web, func() string { return web.Addr().String() }},
		{"redis", red, func() string { return red.Addr().String() }},
		{"smtp", mail, func() string { return mail.Addr().String() }},
	} {
		go func() { _ = e.e.Serve(ctx); l.done <- struct{}{} }()
		l.n++
		select {
		case <-e.e.Ready():
		case <-time.After(5 * time.Second):
			l.Close()
			return nil, fmt.Errorf("the %s emulator did not start", e.name)
		}
		if l.Addrs == nil {
			l.Addrs = map[string]string{}
		}
		l.Addrs[e.name] = e.addr()
	}

	l.Scope, err = scope.Parse([]byte(fmt.Sprintf(`{"version":1,"targets":[
		{"name":"ssh","address":%q,"authorized_by":"test"},
		{"name":"http","address":%q,"authorized_by":"test","http":{"methods":["GET","HEAD","POST","OPTIONS"],"path_prefixes":["/"]}},
		{"name":"redis","address":%q,"authorized_by":"test"},
		{"name":"smtp","address":%q,"authorized_by":"test"},
		{"name":"closed","address":"127.0.0.1:1","authorized_by":"test"}]}`,
		l.Addrs["ssh"], l.Addrs["http"], l.Addrs["redis"], l.Addrs["smtp"])))
	if err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// Close stops the emulators and closes the evidence log.
func (l *Lab) Close() error {
	l.cancel()
	for range l.n {
		<-l.done
	}
	l.n = 0
	if l.store == nil {
		return errors.New("lab already closed")
	}
	err := l.store.Close()
	l.store = nil
	return err
}
