package scenario

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/httppot"
	"github.com/harshagv/artex-mirage/internal/emulator/redispot"
	"github.com/harshagv/artex-mirage/internal/emulator/smtppot"
	"github.com/harshagv/artex-mirage/internal/emulator/sshpot"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/scope"
)

type sink struct{ s *evidence.Store }

func (k sink) Append(e event.Event) error { _, err := k.s.Append(e); return err }

// lab is the honeypot lab in one process: real emulators on loopback,
// writing to a real evidence log, named in a real scope file.
type lab struct {
	dir      string
	evidence string
	scope    *scope.Scope
	runner   *Runner
}

func newLab(t *testing.T) *lab {
	t.Helper()
	dir := t.TempDir()
	ev := filepath.Join(dir, "evidence.jsonl")
	store, err := evidence.Open(ev)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))

	type emulator interface {
		Serve(context.Context) error
		Ready() <-chan struct{}
	}
	ssh, err := sshpot.New(sshpot.Config{Addr: "127.0.0.1:0", HostKeyPath: filepath.Join(dir, "key"), AcceptAfter: 3, Sink: sink{store}, Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	web, err := httppot.New(httppot.Config{Addr: "127.0.0.1:0", Sink: sink{store}, Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	red, err := redispot.New(redispot.Config{Addr: "127.0.0.1:0", Sink: sink{store}, Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	mail, err := smtppot.New(smtppot.Config{Addr: "127.0.0.1:0", Hostname: "srv-prod-01", Sink: sink{store}, Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{}, 4)
	for _, e := range []emulator{ssh, web, red, mail} {
		go func(e emulator) { _ = e.Serve(ctx); done <- struct{}{} }(e)
		select {
		case <-e.Ready():
		case <-time.After(5 * time.Second):
			t.Fatal("an emulator did not start")
		}
	}
	t.Cleanup(func() {
		cancel()
		for range 4 {
			<-done
		}
		store.Close()
	})

	sc, err := scope.Parse([]byte(fmt.Sprintf(`{"version":1,"targets":[
		{"name":"ssh","address":%q,"authorized_by":"test"},
		{"name":"http","address":%q,"authorized_by":"test","http":{"methods":["GET","HEAD","POST","OPTIONS"],"path_prefixes":["/"]}},
		{"name":"redis","address":%q,"authorized_by":"test"},
		{"name":"smtp","address":%q,"authorized_by":"test"},
		{"name":"closed","address":"127.0.0.1:1","authorized_by":"test"}]}`,
		ssh.Addr().String(), web.Addr().String(), red.Addr().String(), mail.Addr().String())))
	if err != nil {
		t.Fatal(err)
	}
	return &lab{dir: dir, evidence: ev, scope: sc, runner: &Runner{
		Scope: sc, Dialer: scope.NewDialer(sc, 2*time.Second), EvidencePath: ev, EvidenceWait: 2 * time.Second,
	}}
}

// run runs a scenario file's bytes and returns the result and the log.
func (l *lab) run(t *testing.T, file []byte) (Result, []Record) {
	t.Helper()
	path := filepath.Join(l.dir, fmt.Sprintf("run-%d.jsonl", time.Now().UnixNano()))
	log, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	res, err := l.runner.Run(context.Background(), file, log)
	log.Close()
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	recs, err := ReadLogFile(path)
	if err != nil {
		t.Fatalf("the run log does not verify: %v", err)
	}
	return res, recs
}

func readScenario(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("../../scenarios/category-a", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
