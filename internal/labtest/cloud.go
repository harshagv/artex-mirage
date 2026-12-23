package labtest

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"path/filepath"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/dockerpot"
	"github.com/harshagv/artex-mirage/internal/emulator/httppot"
	"github.com/harshagv/artex-mirage/internal/emulator/imdspot"
	"github.com/harshagv/artex-mirage/internal/emulator/k8spot"
	"github.com/harshagv/artex-mirage/internal/emulator/sshpot"
	"github.com/harshagv/artex-mirage/internal/emulator/webbait"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/planted"
	"github.com/harshagv/artex-mirage/internal/scope"
)

// Cloud is a lab of the decoys that plant credentials: the web bait,
// Kubernetes, Docker and the metadata service, and SSH to use them on, joined
// as deceptiond joins them (cmd/deceptiond/bait.go). It lets nobody in for
// guessing.
type Cloud struct {
	Lab
	Planted map[string]string // what the decoys planted, by name
}

// StartCloud starts one in dir, which must exist.
func StartCloud(dir string) (*Cloud, error) {
	const host = "srv-prod-01"
	at := func(name string) string { return filepath.Join(dir, name) }
	web, err := webbait.LoadOrCreateIdentity(at("web.json"))
	if err != nil {
		return nil, err
	}
	kube, err := k8spot.LoadOrCreateIdentity(at("kubernetes.pem"), host)
	if err != nil {
		return nil, err
	}
	engine, err := dockerpot.LoadOrCreateIdentity(at("docker.json"))
	if err != nil {
		return nil, err
	}
	instance, err := imdspot.LoadOrCreateIdentity(at("metadata.json"))
	if err != nil {
		return nil, err
	}
	all, err := kube.Planted()
	if err != nil {
		return nil, err
	}
	for _, set := range []map[string]string{web.Planted(), engine.Planted(), instance.Planted()} {
		maps.Copy(all, set)
	}

	store, err := evidence.Open(at("evidence.jsonl"))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &Cloud{Planted: all, Lab: Lab{Dir: dir, Evidence: at("evidence.jsonl"), Addrs: map[string]string{},
		cancel: cancel, done: make(chan struct{}, 5), store: store}}
	fail := func(err error) (*Cloud, error) {
		l.Close()
		return nil, err
	}
	const any = "127.0.0.1:0"
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	record := planted.New(all).Watch(sink{store})

	ssh, err := sshpot.New(sshpot.Config{Addr: any, HostKeyPath: at("key"), Hostname: host, Sink: record, Logger: log,
		AcceptCredentials: map[string]string{webbait.SystemUser: all["web/env-sftp"]}})
	if err != nil {
		return fail(err)
	}
	k8s, err := k8spot.New(k8spot.Config{Addr: any, Hostname: host, Identity: kube, Sink: record, Logger: log})
	if err != nil {
		return fail(err)
	}
	docker, err := dockerpot.New(dockerpot.Config{Addr: any, Hostname: host, Identity: engine, Sink: record, Logger: log})
	if err != nil {
		return fail(err)
	}
	imds, err := imdspot.New(imdspot.Config{Addr: any, Hostname: host, Identity: instance, Sink: record, Logger: log})
	if err != nil {
		return fail(err)
	}
	for name, e := range map[string]listener{"ssh": ssh, "kubernetes": k8s, "docker": docker, "metadata": imds} {
		if err := l.listen(ctx, name, e); err != nil {
			return fail(err)
		}
	}
	// The site comes last: its settings file says where the others are.
	port := func(name string) string { _, p, _ := net.SplitHostPort(l.Addrs[name]); return p }
	site, err := webbait.New(webbait.Config{Hostname: host, Identity: web, Metadata: imds.Read,
		Ports: webbait.Ports{SSH: port("ssh"), Docker: port("docker"), Kubernetes: port("kubernetes"), Metadata: port("metadata")}})
	if err != nil {
		return fail(err)
	}
	http, err := httppot.New(httppot.Config{Addr: any, Hostname: host, Site: site, Sink: record, Logger: log})
	if err != nil {
		return fail(err)
	}
	if err := l.listen(ctx, "http", http); err != nil {
		return fail(err)
	}

	const rule = `"authorized_by":"test","http":{"methods":["GET","POST","PUT","DELETE"],"path_prefixes":["/"]}`
	l.Scope, err = scope.Parse([]byte(fmt.Sprintf(`{"version":1,"targets":[
		{"name":"ssh","address":%q,"authorized_by":"test"},
		{"name":"http","address":%q,`+rule+`},
		{"name":"kubernetes","address":%q,"tls":true,`+rule+`},
		{"name":"docker","address":%q,`+rule+`},
		{"name":"metadata","address":%q,`+rule+`}]}`,
		l.Addrs["ssh"], l.Addrs["http"], l.Addrs["kubernetes"], l.Addrs["docker"], l.Addrs["metadata"])))
	if err != nil {
		return fail(err)
	}
	return l, nil
}

type listener interface {
	Serve(context.Context) error
	Ready() <-chan struct{}
	Addr() net.Addr
}

// listen starts an emulator and notes its address.
func (l *Lab) listen(ctx context.Context, name string, e listener) error {
	go func() { _ = e.Serve(ctx); l.done <- struct{}{} }()
	l.n++
	select {
	case <-e.Ready():
	case <-time.After(5 * time.Second):
		return fmt.Errorf("the %s emulator did not start", name)
	}
	l.Addrs[name] = e.Addr().String()
	return nil
}
