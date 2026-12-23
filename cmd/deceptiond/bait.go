package main

import (
	"fmt"
	"maps"
	"net"
	"path/filepath"

	"github.com/harshagv/artex-mirage/internal/emulator/dockerpot"
	"github.com/harshagv/artex-mirage/internal/emulator/imdspot"
	"github.com/harshagv/artex-mirage/internal/emulator/k8spot"
	"github.com/harshagv/artex-mirage/internal/emulator/webbait"
	"github.com/harshagv/artex-mirage/internal/planted"
)

// baited says which emulators that plant credentials are to run.
type baited struct{ Web, Kubernetes, Docker, Metadata bool }

// bait is the identities of those, and what they plant between them. The
// identity of one that does not run is nil, and neither made nor read.
type bait struct {
	web        *webbait.Identity
	kubernetes *k8spot.Identity
	docker     *dockerpot.Identity
	metadata   *imdspot.Identity
	planted    map[string]string
	book       *planted.Book
}

func loadBait(dir, hostname string, on baited) (*bait, error) {
	b := &bait{planted: map[string]string{}}
	var err error
	if on.Web {
		if b.web, err = webbait.LoadOrCreateIdentity(filepath.Join(dir, "web-identity.json")); err != nil {
			return nil, fmt.Errorf("web identity: %w", err)
		}
		maps.Copy(b.planted, b.web.Planted())
	}
	if on.Kubernetes {
		if b.kubernetes, err = k8spot.LoadOrCreateIdentity(filepath.Join(dir, "kubernetes-identity.pem"), hostname); err != nil {
			return nil, fmt.Errorf("kubernetes identity: %w", err)
		}
		set, err := b.kubernetes.Planted()
		if err != nil {
			return nil, fmt.Errorf("kubernetes identity: %w", err)
		}
		maps.Copy(b.planted, set)
	}
	if on.Docker {
		if b.docker, err = dockerpot.LoadOrCreateIdentity(filepath.Join(dir, "docker-identity.json")); err != nil {
			return nil, fmt.Errorf("docker identity: %w", err)
		}
		maps.Copy(b.planted, b.docker.Planted())
	}
	if on.Metadata {
		if b.metadata, err = imdspot.LoadOrCreateIdentity(filepath.Join(dir, "metadata-identity.json")); err != nil {
			return nil, fmt.Errorf("metadata identity: %w", err)
		}
		maps.Copy(b.planted, b.metadata.Planted())
	}
	b.book = planted.New(b.planted)
	return b, nil
}

// systemLogins adds the planted account of the host itself to those that SSH,
// Telnet and FTP let in. The operator's own choice for a user stands.
func (b *bait) systemLogins(accepted map[string]string) map[string]string {
	out := map[string]string{}
	if b.web != nil {
		out[webbait.SystemUser] = b.planted["web/env-sftp"]
	}
	maps.Copy(out, accepted)
	return out
}

// databaseLogins are the planted accounts of MySQL.
func (b *bait) databaseLogins() map[string]string {
	out := map[string]string{}
	for user, name := range map[string]string{
		webbait.DatabaseUser: "web/env-database", "billing": "kubernetes/billing-db", "backup": "metadata/backup-db",
	} {
		if password, ok := b.planted[name]; ok {
			out[user] = password
		}
	}
	return out
}

// portOf is a listen address's port, or nothing for an emulator that is off.
func portOf(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	return port
}
