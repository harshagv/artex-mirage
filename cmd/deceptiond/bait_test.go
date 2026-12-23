package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/harshagv/artex-mirage/internal/emulator/webbait"
)

func TestBait(t *testing.T) {
	dir := t.TempDir()
	none, err := loadBait(dir, "h", baited{})
	if err != nil || len(none.planted) != 0 || len(none.systemLogins(nil)) != 0 || len(none.databaseLogins()) != 0 {
		t.Errorf("nothing runs: %+v %v", none, err)
	}
	if made, _ := filepath.Glob(filepath.Join(dir, "*")); len(made) != 0 {
		t.Errorf("identities of what does not run: %v", made)
	}

	all := baited{Web: true, Kubernetes: true, Docker: true, Metadata: true}
	b, err := loadBait(dir, "h", all)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.planted) != 14 {
		t.Errorf("%d planted credentials", len(b.planted))
	}
	seen := map[string]string{}
	for name, v := range b.planted {
		if other, ok := seen[v]; ok {
			t.Errorf("%s and %s are the same", name, other)
		}
		seen[v] = name
		if got := b.book.In(map[string]string{"password": v}); !slices.Equal(got, []string{name}) {
			t.Errorf("%s is recognised as %v", name, got)
		}
	}
	again, err := loadBait(dir, "h", all)
	if err != nil || again.planted["web/env-admin"] != b.planted["web/env-admin"] {
		t.Errorf("not kept: %v", err)
	}

	logins := b.systemLogins(map[string]string{"root": "x"})
	if logins["root"] != "x" || logins[webbait.SystemUser] != b.planted["web/env-sftp"] || len(logins) != 2 {
		t.Errorf("system logins: %v", logins)
	}
	if got := b.systemLogins(map[string]string{webbait.SystemUser: "mine"}); got[webbait.SystemUser] != "mine" {
		t.Error("the operator's own choice is lost")
	}
	db := b.databaseLogins()
	if len(db) != 3 || db["billing"] != b.planted["kubernetes/billing-db"] || db["backup"] != b.planted["metadata/backup-db"] || db[webbait.DatabaseUser] != b.planted["web/env-database"] {
		t.Errorf("database logins: %v", db)
	}
	for name, on := range map[string]baited{"web-identity.json": {Web: true}, "kubernetes-identity.pem": {Kubernetes: true}, "docker-identity.json": {Docker: true}, "metadata-identity.json": {Metadata: true}} {
		bad := t.TempDir()
		if err := os.WriteFile(filepath.Join(bad, name), []byte("damaged"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadBait(bad, "h", on); err == nil {
			t.Errorf("a damaged %s was accepted", name)
		}
	}
	for addr, want := range map[string]string{"": "", "0.0.0.0:22": "22", ":80": "80", "x": ""} {
		if got := portOf(addr); got != want {
			t.Errorf("%q: %q", addr, got)
		}
	}

}
