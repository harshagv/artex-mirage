package seed

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeptAndPrivate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "id.json")
	key, first, err := LoadOrCreate(path)
	if err != nil || len(key) != 32 || first.IsZero() {
		t.Fatal(key, first, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", fi.Mode(), err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".identity-*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	again, at, err := LoadOrCreate(path)
	if err != nil || !bytes.Equal(again, key) || !at.Equal(first) {
		t.Errorf("not the same after a restart: %v", err)
	}
	other, _, err := LoadOrCreate(filepath.Join(dir, "other.json"))
	if err != nil || bytes.Equal(other, key) {
		t.Errorf("two installations have one key: %v", err)
	}
	if bytes.Equal(Derive(key, "a"), Derive(key, "b")) || bytes.Equal(Derive(key, "a"), Derive(other, "a")) || !bytes.Equal(Derive(key, "a"), Derive(key, "a")) {
		t.Error("what is derived does not depend on the key and the label alone")
	}
}

func TestADamagedFileIsNotReplaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "id.json")
	for _, bad := range []string{"", "{}", `{"seed":"00","first_run":"2026-01-01T00:00:00Z"}`, `{"seed":"` + strings.Repeat("00", 32) + `"}`} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadOrCreate(path); err == nil {
			t.Errorf("%q was taken for an identity", bad)
		}
		if b, _ := os.ReadFile(path); string(b) != bad {
			t.Errorf("%q was overwritten", bad)
		}
	}
	if _, _, err := LoadOrCreate(filepath.Join(path, "below")); err == nil {
		t.Error("made where none can be")
	}
	if _, _, err := LoadOrCreate(filepath.Join(filepath.Dir(path), "none", "id.json")); err == nil {
		t.Error("made in a directory that is not there")
	}
}
