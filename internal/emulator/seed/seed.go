// Package seed keeps what makes an installation's decoys its own: a random
// key, from which an emulator derives every id and planted credential, and
// when it first ran. None of it is in this repository, and it is the same
// after a restart.
package seed

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type file struct {
	Seed  string    `json:"seed"`
	First time.Time `json:"first_run"`
}

// LoadOrCreate reads the key and the first run at path, or makes them there
// (0600).
func LoadOrCreate(path string) (key []byte, first time.Time, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return create(path)
	}
	if err != nil {
		return nil, first, err
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, first, fmt.Errorf("seed: %s: %w", path, err)
	}
	key, err = hex.DecodeString(f.Seed)
	if err != nil || len(key) != 32 || f.First.IsZero() {
		return nil, first, fmt.Errorf("seed: %s is not an identity file", path)
	}
	return key, f.First, nil
}

func create(path string) ([]byte, time.Time, error) {
	key, first := Random(32), time.Now().UTC().Truncate(time.Second)
	b, err := json.Marshal(file{hex.EncodeToString(key), first})
	if err != nil {
		return nil, first, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".identity-*")
	if err != nil {
		return nil, first, err
	}
	defer os.Remove(tmp.Name())
	_, werr := tmp.Write(append(b, '\n'))
	if err := errors.Join(tmp.Chmod(0o600), werr, tmp.Close()); err != nil {
		return nil, first, err
	}
	return key, first, os.Rename(tmp.Name(), path)
}

// Random returns n random bytes.
func Random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on a supported system
	}
	return b
}

// Derive returns 32 bytes that only this key gives for label.
func Derive(key []byte, label string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(label))
	return m.Sum(nil)
}
