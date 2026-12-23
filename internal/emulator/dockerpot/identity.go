package dockerpot

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Identity is what makes this installation's daemon its own: every id,
// digest and planted password derives from the seed.
type Identity struct {
	seed []byte
	// first is when the emulator first ran. The daemon's history is set
	// against it, so that it ages.
	first time.Time
}

type identityFile struct {
	Seed  string    `json:"seed"`
	First time.Time `json:"first_run"`
}

// LoadOrCreateIdentity reads the identity at path, or makes one there (0600).
func LoadOrCreateIdentity(path string) (*Identity, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return createIdentity(path)
	}
	if err != nil {
		return nil, err
	}
	var f identityFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("dockerpot: %s: %w", path, err)
	}
	seed, err := hex.DecodeString(f.Seed)
	if err != nil || len(seed) != 32 || f.First.IsZero() {
		return nil, fmt.Errorf("dockerpot: %s is not an identity file", path)
	}
	return &Identity{seed: seed, first: f.First}, nil
}

func createIdentity(path string) (*Identity, error) {
	id := &Identity{seed: randomBytes(32), first: time.Now().UTC().Truncate(time.Second)}
	b, err := json.Marshal(identityFile{hex.EncodeToString(id.seed), id.first})
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".docker-identity-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	err = errors.Join(tmp.Chmod(0o600), writeAll(tmp, append(b, '\n')), tmp.Close())
	if err != nil {
		return nil, err
	}
	return id, os.Rename(tmp.Name(), path)
}

func writeAll(f *os.File, b []byte) error { _, err := f.Write(b); return err }

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on a supported system
	}
	return b
}

func (id *Identity) derive(label string) []byte {
	m := hmac.New(sha256.New, id.seed)
	m.Write([]byte(label))
	return m.Sum(nil)
}

// hex64 is an id or a digest's value.
func (id *Identity) hex64(label string) string { return hex.EncodeToString(id.derive(label)) }

func (id *Identity) password(label string) string {
	return base64.RawURLEncoding.EncodeToString(id.derive("password/" + label))[:24]
}

// Planted are the credentials this installation's containers carry, by the
// name they are recorded under.
func (id *Identity) Planted() map[string]string {
	return map[string]string{
		"docker/reports-db":       id.password("reports-db"),
		"docker/ci-runner-token":  "glrt-" + id.password("ci-runner")[:20],
		"docker/reports-smtp-key": id.password("reports-smtp"),
	}
}
