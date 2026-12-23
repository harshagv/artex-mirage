package dockerpot

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/seed"
)

// Identity is what makes this installation's daemon its own: every id,
// digest and planted password derives from the seed.
type Identity struct {
	seed []byte
	// first is when the emulator first ran. The daemon's history is set
	// against it, so that it ages.
	first time.Time
}

// LoadOrCreateIdentity reads the identity at path, or makes one there (0600).
func LoadOrCreateIdentity(path string) (*Identity, error) {
	key, first, err := seed.LoadOrCreate(path)
	if err != nil {
		return nil, fmt.Errorf("dockerpot: %w", err)
	}
	return &Identity{seed: key, first: first}, nil
}

func randomBytes(n int) []byte { return seed.Random(n) }

func (id *Identity) derive(label string) []byte { return seed.Derive(id.seed, label) }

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
