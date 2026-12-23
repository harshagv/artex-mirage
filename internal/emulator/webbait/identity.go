package webbait

import (
	"crypto/hmac"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/seed"
)

// Identity is what makes this installation's site its own: its passwords, and
// through them its repository's hashes.
type Identity struct {
	key   []byte
	first time.Time // when the emulator first ran
}

// LoadOrCreateIdentity reads the identity at path, or makes one there (0600).
func LoadOrCreateIdentity(path string) (*Identity, error) {
	key, first, err := seed.LoadOrCreate(path)
	if err != nil {
		return nil, fmt.Errorf("webbait: %w", err)
	}
	return &Identity{key: key, first: first}, nil
}

func (id *Identity) password(label string) string {
	return base64.RawURLEncoding.EncodeToString(seed.Derive(id.key, "password/"+label))[:24]
}

// The accounts the site's files name.
const (
	AdminUser    = "admin@prod.internal" // on the site
	DatabaseUser = "billing_web"         // in MySQL
	SystemUser   = "deploy"              // on the host: SSH, SFTP
	mailUser     = "billing-web"
	gitUser      = "ci-deploy"
)

// Planted are the credentials in the site's files, by the name they are
// recorded under.
func (id *Identity) Planted() map[string]string {
	return map[string]string{
		"web/env-admin":    id.password("admin"),
		"web/env-database": id.password("database"),
		"web/env-sftp":     id.password("sftp"),
		"web/env-smtp":     id.password("smtp"),
		"web/git-config":   "glpat-" + id.password("git-remote")[:20],
		"web/git-history":  id.password("old-database"),
	}
}

// --- sessions -------------------------------------------------------------------

// A session id is PHP's in form: 26 letters and digits. It carries when it
// ends and whether it is logged in, under a MAC, so that none is kept.
const sessionLife = 24 * time.Minute // PHP's default

var base32hex = base32.HexEncoding.WithPadding(base32.NoPadding)

func (id *Identity) session(now time.Time, admin bool) string {
	b := make([]byte, 8)
	binary.BigEndian.PutUint32(b, uint32(now.Add(sessionLife).Unix()))
	copy(b[4:], seed.Random(4))
	b[4] &= 0xfe
	if admin {
		b[4] |= 1
	}
	mac := seed.Derive(id.key, "session/"+string(b))[:8]
	return strings.ToLower(base32hex.EncodeToString(append(id.mask(b, mac), mac...)))
}

// mask hides the fields, which would otherwise be alike in every id.
func (id *Identity) mask(b, mac []byte) []byte {
	out := seed.Derive(id.key, "mask/"+string(mac))[:8]
	for i := range out {
		out[i] ^= b[i]
	}
	return out
}

// loggedIn reports whether s is a session that this installation gave to
// someone who logged in.
func (id *Identity) loggedIn(s string, now time.Time) bool {
	raw, err := base32hex.DecodeString(strings.ToUpper(s))
	if err != nil || len(raw) != 16 {
		return false
	}
	b := id.mask(raw[:8], raw[8:])
	return hmac.Equal(raw[8:], seed.Derive(id.key, "session/"+string(b))[:8]) &&
		b[4]&1 == 1 && now.Unix() < int64(binary.BigEndian.Uint32(b))
}

func short(b []byte) string { return hex.EncodeToString(b) }
