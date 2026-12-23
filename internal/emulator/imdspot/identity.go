package imdspot

import (
	"crypto/ed25519"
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

// Identity is what makes this installation's instance its own: its ids, its
// account, its role's keys and the passwords in its user data.
type Identity struct {
	key   []byte
	first time.Time // when the emulator first ran
}

// LoadOrCreateIdentity reads the identity at path, or makes one there (0600).
func LoadOrCreateIdentity(path string) (*Identity, error) {
	key, first, err := seed.LoadOrCreate(path)
	if err != nil {
		return nil, fmt.Errorf("imdspot: %w", err)
	}
	return &Identity{key: key, first: first}, nil
}

func (id *Identity) derive(label string) []byte { return seed.Derive(id.key, label) }

// bytes is as many derived bytes as are wanted.
func (id *Identity) bytes(label string, n int) []byte {
	var out []byte
	for i := 0; len(out) < n; i++ {
		out = append(out, id.derive(fmt.Sprintf("%s/%d", label, i))...)
	}
	return out[:n]
}

// resource is an EC2 id: i-, vpc-, subnet- and so on.
func (id *Identity) resource(kind string) string {
	return kind + "-0" + hex.EncodeToString(id.derive(kind))[:16]
}

// account is a twelve-digit account number.
func (id *Identity) account() uint64 {
	return 100_000_000_000 + binary.BigEndian.Uint64(id.derive("account"))%900_000_000_000
}

// unique is an IAM unique id or access key id. Real ones carry the account's
// number, and there are tools that read it: this one says the same as the
// ARNs do.
func (id *Identity) unique(prefix, label string) string {
	b := id.bytes("unique/"+prefix+label, 12)
	binary.BigEndian.PutUint64(b[:8], 1<<63|id.account()<<23|uint64(binary.BigEndian.Uint32(b))&(1<<23-1))
	return prefix + base32.StdEncoding.EncodeToString(b[:10])
}

func (id *Identity) password(label string) string {
	return base64.RawURLEncoding.EncodeToString(id.derive("password/" + label))[:24]
}

// Planted are the passwords in the user data, by the name they are recorded
// under. The role's keys change; see role.
func (id *Identity) Planted() map[string]string {
	return map[string]string{
		"metadata/registry":  id.password("registry"),
		"metadata/backup-db": id.password("backup-db"),
	}
}

// credentials are a role's temporary keys, as the service writes them.
type credentials struct {
	id, secret, token string
	updated, expires  time.Time
}

const rotation = 6 * time.Hour

// role is a role's keys now. They change every six hours, as real ones do.
func (id *Identity) role(name string, now time.Time) credentials {
	n := max(0, int64(now.Sub(id.first)/rotation))
	at := id.first.Add(time.Duration(n) * rotation)
	label := fmt.Sprintf("role/%s/%d", name, n)
	return credentials{
		id:     id.unique("ASIA", label),
		secret: base64.StdEncoding.EncodeToString(id.bytes("secret/"+label, 30)),
		// Every real one begins so: it says "origin_ec".
		token:   "IQoJb3JpZ2luX2Vj" + base64.StdEncoding.EncodeToString(id.bytes("token/"+label, 760)),
		updated: at, expires: at.Add(rotation + 17*time.Minute),
	}
}

// sshKey is the public half of the key pair the instance was launched with.
// Nobody has the other half: it is derived again, used here, and dropped.
func (id *Identity) sshKey(comment string) string {
	pub := ed25519.NewKeyFromSeed(id.derive("ssh")).Public().(ed25519.PublicKey)
	field := func(b []byte) string { return string(binary.BigEndian.AppendUint32(nil, uint32(len(b)))) + string(b) }
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte(field([]byte("ssh-ed25519"))+field(pub))) + " " + comment
}

// --- session tokens -------------------------------------------------------------

// A session token carries when it ends and a MAC, so that none is kept:
// 4 bytes of version, 4 of time, 32 of MAC.
var tokenVersion = [4]byte{0x01, 0x00, 0x04, 0x00}

func (id *Identity) sessionToken(end time.Time) string {
	b := append(tokenVersion[:4:4], 0, 0, 0, 0)
	binary.BigEndian.PutUint32(b[4:], uint32(end.Unix()))
	return base64.URLEncoding.EncodeToString(append(b, id.derive("session/"+string(b))...))
}

// checkToken says what a session token is: valid, expired or invalid.
func (id *Identity) checkToken(s string, now time.Time) string {
	b, err := base64.URLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 40 || !hmac.Equal(b[8:], id.derive("session/"+string(b[:8]))) {
		return "invalid"
	}
	if now.Unix() >= int64(binary.BigEndian.Uint32(b[4:8])) {
		return "expired"
	}
	return "valid"
}
