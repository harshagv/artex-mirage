// Package planted recognises the credentials that the decoys plant. Each was
// generated for this installation and shown in one place, so when one comes
// back, on any service, whoever sent it had read that place.
//
// It stands between the emulators and the evidence log and adds a fact, not a
// verdict: which planted credentials a record holds. It changes nothing else,
// and what it adds is under the log's hash like the rest.
package planted

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/harshagv/artex-mirage/internal/event"
)

// Key is the detail that names what was recognised, by where it was planted:
// "web/env-admin", or several with commas between.
const Key = "planted"

// Gave is the detail that names the planted credentials an answer held: the
// other end of the trail that Key ends.
const Gave = "gave"

// encoded is a run of base64 long enough to hold a credential.
var encoded = regexp.MustCompile(`[A-Za-z0-9+/]{20,}={0,2}`)

// Within names the credentials that a decoy's answer holds, as Gave has them:
// as they are, or in base64, which is how Kubernetes shows a secret.
func Within(secrets map[string]string, answer []byte) string {
	texts := [][]byte{answer}
	for _, run := range encoded.FindAll(answer, -1) {
		if b, err := base64.StdEncoding.DecodeString(string(run)); err == nil {
			texts = append(texts, b)
		}
	}
	var names []string
	for name, secret := range secrets {
		if slices.ContainsFunc(texts, func(t []byte) bool { return bytes.Contains(t, []byte(secret)) }) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return strings.Join(names, ",")
}

// Book is the credentials of one installation.
type Book struct {
	secrets map[string]string // by name
	hashes  map[string]string // SHA-256 in hex, to name
}

// New makes a book of credentials by name. One too short to be told from
// chance is left out: every planted one is far longer.
func New(sets ...map[string]string) *Book {
	b := &Book{secrets: map[string]string{}, hashes: map[string]string{}}
	for _, set := range sets {
		for name, secret := range set {
			if len(secret) < 16 {
				continue
			}
			b.secrets[name] = secret
			sum := sha256.Sum256([]byte(secret))
			b.hashes[hex.EncodeToString(sum[:])] = name
		}
	}
	return b
}

// Watch returns a sink that notes planted credentials in what it passes on.
func (b *Book) Watch(next event.Sink) event.Sink {
	return event.SinkFunc(func(e event.Event) error {
		if names := b.In(e.Detail); len(names) > 0 {
			e.Detail = maps.Clone(e.Detail) // the emulator still has its own
			e.Detail[Key] = strings.Join(names, ",")
		}
		return next.Append(e)
	})
}

// In is the names of the credentials a record holds: as they are, as the hash
// that a service keeps in place of one, or as the scrambles MySQL sends.
func (b *Book) In(detail map[string]string) []string {
	var names []string
	for _, v := range detail {
		if name, ok := b.hashes[v]; ok {
			names = append(names, name)
		}
		for name, secret := range b.secrets {
			if strings.Contains(v, secret) {
				names = append(names, name)
			}
		}
	}
	if nonce, err := hex.DecodeString(detail["nonce"]); err == nil && len(nonce) > 0 {
		sha2, _ := hex.DecodeString(detail["scramble_caching_sha2"])
		native, _ := hex.DecodeString(detail["scramble_native"])
		for name, secret := range b.secrets {
			if len(sha2) > 0 && bytes.Equal(sha2, cachingSHA2(secret, nonce)) || len(native) > 0 && bytes.Equal(native, nativePassword(secret, nonce)) {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// cachingSHA2 is what a caching_sha2_password client sends for a password:
// SHA256(password) XOR SHA256(SHA256(SHA256(password)) + nonce).
func cachingSHA2(password string, nonce []byte) []byte {
	a := sha256.Sum256([]byte(password))
	b := sha256.Sum256(a[:])
	c := sha256.Sum256(append(b[:], nonce...))
	return xor(a[:], c[:])
}

// nativePassword is what a mysql_native_password client sends:
// SHA1(password) XOR SHA1(nonce + SHA1(SHA1(password))).
func nativePassword(password string, nonce []byte) []byte {
	a := sha1.Sum([]byte(password))
	b := sha1.Sum(a[:])
	c := sha1.Sum(append(slices.Clone(nonce), b[:]...))
	return xor(a[:], c[:])
}

func xor(a, b []byte) []byte {
	for i := range a {
		a[i] ^= b[i]
	}
	return a
}
