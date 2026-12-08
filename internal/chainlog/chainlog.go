// Package chainlog is the hash-chaining primitive shared by the append-only
// logs in this service.
//
// It exists so there is exactly one implementation of the chain hash. The
// evidence log and the finding log are different things with different record
// types, but they make the same integrity claim, and two copies of a security
// primitive is two chances to get it subtly different -- a changed separator
// or a reordered field would silently fork the two logs' definitions of a
// valid chain while both kept passing their own tests.
package chainlog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// GenesisHash is the predecessor of the first record in any chain.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// RoundTripSafe returns s with invalid UTF-8 replaced, and whether it changed.
//
// Hash is only round-trip stable for payloads that are already valid UTF-8.
// encoding/json replaces invalid bytes with U+FFFD on the way out, so a value
// hashed on write differs from the value read back, and the record verifies as
// tampered. A log containing one such record cannot be reopened at all,
// because Open refuses a broken chain -- which turns a single byte of
// attacker-controlled input into a permanent denial of service on the log.
//
// Callers must pass values through this before hashing anything that came from
// a socket, and must preserve the original bytes elsewhere if they matter. The
// evidence log keeps a base64 companion; the finding log cites the evidence
// record instead, since the exact bytes already live there.
func RoundTripSafe(s string) (string, bool) {
	if utf8.ValidString(s) {
		return s, false
	}
	return strings.ToValidUTF8(s, "\uFFFD"), true
}

// Hash commits to a record's position and its payload:
//
//	SHA256( seq "\n" prevHash "\n" json(payload) )
//
// The payload is hashed as its JSON encoding, so the encoding must be
// deterministic for a given value. encoding/json sorts map keys, which makes
// map[string]string safe; map[string]any is not, because the values' own
// encodings are not pinned. Callers are responsible for keeping their payload
// types free of non-deterministic fields.
//
// The byte layout is fixed by the existing evidence logs on disk. Changing it
// invalidates every chain ever written, so it is not a detail to tidy.
func Hash(seq uint64, prevHash string, payload any) (string, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal payload: %w", err)
	}
	h := sha256.New()
	fmt.Fprintf(h, "%d\n%s\n", seq, prevHash)
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil)), nil
}
