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
)

// GenesisHash is the predecessor of the first record in any chain.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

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
