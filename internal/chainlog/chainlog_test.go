package chainlog

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestHashMatchesAnIndependentImplementation pins the byte layout.
//
// The expected digest was computed outside Go, from the layout as documented:
//
//	SHA256( seq "\n" prevHash "\n" json(payload) )
//
// in Python, with compact sorted-key JSON -- which is what encoding/json
// produces for a map[string]string. So this is not a value copied out of the
// implementation it is checking; if the two disagree, either the code or the
// documentation is wrong.
//
// It matters because every evidence log ever written depends on this layout.
// A refactor that changed the separator, the order, or the JSON encoding would
// invalidate them all, and would otherwise do so silently: the new code would
// produce a self-consistent chain that rejected every existing file.
func TestHashMatchesAnIndependentImplementation(t *testing.T) {
	const want = "6ab9413335e96c8ccd4db989ea965b446576e55d26a7a351ae0f5efc90f8c154"

	payload := map[string]string{
		"at":      "2026-12-09T00:00:00Z",
		"kind":    "auth.attempt",
		"service": "ssh",
	}
	got, err := Hash(7, GenesisHash, payload)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if got != want {
		t.Errorf("Hash = %s\nwant    %s\nthe chain byte layout has changed; every existing log is now unreadable", got, want)
	}
}

func TestGenesisHashIsSixtyFourZeros(t *testing.T) {
	if len(GenesisHash) != 64 {
		t.Fatalf("GenesisHash is %d characters; want 64", len(GenesisHash))
	}
	if strings.Trim(GenesisHash, "0") != "" {
		t.Errorf("GenesisHash = %q; want all zeros", GenesisHash)
	}
}

func TestHashIsDeterministic(t *testing.T) {
	payload := map[string]string{"b": "2", "a": "1", "c": "3"}
	first, err := Hash(1, GenesisHash, payload)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	for i := 0; i < 50; i++ {
		again, err := Hash(1, GenesisHash, payload)
		if err != nil {
			t.Fatalf("Hash: %v", err)
		}
		if again != first {
			t.Fatalf("Hash is not deterministic: %s then %s", first, again)
		}
	}
}

func TestEveryInputAffectsTheHash(t *testing.T) {
	payload := map[string]string{"k": "v"}
	base, _ := Hash(1, GenesisHash, payload)

	bySeq, _ := Hash(2, GenesisHash, payload)
	if bySeq == base {
		t.Error("the sequence number does not affect the hash: records could be reordered undetected")
	}

	byPrev, _ := Hash(1, strings.Repeat("a", 64), payload)
	if byPrev == base {
		t.Error("the predecessor hash does not affect the hash: the chain would not be a chain")
	}

	byPayload, _ := Hash(1, GenesisHash, map[string]string{"k": "w"})
	if byPayload == base {
		t.Error("the payload does not affect the hash")
	}
}

// TestSeparatorCannotBeForgedByPayload is the reason the layout uses a
// newline after a fixed-width hex digest rather than concatenating fields. A
// payload that contains the separator must not be able to produce the same
// digest as a different (seq, prev) pair.
func TestSeparatorCannotBeForgedByPayload(t *testing.T) {
	a, _ := Hash(1, GenesisHash, map[string]string{"x": "1\n" + GenesisHash})
	b, _ := Hash(1, GenesisHash, map[string]string{"x": "2\n" + GenesisHash})
	if a == b {
		t.Error("two different payloads collided")
	}

	// A payload whose JSON contains what looks like a header must not match
	// a record that genuinely has that header.
	crafted, _ := Hash(11, GenesisHash, map[string]string{"k": "v"})
	spoofed, _ := Hash(1, GenesisHash, map[string]string{"k": "v", "spoof": "1\n" + GenesisHash + "\n"})
	if crafted == spoofed {
		t.Error("a payload forged a different record's position")
	}
}

// TestHashIsNotRoundTripStableForInvalidUTF8 states the precondition as a
// property rather than only in a comment.
//
// This is not a defect in Hash: encoding/json is entitled to replace invalid
// bytes, and sanitising inside Hash would silently alter a caller's payload.
// It is why RoundTripSafe exists and why every caller must use it on anything
// that came from a socket. A finding log skipped that step during P1b: one
// non-UTF-8 byte in a quoted reproduction step wrote a record that failed its
// own verification, after which the log could not be reopened at all.
func TestHashIsNotRoundTripStableForInvalidUTF8(t *testing.T) {
	raw := map[string]string{"k": "\xcd\xff"}

	before, err := Hash(1, GenesisHash, raw)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	body, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back map[string]string
	if err := json.Unmarshal(body, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	after, err := Hash(1, GenesisHash, back)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if before == after {
		t.Skip("encoding/json now preserves invalid UTF-8; RoundTripSafe may no longer be needed")
	}

	// And RoundTripSafe closes it.
	safe, changed := RoundTripSafe(raw["k"])
	if !changed {
		t.Error("RoundTripSafe did not report changing invalid UTF-8")
	}
	safeBefore, _ := Hash(1, GenesisHash, map[string]string{"k": safe})
	safeBody, _ := json.Marshal(map[string]string{"k": safe})
	var safeBack map[string]string
	if err := json.Unmarshal(safeBody, &safeBack); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	safeAfter, _ := Hash(1, GenesisHash, safeBack)
	if safeBefore != safeAfter {
		t.Error("RoundTripSafe did not make the payload round-trip stable")
	}
}

func TestRoundTripSafeLeavesValidTextAlone(t *testing.T) {
	for _, v := range []string{"", "plain", "h\u00e9llo \u2713", "\u4f60\u597d"} {
		got, changed := RoundTripSafe(v)
		if changed {
			t.Errorf("RoundTripSafe(%q) reported a change", v)
		}
		if got != v {
			t.Errorf("RoundTripSafe(%q) = %q", v, got)
		}
	}
}

func TestHashRejectsUnmarshalablePayload(t *testing.T) {
	// A channel cannot be marshalled. The error must surface rather than
	// producing a hash over nothing.
	if _, err := Hash(1, GenesisHash, make(chan int)); err == nil {
		t.Error("an unmarshalable payload produced a hash")
	}
}

func TestHashLengthIsAlwaysSixtyFour(t *testing.T) {
	for _, p := range []any{
		nil,
		map[string]string{},
		"a string",
		42,
		[]string{"a", "b"},
		map[string]string{"long": strings.Repeat("x", 100000)},
	} {
		got, err := Hash(1, GenesisHash, p)
		if err != nil {
			t.Fatalf("Hash(%T): %v", p, err)
		}
		if len(got) != 64 {
			t.Errorf("Hash(%T) is %d characters", p, len(got))
		}
	}
}

// FuzzHash: payloads come from attacker-controlled data via the event model.
func FuzzHash(f *testing.F) {
	f.Add(uint64(1), "value")
	f.Add(uint64(0), "")
	f.Add(^uint64(0), "\n"+GenesisHash+"\n")
	f.Add(uint64(7), "\xcd\xff")

	f.Fuzz(func(t *testing.T, seq uint64, v string) {
		got, err := Hash(seq, GenesisHash, map[string]string{"k": v})
		if err != nil {
			t.Fatalf("Hash refused a payload: %v", err)
		}
		if len(got) != 64 {
			t.Fatalf("digest is %d characters", len(got))
		}
		for _, c := range got {
			if !strings.ContainsRune("0123456789abcdef", c) {
				t.Fatalf("digest contains %q, which is not hex", c)
			}
		}
		// Hashing the same thing twice must agree, even for invalid UTF-8,
		// where encoding/json substitutes replacement characters.
		again, err := Hash(seq, GenesisHash, map[string]string{"k": v})
		if err != nil || again != got {
			t.Fatalf("not deterministic for %q: %s then %s (err=%v)", v, got, again, err)
		}
		// A payload that has been through RoundTripSafe must hash the same
		// before and after a JSON round trip. This is the property every log
		// depends on: without it a record cannot be verified once read back,
		// and the store refuses to reopen the whole file.
		safe, _ := RoundTripSafe(v)
		before, err := Hash(seq, GenesisHash, map[string]string{"k": safe})
		if err != nil {
			t.Fatalf("Hash: %v", err)
		}
		body, err := json.Marshal(map[string]string{"k": safe})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		var back map[string]string
		if err := json.Unmarshal(body, &back); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		after, err := Hash(seq, GenesisHash, back)
		if err != nil {
			t.Fatalf("Hash: %v", err)
		}
		if before != after {
			t.Fatalf("RoundTripSafe(%q) still hashes differently across a JSON round trip: %s vs %s", v, before, after)
		}
	})
}
