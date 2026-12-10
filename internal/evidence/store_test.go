package evidence

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/harshagv/artex-mirage/internal/event"
)

func testEvent(line string) event.Event {
	return event.Event{
		At:         time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC),
		Kind:       event.KindSessionInput,
		Service:    "ssh",
		SessionID:  "s-1",
		RemoteAddr: "198.51.100.9:40312",
		Detail:     map[string]string{"line": line},
	}
}

func openTemp(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "evidence.jsonl")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func TestAppendChainsRecords(t *testing.T) {
	s, path := openTemp(t)

	first, err := s.Append(testEvent("whoami"))
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	second, err := s.Append(testEvent("id"))
	if err != nil {
		t.Fatalf("Append: %v", err)
	}

	if first.Seq != 1 || second.Seq != 2 {
		t.Errorf("sequences = %d, %d; want 1, 2", first.Seq, second.Seq)
	}
	if first.PrevHash != GenesisHash {
		t.Errorf("first record prev_hash = %q; want genesis", first.PrevHash)
	}
	if second.PrevHash != first.Hash {
		t.Errorf("second prev_hash = %q; want first hash %q", second.PrevHash, first.Hash)
	}
	if first.Hash == second.Hash {
		t.Error("distinct events produced the same hash")
	}

	n, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if n != 2 {
		t.Errorf("verified %d records; want 2", n)
	}
}

func TestVerifyDetectsEditedEvent(t *testing.T) {
	s, path := openTemp(t)
	for _, cmd := range []string{"whoami", "cat /etc/passwd", "exit"} {
		if _, err := s.Append(testEvent(cmd)); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Rewrite the second record's payload, leaving its stored hash alone --
	// the edit a careless intruder would make.
	lines := readLines(t, path)
	var rec Record
	if err := json.Unmarshal([]byte(lines[1]), &rec); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	rec.Event.Detail["line"] = "ls"
	edited, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	lines[1] = string(edited)
	writeLines(t, path, lines)

	n, err := VerifyFile(path)
	if err == nil {
		t.Fatal("VerifyFile accepted an edited record")
	}
	if !strings.Contains(err.Error(), "does not match its contents") {
		t.Errorf("error = %v; want a content-mismatch error", err)
	}
	if n != 1 {
		t.Errorf("verified %d records before the break; want 1", n)
	}
}

func TestVerifyDetectsRemovedRecord(t *testing.T) {
	s, path := openTemp(t)
	for _, cmd := range []string{"a", "b", "c"} {
		if _, err := s.Append(testEvent(cmd)); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	_ = s.Close()

	lines := readLines(t, path)
	writeLines(t, path, []string{lines[0], lines[2]}) // drop the middle record

	if _, err := VerifyFile(path); err == nil {
		t.Fatal("VerifyFile accepted a log with a record removed")
	}
}

func TestVerifyDetectsReorderedRecords(t *testing.T) {
	s, path := openTemp(t)
	for _, cmd := range []string{"a", "b"} {
		if _, err := s.Append(testEvent(cmd)); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	_ = s.Close()

	lines := readLines(t, path)
	writeLines(t, path, []string{lines[1], lines[0]})

	if _, err := VerifyFile(path); err == nil {
		t.Fatal("VerifyFile accepted reordered records")
	}
}

func TestOpenResumesChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.jsonl")

	first, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := first.Append(testEvent("one")); err != nil {
		t.Fatalf("Append: %v", err)
	}
	_, headBefore := first.Head()
	_ = first.Close()

	second, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer second.Close()

	rec, err := second.Append(testEvent("two"))
	if err != nil {
		t.Fatalf("Append after reopen: %v", err)
	}
	if rec.Seq != 2 {
		t.Errorf("seq after reopen = %d; want 2", rec.Seq)
	}
	if rec.PrevHash != headBefore {
		t.Errorf("prev_hash = %q; want previous head %q", rec.PrevHash, headBefore)
	}

	if _, err := VerifyFile(path); err != nil {
		t.Fatalf("VerifyFile after reopen: %v", err)
	}
}

func TestOpenRefusesBrokenChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.jsonl")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := s.Append(testEvent("one")); err != nil {
		t.Fatalf("Append: %v", err)
	}
	_ = s.Close()

	lines := readLines(t, path)
	lines[0] = strings.Replace(lines[0], `"line":"one"`, `"line":"tampered"`, 1)
	writeLines(t, path, lines)

	// Appending to a broken chain would hide the break behind valid links.
	if _, err := Open(path); err == nil {
		t.Fatal("Open accepted a log whose chain is already broken")
	}
}

func TestAppendIsConcurrencySafe(t *testing.T) {
	s, path := openTemp(t)

	const writers, each = 8, 25
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				if _, err := s.Append(testEvent("concurrent")); err != nil {
					t.Errorf("Append: %v", err)
					return
				}
			}
		}(w)
	}
	wg.Wait()

	count, _ := s.Head()
	if count != writers*each {
		t.Fatalf("head seq = %d; want %d", count, writers*each)
	}
	n, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("VerifyFile after concurrent appends: %v", err)
	}
	if n != writers*each {
		t.Errorf("verified %d records; want %d", n, writers*each)
	}
}

func TestEvidenceFileIsOwnerOnly(t *testing.T) {
	_, path := openTemp(t)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	// The log holds credentials offered to the honeypot.
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("evidence mode = %o; want 600", perm)
	}
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
}

func writeLines(t *testing.T, path string, lines []string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}

// FuzzPreserveRawBytes fuzzes the byte-preservation logic directly.
//
// FuzzAppendPreservesBytes covers the same property end to end, but it fsyncs
// a file per execution, so it manages a couple of thousand runs where this one
// manages millions. The I/O is what is slow; the logic is a pure function, and
// this is where the logic lives.
func FuzzPreserveRawBytes(f *testing.F) {
	f.Add("cat /etc/passwd", "root")
	f.Add("\xcd", "")
	f.Add("\xff\xfe\x00", "admin")
	f.Add("héllo ✓", "ünïcode")
	f.Add(strings.Repeat("\x80", 128), "x")

	f.Fuzz(func(t *testing.T, line, user string) {
		in := event.Event{
			Kind:    event.KindSessionInput,
			Service: "ssh",
			Detail:  map[string]string{"line": line, "user": user},
		}
		out := preserveRawBytes(in)

		// 1. Every stored value must be valid UTF-8, or the record will not
		//    survive the JSON round trip the hash depends on.
		for k, v := range out.Detail {
			if !utf8.ValidString(v) {
				t.Fatalf("stored value for %q is not valid UTF-8: %q", k, v)
			}
		}

		// 2. The original bytes must be recoverable for every input key.
		for key, want := range in.Detail {
			got, ok := originalBytes(t, out.Detail, key)
			if !ok {
				t.Fatalf("key %q is missing from the result", key)
			}
			if got != want {
				t.Fatalf("key %q: recovered %q, want %q", key, got, want)
			}
		}

		// 3. Idempotent. Append must be safe to apply to an event that has
		//    already been through it, which happens if a record is ever
		//    re-appended from a reader.
		again := preserveRawBytes(out)
		if len(again.Detail) != len(out.Detail) {
			t.Fatalf("not idempotent: %d keys became %d", len(out.Detail), len(again.Detail))
		}
		for k, v := range out.Detail {
			if again.Detail[k] != v {
				t.Fatalf("not idempotent: key %q changed from %q to %q", k, v, again.Detail[k])
			}
		}

		// 4. The caller's map is never edited underneath it.
		if len(in.Detail) != 2 {
			t.Fatalf("the input map grew to %d entries", len(in.Detail))
		}
	})
}

// originalBytes returns the original bytes for key, from the base64 companion
// when there is one and from the value itself otherwise.
func originalBytes(t *testing.T, detail map[string]string, key string) (string, bool) {
	t.Helper()
	if enc, ok := detail[key+rawSuffix]; ok {
		b, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			t.Fatalf("key %q: companion is not valid base64: %v", key, err)
		}
		return string(b), true
	}
	v, ok := detail[key]
	return v, ok
}

// ReadVerified hands out a record only once it has verified: a tampered
// record stops the walk before the caller sees it.
func TestReadVerifiedStopsBeforeATamperedRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "e.jsonl")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"one", "two", "three"} {
		if _, err := s.Append(event.Event{Kind: event.KindSessionExec, Service: "ssh", SessionID: "s", Detail: map[string]string{"command": c}}); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	var seen []string
	n, head, err := ReadVerified(path, func(r Record) error { seen = append(seen, r.Event.Detail["command"]); return nil })
	if err != nil || n != 3 || len(seen) != 3 {
		t.Fatalf("clean log: %d %v %v", n, seen, err)
	}
	if hn, hh, _ := HeadOf(path); hn != n || hh != head {
		t.Errorf("head %d %s, HeadOf %d %s", n, head, hn, hh)
	}
	b, _ := os.ReadFile(path)
	if err := os.WriteFile(path, []byte(strings.Replace(string(b), `"two"`, `"TWO"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	seen = nil
	if _, _, err := ReadVerified(path, func(r Record) error { seen = append(seen, r.Event.Detail["command"]); return nil }); err == nil {
		t.Error("a tampered log read clean")
	}
	if len(seen) != 1 || seen[0] != "one" {
		t.Errorf("the caller saw %v; want only the record before the tampering", seen)
	}
}
