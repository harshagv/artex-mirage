package evidence

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/harshagv/artex-mirage/internal/event"
)

// seedLog writes the given events to a fresh log and returns its path.
func seedLog(t *testing.T, dir string, evs ...event.Event) string {
	t.Helper()
	path := filepath.Join(dir, "evidence.jsonl")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	for i, ev := range evs {
		if _, err := st.Append(ev); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	return path
}

func at(sec int) time.Time {
	return time.Date(2026, 12, 8, 22, 0, sec, 0, time.UTC)
}

func twoSessions() []event.Event {
	return []event.Event{
		{At: at(1), Kind: event.KindSessionOpen, Service: "ssh", SessionID: "a", RemoteAddr: "198.51.100.7:40000"},
		{At: at(2), Kind: event.KindAuthAttempt, Service: "ssh", SessionID: "a", RemoteAddr: "198.51.100.7:40000",
			Detail: map[string]string{"user": "root", "method": "password", "accepted": "false"}},
		{At: at(3), Kind: event.KindAuthAttempt, Service: "ssh", SessionID: "a", RemoteAddr: "198.51.100.7:40000",
			Detail: map[string]string{"user": "root", "method": "password", "accepted": "true"}},
		{At: at(4), Kind: event.KindSessionExec, Service: "ssh", SessionID: "a", RemoteAddr: "198.51.100.7:40000",
			Detail: map[string]string{"command": "uname -a"}},
		{At: at(5), Kind: event.KindSessionClose, Service: "ssh", SessionID: "a", RemoteAddr: "198.51.100.7:40000"},
		{At: at(6), Kind: event.KindSessionOpen, Service: "ssh", SessionID: "b", RemoteAddr: "203.0.113.4:50000"},
		{At: at(7), Kind: event.KindAuthAttempt, Service: "ssh", SessionID: "b", RemoteAddr: "203.0.113.4:50000",
			Detail: map[string]string{"user": "admin", "method": "publickey", "accepted": "false"}},
	}
}

func TestSessionsGroupsAndOrders(t *testing.T) {
	path := seedLog(t, t.TempDir(), twoSessions()...)

	sessions, err := Sessions(path)
	if err != nil {
		t.Fatalf("Sessions: %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("got %d sessions; want 2", len(sessions))
	}
	if sessions[0].ID != "b" {
		t.Errorf("first session = %q; want b (most recent first)", sessions[0].ID)
	}

	a := sessions[1]
	if a.ID != "a" {
		t.Fatalf("second session = %q; want a", a.ID)
	}
	if a.Events != 5 {
		t.Errorf("session a events = %d; want 5", a.Events)
	}
	if a.AuthAttempts != 2 {
		t.Errorf("session a auth attempts = %d; want 2", a.AuthAttempts)
	}
	if !a.Authenticated {
		t.Error("session a should be authenticated: one attempt was accepted")
	}
	if !a.Closed {
		t.Error("session a should be closed")
	}
	if a.FirstSeq != 1 || a.LastSeq != 5 {
		t.Errorf("session a span = %d..%d; want 1..5", a.FirstSeq, a.LastSeq)
	}
	if a.RemoteAddr != "198.51.100.7:40000" {
		t.Errorf("session a remote = %q", a.RemoteAddr)
	}
	if len(a.Users) != 1 || a.Users[0] != "root" {
		t.Errorf("session a users = %v; want [root], de-duplicated", a.Users)
	}
	if len(a.Commands) != 1 || a.Commands[0] != "uname -a" {
		t.Errorf("session a commands = %v", a.Commands)
	}

	b := sessions[0]
	if b.Authenticated {
		t.Error("session b must not be authenticated: its only attempt was refused")
	}
	if b.Closed {
		t.Error("session b has no close record and must not be marked closed")
	}
}

func TestSessionsKeepsRecordsWithNoSessionID(t *testing.T) {
	// A connection refused at the concurrency limit has no session.
	path := seedLog(t, t.TempDir(),
		event.Event{At: at(1), Kind: event.KindSessionOpen, Service: "ssh", SessionID: "a", RemoteAddr: "198.51.100.7:1"},
		event.Event{At: at(2), Kind: event.KindRequestDenied, Service: "ssh", RemoteAddr: "198.51.100.9:2",
			Detail: map[string]string{"reason": "connection limit reached"}},
	)

	sessions, err := Sessions(path)
	if err != nil {
		t.Fatalf("Sessions: %v", err)
	}
	var sawEmpty bool
	for _, s := range sessions {
		if s.ID == "" {
			sawEmpty = true
		}
	}
	if !sawEmpty {
		t.Error("records with no session id were dropped; a refused connection is evidence too")
	}
}

func TestSessionEventsFiltersAndLimits(t *testing.T) {
	path := seedLog(t, t.TempDir(), twoSessions()...)

	recs, err := SessionEvents(path, "a", 0)
	if err != nil {
		t.Fatalf("SessionEvents: %v", err)
	}
	if len(recs) != 5 {
		t.Fatalf("got %d records for a; want 5", len(recs))
	}
	for i, rec := range recs {
		if rec.Event.SessionID != "a" {
			t.Errorf("record %d belongs to %q, not a", i, rec.Event.SessionID)
		}
		if i > 0 && rec.Seq <= recs[i-1].Seq {
			t.Errorf("record %d is out of order: seq %d after %d", i, rec.Seq, recs[i-1].Seq)
		}
	}

	recs, err = SessionEvents(path, "a", 2)
	if err != nil {
		t.Fatalf("SessionEvents limited: %v", err)
	}
	if len(recs) != 2 {
		t.Errorf("limit 2 returned %d records", len(recs))
	}

	recs, err = SessionEvents(path, "missing", 0)
	if err != nil {
		t.Fatalf("SessionEvents unknown id: %v", err)
	}
	if len(recs) != 0 {
		t.Errorf("unknown session returned %d records", len(recs))
	}
}

func TestScanStopsAtMalformedLine(t *testing.T) {
	dir := t.TempDir()
	path := seedLog(t, dir, twoSessions()[:3]...)

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	if _, err := f.WriteString("{not json\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	f.Close()

	n, err := Scan(path, func(Record) error { return nil })
	if err == nil {
		t.Fatal("Scan accepted a malformed line")
	}
	if n != 3 {
		t.Errorf("Scan read %d records before failing; want 3", n)
	}
}

// --- head export ----------------------------------------------------------

func TestCheckHeadAcceptsUntouchedLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence.jsonl")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for _, ev := range twoSessions() {
		if _, err := st.Append(ev); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	headPath := filepath.Join(dir, "head.json")
	if err := st.ExportHead(headPath); err != nil {
		t.Fatalf("ExportHead: %v", err)
	}
	st.Close()

	if err := CheckHead(path, headPath); err != nil {
		t.Errorf("CheckHead rejected an untouched log: %v", err)
	}

	info, err := os.Stat(headPath)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("exported head mode = %v; want 0600", perm)
	}
}

// TestCheckHeadDetectsFullRewrite is the reason ExportHead exists. A rewrite
// that recomputes every hash from the tamper point leaves a chain that
// verifies perfectly against itself -- the head hash lives in the same file
// the attacker is editing. Only a head kept elsewhere catches it.
func TestCheckHeadDetectsFullRewrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence.jsonl")

	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for _, ev := range twoSessions() {
		if _, err := st.Append(ev); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	headPath := filepath.Join(dir, "head.json")
	if err := st.ExportHead(headPath); err != nil {
		t.Fatalf("ExportHead: %v", err)
	}
	wantSeq, wantHead := st.Head()
	st.Close()

	// Rebuild the whole log with one event altered: the accepted login is
	// recast as a refusal, so the log no longer shows a successful breach.
	rewritten := twoSessions()
	rewritten[2].Detail = map[string]string{"user": "root", "method": "password", "accepted": "false"}

	forgedDir := t.TempDir()
	forgedPath := seedLog(t, forgedDir, rewritten...)
	forged, err := os.ReadFile(forgedPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if err := os.WriteFile(path, forged, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// The forged chain is internally consistent: hash verification passes.
	n, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("the rewritten log should verify internally, but did not: %v", err)
	}
	if n != wantSeq {
		t.Fatalf("rewritten log has %d records; want %d", n, wantSeq)
	}

	// The exported head is what exposes it.
	err = CheckHead(path, headPath)
	if err == nil {
		t.Fatal("CheckHead accepted a fully rewritten log")
	}
	if !strings.Contains(err.Error(), "rewritten") {
		t.Errorf("error = %v; want it to name the rewrite", err)
	}
	if !strings.Contains(err.Error(), wantHead) {
		t.Errorf("error = %v; want it to quote the expected head %s", err, wantHead)
	}
}

func TestCheckHeadDetectsTruncation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence.jsonl")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for _, ev := range twoSessions() {
		if _, err := st.Append(ev); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	headPath := filepath.Join(dir, "head.json")
	if err := st.ExportHead(headPath); err != nil {
		t.Fatalf("ExportHead: %v", err)
	}
	st.Close()

	// Drop the last two records. The remaining chain is valid.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	kept := strings.Join(lines[:len(lines)-2], "\n") + "\n"
	if err := os.WriteFile(path, []byte(kept), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if _, err := VerifyFile(path); err != nil {
		t.Fatalf("a truncated chain still verifies internally; got %v", err)
	}
	err = CheckHead(path, headPath)
	if err == nil {
		t.Fatal("CheckHead accepted a truncated log")
	}
	if !strings.Contains(err.Error(), "truncated") {
		t.Errorf("error = %v; want it to name the truncation", err)
	}
}

func TestCheckHeadReportsMissingHeadFile(t *testing.T) {
	path := seedLog(t, t.TempDir(), twoSessions()...)
	if err := CheckHead(path, filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Error("CheckHead reported success with no exported head to check against")
	}
}

func TestAppendUniqueIsBounded(t *testing.T) {
	var list []string
	for i := 0; i < 100; i++ {
		list = appendUnique(list, string(rune('a'+i%26))+string(rune('0'+i/26)), 8)
	}
	if len(list) != 8 {
		t.Errorf("list grew to %d entries; the cap of 8 was not enforced", len(list))
	}
	list = appendUnique(nil, "x", 4)
	list = appendUnique(list, "x", 4)
	if len(list) != 1 {
		t.Errorf("duplicate was appended: %v", list)
	}
}

// --- byte fidelity --------------------------------------------------------

// TestNonUTF8DetailIsPreservedLosslessly covers a defect found by fuzzing:
// encoding/json replaces invalid UTF-8 with U+FFFD, so a binary payload was
// being recorded as replacement characters -- corrupted by the component whose
// whole job is to preserve it, under a valid hash.
func TestNonUTF8DetailIsPreservedLosslessly(t *testing.T) {
	raw := "\xcd\xff\x00binary\x80payload"
	if utf8.ValidString(raw) {
		t.Fatal("test input is valid UTF-8; it no longer exercises the bug")
	}

	path := seedLog(t, t.TempDir(), event.Event{
		At: at(1), Kind: event.KindSessionInput, Service: "ssh", SessionID: "a",
		RemoteAddr: "198.51.100.7:1",
		Detail:     map[string]string{"line": raw},
	})

	recs, err := SessionEvents(path, "a", 0)
	if err != nil {
		t.Fatalf("SessionEvents: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("got %d records; want 1", len(recs))
	}
	detail := recs[0].Event.Detail

	encoded, ok := detail["line"+rawSuffix]
	if !ok {
		t.Fatal("no line_raw_b64 entry: the original bytes were lost")
	}
	got, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if string(got) != raw {
		t.Errorf("recovered %q; want %q", got, raw)
	}

	// The lossy copy stays, because a reader wants something printable, and
	// the chain must still verify over what was written.
	if detail["line"] == "" {
		t.Error("the printable copy was dropped")
	}
	if _, err := VerifyFile(path); err != nil {
		t.Errorf("chain does not verify over the preserved record: %v", err)
	}
}

func TestValidUTF8IsNotDuplicated(t *testing.T) {
	path := seedLog(t, t.TempDir(), event.Event{
		At: at(1), Kind: event.KindSessionInput, Service: "ssh", SessionID: "a",
		RemoteAddr: "198.51.100.7:1",
		Detail:     map[string]string{"line": "cat /etc/passwd", "note": "héllo ✓"},
	})
	recs, err := SessionEvents(path, "a", 0)
	if err != nil {
		t.Fatalf("SessionEvents: %v", err)
	}
	for k := range recs[0].Event.Detail {
		if strings.HasSuffix(k, rawSuffix) {
			t.Errorf("valid UTF-8 got a needless base64 copy: %s", k)
		}
	}
}

func TestAppendDoesNotMutateTheCallersMap(t *testing.T) {
	// An emulator passes its own map; the log must not edit it underneath.
	detail := map[string]string{"line": "\xff\xfe"}
	st, err := Open(filepath.Join(t.TempDir(), "evidence.jsonl"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	if _, err := st.Append(event.Event{
		At: at(1), Kind: event.KindSessionInput, Service: "ssh", SessionID: "a",
		Detail: detail,
	}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	if len(detail) != 1 {
		t.Errorf("the caller's map grew to %d entries: %v", len(detail), detail)
	}
}

// FuzzAppendPreservesBytes asserts the property directly: whatever bytes an
// emulator records, the log can hand them back unchanged.
func FuzzAppendPreservesBytes(f *testing.F) {
	f.Add("cat /etc/passwd")
	f.Add("\xcd")
	f.Add("\x00\x01\x02")
	f.Add("héllo")
	f.Add(strings.Repeat("\xff", 64))

	f.Fuzz(func(t *testing.T, line string) {
		dir := t.TempDir()
		path := filepath.Join(dir, "evidence.jsonl")
		st, err := Open(path)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if _, err := st.Append(event.Event{
			At: at(1), Kind: event.KindSessionInput, Service: "ssh", SessionID: "a",
			Detail: map[string]string{"line": line},
		}); err != nil {
			t.Fatalf("Append: %v", err)
		}
		st.Close()

		if _, err := VerifyFile(path); err != nil {
			t.Fatalf("chain broken: %v", err)
		}
		recs, err := SessionEvents(path, "a", 0)
		if err != nil {
			t.Fatalf("SessionEvents: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("got %d records", len(recs))
		}
		d := recs[0].Event.Detail

		var recovered string
		if enc, ok := d["line"+rawSuffix]; ok {
			b, err := base64.StdEncoding.DecodeString(enc)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			recovered = string(b)
		} else {
			recovered = d["line"]
		}
		if recovered != line {
			t.Fatalf("round trip lost bytes: got %q, want %q", recovered, line)
		}
	})
}

// TestCheckHeadHandlesGenesis covers a false positive found by running the
// daemon: the head is exported at startup, before any traffic, so its sequence
// is 0 and there is no record 0 to match. CheckHead reported the log as
// rewritten -- a tamper alarm on every fresh honeypot.
func TestCheckHeadHandlesGenesis(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence.jsonl")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	headPath := filepath.Join(dir, "head.json")
	if err := st.ExportHead(headPath); err != nil {
		t.Fatalf("ExportHead: %v", err)
	}

	if err := CheckHead(path, headPath); err != nil {
		t.Errorf("CheckHead flagged an empty log against its own fresh head: %v", err)
	}

	// Once records arrive, that same head is stale -- which must be reported
	// as stale, not as tampering.
	if _, err := st.Append(twoSessions()[0]); err != nil {
		t.Fatalf("Append: %v", err)
	}
	st.Close()

	err = CheckHead(path, headPath)
	if err == nil {
		t.Fatal("CheckHead accepted a head from before the first record")
	}
	if !strings.Contains(err.Error(), "stale") {
		t.Errorf("error = %v; want it to say the head is stale, not that the log was tampered with", err)
	}
	if strings.Contains(err.Error(), "rewritten") {
		t.Errorf("a stale head was reported as a rewrite: %v", err)
	}
}

func TestCheckHeadRejectsAForeignHeadFile(t *testing.T) {
	dir := t.TempDir()
	path := seedLog(t, dir, twoSessions()...)
	headPath := filepath.Join(dir, "head.json")
	if err := os.WriteFile(headPath, []byte(`{"seq":0,"head":"deadbeef"}`), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := CheckHead(path, headPath); err == nil {
		t.Error("CheckHead accepted a head file claiming record 0 with a non-genesis hash")
	}
}

func TestCheckHeadDetectsAppendedRecordsBeyondTheHead(t *testing.T) {
	// A head is a point-in-time claim. Records after it are normal growth,
	// not tampering, so the check must still pass.
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence.jsonl")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for _, ev := range twoSessions()[:4] {
		if _, err := st.Append(ev); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	headPath := filepath.Join(dir, "head.json")
	if err := st.ExportHead(headPath); err != nil {
		t.Fatalf("ExportHead: %v", err)
	}
	for _, ev := range twoSessions()[4:] {
		if _, err := st.Append(ev); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	st.Close()

	if err := CheckHead(path, headPath); err != nil {
		t.Errorf("CheckHead rejected a log that merely grew past the head: %v", err)
	}
}
