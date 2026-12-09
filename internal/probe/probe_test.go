package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/attack"
	"github.com/harshagv/artex-mirage/internal/emulator/sshpot"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/scope"
)

// startEmulator runs the real SSH emulator on loopback and returns a scope
// authorising exactly it.
func startEmulator(t *testing.T) (*scope.Scope, *eventCount) {
	t.Helper()
	events := &eventCount{}
	e, err := sshpot.New(sshpot.Config{
		Addr:        "127.0.0.1:0",
		HostKeyPath: filepath.Join(t.TempDir(), "host_ed25519"),
		Sink:        events,
	})
	if err != nil {
		t.Fatalf("sshpot.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = e.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	select {
	case <-e.Ready():
	case <-time.After(5 * time.Second):
		t.Fatal("emulator did not start")
	}
	sc, err := scope.Parse([]byte(`{"version":1,"targets":[{"name":"emulator","address":"` +
		e.Addr().String() + `","authorized_by":"test"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return sc, events
}

type eventCount struct {
	mu sync.Mutex
	n  int
}

func (c *eventCount) Append(event.Event) error {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
	return nil
}

func (c *eventCount) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

func loadKnown(t *testing.T) Known {
	t.Helper()
	body, err := os.ReadFile("testdata/known-differences.json")
	if err != nil {
		t.Fatal(err)
	}
	var k Known
	if err := json.Unmarshal(body, &k); err != nil {
		t.Fatal(err)
	}
	return k
}

// TestTheEmulatorMatchesItsRecordedFingerprint runs the battery against the
// real emulator and compares it with a reference recorded from a real
// OpenSSH. It asserts the differences are exactly the known ones -- not that
// there are none. When a gap is fixed, or a dependency upgrade quietly
// changes how the emulator looks on the wire, this fails and someone has to
// decide whether the change is wanted.
func TestTheEmulatorMatchesItsRecordedFingerprint(t *testing.T) {
	sc, events := startEmulator(t)
	ref, err := LoadReference("testdata/reference-openssh-10.5.json")
	if err != nil {
		t.Fatal(err)
	}
	obs, err := Run(context.Background(), scope.NewDialer(sc, 2*time.Second), "emulator", Options{Window: 500 * time.Millisecond})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(obs) != len(Battery()) {
		t.Fatalf("%d observations for %d probes", len(obs), len(Battery()))
	}

	known := loadKnown(t)
	if known.Reference != ref.Server {
		t.Fatalf("known differences are against %q, the reference is %q", known.Reference, ref.Server)
	}
	novel, gone := Novel(Compare(ref.Results, obs), known)
	for _, d := range novel {
		t.Errorf("new difference: %s: reference %s, emulator %s", d.Key(), d.Reference, d.Target)
	}
	for _, d := range gone {
		t.Errorf("known difference no longer seen: %s (was emulator %s) -- if a fix closed it, remove it from testdata/known-differences.json", d.Key(), d.Target)
	}

	// The emulator recorded the probes: research leaves evidence, which is
	// what a finding is later pinned to.
	if events.count() == 0 {
		t.Error("the emulator recorded nothing about eleven probe connections")
	}
}

// TestTheEmulatorContradictsItsClaimedVersion pins the two verified
// anachronisms. If an x/crypto upgrade changes the key exchange list, this
// says so.
func TestTheEmulatorContradictsItsClaimedVersion(t *testing.T) {
	sc, _ := startEmulator(t)
	obs, err := Run(context.Background(), scope.NewDialer(sc, 2*time.Second), "emulator", Options{Window: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	var valid Observation
	for _, o := range obs {
		if o.ProbeID == "valid-ident" {
			valid = o
		}
	}
	if valid.Ident != sshpot.DefaultServerVersion {
		t.Fatalf("ident = %q", valid.Ident)
	}
	got := map[string]bool{}
	for _, i := range CheckVersion(valid.Ident, valid.KexAlgorithms) {
		got[i.Algorithm+" "+i.Problem] = true
	}
	// P5 remediated the ML-KEM anachronism (F-pse6Shq0xHCdtV1t, commit
	// 361e043). The sntrup761 gap remains: x/crypto does not implement it.
	const remaining = "sntrup761x25519-sha512@openssh.com not offered, but default since OpenSSH 8.9"
	if !got[remaining] {
		t.Errorf("missing inconsistency %q; have %v (kex: %v)", remaining, got, valid.KexAlgorithms)
	}
	if got["mlkem768x25519-sha256 offered, but first released in OpenSSH 9.9"] {
		t.Errorf("the remediated ML-KEM anachronism is back (kex: %v)", valid.KexAlgorithms)
	}
	if len(got) != 1 {
		t.Errorf("inconsistencies = %v; want exactly the one unremediated", got)
	}
}

func TestTheReferenceIsTheOneTheFixtureSaysItIs(t *testing.T) {
	ref, err := LoadReference("testdata/reference-openssh-10.5.json")
	if err != nil {
		t.Fatal(err)
	}
	if ref.Server != "SSH-2.0-OpenSSH_10.5" {
		t.Errorf("server = %q", ref.Server)
	}
	// The reference rejected an HTTP request with text and a close: the
	// behaviour the most important finding rests on.
	for _, o := range ref.Results {
		if o.ProbeID == "http-request" && (!o.Closed || len(o.Text) != 1 || o.Text[0] != "Invalid SSH identification string.") {
			t.Errorf("reference http-request = %+v", o)
		}
	}
}

// --- CheckVersion ---------------------------------------------------------

func TestCheckVersion(t *testing.T) {
	cases := []struct {
		name  string
		ident string
		kex   []string
		want  int
	}{
		{"8.9 offering mlkem and lacking sntrup", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", []string{"mlkem768x25519-sha256", "curve25519-sha256"}, 2},
		{"9.9 offering both", "SSH-2.0-OpenSSH_9.9", []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"}, 0},
		{"10.5 offering both", "SSH-2.0-OpenSSH_10.5", []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"}, 0},
		{"8.8 lacking sntrup is consistent", "SSH-2.0-OpenSSH_8.8", []string{"curve25519-sha256"}, 0},
		{"8.9 consistent", "SSH-2.0-OpenSSH_8.9", []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256"}, 0},
		{"not OpenSSH", "SSH-2.0-dropbear_2022.83", []string{"mlkem768x25519-sha256"}, 0},
		{"no kex seen", "SSH-2.0-OpenSSH_8.9", nil, 0},
	}
	for _, c := range cases {
		if got := CheckVersion(c.ident, c.kex); len(got) != c.want {
			t.Errorf("%s: %d inconsistencies %+v; want %d", c.name, len(got), got, c.want)
		}
	}
}

func TestEveryVersionFactCitesTheReleaseNotes(t *testing.T) {
	for _, f := range kexHistory {
		if !strings.HasPrefix(f.Source, "https://www.openssh.org/txt/release-") {
			t.Errorf("%s: source %q is not the OpenSSH release notes", f.Algorithm, f.Source)
		}
	}
}

// --- Normalise ------------------------------------------------------------------

func TestNormaliseSplitsIdentTextAndPackets(t *testing.T) {
	disconnect := packet([]byte{msgDisconnect, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0})
	in := append([]byte("pre-banner line\r\nSSH-2.0-Test_1.0 comment\r\n"), packet(kexinitPayload("curve25519-sha256,ext-info-s"))...)
	in = append(in, []byte("Invalid SSH identification string.\r\n")...)
	in = append(in, disconnect...)
	o := Normalise(in)
	if o.IdentPrefix != "SSH-2.0" || !o.IdentCRLF || o.Ident != "SSH-2.0-Test_1.0 comment" {
		t.Errorf("ident = %+v", o)
	}
	if len(o.Text) != 2 || o.Text[0] != "pre-banner line" || o.Text[1] != "Invalid SSH identification string." {
		t.Errorf("text = %q", o.Text)
	}
	if len(o.Messages) != 2 || o.Messages[0] != msgKexinit || o.Messages[1] != msgDisconnect {
		t.Errorf("messages = %v", o.Messages)
	}
	if o.DisconnectReason != 2 {
		t.Errorf("disconnect reason = %d", o.DisconnectReason)
	}
	if strings.Join(o.KexAlgorithms, ",") != "curve25519-sha256,ext-info-s" {
		t.Errorf("kex = %v", o.KexAlgorithms)
	}
	if o.Unparsed != 0 {
		t.Errorf("unparsed = %d", o.Unparsed)
	}
}

func TestNormaliseWithoutAnIdent(t *testing.T) {
	o := Normalise([]byte{0xff, 0xff, 0xff, 0xff, 0x00})
	if o.Ident != "" || o.Unparsed != 5 {
		t.Errorf("garbage = %+v", o)
	}
	o = Normalise([]byte("SSH-2.0-LF_only\n"))
	if o.IdentCRLF {
		t.Error("an LF-only ident was reported as CR LF")
	}
}

// TestServerTextIsNeutralisedBeforeItIsReported: these strings end up in
// findings read by agents.
func TestServerTextIsNeutralisedBeforeItIsReported(t *testing.T) {
	o := Normalise([]byte("SSH-2.0-x\r\n\x1b[31mred\x1b[0m\r\n"))
	if len(o.Text) != 0 {
		// An ESC makes the line non-text; it must not be reported raw.
		t.Errorf("a line with control bytes was kept as text: %q", o.Text)
	}
	if got := printable("a\x00b\x1bc", 100); got != `a\x00b\x1bc` {
		t.Errorf("printable = %q", got)
	}
	if got := printable(strings.Repeat("x", 500), 10); len(got) > 20 {
		t.Errorf("printable did not bound length: %d", len(got))
	}
}

func kexinitPayload(kex string) []byte {
	var b bytes.Buffer
	b.WriteByte(msgKexinit)
	b.Write(make([]byte, 16))
	writeString(&b, kex)
	for i := 0; i < 9; i++ {
		writeString(&b, "x")
	}
	b.WriteByte(0)
	b.Write(make([]byte, 4))
	return b.Bytes()
}

func TestTheNoCommonKexinitIsAWellFormedPacket(t *testing.T) {
	k := noCommonKexinit()
	pl, payload, ok := nextPacket(k)
	if !ok || 4+pl != len(k) {
		t.Fatalf("not one well-formed packet: ok=%v len=%d total=%d", ok, pl, len(k))
	}
	if len(k)%8 != 0 {
		t.Errorf("packet length %d is not a multiple of the block size", len(k))
	}
	if payload[0] != msgKexinit || strings.Join(kexList(payload), ",") != "mirage-none@probe.invalid" {
		t.Errorf("payload = %x", payload)
	}
	// A server that rejects this must be rejecting the algorithms, not the
	// framing: check the padding rule too.
	if pad := int(k[4]); pad < 4 {
		t.Errorf("padding %d < 4", pad)
	}
	_ = binary.BigEndian
}

func TestTheBatteryIsFixed(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Battery() {
		if seen[p.ID] {
			t.Errorf("duplicate probe %s", p.ID)
		}
		seen[p.ID] = true
		if len(p.send) > 4096 {
			t.Errorf("%s sends %d bytes; the battery is protocol probes, not payloads", p.ID, len(p.send))
		}
	}
	// Battery returns fresh slices: a caller mutating one cannot change the
	// next run's bytes.
	a := Battery()
	a[1].send[0] = 'X'
	if Battery()[1].send[0] == 'X' {
		t.Error("Battery shares its byte slices between calls")
	}
}

// --- Compare, Novel, Candidates ----------------------------------------------------

func TestCompareIgnoresVersionSpecificProperties(t *testing.T) {
	ref := []Observation{{ProbeID: "p", Ident: "SSH-2.0-OpenSSH_10.5", IdentPrefix: "SSH-2.0", KexAlgorithms: []string{"a"}, Messages: []int{20}}}
	tgt := []Observation{{ProbeID: "p", Ident: "SSH-2.0-OpenSSH_8.9p1", IdentPrefix: "SSH-2.0", KexAlgorithms: []string{"b"}, Messages: []int{20}, Bytes: 999}}
	if d := Compare(ref, tgt); len(d) != 0 {
		t.Errorf("version string, algorithms or byte count were compared: %+v", d)
	}
	tgt[0].Closed = true
	if d := Compare(ref, tgt); len(d) != 1 || d[0].Property != "closed" || !d[0].Reliable {
		t.Errorf("closed difference = %+v", d)
	}
	if d := Compare(ref, nil); len(d) != 1 || d[0].Property != "ran" {
		t.Errorf("a missing result = %+v", d)
	}
}

func TestNovelReportsNewAndGone(t *testing.T) {
	a := Difference{ProbeID: "p", Property: "closed", Reference: "true", Target: "false"}
	b := Difference{ProbeID: "q", Property: "text", Reference: "x", Target: "y"}
	novel, gone := Novel([]Difference{a}, Known{Differences: []Difference{a, b}})
	if len(novel) != 0 || len(gone) != 1 || gone[0] != b {
		t.Errorf("novel %v gone %v", novel, gone)
	}
	changed := a
	changed.Target = "maybe"
	novel, gone = Novel([]Difference{changed}, Known{Differences: []Difference{a}})
	if len(novel) != 1 || len(gone) != 1 {
		t.Errorf("a changed value must be both new and gone: novel %v gone %v", novel, gone)
	}
}

func TestCandidatesAreValidFindings(t *testing.T) {
	diffs := []Difference{
		{ProbeID: "http-request", Property: "closed", Reference: "true", Target: "false", Reliable: true},
		{ProbeID: "nul-in-ident", Property: "closed", Reference: "true", Target: "false", Reliable: true},
	}
	incs := CheckVersion("SSH-2.0-OpenSSH_8.9p1", []string{"mlkem768x25519-sha256"})
	cs := Candidates("SSH-2.0-OpenSSH_10.5", diffs, incs)
	if len(cs) != 4 {
		t.Fatalf("%d candidates; want 2 probes + 2 inconsistencies", len(cs))
	}
	sev := map[string]finding.Severity{}
	for _, c := range cs {
		if !finding.ValidSeverity(c.Severity) || c.Title == "" || len(c.Reproduction) == 0 {
			t.Errorf("invalid candidate %+v", c)
		}
		if len(c.Techniques) != 1 || c.Techniques[0] != attack.ActiveScanning.ID {
			t.Errorf("techniques = %v", c.Techniques)
		}
		sev[c.Title] = c.Severity
	}
	for title, s := range sev {
		switch {
		case strings.Contains(title, "HTTP request") && s != finding.SeverityMedium,
			strings.Contains(title, "NUL") && s != finding.SeverityLow,
			strings.Contains(title, "first released") && s != finding.SeverityMedium,
			strings.Contains(title, "not offered") && s != finding.SeverityLow:
			t.Errorf("%q has severity %s", title, s)
		}
	}
}

func TestEscapeIsRetypeable(t *testing.T) {
	if got := escape([]byte("SSH-2.0-a\x00b\r\n\"\\")); got != `"SSH-2.0-a\x00b\r\n\"\\"` {
		t.Errorf("escape = %s", got)
	}
	if got := escape(nil); got != "(nothing)" {
		t.Errorf("escape(nil) = %s", got)
	}
}

// TestProbesOnlyReachTheScopedTarget: Run dials by name, through the scope.
func TestProbesOnlyReachTheScopedTarget(t *testing.T) {
	sc, _ := startEmulator(t)
	_, err := Run(context.Background(), scope.NewDialer(sc, time.Second), "not-in-scope", Options{Window: 100 * time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Errorf("err = %v", err)
	}
	_ = netip.Addr{}
}

func FuzzNormaliseNeverPanics(f *testing.F) {
	f.Add([]byte("SSH-2.0-x\r\n"))
	f.Add(append([]byte("SSH-2.0-x\r\n"), packet(kexinitPayload("a,b"))...))
	f.Add([]byte{0, 0, 0, 5, 4, 20})
	f.Fuzz(func(t *testing.T, b []byte) {
		o := Normalise(b)
		if o.Bytes != len(b) {
			t.Fatalf("bytes = %d of %d", o.Bytes, len(b))
		}
		for _, s := range append(append([]string{o.Ident}, o.Text...), o.KexAlgorithms...) {
			for _, c := range s {
				if c < 0x20 || c == 0x7f {
					t.Fatalf("a control character survived normalisation: %q", s)
				}
			}
		}
	})
}

// TestOnlyDisjointValueSetsAreDifferences: when a reference gives more than
// one answer to a probe, an emulator giving one of them is not
// distinguishable by that property, even though the sets are unequal. Only a
// property no reference answer shares is a fingerprint.
func TestOnlyDisjointValueSetsAreDifferences(t *testing.T) {
	ref := []Observation{{ProbeID: "ssh1-ident", Closed: true, Values: map[string][]string{
		"text":   {`"Protocol major versions differ."`, "(none)"},
		"closed": {"true"},
	}}}
	tgt := []Observation{{ProbeID: "ssh1-ident", Closed: false, Values: map[string][]string{
		"text":   {"(none)"},
		"closed": {"false"},
	}}}
	d := Compare(ref, tgt)
	if len(d) != 1 || d[0].Property != "closed" || !d[0].Reliable {
		t.Fatalf("differences = %+v; want only closed, reliable -- every target text is one the reference gave", d)
	}
}

// TestAnIntermittentDifferenceIsReportedAsSuch is the emulator's measured
// behaviour on bad-packet-length: the reference sent KEXINIT in 20 of 20
// runs, the emulator binary in some runs and not others.
func TestAnIntermittentDifferenceIsReportedAsSuch(t *testing.T) {
	ref := []Observation{{ProbeID: "bad-packet-length", Values: map[string][]string{"messages": {"KEXINIT"}}}}
	tgt := []Observation{{ProbeID: "bad-packet-length", Varies: true, Values: map[string][]string{"messages": {"(none)", "KEXINIT"}}}}
	d := Compare(ref, tgt)
	if len(d) != 1 || d[0].Property != "messages" || d[0].Reliable {
		t.Fatalf("differences = %+v; want one intermittent difference on messages", d)
	}
	cs := Candidates("ref", d, nil)
	if len(cs) != 1 || cs[0].Severity != finding.SeverityLow || !strings.Contains(cs[0].Summary, "repeats the probe") {
		t.Errorf("candidate = %+v", cs)
	}
}

func TestASingleRunFixtureStillCompares(t *testing.T) {
	// Observations without Values (one run, or an older fixture) compare on
	// their own fields.
	ref := []Observation{{ProbeID: "p", Closed: true}}
	tgt := []Observation{{ProbeID: "p", Closed: false}}
	if d := Compare(ref, tgt); len(d) != 1 || d[0].Property != "closed" {
		t.Errorf("differences = %+v", d)
	}
}

func TestUnstableHidesOnlyTheKeyItNames(t *testing.T) {
	known := Known{Unstable: []UnstableProperty{{Key: "flaky/messages", Measured: "5 of 10"}}}
	found := []Difference{
		{ProbeID: "flaky", Property: "messages", Reference: "KEXINIT", Target: "(none)"},
		{ProbeID: "flaky", Property: "closed", Reference: "true", Target: "false"},
		{ProbeID: "other", Property: "closed", Reference: "true", Target: "false"},
	}
	novel, _ := Novel(found, known)
	if len(novel) != 2 {
		t.Errorf("novel = %+v; the unstable mark must hide only flaky/messages", novel)
	}
}

// varyingDialer alternates between two canned servers, standing in for an
// implementation whose answer to the same bytes depends on timing.
type varyingDialer struct {
	mu sync.Mutex
	n  int
}

func (v *varyingDialer) Dial(ctx context.Context, _ string) (net.Conn, error) {
	v.mu.Lock()
	v.n++
	odd := v.n%2 == 1
	v.mu.Unlock()
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		_, _ = server.Write([]byte("SSH-2.0-Canned\r\n"))
		buf := make([]byte, 4096)
		_ = server.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = server.Read(buf)
		if odd {
			_, _ = server.Write(packet(kexinitPayload("x")))
		}
	}()
	return client, nil
}

func TestRepeatDetectsAVaryingServer(t *testing.T) {
	obs, err := Run(context.Background(), &varyingDialer{}, "canned", Options{Window: 150 * time.Millisecond, Repeat: 2})
	if err != nil {
		t.Fatal(err)
	}
	varied := 0
	for _, o := range obs {
		if o.Runs != 2 {
			t.Errorf("%s ran %d times", o.ProbeID, o.Runs)
		}
		if o.Varies {
			varied++
			if len(o.Values["messages"]) != 2 {
				t.Errorf("%s varies but recorded messages %v", o.ProbeID, o.Values["messages"])
			}
		}
	}
	if varied == 0 {
		t.Error("a server that alternates its answer was never seen to vary")
	}
}
