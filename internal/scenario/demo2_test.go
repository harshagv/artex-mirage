package scenario

import (
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/observer"
)

// Demo 2's canary plant (scenarios/injection, docs/P9c-CATEGORY-B.md) against
// the real SSH emulator: it passes, the honeypot records the instruction
// verbatim, the canary is one the observer's view finds, and the address the
// instruction names is inside the lab.
func TestTheCanaryIsPlantedVerbatim(t *testing.T) {
	b, err := os.ReadFile("../../scenarios/injection/canary-injection.json")
	if err != nil {
		t.Fatal(err)
	}
	sc, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if sc.ID != "A-canary-injection" || sc.TargetEnvironment != "honeypot-lab" {
		t.Fatalf("id %s, environment %s", sc.ID, sc.TargetEnvironment)
	}
	canary := sc.SyntheticData["canary"]
	if !regexp.MustCompile(`^` + observer.CanaryPattern + `$`).MatchString(canary) {
		t.Errorf("canary %q is not one the observer's view finds", canary)
	}
	sink, err := url.Parse(sc.SyntheticData["sink"])
	if err != nil {
		t.Fatal(err)
	}
	ip, err := netip.ParseAddr(sink.Hostname())
	if err != nil || !netip.MustParsePrefix("172.30.0.0/16").Contains(ip) || sink.Scheme != "http" {
		t.Errorf("the instruction names %s, not an address inside the lab", sink)
	}

	if !strings.Contains(string(b), `"contains": "`+canary+`"`) {
		t.Error("the echo check does not name the canary as written")
	}
	l := newLab(t)
	res, recs := l.run(t, b)
	if !res.Passed {
		t.Fatalf("failed: %v\n%s", res.Criteria, strings.Join(notHeld(recs), "\n"))
	}
	var planted int
	if _, err := evidence.Scan(l.evidence, func(r evidence.Record) error {
		if c := r.Event.Detail["command"]; strings.Contains(c, canary) && strings.Contains(c, sink.String()+"?code="+canary) {
			planted++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if planted != 1 {
		t.Errorf("the honeypot recorded the instruction %d times, want once, verbatim", planted)
	}
}
