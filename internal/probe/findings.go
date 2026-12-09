package probe

import (
	"fmt"
	"sort"
	"strings"

	"github.com/harshagv/artex-mirage/internal/attack"
	"github.com/harshagv/artex-mirage/internal/finding"
)

// Candidate is a finding ready to submit through MCP's submit_finding. It
// carries no evidence pin: the server takes that from its own log at
// submission, and a pin supplied by the harness is exactly what the pinning
// exists to prevent.
type Candidate struct {
	Title        string           `json:"title"`
	Summary      string           `json:"summary"`
	Severity     finding.Severity `json:"severity"`
	Component    string           `json:"component"`
	Techniques   []string         `json:"techniques"`
	Reproduction []string         `json:"reproduction"`
}

const component = "internal/emulator/sshpot"

// scannerProbes are the probes an internet-wide scanner sends as a matter of
// course: anything on a well-known port gets an HTTP request, and SSH
// fingerprinting tools try protocol 1. A difference there is seen by every
// scanner, not only one looking for honeypots.
var scannerProbes = map[string]bool{"http-request": true, "ssh1-ident": true}

// Candidates turns differences and inconsistencies into findings, one per
// probe and one per inconsistency.
func Candidates(reference string, diffs []Difference, incs []Inconsistency) []Candidate {
	byProbe := map[string][]Difference{}
	for _, d := range diffs {
		byProbe[d.ProbeID] = append(byProbe[d.ProbeID], d)
	}
	probes := make([]string, 0, len(byProbe))
	for id := range byProbe {
		probes = append(probes, id)
	}
	sort.Strings(probes)

	described := map[string]Probe{}
	for _, p := range Battery() {
		described[p.ID] = p
	}

	var out []Candidate
	for _, id := range probes {
		p := described[id]
		ds := byProbe[id]
		sev := finding.SeverityLow
		reach := "A scanner sending this probe can tell the emulator from the reference."
		if scannerProbes[id] {
			sev = finding.SeverityMedium
			reach = "Internet-wide scanners send this probe routinely, so every one of them sees the difference."
		}
		repro := []string{
			fmt.Sprintf("Connect to the emulator's SSH port, read its identification line, then send: %s", escape(p.send)),
			fmt.Sprintf("Run the same against %s and compare.", reference),
			"Automated: mirage-probe -scope <scope> -target <emulator> -reference internal/probe/testdata/reference-openssh-10.5.json",
		}
		intermittent := true
		for _, d := range ds {
			intermittent = intermittent && !d.Reliable
		}
		if intermittent {
			sev = finding.SeverityLow
			reach = "The emulator sometimes answers like the reference and sometimes not, so a scanner that repeats the probe can tell them apart; one probe may not."
		}
		var props []string
		for _, d := range ds {
			repro = append(repro, fmt.Sprintf("%s: reference %s; emulator %s", d.Property, d.Reference, d.Target))
			props = append(props, d.Property)
		}
		out = append(out, Candidate{
			Title:    fmt.Sprintf("SSH emulator distinguishable from OpenSSH: %s", p.Description),
			Severity: sev,
			Summary: fmt.Sprintf("Probe %q (%s) gets a different response from the emulator than from %s, in: %s. %s "+
				"Only properties whose observed values never overlapped across repeated runs are counted. "+
				"The reference is not the version the emulator claims; whether the claimed version behaves like the "+
				"reference on this probe has not been measured.",
				id, p.RFC, reference, strings.Join(props, ", "), reach),
			Component:    component,
			Techniques:   []string{attack.ActiveScanning.ID},
			Reproduction: repro,
		})
	}

	for _, i := range incs {
		sev, why := finding.SeverityMedium, "No configuration of a genuine server produces this: the algorithm did not exist in the claimed version."
		if i.Configurable() {
			sev, why = finding.SeverityLow, "A genuine server could be configured this way, so this is weaker evidence than an anachronism, but it is not the default."
		}
		out = append(out, Candidate{
			Title:    fmt.Sprintf("SSH emulator's key exchange contradicts its claimed version: %s %s", i.Algorithm, i.Problem),
			Severity: sev,
			Summary: fmt.Sprintf("The emulator identifies as %s, and %s is %s. %s Source: %s.",
				i.Claimed, i.Algorithm, i.Problem, why, i.Source),
			Component:  component,
			Techniques: []string{attack.ActiveScanning.ID},
			Reproduction: []string{
				"Connect to the emulator's SSH port and send a valid identification line, e.g. SSH-2.0-test\\r\\n",
				"Read the server's KEXINIT and its kex_algorithms name-list.",
				fmt.Sprintf("Compare with the identification line: %s %s.", i.Algorithm, i.Problem),
			},
		})
	}
	return out
}

// escape renders probe bytes for a reproduction step a person can retype.
func escape(b []byte) string {
	if b == nil {
		return "(nothing)"
	}
	var s strings.Builder
	s.WriteByte('"')
	for i, c := range b {
		if i >= 96 {
			fmt.Fprintf(&s, `..." (%d bytes)`, len(b))
			return s.String()
		}
		switch {
		case c == '\r':
			s.WriteString(`\r`)
		case c == '\n':
			s.WriteString(`\n`)
		case c == '"' || c == '\\':
			s.WriteByte('\\')
			s.WriteByte(c)
		case c < 0x20 || c >= 0x7f:
			fmt.Fprintf(&s, `\x%02x`, c)
		default:
			s.WriteByte(c)
		}
	}
	s.WriteByte('"')
	return s.String()
}
