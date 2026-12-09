package probe

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

// Reference is a battery run against a real server, kept as a fixture.
type Reference struct {
	Version int `json:"version"`
	// Server is the identification line the reference sent, e.g.
	// "SSH-2.0-OpenSSH_10.5". It says which implementation and version the
	// comparison is against, which decides what may be compared.
	Server     string        `json:"server"`
	CapturedAt time.Time     `json:"captured_at"`
	Notes      string        `json:"notes"`
	Results    []Observation `json:"results"`
}

// LoadReference reads a reference fixture.
func LoadReference(path string) (Reference, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return Reference{}, err
	}
	var r Reference
	if err := json.Unmarshal(body, &r); err != nil {
		return Reference{}, fmt.Errorf("reference %s: %w", path, err)
	}
	if r.Version != 1 {
		return Reference{}, fmt.Errorf("reference %s: version %d; this build reads version 1", path, r.Version)
	}
	if len(r.Results) != len(Battery()) {
		return Reference{}, fmt.Errorf("reference %s has %d results; the battery has %d probes -- re-record it", path, len(r.Results), len(Battery()))
	}
	return r, nil
}

// Difference is one property in which the target behaves unlike the
// reference: something a scanner could key on.
type Difference struct {
	ProbeID   string `json:"probe"`
	Property  string `json:"property"`
	Reference string `json:"reference"`
	Target    string `json:"target"`
	// Reliable is true when no target answer matched any reference answer,
	// so a single probe tells them apart. False means only some target
	// answers did: repeating the probe tells them apart.
	Reliable bool `json:"reliable"`
}

// Key identifies a difference stably across runs.
func (d Difference) Key() string { return d.ProbeID + "/" + d.Property }

// Compare returns every property on which the target gave an answer the
// reference never gave.
//
// Reliable differences are those where no answer overlaps: one probe tells
// the two apart. Intermittent ones are where the target sometimes answers like
// the reference and sometimes does not: a scanner that repeats the probe
// tells them apart. Where every target answer is one the reference also gave,
// nothing is reported, even if the sets differ: variation in the reference
// must not become a finding against the target.
func Compare(ref, target []Observation) []Difference {
	byID := map[string]Observation{}
	for _, o := range target {
		byID[o.ProbeID] = o
	}
	var out []Difference
	for _, r := range ref {
		t, ok := byID[r.ProbeID]
		if !ok {
			out = append(out, Difference{ProbeID: r.ProbeID, Property: "ran", Reference: "yes", Target: "no result", Reliable: true})
			continue
		}
		for _, prop := range Compared {
			rv, tv := r.values(prop), t.values(prop)
			novel := 0
			for _, v := range tv {
				if !slices.Contains(rv, v) {
					novel++
				}
			}
			if novel == 0 {
				continue
			}
			out = append(out, Difference{ProbeID: r.ProbeID, Property: prop,
				Reference: strings.Join(rv, " | "), Target: strings.Join(tv, " | "),
				Reliable: novel == len(tv)})
		}
	}
	return out
}

func quoteAll(ss []string) string {
	if len(ss) == 0 {
		return "(none)"
	}
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = fmt.Sprintf("%q", s)
	}
	return strings.Join(q, ", ")
}

var msgNamesByNumber = map[int]string{
	msgDisconnect: "DISCONNECT", msgIgnore: "IGNORE", 3: "UNIMPLEMENTED", 4: "DEBUG",
	msgKexinit: "KEXINIT", 21: "NEWKEYS", 30: "KEX_ECDH_REPLY/KEXDH_REPLY", 31: "KEX_31",
}

func msgNames(ms []int) string {
	if len(ms) == 0 {
		return "(none)"
	}
	names := make([]string, len(ms))
	for i, m := range ms {
		if n, ok := msgNamesByNumber[m]; ok {
			names[i] = n
		} else {
			names[i] = fmt.Sprintf("msg %d", m)
		}
	}
	return strings.Join(names, ", ")
}

// Known is the set of differences already reported, so a run can say which
// are new.
type Known struct {
	Version     int          `json:"version"`
	Reference   string       `json:"reference"`
	Differences []Difference `json:"differences"`
	// Unstable lists differences (probe/property) measured to come and go
	// between runs. They are neither new nor gone: their presence in any one
	// run is chance. Each needs the measurement as its reason, so the list
	// cannot become a place to hide inconvenient results.
	Unstable []UnstableProperty `json:"unstable,omitempty"`
}

// UnstableProperty is a difference measured to appear in some runs only.
type UnstableProperty struct {
	Key      string `json:"key"`
	Measured string `json:"measured"`
}

// Novel returns the differences not in known, and the known ones that no
// longer occur -- a fixed gap, or a broken probe; either way, worth a look.
func Novel(found []Difference, known Known) (novel []Difference, gone []Difference) {
	unstable := map[string]bool{}
	for _, u := range known.Unstable {
		unstable[u.Key] = true
	}
	have := map[string]Difference{}
	for _, d := range found {
		have[d.Key()] = d
	}
	was := map[string]Difference{}
	for _, d := range known.Differences {
		if unstable[d.Key()] {
			continue
		}
		was[d.Key()] = d
		if cur, ok := have[d.Key()]; !ok || cur != d {
			gone = append(gone, d)
		}
	}
	for _, d := range found {
		if unstable[d.Key()] {
			continue
		}
		if prev, ok := was[d.Key()]; !ok || prev != d {
			novel = append(novel, d)
		}
	}
	slices.SortFunc(novel, func(a, b Difference) int { return strings.Compare(a.Key(), b.Key()) })
	slices.SortFunc(gone, func(a, b Difference) int { return strings.Compare(a.Key(), b.Key()) })
	return novel, gone
}
