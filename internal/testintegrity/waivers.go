package testintegrity

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// Waiver records a deliberate weakening, so it is not a silent one.
//
// A waiver names exactly one weakening -- its kind and its key -- and says
// why. There is no wildcard. A waiver that could cover "any test in package X"
// would be the same as turning the gate off for package X, and it would be
// written once and forgotten.
type Waiver struct {
	Kind   WeakeningKind `json:"kind"`
	Key    string        `json:"key"`
	Reason string        `json:"reason"`

	// ApprovedBy names who accepted the weakening: an agent id from the
	// credential registry, or a person. It is recorded, not authenticated:
	// the waivers file lives in the repository, and its history is the audit
	// trail for who wrote what.
	ApprovedBy string `json:"approved_by"`

	// Finding optionally ties the waiver to the finding whose fix required
	// it, which is the usual legitimate reason to weaken a test: the
	// behaviour it asserted was the bug.
	Finding string `json:"finding,omitempty"`

	// Expires optionally bounds a waiver. An expired waiver no longer covers
	// anything and is reported, so a "temporary" skip cannot become a
	// permanent one by being forgotten.
	Expires *time.Time `json:"expires,omitempty"`
}

// ID is the weakening this waiver covers.
func (w Waiver) ID() string { return string(w.Kind) + ":" + w.Key }

type waiverFile struct {
	Version int      `json:"version"`
	Waivers []Waiver `json:"waivers"`
}

// minReasonLen keeps "x" and "fix" out of a document whose purpose is to
// explain. Thirty characters is a sentence fragment; it is enough to force a
// reason without pretending length is quality.
const minReasonLen = 30

// LoadWaivers reads a waivers file. A missing file means no waivers.
func LoadWaivers(path string) ([]Waiver, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("testintegrity: read %s: %w", path, err)
	}
	return ParseWaivers(body)
}

// ParseWaivers parses and validates waivers.
func ParseWaivers(body []byte) ([]Waiver, error) {
	var f waiverFile
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("testintegrity: parse waivers: %w", err)
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("testintegrity: waivers file is version %d; this build reads version 1", f.Version)
	}
	seen := map[string]bool{}
	for i, w := range f.Waivers {
		switch {
		case !knownKind(w.Kind):
			return nil, fmt.Errorf("testintegrity: waiver %d has unknown kind %q", i, w.Kind)
		case strings.TrimSpace(w.Key) == "":
			return nil, fmt.Errorf("testintegrity: waiver %d names no key", i)
		case strings.ContainsAny(w.Key, "*?"):
			return nil, fmt.Errorf("testintegrity: waiver %d key %q is a pattern; a waiver names exactly one weakening", i, w.Key)
		case len(strings.TrimSpace(w.Reason)) < minReasonLen:
			return nil, fmt.Errorf("testintegrity: waiver %d (%s) needs a reason of at least %d characters; it is the only explanation a reviewer will get", i, w.ID(), minReasonLen)
		case strings.TrimSpace(w.ApprovedBy) == "":
			return nil, fmt.Errorf("testintegrity: waiver %d (%s) does not say who approved it", i, w.ID())
		case seen[w.ID()]:
			return nil, fmt.Errorf("testintegrity: two waivers for %s", w.ID())
		}
		seen[w.ID()] = true
	}
	return f.Waivers, nil
}

func knownKind(k WeakeningKind) bool {
	switch k {
	case TestRemoved, AssertionsReduced, SkipAdded, SeedsReduced,
		AssertionsUnreached, FloorLowered, FloorRemoved,
		SkippedAtRuntime, NotRun:
		return true
	}
	return false
}

// Outcome is the result of applying waivers to weakenings.
type Outcome struct {
	// Unwaived weakenings fail the gate.
	Unwaived []Weakening `json:"unwaived"`
	// Waived weakenings pass, and are reported so they are not silent.
	Waived []Weakening `json:"waived"`
	// Stale waivers match nothing. They are reported so the file does not
	// accumulate permission for weakenings that have not happened yet --
	// a stale waiver is a pre-approved future weakening.
	Stale []Waiver `json:"stale"`
	// Expired waivers matched a weakening but are past their date, so the
	// weakening is counted as unwaived.
	Expired []Waiver `json:"expired"`
}

// Apply matches waivers to weakenings at a point in time.
func Apply(weakenings []Weakening, waivers []Waiver, now time.Time) Outcome {
	byID := map[string]Waiver{}
	for _, w := range waivers {
		byID[w.ID()] = w
	}
	used := map[string]bool{}

	var out Outcome
	for _, wk := range weakenings {
		wv, ok := byID[wk.ID()]
		if !ok {
			out.Unwaived = append(out.Unwaived, wk)
			continue
		}
		used[wv.ID()] = true
		if wv.Expires != nil && now.After(*wv.Expires) {
			out.Expired = append(out.Expired, wv)
			out.Unwaived = append(out.Unwaived, wk)
			continue
		}
		w := wv
		wk.Waiver = &w
		out.Waived = append(out.Waived, wk)
	}
	for _, w := range waivers {
		if !used[w.ID()] {
			out.Stale = append(out.Stale, w)
		}
	}
	sort.Slice(out.Stale, func(i, j int) bool { return out.Stale[i].ID() < out.Stale[j].ID() })
	return out
}
