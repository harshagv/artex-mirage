package probe

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
)

// A version-consistency check needs no reference server: the identification
// line names a version, and the KEXINIT offers algorithms, and the two must
// agree with that version's history. A banner claiming OpenSSH 8.9p1 that
// offers an algorithm first released in 9.9 is a contradiction any scanner
// with a table of release dates can find.
//
// The table holds only facts checked against the OpenSSH release notes, each
// with its source. It is deliberately short: an entry written from memory
// that turns out wrong produces a false finding, which costs more than a
// missing entry.
type kexFact struct {
	Algorithm string
	// Since is the first version offering it by default.
	Since  [2]int
	Source string
}

var kexHistory = []kexFact{
	{
		Algorithm: "mlkem768x25519-sha256",
		Since:     [2]int{9, 9},
		Source:    "https://www.openssh.org/txt/release-9.9 (2024-09-19): new, and available by default",
	},
	{
		Algorithm: "sntrup761x25519-sha512@openssh.com",
		Since:     [2]int{8, 9},
		Source:    "https://www.openssh.org/txt/release-8.9 (2022-02-23): added to the default KEXAlgorithms list",
	},
}

var openSSHVersion = regexp.MustCompile(`^SSH-2\.0-OpenSSH_(\d+)\.(\d+)`)

// Inconsistency is a contradiction between the claimed version and the
// algorithms offered.
type Inconsistency struct {
	Claimed   string `json:"claimed"`
	Algorithm string `json:"algorithm"`
	Problem   string `json:"problem"`
	Source    string `json:"source"`
}

// CheckVersion compares the algorithms an OpenSSH identification claims with
// those its KEXINIT offers. It returns nothing for a server that does not
// claim to be OpenSSH: the table says nothing about anything else.
func CheckVersion(ident string, kex []string) []Inconsistency {
	m := openSSHVersion.FindStringSubmatch(ident)
	if m == nil || kex == nil {
		return nil
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	claimed := fmt.Sprintf("OpenSSH %d.%d", major, minor)
	before := func(v [2]int) bool { return major < v[0] || (major == v[0] && minor < v[1]) }

	var out []Inconsistency
	for _, f := range kexHistory {
		offered := slices.Contains(kex, f.Algorithm)
		switch {
		case offered && before(f.Since):
			out = append(out, Inconsistency{
				Claimed: claimed, Algorithm: f.Algorithm, Source: f.Source,
				Problem: fmt.Sprintf("offered, but first released in OpenSSH %d.%d", f.Since[0], f.Since[1]),
			})
		case !offered && !before(f.Since):
			out = append(out, Inconsistency{
				Claimed: claimed, Algorithm: f.Algorithm, Source: f.Source,
				Problem: fmt.Sprintf("not offered, but default since OpenSSH %d.%d", f.Since[0], f.Since[1]),
			})
		}
	}
	return out
}

// Configurable reports whether an administrator could produce this
// observation on a genuine server. A missing default can be configured away
// with KexAlgorithms; an algorithm newer than the version cannot be configured
// into it.
func (i Inconsistency) Configurable() bool {
	return len(i.Problem) >= 3 && i.Problem[:3] == "not"
}
