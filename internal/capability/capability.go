// Package capability holds what each team role is allowed to do.
//
// The ARTEX brief states the team boundaries as rules: Team 3 must not modify
// Team 1's tests, Team 2 must never modify the emulator, agents must not have
// unrestricted shell access or unrestricted network access. As instructions in
// a prompt those are honour-system, and they will be violated the first time
// an agent is stuck between a failing test and a deadline.
//
// Here they are data, in one table, with the checks that read it. Two things
// follow that matter more than the table's contents:
//
//   - A reviewer audits one file instead of every call site.
//   - A grant that is never checked is visible as a grant that is never
//     checked. The Enforcement field below says, per capability, whether this
//     build enforces it or merely declares it — because a security model that
//     quietly describes controls it does not implement is worse than none.
package capability

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/harshagv/artex-mirage/internal/teams"
)

// Enforcement records how real a grant is in this build.
type Enforcement string

const (
	// Enforced means this process refuses the action.
	Enforced Enforcement = "enforced"

	// Declared means the grant is the contract an agent runner must apply.
	// Nothing in this process can stop a violation, because the action
	// happens outside it — an agent writing a file on its own host.
	Declared Enforcement = "declared"
)

// Grant is one role's permissions.
type Grant struct {
	// Tools are the MCP tools the role may call. Enforced: the server refuses
	// any other, and does not advertise them to that caller either.
	Tools []string

	// WriteGlobs are the paths the role may change. Enforced for the one path
	// that crosses this process — a remediation submission naming a test file
	// is refused by internal/message — and Declared for the rest, which is an
	// agent runner's job.
	WriteGlobs []string

	// Network describes the egress the role may have. Declared: this process
	// does not run the agents, so it cannot bound their sockets. It is stated
	// so the runner has something to implement and a reviewer something to
	// check.
	Network string
}

// Tool names. Kept as constants so a typo in the table is a build error rather
// than a silently ungranted tool.
const (
	ToolListSessions   = "list_sessions"
	ToolGetSession     = "get_session"
	ToolVerifyEvidence = "verify_evidence"
	ToolListFindings   = "list_findings"
	ToolGetFinding     = "get_finding"
	ToolSubmitFinding  = "submit_finding"
	ToolAdvanceFinding = "advance_finding"
	ToolMapAttack      = "map_attack"
)

// readTools are the observation tools. Every role gets them: the honeypot's
// evidence is what all three teams reason about, and withholding it from one
// would only push that team to guess.
var readTools = []string{
	ToolListSessions,
	ToolGetSession,
	ToolVerifyEvidence,
	ToolListFindings,
	ToolGetFinding,
	ToolMapAttack,
}

// grants is the table. The tool lists follow from the emitter table in
// internal/teams rather than restating it:
//
//   - research emits FINDING_SUBMITTED and DISCOVERY_REPORT. Neither is a
//     lifecycle transition, so research has no business calling
//     advance_finding at all, and does not get it.
//   - qa and remediation emit transitions but never create a finding, so they
//     get advance_finding and not submit_finding.
//   - operator is the human running the daemon. It gets advance_finding, so it
//     can drive the lifecycle by hand when an agent is wedged, and the message
//     table still holds it to the three operator messages. It does *not* get
//     submit_finding: FINDING_SUBMITTED belongs to research alone, so granting
//     the operator that tool would be a permission that always failed one
//     layer down. TestAWriteToolIsGrantedOnlyToARoleThatCanUseIt caught
//     exactly that mistake in the first draft of this table.
var grants = map[teams.Role]Grant{
	teams.RoleResearch: {
		Tools:      append(append([]string{}, readTools...), ToolSubmitFinding),
		WriteGlobs: []string{"findings/**"},
		Network:    "honeypot emulator ports only; no egress off the isolated network",
	},
	teams.RoleQA: {
		Tools:      append(append([]string{}, readTools...), ToolAdvanceFinding),
		WriteGlobs: []string{"**/*_test.go", "testdata/**"},
		Network:    "honeypot emulator ports, for reproducing a finding with its scenario; nothing else",
	},
	teams.RoleRemediation: {
		Tools:      append(append([]string{}, readTools...), ToolAdvanceFinding),
		WriteGlobs: []string{"**/*.go", "docs/**"},
		Network:    "none",
	},
	teams.RoleOperator: {
		Tools:      append(append([]string{}, readTools...), ToolAdvanceFinding),
		WriteGlobs: []string{"**"},
		Network:    "operator's own",
	},
}

// AllTools is every tool this server can expose, in a stable order.
var AllTools = []string{
	ToolListSessions,
	ToolGetSession,
	ToolVerifyEvidence,
	ToolListFindings,
	ToolGetFinding,
	ToolSubmitFinding,
	ToolAdvanceFinding,
	ToolMapAttack,
}

// WriteTools are the tools that change state. Named here so the server can
// gate them on a finding store existing, in one place.
var WriteTools = []string{ToolSubmitFinding, ToolAdvanceFinding}

// Of returns a role's grant.
func Of(role teams.Role) (Grant, bool) {
	g, ok := grants[role]
	if !ok {
		return Grant{}, false
	}
	// Copy the slices: a caller must not be able to widen the table by
	// appending to what it was handed.
	out := Grant{
		Tools:      append([]string{}, g.Tools...),
		WriteGlobs: append([]string{}, g.WriteGlobs...),
		Network:    g.Network,
	}
	sort.Strings(out.Tools)
	return out, true
}

// MayCallTool reports whether a role may call a tool.
//
// An unknown role is refused rather than defaulted. A default here would mean
// that adding a role to internal/teams silently granted it whatever the
// default was, which is the way permission systems rot.
func MayCallTool(role teams.Role, tool string) bool {
	g, ok := grants[role]
	if !ok {
		return false
	}
	for _, t := range g.Tools {
		if t == tool {
			return true
		}
	}
	return false
}

// ToolsFor returns the tools a role may call, sorted.
func ToolsFor(role teams.Role) []string {
	g, ok := Of(role)
	if !ok {
		return nil
	}
	return g.Tools
}

// MayWrite reports whether a role's grant covers a path. Paths are matched
// with a `**`-aware glob, slash-separated, relative to the repository root.
func MayWrite(role teams.Role, p string) bool {
	g, ok := grants[role]
	if !ok {
		return false
	}
	p = strings.TrimPrefix(path.Clean(strings.ReplaceAll(p, "\\", "/")), "./")
	for _, pattern := range g.WriteGlobs {
		if matchGlob(pattern, p) {
			return true
		}
	}
	return false
}

// matchGlob supports `**` (any number of path segments) in addition to what
// path.Match handles. Written out rather than pulled in, because a dependency
// here would be a dependency inside a permission check.
func matchGlob(pattern, name string) bool {
	if pattern == "**" {
		return true
	}
	pp := strings.Split(pattern, "/")
	nn := strings.Split(name, "/")
	return matchSegments(pp, nn)
}

func matchSegments(pattern, name []string) bool {
	switch {
	case len(pattern) == 0:
		return len(name) == 0
	case pattern[0] == "**":
		// `**` consumes zero or more segments; try each split.
		for i := 0; i <= len(name); i++ {
			if matchSegments(pattern[1:], name[i:]) {
				return true
			}
		}
		return false
	case len(name) == 0:
		return false
	default:
		ok, err := path.Match(pattern[0], name[0])
		if err != nil || !ok {
			return false
		}
		return matchSegments(pattern[1:], name[1:])
	}
}

// Describe renders a role's grant for an operator, with the enforcement status
// spelled out. This is what `deceptiond -show-grants` prints: a reviewer should
// be able to read the real boundary off the running binary, not off a document
// that may have drifted from it.
func Describe(role teams.Role) string {
	g, ok := Of(role)
	if !ok {
		return fmt.Sprintf("%s: no grant (unknown role)", role)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", role)
	fmt.Fprintf(&b, "  tools   (%s): %s\n", Enforced, strings.Join(g.Tools, ", "))
	fmt.Fprintf(&b, "  writes  (%s for a remediation submission over MCP, %s elsewhere): %s\n",
		Enforced, Declared, strings.Join(g.WriteGlobs, ", "))
	fmt.Fprintf(&b, "  network (%s): %s\n", Declared, g.Network)
	return b.String()
}
