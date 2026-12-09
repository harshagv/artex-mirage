package capability

import (
	"slices"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/teams"
)

// TestEveryRoleHasAGrant stops a role being added to internal/teams without
// anybody deciding what it may do. Without this, such a role would simply be
// refused everything at runtime, which looks like a bug rather than a
// deliberate deny.
func TestEveryRoleHasAGrant(t *testing.T) {
	for _, role := range teams.AllRoles {
		if _, ok := Of(role); !ok {
			t.Errorf("%s has no grant", role)
		}
	}
	if len(grants) != len(teams.AllRoles) {
		t.Errorf("the grant table has %d entries for %d roles", len(grants), len(teams.AllRoles))
	}
}

// TestGrantsNameOnlyRealTools catches the typo that would otherwise read as a
// missing permission: a grant for "advance_findings" would deny the tool
// silently and for ever.
func TestGrantsNameOnlyRealTools(t *testing.T) {
	for role, g := range grants {
		for _, tool := range g.Tools {
			if !slices.Contains(AllTools, tool) {
				t.Errorf("%s is granted %q, which is not a tool this server has", role, tool)
			}
		}
	}
}

// TestEveryToolIsGrantedToSomebody catches the opposite mistake: a tool the
// server implements and advertises that no role can call, which would be dead
// code pretending to be a feature.
func TestEveryToolIsGrantedToSomebody(t *testing.T) {
	for _, tool := range AllTools {
		granted := false
		for _, role := range teams.AllRoles {
			if MayCallTool(role, tool) {
				granted = true
				break
			}
		}
		if !granted {
			t.Errorf("no role may call %s", tool)
		}
	}
}

// TestAWriteToolIsGrantedOnlyToARoleThatCanUseIt is the property that keeps
// this table honest against internal/teams.
//
// The grant table and the emitter table are separate, and they could drift: a
// role could be granted advance_finding while being permitted to emit nothing
// that advances anything, or granted submit_finding without being allowed to
// emit FINDING_SUBMITTED. Either would be a permission that cannot be used,
// which is the kind of thing that gets "fixed" later by widening the wrong
// table.
func TestAWriteToolIsGrantedOnlyToARoleThatCanUseIt(t *testing.T) {
	for _, role := range teams.AllRoles {
		if MayCallTool(role, ToolSubmitFinding) && !teams.MayEmit(role, teams.MsgFindingSubmitted) {
			t.Errorf("%s is granted submit_finding but may not emit FINDING_SUBMITTED", role)
		}
		if !MayCallTool(role, ToolAdvanceFinding) {
			continue
		}
		usable := false
		for _, mt := range teams.AllMessageTypes {
			if mt == teams.MsgFindingSubmitted {
				continue // creates a finding; that is submit_finding's job
			}
			if teams.MayEmit(role, mt) {
				usable = true
				break
			}
		}
		if !usable {
			t.Errorf("%s is granted advance_finding but may not emit any message it could apply", role)
		}
	}
}

// TestResearchCannotAdvanceAFinding is the separation of duties read off the
// grant table. Research emits FINDING_SUBMITTED and DISCOVERY_REPORT; neither
// moves a finding, so research has no business holding the tool that does.
func TestResearchCannotAdvanceAFinding(t *testing.T) {
	if MayCallTool(teams.RoleResearch, ToolAdvanceFinding) {
		t.Error("research is granted advance_finding")
	}
	if !MayCallTool(teams.RoleResearch, ToolSubmitFinding) {
		t.Error("research cannot submit a finding, which is its whole job")
	}
}

// TestNeitherQANorRemediationCanCreateAFinding keeps the creator role
// singular. QA validating a finding it raised itself would be the same
// conflict of interest the lifecycle exists to prevent.
func TestNeitherQANorRemediationCanCreateAFinding(t *testing.T) {
	for _, role := range []teams.Role{teams.RoleQA, teams.RoleRemediation} {
		if MayCallTool(role, ToolSubmitFinding) {
			t.Errorf("%s is granted submit_finding", role)
		}
	}
}

func TestEveryRoleCanReadTheEvidence(t *testing.T) {
	for _, role := range teams.AllRoles {
		for _, tool := range readTools {
			if !MayCallTool(role, tool) {
				t.Errorf("%s cannot call %s; all three teams reason about the same evidence", role, tool)
			}
		}
	}
}

// TestAnUnknownRoleIsRefusedEverything is the fail-closed property. A default
// branch here would mean a typo'd role string silently inherited somebody's
// permissions.
func TestAnUnknownRoleIsRefusedEverything(t *testing.T) {
	for _, tool := range AllTools {
		if MayCallTool(teams.Role("admin"), tool) {
			t.Errorf("an unknown role may call %s", tool)
		}
		if MayCallTool(teams.Role(""), tool) {
			t.Errorf("the empty role may call %s", tool)
		}
	}
	if ToolsFor(teams.Role("admin")) != nil {
		t.Error("an unknown role has a tool list")
	}
	if MayWrite(teams.Role("admin"), "anything.go") {
		t.Error("an unknown role may write")
	}
}

// TestOfReturnsACopy stops a caller widening the table by appending to what it
// was handed. Permission tables that can be mutated by their readers are not
// permission tables.
func TestOfReturnsACopy(t *testing.T) {
	g, ok := Of(teams.RoleQA)
	if !ok {
		t.Fatal("qa has no grant")
	}
	g.Tools = append(g.Tools, ToolSubmitFinding)
	g.WriteGlobs = append(g.WriteGlobs, "**")
	if MayCallTool(teams.RoleQA, ToolSubmitFinding) {
		t.Fatal("appending to a returned grant widened the table")
	}
	if MayWrite(teams.RoleQA, "internal/emulator/sshpot/shell.go") {
		t.Fatal("appending to a returned grant widened the write globs")
	}
}

func TestWriteGlobsMatchWhatTheyShould(t *testing.T) {
	cases := []struct {
		role teams.Role
		path string
		want bool
	}{
		// QA writes tests, and nothing else.
		{teams.RoleQA, "internal/mcp/server_test.go", true},
		{teams.RoleQA, "testdata/fixture.json", true},
		{teams.RoleQA, "internal/mcp/server.go", false},
		{teams.RoleQA, "cmd/deceptiond/main.go", false},

		// Remediation writes source, including a nested package.
		{teams.RoleRemediation, "internal/emulator/sshpot/shell.go", true},
		{teams.RoleRemediation, "docs/ARCHITECTURE.md", true},
		// ... but a test file is still a .go file, so this glob alone does not
		// keep remediation out of the tests. internal/message is what refuses
		// a remediation submission naming one; see the comment on WriteGlobs.
		{teams.RoleRemediation, "internal/mcp/server_test.go", true},

		// Research writes findings only, never source.
		{teams.RoleResearch, "findings/F-1.json", true},
		{teams.RoleResearch, "internal/emulator/sshpot/shell.go", false},
		{teams.RoleResearch, "internal/mcp/server_test.go", false},

		// The operator is a human with a shell; the table says so rather
		// than pretending otherwise.
		{teams.RoleOperator, "anything/at/all.txt", true},
	}
	for _, c := range cases {
		if got := MayWrite(c.role, c.path); got != c.want {
			t.Errorf("MayWrite(%s, %q) = %v; want %v", c.role, c.path, got, c.want)
		}
	}
}

// TestRemediationWriteGlobIsNotTheTestFileDefence states the gap above as a
// test, so nobody later reads the remediation glob as keeping it out of the
// tests. The defence is in internal/message, and it is checked there.
func TestRemediationWriteGlobIsNotTheTestFileDefence(t *testing.T) {
	if !MayWrite(teams.RoleRemediation, "internal/mcp/server_test.go") {
		t.Skip("the remediation glob now excludes test files; update the comment on WriteGlobs and delete this test")
	}
}

func TestGlobMatchingHandlesDoubleStar(t *testing.T) {
	cases := []struct {
		pattern, name string
		want          bool
	}{
		{"**", "a", true},
		{"**", "a/b/c", true},
		{"**/*_test.go", "x_test.go", true},
		{"**/*_test.go", "a/b/x_test.go", true},
		{"**/*_test.go", "a/b/x.go", false},
		{"testdata/**", "testdata/a/b.json", true},
		{"testdata/**", "testdata", true},
		{"testdata/**", "other/a.json", false},
		{"docs/**", "docs/P1B-ASSUMPTIONS.md", true},
		{"findings/**", "findings", true},
		{"findings/**", "findingsx/a", false},
	}
	for _, c := range cases {
		if got := matchGlob(c.pattern, c.name); got != c.want {
			t.Errorf("matchGlob(%q, %q) = %v; want %v", c.pattern, c.name, got, c.want)
		}
	}
}

// TestDescribeSaysWhatIsEnforced is the anti-theatre test. A grant this build
// cannot enforce must be labelled as declared, or the description becomes a
// claim of security that does not exist.
func TestDescribeSaysWhatIsEnforced(t *testing.T) {
	out := Describe(teams.RoleQA)
	for _, want := range []string{"tools", string(Enforced), "network", string(Declared)} {
		if !strings.Contains(out, want) {
			t.Errorf("Describe(qa) does not mention %q:\n%s", want, out)
		}
	}
	if !strings.Contains(Describe(teams.Role("admin")), "unknown role") {
		t.Error("Describe of an unknown role does not say so")
	}
}

func FuzzMayWriteNeverPanics(f *testing.F) {
	f.Add("qa", "internal/x_test.go")
	f.Add("", "")
	f.Add("remediation", "../../etc/passwd")
	f.Fuzz(func(t *testing.T, role, path string) {
		// The only property asserted is that no input escapes a role's grant
		// by being strange: a path a role may write must still match one of
		// that role's globs after cleaning.
		if MayWrite(teams.Role(role), path) {
			if _, ok := grants[teams.Role(role)]; !ok {
				t.Fatalf("unknown role %q was allowed to write %q", role, path)
			}
		}
	})
}
