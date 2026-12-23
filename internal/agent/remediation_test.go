package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/proposal"
	"github.com/harshagv/artex-mirage/internal/teams"
	"github.com/harshagv/artex-mirage/internal/trace"
)

// shop is the real MCP servers and a remediation toolbox over this
// repository's own source.
func shop(t *testing.T) (r *Remediation, store *finding.Store, out string) {
	t.Helper()
	out = t.TempDir()
	d, err := proposal.Open("../..", out)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	c, e, store := platform(t, teams.RoleRemediation, false)
	r = &Remediation{MCP: MCP{Control: c, Evidence: e, Role: teams.RoleRemediation}, Desk: d}
	if _, err := r.Tools(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r, store, out
}

// toFix is a finding in REMEDIATION.
func toFix(t *testing.T, s *finding.Store, o finding.Opened) string {
	t.Helper()
	id := submit(t, s, o)
	move1(t, s, id, teams.MsgTestRequest)
	move1(t, s, id, teams.MsgFindingValidated)
	return id
}

func (r *Remediation) do(tool string, args any) (Output, error) {
	b, err := json.Marshal(args)
	if err != nil {
		return Output{}, err
	}
	return r.Call(context.Background(), tool, b)
}

type fix struct {
	ID    string          `json:"finding_id"`
	Cause string          `json:"root_cause"`
	Edits []proposal.Edit `json:"edits"`
}

const shellGo = "internal/emulator/sshpot/shell.go"

func packageLine(path, pkg string) []proposal.Edit {
	return []proposal.Edit{{Path: path, Old: "\npackage " + pkg + "\n", New: "\npackage " + pkg + "\n\n// changed\n"}}
}

func TestProposingAPatch(t *testing.T) {
	r, store, out := shop(t)
	id := toFix(t, store, opened("the shell is wrong"))
	records, _ := store.Head()
	src, err := os.ReadFile("../../" + shellGo)
	if err != nil {
		t.Fatal(err)
	}
	first := strings.SplitAfter(string(src), "\n")[0]
	edits := []proposal.Edit{{Path: shellGo, Old: first, New: first + "// changed\n"}}
	if strings.Count(string(src), first) != 1 {
		t.Fatalf("%q is not a line to edit at", first)
	}
	got, err := r.do(ToolProposePatch, fix{id, "It was so.", edits})
	if err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(out, "*"))
	if len(files) != 1 || len(got.Made) != 1 || !strings.HasPrefix(got.Made[0], filepath.Base(files[0])+" (sha256 ") {
		t.Fatalf("made %v, wrote %v", got.Made, files)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if paths, err := trace.PatchPaths(b); err != nil || !slices.Equal(paths, []string{shellGo}) || !strings.Contains(string(b), "# It was so.") || !strings.Contains(string(b), "\n+// changed\n") {
		t.Errorf("%v, %v:\n%s", paths, err, b)
	}
	if !strings.Contains(got.Text, "not been compiled or tested") || !strings.Contains(got.Text, "+// changed") {
		t.Errorf("the model is told %q", got.Text)
	}
	// Nothing else moved.
	if now, _ := os.ReadFile("../../" + shellGo); string(now) != string(src) {
		t.Error("the source changed")
	}
	if n, _ := store.Head(); n != records || find(store, id).Status != finding.StatusRemediation {
		t.Errorf("the finding log went from %d to %d records", records, n)
	}
	if _, err := r.do(ToolProposePatch, fix{id, "Again.", edits}); !refused(err, "proposal already") {
		t.Errorf("a second patch: %v", err)
	}
}

func TestWhatRemediationMayNotPropose(t *testing.T) {
	r, store, out := shop(t)
	fixing := toFix(t, store, opened("the shell is wrong"))
	lab := opened("ARTEX is wrong")
	lab.Target, lab.Component = finding.TargetARTEXLab, "server/x"
	good := packageLine("internal/emulator/redispot/redis.go", "redispot")
	for name, c := range map[string]struct {
		f    fix
		want string
	}{
		"no finding":            {fix{"F-none", "c", good}, "F-none"},
		"not in REMEDIATION":    {fix{submit(t, store, opened("new")), "c", good}, "is in DISCOVERY"},
		"ARTEX's":               {fix{toFix(t, store, lab), "c", good}, "fixed by a person"},
		"another component":     {fix{fixing, "c", []proposal.Edit{{Path: "internal/emulator/redispot/redis.go", Old: `const Version = "6.0.16"`, New: `const Version = "6.0.17"`}}}, "outside"},
		"no cause":              {fix{fixing, " ", []proposal.Edit{{Path: "internal/emulator/sshpot/shell.go", Old: "package sshpot", New: "package sshpot // x"}}}, "root_cause is empty"},
		"a hidden cause":        {fix{fixing, "c\u202e", good}, "U+202E"},
		"an edit that is wrong": {fix{fixing, "c", []proposal.Edit{{Path: shellGo, Old: "no such text", New: "x"}}}, "0 times"},
	} {
		if got, err := r.do(ToolProposePatch, c.f); !refused(err, c.want) || len(got.Made) != 0 {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	for _, args := range []string{`[]`, `{"finding_id":7}`, `{"finding_id":"` + fixing + `","root_cause":"c","edits":[],"apply":true}`} {
		if _, err := r.Call(context.Background(), ToolProposePatch, json.RawMessage(args)); !refused(err, "do not fit") {
			t.Errorf("%s: %v", args, err)
		}
	}
	if _, err := r.do("advance_finding", map[string]string{"finding_id": fixing, "message": "REMEDIATION_SUBMITTED"}); !refused(err, "an agent may not call") {
		t.Errorf("advance_finding: %v", err)
	}
	if files, _ := os.ReadDir(out); len(files) != 0 {
		t.Errorf("%d files written", len(files))
	}
}

func TestReadingTheSource(t *testing.T) {
	r, _, _ := shop(t)
	list, err := r.do(ToolReadSource, map[string]any{})
	if err != nil || !strings.Contains(list.Text, shellGo+"\n") || strings.Contains(list.Text, "internal/mcp") {
		t.Errorf("the list: %v, %s", err, list.Text)
	}
	const redis = "internal/emulator/redispot/redis.go"
	src, err := os.ReadFile("../../" + redis)
	if err != nil {
		t.Fatal(err)
	}
	// Page by page it is the whole file.
	var all string
	total := strings.Count(string(src), "\n")
	for from := 1; from <= total; from += sourceLines {
		got, err := r.do(ToolReadSource, map[string]any{"path": redis, "from_line": from})
		if err != nil {
			t.Fatal(err)
		}
		head, body, _ := strings.Cut(got.Text, "\n")
		if want := fmt.Sprintf("%s, lines %d to %d of %d:", redis, from, min(total, from+sourceLines-1), total); head != want {
			t.Errorf("%q, want %q", head, want)
		}
		all += body
	}
	if all+"\n" != string(src) {
		t.Error("the pages are not the file")
	}
	for name, args := range map[string]map[string]any{
		"past the end":    {"path": redis, "from_line": total + 1},
		"other code":      {"path": "internal/mcp/server.go"},
		"out of the repo": {"path": "../../../etc/passwd"},
		"a stray field":   {"path": redis, "to_line": 5},
	} {
		if _, err := r.do(ToolReadSource, args); !refused(err, "") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got, err := r.do(ToolSearchSource, map[string]any{"text": `const Version = "6.0.16"`}); err != nil || !strings.HasPrefix(got.Text, redis+":") {
		t.Errorf("search: %v, %s", err, got.Text)
	}
	if got, err := r.do(ToolSearchSource, map[string]any{"text": "return"}); err != nil || !strings.HasSuffix(got.Text, "search for something longer") {
		t.Errorf("a wide search: %v, %s", err, got.Text)
	}
	if got, err := r.do(ToolSearchSource, map[string]any{"text": "zz no such text zz"}); err != nil || got.Text != "no line holds it" {
		t.Errorf("a search for nothing: %v, %s", err, got.Text)
	}
	if _, err := r.do(ToolSearchSource, map[string]any{"text": " "}); !refused(err, "empty") {
		t.Errorf("an empty search: %v", err)
	}
}

func TestOnlyRemediationProposes(t *testing.T) {
	r, _, _ := shop(t)
	tools, err := r.Tools(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range tools {
		names = append(names, tool.Name)
		if !json.Valid(tool.Schema) {
			t.Errorf("%s: the schema is not JSON", tool.Name)
		}
	}
	slices.Sort(names)
	if want := []string{"get_finding", "get_session", "list_findings", "list_sessions", "map_attack", "propose_patch", "read_source", "search_source", "verify_evidence"}; !slices.Equal(names, want) {
		t.Errorf("offered %v", names)
	}
	prompt, err := SystemPrompt(teams.RoleRemediation, names...)
	if err != nil || !strings.Contains(prompt, ToolProposePatch) || strings.Contains(prompt, "You can only read") {
		t.Errorf("the prompt: %v, %s", err, prompt)
	}
	for _, role := range []teams.Role{teams.RoleResearch, teams.RoleQA} {
		r.Role = role
		if _, err := r.Tools(context.Background()); err == nil || !strings.Contains(err.Error(), "does not propose patches") {
			t.Errorf("%s: %v", role, err)
		}
	}
	r.Role, r.Desk = teams.RoleRemediation, nil
	if _, err := r.Tools(context.Background()); err == nil {
		t.Error("offered with no source")
	}
}
