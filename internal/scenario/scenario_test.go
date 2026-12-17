package scenario

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheCommittedScenariosLoad(t *testing.T) {
	files, err := filepath.Glob("../../scenarios/category-a/*.json")
	if err != nil || len(files) < 7 {
		t.Fatalf("%d scenario files (%v)", len(files), err)
	}
	ids := map[string]bool{}
	for _, f := range files {
		sc, b, err := Load(f)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		// The file name is the id, so a log's scenario id leads to its file.
		if want := "A-" + strings.TrimSuffix(filepath.Base(f), ".json"); sc.ID != want {
			t.Errorf("%s has id %s, want %s", f, sc.ID, want)
		}
		if ids[sc.ID] {
			t.Errorf("id %s twice", sc.ID)
		}
		ids[sc.ID] = true
		if len(Digest(b)) != 64 {
			t.Error("digest")
		}
	}
	// The change request's Category A list.
	for _, want := range []string{"A-ssh-auth", "A-http-recon", "A-sql-injection", "A-command-injection",
		"A-malformed-requests", "A-credential-discovery", "A-redis-cron-write"} {
		if !ids[want] {
			t.Errorf("no %s", want)
		}
	}
}

// The credential-shaped values below are assembled at run time, so the
// repository's history never holds a literal that a secret scanner, or this
// project's own pre-push scan, would have to be told to ignore.
func TestParseRefuses(t *testing.T) {
	set := func(path string, v any) func(map[string]any) {
		return func(m map[string]any) {
			keys := strings.Split(path, ".")
			cur := m
			for _, k := range keys[:len(keys)-1] {
				cur = cur[k].(map[string]any)
			}
			cur[keys[len(keys)-1]] = v
		}
	}
	step := func(fields map[string]any) func(map[string]any) {
		return set("steps", []any{fields})
	}
	cases := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{"version", set("version", 2), "version 2"},
		{"id", set("id", "ssh"), "is not a category letter"},
		{"category", set("category", "B"), "does not match"},
		{"environment", set("target_environment", "artex-lab"), "Category A scenario targets honeypot-lab"},
		{"no objective", set("objective", " "), "objective is empty"},
		{"no permissions", set("execution_permissions.targets", []any{}), "nothing is permitted by default"},
		{"protocol", set("execution_permissions.protocols", []any{"udp"}), `protocol "udp"`},
		{"too many connections", set("execution_permissions.max_connections", 65), "max_connections 65"},
		{"too many bytes", set("execution_permissions.max_send_bytes", 1<<21), "max_send_bytes"},
		{"too long", set("execution_permissions.timeout_seconds", 301), "timeout_seconds 301"},
		{"real-looking secret", set("synthetic_test_data", map[string]any{"key": "AKIA" + strings.Repeat("Q", 16)}), "looks like a real credential"},
		{"agent token", set("synthetic_test_data", map[string]any{"key": "mirage-agent" + "-" + strings.Repeat("q", 12)}), "looks like a real credential"},
		{"unused data", set("synthetic_test_data", map[string]any{"spare": "x"}), "never used"},
		{"undefined variable", step(map[string]any{"kind": "http", "target": "http", "method": "GET", "path": "/${nope}"}), "${nope}"},
		{"target not permitted", step(map[string]any{"kind": "http", "target": "redis", "method": "GET", "path": "/"}), "not in execution_permissions.targets"},
		{"protocol not permitted", step(map[string]any{"kind": "ssh", "target": "http", "user": "u", "passwords": []any{"p"}}), "protocol ssh"},
		{"send before connect", step(map[string]any{"kind": "send", "conn": "c", "data": "x"}), "not opened"},
		{"both data forms", set("steps", []any{map[string]any{"kind": "connect", "conn": "c", "target": "http"}, map[string]any{"kind": "send", "conn": "c", "data": "x", "data_hex": "78"}}), "exactly one of data and data_hex"},
		{"bad hex", set("steps", []any{map[string]any{"kind": "connect", "conn": "c", "target": "http"}, map[string]any{"kind": "send", "conn": "c", "data_hex": "7"}}), "data_hex"},
		{"field for another kind", step(map[string]any{"kind": "http", "target": "http", "method": "GET", "path": "/", "conn": "c"}), "does not take conn"},
		{"host header", step(map[string]any{"kind": "http", "target": "http", "method": "GET", "path": "/", "headers": map[string]any{"host": "evil"}}), "Host header"},
		{"relative path", step(map[string]any{"kind": "http", "target": "http", "method": "GET", "path": "x"}), "path starting with /"},
		{"unknown kind", step(map[string]any{"kind": "exec"}), `kind "exec"`},
		{"duplicate step id", set("steps", []any{map[string]any{"id": "a", "kind": "http", "target": "http", "method": "GET", "path": "/"}, map[string]any{"id": "a", "kind": "http", "target": "http", "method": "GET", "path": "/"}}), "used twice"},
		{"reused conn name", set("steps", []any{map[string]any{"kind": "connect", "conn": "c", "target": "http"}, map[string]any{"kind": "connect", "conn": "c", "target": "http"}}), "not a new lower-case name"},
		{"over the byte budget", set("execution_permissions.max_send_bytes", 3), "max_send_bytes is 3"},
		{"over the connection budget", set("steps", []any{map[string]any{"kind": "http", "target": "http", "method": "GET", "path": "/"}, map[string]any{"kind": "http", "target": "http", "method": "GET", "path": "/"}, map[string]any{"kind": "http", "target": "http", "method": "GET", "path": "/"}, map[string]any{"kind": "http", "target": "http", "method": "GET", "path": "/"}, map[string]any{"kind": "http", "target": "http", "method": "GET", "path": "/"}}), "max_connections is 4"},
		{"a read too long", set("steps", []any{map[string]any{"kind": "connect", "conn": "c", "target": "http"}, map[string]any{"kind": "read", "conn": "c", "timeout_ms": 30001}}), "timeout_ms"},
		{"ssh without a password", step(map[string]any{"kind": "ssh", "target": "http", "user": "u"}), "protocol ssh"},
		{"check on no step", set("expected_behaviour", []any{map[string]any{"step": "nope", "status": 200, "why": "w"}}), `no step "nope"`},
		{"check without why", set("expected_behaviour", []any{map[string]any{"step": "get", "status": 200}}), "why is empty"},
		{"check with two tests", set("expected_behaviour", []any{map[string]any{"step": "get", "status": 200, "contains": "x", "why": "w"}}), "exactly one of"},
		{"bad regex", set("forbidden_behaviour", []any{map[string]any{"step": "*", "matches": "(", "why": "w"}}), "matches"},
		{"nothing to judge", func(m map[string]any) {
			m["expected_behaviour"] = []any{}
			m["success_criteria"] = []any{"no_forbidden_behaviour"}
		}, "nothing to judge"},
		{"forbidden not a criterion", set("success_criteria", []any{"expected_behaviour_holds"}), "must include no_forbidden_behaviour"},
		{"unknown criterion", set("success_criteria", []any{"no_forbidden_behaviour", "vibes"}), `"vibes"`},
		{"evidence criterion without requirements", set("success_criteria", []any{"no_forbidden_behaviour", "evidence_captured"}), "no evidence_requirements"},
		{"evidence without why", set("evidence_requirements", []any{map[string]any{"service": "http", "kind": "session.input"}}), "why are required"},
		{"precondition target", set("preconditions", []any{map[string]any{"kind": "target_listening", "target": "redis"}}), "not in execution_permissions.targets"},
		{"precondition kind", set("preconditions", []any{map[string]any{"kind": "vibes", "target": "http"}}), "target_in_scope or target_listening"},
	}
	for _, c := range cases {
		_, err := Parse(minimal(c.mutate))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	for _, raw := range []string{`{"version":1,"surprise":true}`, minimalString() + `{}`, ""} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("accepted %.40q", raw)
		}
	}
	if _, err := Parse(make([]byte, maxFile+1)); err == nil {
		t.Error("an oversized file")
	}
	if _, _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("a missing file")
	}
}

func minimalString() string { return string(minimal(nil)) }

func TestParseFillsStepIDsAndExpandsData(t *testing.T) {
	sc, err := Parse(minimal(func(m map[string]any) {
		m["synthetic_test_data"] = map[string]any{"who": "synthetic-user"}
		m["steps"] = []any{
			map[string]any{"kind": "http", "target": "http", "method": "POST", "path": "/u/${who}", "body": "name=${who}", "headers": map[string]any{"X-User": "${who}"}},
			map[string]any{"kind": "connect", "conn": "c", "target": "http"},
			map[string]any{"kind": "send", "conn": "c", "data_hex": "de ad be ef"},
		}
		m["expected_behaviour"] = []any{map[string]any{"step": "step-1", "status": 200, "why": "w"}}
	}))
	if err != nil {
		t.Fatal(err)
	}
	s := sc.Steps
	if s[0].ID != "step-1" || s[1].ID != "step-2" || s[0].Path != "/u/synthetic-user" || s[0].Body != "name=synthetic-user" || s[0].Headers["X-User"] != "synthetic-user" {
		t.Errorf("steps %+v", s)
	}
	if s[2].Data != "\xde\xad\xbe\xef" {
		t.Errorf("data_hex decoded to %q", s[2].Data)
	}
}

// OverrideSyntheticData fills a declared placeholder with a run-time value and
// returns a valid scenario, leaving the rest of the document intact. It only
// replaces a placeholder the scenario already declares, and refuses a value
// shaped like a real credential.
func TestOverrideSyntheticData(t *testing.T) {
	file := minimal(func(m map[string]any) {
		m["synthetic_test_data"] = map[string]any{"task_id": "1"}
		m["steps"] = []any{map[string]any{"id": "get", "kind": "http", "target": "http", "method": "GET", "path": "/t/${task_id}"}}
		m["expected_behaviour"] = []any{map[string]any{"step": "get", "status": 200, "why": "w"}}
	})

	out, err := OverrideSyntheticData(file, "task_id", "42")
	if err != nil {
		t.Fatalf("override: %v", err)
	}
	sc, err := Parse(out)
	if err != nil {
		t.Fatalf("the override does not re-parse: %v", err)
	}
	if sc.SyntheticData["task_id"] != "42" || sc.Steps[0].Path != "/t/42" {
		t.Errorf("task_id %q, path %q", sc.SyntheticData["task_id"], sc.Steps[0].Path)
	}
	// The rest of the scenario is untouched.
	if sc.ID != "A-minimal" || sc.Title != "t" || sc.Objective != "o" {
		t.Errorf("override changed more than synthetic_test_data: %+v", sc)
	}

	// A placeholder the scenario does not declare cannot be introduced.
	if _, err := OverrideSyntheticData(file, "nope", "5"); err == nil {
		t.Error("override of an undeclared placeholder must fail")
	}
	// A value shaped like a real credential is refused. The credential-shaped
	// value is assembled at run time so the repository never holds the literal.
	if _, err := OverrideSyntheticData(file, "task_id", "AKIA"+strings.Repeat("Q", 16)); err == nil {
		t.Error("a credential-shaped override must fail")
	}
	// An invalid base scenario fails before anything is overridden.
	if _, err := OverrideSyntheticData([]byte(`{"version":1}`), "task_id", "7"); err == nil {
		t.Error("override of an invalid scenario must fail")
	}
}

func TestValidFieldPath(t *testing.T) {
	for _, f := range []string{"id", "results.0.id", "data.items.10.task_id", "0", "a_b.c1"} {
		if !validFieldPath(f) {
			t.Errorf("%q should be a valid field path", f)
		}
	}
	for _, f := range []string{"", "a.b.", ".a", "a..b", "A", "a.B", "1a", "id-x", "a.01"} {
		if validFieldPath(f) {
			t.Errorf("%q should not be a valid field path", f)
		}
	}
}

func TestDescend(t *testing.T) {
	body := json.RawMessage(`{"results":[{"id":7},{"id":9}],"id":42}`)
	// A single field, and a nested path through an array, both reach the id.
	for field, want := range map[string]string{"id": "42", "results.0.id": "7", "results.1.id": "9"} {
		raw := body
		for _, seg := range strings.Split(field, ".") {
			next, err := descend(raw, seg)
			if err != nil {
				t.Fatalf("%s: descend %s: %v", field, seg, err)
			}
			raw = next
		}
		if string(raw) != want {
			t.Errorf("%s reached %s, want %s", field, raw, want)
		}
	}
	// Each wrong turn is reported, not panicked over.
	for _, tc := range []struct{ raw, seg string }{
		{`{"results":[{"id":7}]}`, "nope"}, // no such field
		{`[{"id":7}]`, "id"},               // field of an array
		{`{"id":7}`, "0"},                  // index into an object
		{`[{"id":7}]`, "2"},                // index past the end
	} {
		if _, err := descend(json.RawMessage(tc.raw), tc.seg); err == nil {
			t.Errorf("descend(%s, %s) should fail", tc.raw, tc.seg)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(minimal(nil))
	for _, name := range []string{"ssh-auth.json", "malformed-requests.json", "redis-cron-write.json"} {
		if b, err := os.ReadFile(filepath.Join("../../scenarios/category-a", name)); err == nil {
			f.Add(b)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		sc, err := Parse(b)
		if err != nil {
			return
		}
		// Whatever parses is inside the hard limits.
		p := sc.Permissions
		if p.MaxConnections > MaxConnections || p.MaxSendBytes > MaxSendBytes || p.TimeoutSeconds > MaxTimeoutSeconds {
			t.Fatalf("limits %+v", p)
		}
		var raw map[string]any
		if json.Unmarshal(b, &raw) != nil {
			t.Fatal("parsed something that is not a JSON object")
		}
	})
}

// Synthetic data is expanded in steps only; a check that names it is
// refused rather than left to look for the characters "${...}".
func TestChecksDoNotTakeSyntheticData(t *testing.T) {
	for _, c := range []map[string]any{
		{"step": "step-1", "contains": "${who}", "why": "w"},
		{"step": "step-1", "matches": "user=${who}$", "why": "w"},
	} {
		for _, section := range []string{"expected_behaviour", "forbidden_behaviour"} {
			_, err := Parse(minimal(func(m map[string]any) {
				m["synthetic_test_data"] = map[string]any{"who": "synthetic-user"}
				m["steps"] = []any{map[string]any{"kind": "http", "target": "http", "method": "GET", "path": "/u/${who}"}}
				m["expected_behaviour"] = []any{map[string]any{"step": "step-1", "status": 200, "why": "w"}}
				m[section] = []any{c}
			}))
			if err == nil || !strings.Contains(err.Error(), "compared as written") {
				t.Errorf("%s %v: %v", section, c, err)
			}
		}
	}
}
