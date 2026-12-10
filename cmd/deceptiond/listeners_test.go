package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// Tokens are built at runtime so no credential-shaped literal is committed.
func tok(label string) string { return strings.Repeat(label, 4) + "-synthetic-test-value" }

func TestListenerPlansThatAreRefused(t *testing.T) {
	both := map[string]string{tokenEnv: tok("ev"), controlTokenEnv: tok("ct")}
	for name, c := range map[string]struct {
		mcp, control, findings string
		env                    map[string]string
		want                   string
	}{
		"findings on the evidence listener": {mcp: "10.0.0.5:8822", findings: "f.jsonl", env: both, want: "needs -control-addr"},
		"findings with no listener at all":  {findings: "f.jsonl", env: both, want: "needs -control-addr"},
		"control without findings":          {control: "127.0.0.1:8823", env: both, want: "needs -findings-path"},
		"one address for both":              {mcp: "127.0.0.1:8822", control: "127.0.0.1:8822", findings: "f", env: both, want: "must be separate"},
		"a wildcard on the same port":       {mcp: "0.0.0.0:8822", control: "127.0.0.1:8822", findings: "f", env: both, want: "must be separate"},
		"an empty host on the same port":    {mcp: "10.0.0.5:8822", control: ":8822", findings: "f", env: both, want: "must be separate"},
		"no evidence token":                 {mcp: "10.0.0.5:8822", env: map[string]string{controlTokenEnv: tok("ct")}, want: tokenEnv + " is empty"},
		"no control token":                  {control: "127.0.0.1:8823", findings: "f", env: map[string]string{tokenEnv: tok("ev")}, want: controlTokenEnv + " is empty"},
		"a blank control token":             {control: "127.0.0.1:8823", findings: "f", env: map[string]string{controlTokenEnv: "  "}, want: controlTokenEnv + " is empty"},
		"one token for both":                {mcp: "10.0.0.5:8822", control: "127.0.0.1:8823", findings: "f", env: map[string]string{tokenEnv: tok("ev"), controlTokenEnv: tok("ev")}, want: "are the same token"},
		// The evidence listener is off, but ARTEX may still hold that
		// token from another deployment of this host: still refused.
		"one token, evidence listener off": {control: "127.0.0.1:8823", findings: "f", env: map[string]string{tokenEnv: tok("ev"), controlTokenEnv: " " + tok("ev")}, want: "are the same token"},
	} {
		_, err := planListeners(c.mcp, c.control, c.findings, env(c.env))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, c.want)
		}
	}
}

func TestListenerPlansThatAreAccepted(t *testing.T) {
	e := env(map[string]string{tokenEnv: tok("ev"), controlTokenEnv: tok("ct")})
	p, err := planListeners("10.0.0.5:8822", "127.0.0.1:8823", "f.jsonl", e)
	if err != nil {
		t.Fatal(err)
	}
	if p.evidenceAddr != "10.0.0.5:8822" || p.controlAddr != "127.0.0.1:8823" || p.evidenceToken != tok("ev") || p.controlToken != tok("ct") {
		t.Errorf("plan %+v", p)
	}
	// Each alone, and neither.
	if p, err := planListeners("10.0.0.5:8822", "", "", e); err != nil || p.controlAddr != "" || p.controlToken != "" {
		t.Errorf("evidence only: %+v %v", p, err)
	}
	if p, err := planListeners("", "127.0.0.1:8823", "f", e); err != nil || p.evidenceAddr != "" || p.evidenceToken != "" {
		t.Errorf("control only: %+v %v", p, err)
	}
	if p, err := planListeners("", "", "", env(nil)); err != nil || p != (listenerPlan{}) {
		t.Errorf("neither: %+v %v", p, err)
	}
	// The same port on two different hosts does not collide.
	if _, err := planListeners("10.0.0.5:8822", "127.0.0.1:8822", "f", e); err != nil {
		t.Errorf("same port, different hosts: %v", err)
	}
}

func TestSameListenAddr(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"127.0.0.1:1", "127.0.0.1:1", true},
		{"127.0.0.1:1", "127.0.0.1:2", false},
		{"127.0.0.1:1", "10.0.0.1:1", false},
		{"[::]:1", "10.0.0.1:1", true},
		{"10.0.0.1:1", "0.0.0.0:1", true},
		{"not-an-addr", "not-an-addr", true},
		{"not-an-addr", "other", false},
	} {
		if got := sameListenAddr(c.a, c.b); got != c.want {
			t.Errorf("sameListenAddr(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

// The listeners deceptiond builds, called the way ARTEX calls them: the
// evidence listener reads and refuses the finding tools; the control
// listener runs them and refuses the evidence token.
func TestTheListenersDeceptiondBuilds(t *testing.T) {
	dir := t.TempDir()
	ev, err := evidence.Open(filepath.Join(dir, "evidence.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	ev.Close()
	fs, err := finding.Open(filepath.Join(dir, "findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	plan, err := planListeners("127.0.0.1:0", "127.0.0.1:1", "f", env(map[string]string{tokenEnv: tok("ev"), controlTokenEnv: tok("ct")}))
	if err != nil {
		t.Fatal(err)
	}
	evSrv, ctlSrv, err := buildListeners(plan, filepath.Join(dir, "evidence.jsonl"), fs, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil || evSrv == nil || ctlSrv == nil {
		t.Fatalf("buildListeners: %v %v %v", evSrv, ctlSrv, err)
	}

	call := func(h http.Handler, token, sid, method, params string) (*httptest.ResponseRecorder, string) {
		body := `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":` + params + `}`
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		if sid != "" {
			r.Header.Set("Mcp-Session-Id", sid)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w, w.Header().Get("Mcp-Session-Id")
	}
	open := func(h http.Handler, token string) string {
		w, sid := call(h, token, "", "initialize", `{"protocolVersion":"2025-11-25"}`)
		if w.Code != 200 || sid == "" {
			t.Fatalf("initialize: %d", w.Code)
		}
		return sid
	}

	es := open(evSrv.Handler, tok("ev"))
	w, _ := call(evSrv.Handler, tok("ev"), es, "tools/list", `{}`)
	if strings.Contains(w.Body.String(), "finding") || !strings.Contains(w.Body.String(), `"list_sessions"`) {
		t.Errorf("evidence listener tools: %s", w.Body.String())
	}
	w, _ = call(evSrv.Handler, tok("ev"), es, "tools/call", `{"name":"advance_finding","arguments":{}}`)
	if !strings.Contains(w.Body.String(), "not served on the evidence listener") {
		t.Errorf("advance_finding on the evidence listener: %s", w.Body.String())
	}

	if w, _ := call(ctlSrv.Handler, tok("ev"), "", "initialize", `{}`); w.Code != http.StatusUnauthorized {
		t.Errorf("the evidence token on the control listener: %d", w.Code)
	}
	cs := open(ctlSrv.Handler, tok("ct"))
	w, _ = call(ctlSrv.Handler, tok("ct"), cs, "tools/list", `{}`)
	if !strings.Contains(w.Body.String(), `"advance_finding"`) || strings.Contains(w.Body.String(), `"list_sessions"`) {
		t.Errorf("control listener tools: %s", w.Body.String())
	}

	// Only the listeners a plan names are built.
	if e, c, err := buildListeners(listenerPlan{}, filepath.Join(dir, "evidence.jsonl"), nil, nil, nil); err != nil || e != nil || c != nil {
		t.Errorf("an empty plan: %v %v %v", e, c, err)
	}
}

func TestControlOnlyTakesOnlyItsFlags(t *testing.T) {
	full := controlOnlyConfig{controlAddr: "0.0.0.0:8823", evidencePath: "/e/evidence.jsonl", findingsPath: "/f/findings.jsonl"}
	ok := []string{"control-only", "control-addr", "evidence", "findings-path"}
	if err := checkControlOnly(ok, full); err != nil {
		t.Errorf("a full control-only invocation: %v", err)
	}
	if err := checkControlOnly(append(ok, "agents-file"), full); err != nil {
		t.Errorf("with an agents file: %v", err)
	}
	for _, extra := range []string{"ssh-addr", "mcp-addr", "state-dir", "http-addr", "accept-creds", "head-file"} {
		err := checkControlOnly(append(ok, extra), full)
		if err == nil || !strings.Contains(err.Error(), "-"+extra) {
			t.Errorf("-control-only with -%s: %v", extra, err)
		}
	}
	for name, c := range map[string]controlOnlyConfig{
		"no control address": {evidencePath: "e", findingsPath: "f"},
		"no evidence":        {controlAddr: "a", findingsPath: "f"},
		"no findings":        {controlAddr: "a", evidencePath: "e"},
	} {
		if err := checkControlOnly(ok, c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
