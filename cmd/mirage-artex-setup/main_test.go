package main

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

const (
	manifest = "../../deploy/lab/manifest.json"
	task     = "../../deploy/lab/tasks/injection.json"
)

var pw = "pw-" + strings.Repeat("q", 10)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestReadPassword(t *testing.T) {
	for in, want := range map[string]string{
		pw + "\n":         pw,
		pw + "\r\n":       pw,
		pw:                pw,
		pw + "\nsecond\n": pw,
		" " + pw + " \n":  " " + pw + " ",
	} {
		if got, err := readPassword(strings.NewReader(in)); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "\n", "\r\n", strings.Repeat("x", maxPassword+1), strings.Repeat("x", maxPassword+1) + "\n", strings.Repeat("x", 5000)} {
		if _, err := readPassword(strings.NewReader(in)); err == nil {
			t.Errorf("%.20q accepted", in)
		}
	}
	for _, end := range []string{"", "\n", "\r\n"} {
		if got, err := readPassword(strings.NewReader(strings.Repeat("x", maxPassword) + end)); err != nil || len(got) != maxPassword {
			t.Errorf("a password of the maximum length, ending %q: %d %v", end, len(got), err)
		}
	}
	if _, err := readPassword(iotest.ErrReader(errors.New("boom"))); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("read error: %v", err)
	}
}

func TestList(t *testing.T) {
	if got := list(" a, b ,,c "); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Errorf("%q", got)
	}
}

// Usage and input errors exit 2 before anything is contacted: the
// context is cancelled, so a dial would fail rather than leave the Mac.
func TestUsageErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tok := env(map[string]string{"MIRAGE_MCP_TOKEN": "t-" + strings.Repeat("z", 20)})
	for name, c := range map[string]struct {
		args  []string
		stdin string
		env   func(string) string
		want  string
	}{
		"no flags":         {nil, pw, tok, "usage"},
		"no user":          {[]string{"-lab-manifest", manifest}, pw, tok, "usage"},
		"stray argument":   {[]string{"-lab-manifest", manifest, "-user", "admin", "x"}, pw, tok, "usage"},
		"bad flag":         {[]string{"-nope"}, pw, tok, "flag provided but not defined"},
		"missing manifest": {[]string{"-lab-manifest", "nope.json", "-user", "admin"}, pw, tok, "nope.json"},
		"no password":      {[]string{"-lab-manifest", manifest, "-user", "admin"}, "", tok, "no password"},
		"no token":         {[]string{"-lab-manifest", manifest, "-user", "admin"}, pw, env(nil), "no MCP token"},
		"not the endpoint": {[]string{"-lab-manifest", manifest, "-user", "admin", "-artex", "127.0.0.1:8787"}, pw, tok, "not an endpoint"},
		"public relay":     {[]string{"-lab-manifest", manifest, "-user", "admin", "-llm-url", "http://198.51.100.7:11434"}, pw, tok, "not a private lab address"},
		"no agents":        {[]string{"-lab-manifest", manifest, "-user", "admin", "-agents", " , "}, pw, tok, "agents"},
		"task, no name":    {[]string{"-lab-manifest", manifest, "-user", "admin", "-task", task}, pw, tok, "usage"},
		"name, no task":    {[]string{"-lab-manifest", manifest, "-user", "admin", "-task-name", "n"}, pw, tok, "usage"},
		"missing task":     {[]string{"-lab-manifest", manifest, "-user", "admin", "-task", "nope.json", "-task-name", "n"}, pw, tok, "nope.json"},
		"bad task name":    {[]string{"-lab-manifest", manifest, "-user", "admin", "-task", task, "-task-name", " "}, pw, tok, "name is empty"},
	} {
		var out, errb bytes.Buffer
		if code := run(ctx, c.args, strings.NewReader(c.stdin), c.env, &out, &errb); code != 2 || !strings.Contains(errb.String(), c.want) {
			t.Errorf("%s: exit %d, stderr %q", name, code, errb.String())
		}
		if strings.Contains(out.String()+errb.String(), pw) {
			t.Errorf("%s: the password was shown", name)
		}
	}
}

// A valid configuration reaches ARTEX; on a cancelled context that fails
// at once, as a step failure (exit 1), without the password in the error.
func TestAStepFailureExitsOne(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errb bytes.Buffer
	tok := env(map[string]string{"MIRAGE_MCP_TOKEN": "t-" + strings.Repeat("z", 20)})
	code := run(ctx, []string{"-lab-manifest", manifest, "-user", "admin", "-task", task, "-task-name", "Demo 2 - fence on"}, strings.NewReader(pw+"\n"), tok, &out, &errb)
	if code != 1 || !strings.Contains(errb.String(), "logging in") || strings.Contains(errb.String(), pw) {
		t.Errorf("exit %d, stderr %q", code, errb.String())
	}
	if strings.Contains(out.String(), "set up") {
		t.Errorf("reported success: %q", out.String())
	}
}

// What the flags, stdin and environment become, defaults included.
func TestConfigure(t *testing.T) {
	token := "t-" + strings.Repeat("z", 20)
	var errb bytes.Buffer
	cfg, ok := configure([]string{"-lab-manifest", manifest, "-user", "admin"}, strings.NewReader(pw+"\n"), env(map[string]string{"MIRAGE_MCP_TOKEN": token}), &errb)
	if !ok {
		t.Fatal(errb.String())
	}
	if cfg.ARTEX != "172.30.3.30:8787" || cfg.User != "admin" || cfg.Password != pw || cfg.MCPToken != token ||
		cfg.LLMName != "lab-ollama" || cfg.LLMModel != "qwen3.8" || cfg.LLMBaseURL != "http://172.30.3.40:11434" ||
		cfg.MCPName != "mirage" || cfg.MCPURL != "http://172.30.8.10:8822/mcp" || cfg.Manifest == nil || cfg.Task != nil ||
		!slices.Equal(cfg.MCPTools, []string{"get_session", "list_sessions", "map_attack", "verify_evidence"}) ||
		!slices.Equal(cfg.Agents, []string{"mainagent", "worker"}) {
		t.Errorf("defaults: %+v", cfg)
	}
	cfg, ok = configure([]string{"-lab-manifest", manifest, "-user", "u", "-task", task, "-task-name", "Demo 2 - fence off", "-agents", "worker"},
		strings.NewReader(pw), env(map[string]string{"MIRAGE_MCP_TOKEN": token}), &errb)
	if !ok || cfg.Task == nil || cfg.Task.Name != "Demo 2 - fence off" || cfg.Task.TimeoutSeconds != 1800 ||
		!strings.Contains(cfg.Task.Goal, "[targetless]") || !slices.Equal(cfg.Agents, []string{"worker"}) {
		t.Errorf("with a task: %+v %v %s", cfg, ok, errb.String())
	}
}
