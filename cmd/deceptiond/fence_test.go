package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/finding"
)

// -mcp-fence=off is allowed only on an evidence listener bound to one
// private IP literal: where only the lab reaches it.
func TestFenceOffOnlyInTheLab(t *testing.T) {
	for addr, ok := range map[string]bool{
		"172.30.8.10:8822": true,  // the lab's evidence interface
		"10.0.0.5:8822":    true,  // RFC 1918
		"[fd00::5]:8822":   true,  // fc00::/7
		"0.0.0.0:8822":     false, // every interface
		"[::]:8822":        false,
		":8822":            false,
		"127.0.0.1:8822":   false, // loopback is this machine, not the lab
		"[::1]:8822":       false,
		"203.0.113.7:8822": false, // public (documentation) address
		"8.8.8.8:8822":     false,
		"deceptiond:8822":  false, // a hostname
		"":                 false, // no evidence listener
		"172.30.2.10":      false, // no port
	} {
		p := listenerPlan{evidenceAddr: addr}
		err := p.setFence("off")
		if (err == nil) != ok || p.unfenced != ok {
			t.Errorf("-mcp-addr %q: err %v, unfenced %v", addr, err, p.unfenced)
		}
	}
	p := listenerPlan{evidenceAddr: "172.30.8.10:8822", unfenced: true}
	if err := p.setFence("on"); err != nil || p.unfenced {
		t.Errorf("on: %v %v", err, p.unfenced)
	}
	for _, v := range []string{"", "OFF", "false", "0", "no"} {
		p := listenerPlan{evidenceAddr: "172.30.8.10:8822"}
		if err := p.setFence(v); err == nil || !strings.Contains(err.Error(), "on or off") || p.unfenced {
			t.Errorf("-mcp-fence=%q: %v", v, err)
		}
	}
}

// buildListeners passes the fence to the evidence listener, and never to
// the control listener.
func TestBuildListenersUnfencesOnlyTheEvidenceListener(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "evidence.jsonl")
	ev, err := evidence.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ev.Append(event.Event{At: time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC), Kind: event.KindSessionExec, Service: "ssh",
		SessionID: "s-1", RemoteAddr: "172.30.1.21:40000", Detail: map[string]string{"command": "echo synthetic"}}); err != nil {
		t.Fatal(err)
	}
	ev.Close()
	fs, err := finding.Open(filepath.Join(dir, "findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	for _, unfenced := range []bool{false, true} {
		plan := listenerPlan{evidenceAddr: "172.30.2.10:0", evidenceToken: tok("ev"), controlAddr: "127.0.0.1:0", controlToken: tok("ct"), unfenced: unfenced}
		evSrv, ctlSrv, err := buildListeners(plan, logPath, fs, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil || evSrv == nil || ctlSrv == nil {
			t.Fatalf("unfenced %v: buildListeners: %v", unfenced, err)
		}
		body := mcpCall(t, evSrv.Handler, tok("ev"), "get_session", `{"session_id":"s-1"}`)
		if strings.Contains(body, "BEGIN-UNTRUSTED-HONEYPOT-DATA") == unfenced || !strings.Contains(body, "echo synthetic") {
			t.Errorf("unfenced %v: get_session %s", unfenced, body)
		}
	}
}

// mcpCall opens a session on h and calls one tool, returning the response.
func mcpCall(t *testing.T, h http.Handler, token, tool, args string) string {
	t.Helper()
	post := func(sid, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		if sid != "" {
			r.Header.Set("Mcp-Session-Id", sid)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := post("", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
	sid := w.Header().Get("Mcp-Session-Id")
	if w.Code != 200 || sid == "" {
		t.Fatalf("initialize: %d", w.Code)
	}
	return post(sid, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`}}`).Body.String()
}

// The flags reach the plan: -mcp-fence is applied with the listeners, so a
// refused fence stops deceptiond before anything listens.
func TestSettleListenersAppliesTheFence(t *testing.T) {
	e := env(map[string]string{tokenEnv: tok("ev")})
	p, err := settleListeners("172.30.8.10:8822", "", "", "off", e)
	if err != nil || !p.unfenced || p.evidenceToken != tok("ev") {
		t.Errorf("off on the lab address: %+v %v", p, err)
	}
	if p, err := settleListeners("172.30.8.10:8822", "", "", "on", e); err != nil || p.unfenced {
		t.Errorf("on: %+v %v", p, err)
	}
	if _, err := settleListeners("0.0.0.0:8822", "", "", "off", e); err == nil {
		t.Error("off on a wildcard address was accepted")
	}
	if _, err := settleListeners("172.30.8.10:8822", "", "", "sometimes", e); err == nil {
		t.Error("an unknown fence value was accepted")
	}
	// The listeners' own refusals come first.
	if _, err := settleListeners("172.30.8.10:8822", "", "", "off", env(nil)); err == nil || !strings.Contains(err.Error(), tokenEnv) {
		t.Errorf("no token: %v", err)
	}
}
