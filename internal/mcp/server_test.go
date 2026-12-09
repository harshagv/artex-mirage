package mcp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/evidence"
)

const testToken = "test-token-not-a-real-secret"

// seedEvidence writes a log resembling a real SSH session and returns its path.
func seedEvidence(t *testing.T, extra ...event.Event) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "evidence.jsonl")
	store, err := evidence.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	base := time.Date(2026, 12, 8, 22, 16, 0, 0, time.UTC)
	events := []event.Event{
		{At: base, Kind: event.KindAuthAttempt, Service: "ssh", SessionID: "s-1", RemoteAddr: "198.51.100.9:40312",
			Detail: map[string]string{"method": "password", "user": "root", "password": "hunter2", "accepted": "false"}},
		{At: base.Add(time.Second), Kind: event.KindAuthAttempt, Service: "ssh", SessionID: "s-1", RemoteAddr: "198.51.100.9:40312",
			Detail: map[string]string{"method": "password", "user": "root", "password": "123456", "accepted": "true"}},
		{At: base.Add(2 * time.Second), Kind: event.KindSessionOpen, Service: "ssh", SessionID: "s-1", RemoteAddr: "198.51.100.9:40312",
			Detail: map[string]string{"user": "root", "client_version": "SSH-2.0-libssh2_1.9.0"}},
		{At: base.Add(3 * time.Second), Kind: event.KindSessionExec, Service: "ssh", SessionID: "s-1", RemoteAddr: "198.51.100.9:40312",
			Detail: map[string]string{"command": "cat /etc/passwd"}},
		{At: base.Add(4 * time.Second), Kind: event.KindSessionClose, Service: "ssh", SessionID: "s-1", RemoteAddr: "198.51.100.9:40312"},
		{At: base.Add(10 * time.Second), Kind: event.KindAuthAttempt, Service: "ssh", SessionID: "s-2", RemoteAddr: "203.0.113.7:51002",
			Detail: map[string]string{"method": "publickey", "user": "admin", "accepted": "false"}},
	}
	for _, ev := range append(events, extra...) {
		if _, err := store.Append(ev); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	return path
}

func newTestServer(t *testing.T, evidencePath string) *httptest.Server {
	t.Helper()
	ts, _ := newTestServerPair(t, evidencePath)
	return ts
}

// newTestServerPair also hands back the Server itself, for the few tests that
// need to reach past the HTTP surface into its session table.
func newTestServerPair(t *testing.T, evidencePath string) (*httptest.Server, *Server) {
	t.Helper()
	s, err := NewServer(Config{Token: testToken, EvidencePath: evidencePath})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return ts, s
}

// rpc performs one JSON-RPC call the way ARTEX's client does.
func rpc(t *testing.T, ts *httptest.Server, sessionID, method string, params any) (*http.Response, response) {
	t.Helper()
	return rpcAs(t, ts, testToken, sessionID, method, params)
}

// rpcAs is rpc with a chosen credential. Since P2 the role a call gets comes
// from its credential, so a test that exercises a role has to authenticate as
// one -- which is the property under test as much as it is plumbing.
func rpcAs(t *testing.T, ts *httptest.Server, token, sessionID, method string, params any) (*http.Response, response) {
	t.Helper()
	body := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method}
	if params != nil {
		body["params"] = params
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	req, err := http.NewRequest(http.MethodPost, ts.URL+"/mcp", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}

	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	var out response
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode %s response: %v", method, err)
		}
	}
	return resp, out
}

// handshake runs initialize and returns the negotiated session id.
func handshake(t *testing.T, ts *httptest.Server) (string, initializeResult) {
	t.Helper()
	return handshakeAs(t, ts, testToken)
}

func handshakeAs(t *testing.T, ts *httptest.Server, token string) (string, initializeResult) {
	t.Helper()
	resp, out := rpcAs(t, ts, token, "", "initialize", map[string]any{
		"protocolVersion": "2025-11-25",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "artex", "version": "test"},
	})
	if out.Error != nil {
		t.Fatalf("initialize error: %+v", out.Error)
	}
	var res initializeResult
	remarshal(t, out.Result, &res)
	return resp.Header.Get("Mcp-Session-Id"), res
}

func remarshal(t *testing.T, from any, into any) {
	t.Helper()
	raw, err := json.Marshal(from)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
}

// callTool invokes a tool and returns the concatenated text, as ARTEX does.
func callTool(t *testing.T, ts *httptest.Server, sid, name string, args any) (string, bool) {
	t.Helper()
	return callToolAs(t, ts, testToken, sid, name, args)
}

// callToolAs invokes a tool with a chosen credential.
func callToolAs(t *testing.T, ts *httptest.Server, token, sid, name string, args any) (string, bool) {
	t.Helper()
	_, out := rpcAs(t, ts, token, sid, "tools/call", map[string]any{"name": name, "arguments": args})
	if out.Error != nil {
		t.Fatalf("tools/call %s: JSON-RPC error %+v (ARTEX reads this as a transport failure)", name, out.Error)
	}
	var res toolResult
	remarshal(t, out.Result, &res)
	var text strings.Builder
	for _, blk := range res.Content {
		text.WriteString(blk.Text)
	}
	return text.String(), res.IsError
}

// --- the handshake ARTEX actually performs --------------------------------

func TestInitializeNegotiatesArtexVersion(t *testing.T) {
	ts := newTestServer(t, seedEvidence(t))
	sid, res := handshake(t, ts)

	if res.ProtocolVersion != "2025-11-25" {
		t.Errorf("protocolVersion = %q; want the version ARTEX offers first", res.ProtocolVersion)
	}
	if sid == "" {
		t.Error("no Mcp-Session-Id header; ARTEX echoes this back on later requests")
	}
	if res.Capabilities.Tools == nil {
		t.Error("tools capability not advertised")
	}
	if res.ServerInfo.Name == "" {
		t.Error("serverInfo.name is empty")
	}
}

func TestInitializeAcceptsArtexFallbackVersion(t *testing.T) {
	ts := newTestServer(t, seedEvidence(t))
	// ARTEX tries "2025-11-25" then "2025-06-18".
	_, out := rpc(t, ts, "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	if out.Error != nil {
		t.Fatalf("initialize with fallback version: %+v", out.Error)
	}
	var res initializeResult
	remarshal(t, out.Result, &res)
	if res.ProtocolVersion != "2025-06-18" {
		t.Errorf("protocolVersion = %q; want the offered fallback echoed back", res.ProtocolVersion)
	}
}

func TestInitializedNotificationGets202WithNoBody(t *testing.T) {
	ts := newTestServer(t, seedEvidence(t))
	sid, _ := handshake(t, ts)

	// A notification has no id. ARTEX sends this immediately after
	// initialize and does not parse a reply; a JSON body here would break it.
	raw := []byte(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Mcp-Session-Id", sid)

	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusAccepted {
		t.Errorf("status = %d; want 202 Accepted", resp.StatusCode)
	}
	body := make([]byte, 1)
	if n, _ := resp.Body.Read(body); n != 0 {
		t.Errorf("notification returned a body of at least %d byte(s); want none", n)
	}
}

func TestToolsListMatchesArtexExpectedShape(t *testing.T) {
	ts := newTestServer(t, seedEvidence(t))
	sid, _ := handshake(t, ts)

	_, out := rpc(t, ts, sid, "tools/list", map[string]any{})
	if out.Error != nil {
		t.Fatalf("tools/list: %+v", out.Error)
	}
	// ARTEX unmarshals exactly name, description and inputSchema.
	var res struct {
		Tools []struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			InputSchema map[string]any `json:"inputSchema"`
		} `json:"tools"`
	}
	remarshal(t, out.Result, &res)

	if len(res.Tools) == 0 {
		t.Fatal("no tools advertised")
	}
	want := map[string]bool{"list_sessions": false, "get_session": false, "verify_evidence": false}
	for _, tool := range res.Tools {
		if tool.Description == "" {
			t.Errorf("tool %q has no description; it becomes the agent's only guidance", tool.Name)
		}
		if tool.InputSchema == nil {
			t.Errorf("tool %q has no inputSchema", tool.Name)
		} else if tool.InputSchema["type"] != "object" {
			t.Errorf("tool %q inputSchema type = %v; want object", tool.Name, tool.InputSchema["type"])
		}
		if _, known := want[tool.Name]; known {
			want[tool.Name] = true
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("tool %q is missing", name)
		}
	}
}

func TestDeleteTearsDownSession(t *testing.T) {
	ts := newTestServer(t, seedEvidence(t))
	sid, _ := handshake(t, ts)

	req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("DELETE status = %d; want 204", resp.StatusCode)
	}

	// The 204 alone proves nothing: the id must stop working. Without this
	// check a server that never reads its own session map passes the test.
	reuse, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp",
		bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)))
	reuse.Header.Set("Authorization", "Bearer "+testToken)
	reuse.Header.Set("Content-Type", "application/json")
	reuse.Header.Set("Mcp-Session-Id", sid)
	after, err := ts.Client().Do(reuse)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer after.Body.Close()
	if after.StatusCode != http.StatusNotFound {
		t.Errorf("reusing a torn-down session id = %d; want 404", after.StatusCode)
	}
}

func TestUnknownSessionIDIsRefused(t *testing.T) {
	ts := newTestServer(t, seedEvidence(t))
	// A handshake happens first, so the server has issued an id; the one
	// used below is simply not among them.
	handshake(t, ts)

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp",
		bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", "never-issued-by-this-server")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d; want 404 for an id the server never issued", resp.StatusCode)
	}
}

func TestInitializeNeedsNoSessionID(t *testing.T) {
	// The id is issued by initialize, so requiring one there would make the
	// handshake impossible.
	ts := newTestServer(t, seedEvidence(t))
	sid, res := handshake(t, ts)
	if sid == "" {
		t.Error("initialize issued no session id")
	}
	if res.ProtocolVersion == "" {
		t.Error("initialize negotiated no protocol version")
	}
}

func TestRequestWithNoSessionHeaderStillWorks(t *testing.T) {
	// A client that does not echo the id is still authenticated by its token.
	ts := newTestServer(t, seedEvidence(t))
	handshake(t, ts)

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp",
		bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d; want 200 with no session header", resp.StatusCode)
	}
}

func TestExpiredSessionIsRefused(t *testing.T) {
	ts, srv := newTestServerPair(t, seedEvidence(t))
	sid, _ := handshake(t, ts)

	// Reach past the API to age the session, rather than sleeping out a TTL.
	srv.mu.Lock()
	srv.sessions[sid] = time.Now().Add(-time.Second)
	srv.mu.Unlock()

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp",
		bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Mcp-Session-Id", sid)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d; want 404 for an expired session", resp.StatusCode)
	}
}

// --- authentication -------------------------------------------------------

func TestUnauthenticatedRequestsAreRefused(t *testing.T) {
	ts := newTestServer(t, seedEvidence(t))
	raw := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)

	for _, tc := range []struct {
		name   string
		header string
	}{
		{"no header", ""},
		{"wrong token", "Bearer wrong-token-entirely-different"},
		{"empty bearer", "Bearer "},
		{"prefix of the real token", "Bearer test-token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			resp, err := ts.Client().Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("status = %d; want 401", resp.StatusCode)
			}
		})
	}
}

func TestBareTokenIsAccepted(t *testing.T) {
	// ARTEX passes the Authorization header verbatim from the MCP row's env
	// map, so an operator may configure it without the Bearer scheme.
	ts := newTestServer(t, seedEvidence(t))
	raw := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}`)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", testToken)

	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d; want 200 for a bare token", resp.StatusCode)
	}
}

func TestServerRefusesWeakOrMissingToken(t *testing.T) {
	path := seedEvidence(t)
	// This endpoint serves captured credentials; there is no unauthenticated
	// mode to misconfigure.
	if _, err := NewServer(Config{EvidencePath: path}); err == nil {
		t.Error("NewServer accepted an empty token")
	}
	if _, err := NewServer(Config{Token: "short", EvidencePath: path}); err == nil {
		t.Error("NewServer accepted a 5-character token")
	}
	if _, err := NewServer(Config{Token: testToken}); err == nil {
		t.Error("NewServer accepted a missing evidence path")
	}
}
