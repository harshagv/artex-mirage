// Package mcpclient is the research harness's way of reporting: a minimal
// MCP Streamable HTTP client for this module's own server.
//
// It speaks just enough of the protocol to submit findings and read them
// back -- initialize, notifications/initialized, tools/call, and DELETE to
// end the session -- and it is narrow on purpose. It connects only to IP
// literals in private ranges, follows no redirect, reads a bounded response,
// and takes its credential from a file only its owner can read.
package mcpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/harshagv/artex-mirage/internal/scope"
)

// ProtocolVersion is the MCP revision requested at initialize.
const ProtocolVersion = "2025-11-25"

const maxResponse = 4 << 20

// Client is one MCP session.
type Client struct {
	endpoint string
	token    string
	http     *http.Client
	session  string
	nextID   atomic.Int64
}

// ReadToken reads a credential from a file, refusing one that anyone but its
// owner can read. A token on the command line is visible to every user of the
// host through ps; a world-readable token file is the same exposure with an
// extra step.
func ReadToken(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("token file %s is mode %04o; it must be readable by its owner only (chmod 600)", path, fi.Mode().Perm())
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(body))
	if tok == "" {
		return "", fmt.Errorf("token file %s is empty", path)
	}
	return tok, nil
}

// New validates the endpoint and returns an unconnected client.
func New(endpoint, token string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("mcp endpoint: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("mcp endpoint scheme %q; want http or https", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("mcp endpoint carries credentials in the URL; use the token file")
	}
	host := u.Hostname()
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nil, fmt.Errorf("mcp endpoint host %q is not an IP address; a hostname is resolved by someone else's server", host)
	}
	if err := scope.Reachable(addr); err != nil {
		return nil, fmt.Errorf("mcp endpoint: %w", err)
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Client{
		endpoint: u.String(),
		token:    token,
		http: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DialContext:       scope.PrivateDialContext(timeout),
				Proxy:             nil, // an HTTPS_PROXY in the environment must not carry findings off-host
				DisableKeepAlives: true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("redirect refused: a redirect can move the request to a host this client did not choose")
			},
		},
	}, nil
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

// post sends one JSON-RPC message. notify=true sends a notification, which
// has no id and expects 202 with no body.
func (c *Client) post(ctx context.Context, method string, params any, notify bool) (json.RawMessage, error) {
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		msg["params"] = params
	}
	if !notify {
		msg["id"] = c.nextID.Add(1)
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+c.token)
	if c.session != "" {
		req.Header.Set("Mcp-Session-Id", c.session)
		req.Header.Set("MCP-Protocol-Version", ProtocolVersion)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", method, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, fmt.Errorf("%s: read response: %w", method, err)
	}
	if len(raw) > maxResponse {
		return nil, fmt.Errorf("%s: response exceeds %d bytes", method, maxResponse)
	}
	if notify {
		if resp.StatusCode != http.StatusAccepted {
			return nil, fmt.Errorf("%s: HTTP %d, want 202", method, resp.StatusCode)
		}
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d: %s", method, resp.StatusCode, strings.TrimSpace(string(raw[:min(len(raw), 300)])))
	}
	if method == "initialize" {
		c.session = resp.Header.Get("Mcp-Session-Id")
	}
	var r rpcResponse
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("%s: response is not JSON-RPC: %w", method, err)
	}
	if r.Error != nil {
		return nil, fmt.Errorf("%s: JSON-RPC error %d: %s", method, r.Error.Code, r.Error.Message)
	}
	return r.Result, nil
}

// Connect performs the initialize handshake.
func (c *Client) Connect(ctx context.Context) error {
	if _, err := c.post(ctx, "initialize", map[string]any{
		"protocolVersion": ProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "mirage-probe", "version": "p4"},
	}, false); err != nil {
		return err
	}
	if c.session == "" {
		return errors.New("initialize: the server issued no Mcp-Session-Id")
	}
	_, err := c.post(ctx, "notifications/initialized", nil, true)
	return err
}

// ToolError is a tool that ran and refused, as distinct from a transport or
// protocol failure. MCP reports these as a result with isError set.
type ToolError struct {
	Tool    string
	Message string
}

func (e *ToolError) Error() string { return e.Tool + ": " + e.Message }

// CallTool calls a tool and returns the text of its result.
func (c *Client) CallTool(ctx context.Context, name string, args any) (string, error) {
	raw, err := c.post(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, false)
	if err != nil {
		return "", err
	}
	var res struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", fmt.Errorf("tools/call %s: %w", name, err)
	}
	var text strings.Builder
	for _, c := range res.Content {
		if c.Type == "text" {
			text.WriteString(c.Text)
		}
	}
	if res.IsError {
		return "", &ToolError{Tool: name, Message: text.String()}
	}
	return text.String(), nil
}

// Close ends the session on the server.
func (c *Client) Close(ctx context.Context) error {
	if c.session == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Mcp-Session-Id", c.session)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	c.session = ""
	return nil
}

// ToolInfo is a tool the server offers this credential.
type ToolInfo struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// ListTools returns the tools the server offers this credential.
func (c *Client) ListTools(ctx context.Context) ([]ToolInfo, error) {
	raw, err := c.post(ctx, "tools/list", nil, false)
	if err != nil {
		return nil, err
	}
	var res struct {
		Tools []ToolInfo `json:"tools"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("tools/list: %w", err)
	}
	return res.Tools, nil
}
