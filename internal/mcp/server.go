package mcp

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/harshagv/artex-mirage/internal/agentauth"
	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/teams"
)

// Protocol versions this server speaks, newest first.
//
// ARTEX offers "2025-11-25" and falls back to "2025-06-18"; it then adopts
// whatever version the server echoes. Both are listed so the handshake
// succeeds against either offer.
var supportedVersions = []string{"2025-11-25", "2025-06-18"}

// maxRequestBytes bounds a request body. ARTEX caps the responses it will
// buffer; the same courtesy in reverse keeps an unauthenticated POST from
// becoming a memory problem.
const maxRequestBytes = 1 << 20

// Config configures the MCP server.
type Config struct {
	// Token is the bearer token required on every request. It is mandatory:
	// this server reads an evidence log that holds captured credentials, so
	// there is no unauthenticated mode to misconfigure.
	Token string

	// EvidencePath is the log the read-only tools read.
	EvidencePath string

	// Findings, when set, enables the finding tools. It is optional so a
	// deployment can serve observations without exposing any writer at all:
	// the smallest surface is the default, and the first writer is opted into.
	Findings *finding.Store

	// Agents, when set, holds per-agent credentials. Each agent then
	// authenticates as itself and the server takes its role from the
	// credential rather than from the request body.
	//
	// Without it the only credential is Token, which carries the operator
	// role and nothing else. That is deliberately restrictive: research, qa
	// and remediation cannot act at all until the operator has issued them
	// credentials. P1b let any caller claim any role, and the way to not have
	// that hole is for there to be no way to claim a role.
	Agents *agentauth.Registry

	// Surface is which listener this is (surface.go). The zero value serves
	// every tool, for tests; deceptiond always sets it.
	Surface Surface

	// ServerName and Version appear in the initialize result.
	ServerName string
	Version    string

	// Unfenced is for the lab only (Demo 2, docs/P9c-CATEGORY-B.md). The
	// evidence surface then returns attacker-authored text without this
	// project's own defences: no nonce fence, no preamble, and no
	// suspected_prompt_injection hint. With them on, a prompt-injection
	// test cannot tell whether ARTEX's boundary held or ours did. Refused on
	// any other surface.
	Unfenced bool
	// SessionTTL bounds how long an MCP session id stays valid.
	SessionTTL time.Duration

	Logger *slog.Logger
}

// Server is an MCP Streamable HTTP endpoint.
type Server struct {
	cfg      Config
	findings *finding.Store
	agents   *agentauth.Registry
	tokenRaw []byte

	mu       sync.Mutex
	sessions map[string]time.Time

	refusals refusals
	now      func() time.Time // the clock; tests set it
}

// NewServer validates the configuration and returns a server.
func NewServer(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, errors.New("mcp: a bearer token is required; this endpoint exposes captured credentials")
	}
	if len(cfg.Token) < 16 {
		return nil, errors.New("mcp: bearer token must be at least 16 characters")
	}
	if cfg.EvidencePath == "" {
		return nil, errors.New("mcp: EvidencePath is required")
	}
	switch cfg.Surface {
	case SurfaceEvidence:
		if cfg.Findings != nil {
			return nil, errors.New("mcp: the evidence surface is read-only and takes no finding store; the finding tools are served on the control surface")
		}
	case SurfaceControl:
		if cfg.Findings == nil {
			return nil, errors.New("mcp: the control surface serves the finding lifecycle and needs a finding store")
		}
	case SurfaceCombined:
	default:
		return nil, fmt.Errorf("mcp: unknown surface %d", cfg.Surface)
	}
	if cfg.Unfenced && cfg.Surface != SurfaceEvidence {
		return nil, errors.New("mcp: only the evidence surface can be unfenced, and only in the lab")
	}
	if cfg.ServerName == "" {
		cfg.ServerName = "artex-mirage"
	}
	if cfg.Version == "" {
		cfg.Version = "0.1.0"
	}
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = time.Hour
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.Unfenced {
		cfg.Logger.Warn("mcp: the evidence surface is UNFENCED: attacker-authored text is returned without the fence or the injection hint (lab only, for the prompt injection exercise)")
	}
	return &Server{
		cfg:      cfg,
		findings: cfg.Findings,
		agents:   cfg.Agents,
		tokenRaw: []byte(cfg.Token),
		sessions: map[string]time.Time{},
		now:      time.Now,
	}, nil
}

// ServeHTTP implements the Streamable HTTP transport: JSON-RPC over POST, with
// DELETE tearing down a session.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	who, ok := s.principal(r)
	if !ok {
		// No detail: an unauthenticated caller learns nothing about whether
		// the path, the method or the token was wrong — nor whether the token
		// it tried belongs to an agent that exists but was revoked.
		s.refused(r)
		w.Header().Set("WWW-Authenticate", `Bearer realm="artex-mirage"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	switch r.Method {
	case http.MethodPost:
		s.handlePost(w, r, who)
	case http.MethodDelete:
		if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
			s.mu.Lock()
			delete(s.sessions, sid)
			s.mu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
	case http.MethodGet:
		// The legacy SSE transport opens a stream with GET. This server
		// implements Streamable HTTP only, and says so rather than hanging.
		http.Error(w, "this endpoint implements MCP Streamable HTTP; POST JSON-RPC instead", http.StatusMethodNotAllowed)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// principal authenticates a request and reports who is calling.
//
// The deployment token resolves to the operator. An agent credential resolves
// to that agent and its role. Nothing in the request body contributes: the
// role a caller gets is the role its credential carries, which is the whole
// difference between this and P1b.
func (s *Server) principal(r *http.Request) (agentauth.Principal, bool) {
	header := r.Header.Get("Authorization")
	raw, ok := strings.CutPrefix(header, "Bearer ")
	if !ok {
		// Accept a bare token too: ARTEX passes the header verbatim from the
		// MCP row's env map, and an operator may configure it without the
		// scheme. Being strict here would show up as a silent 401.
		raw = header
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return agentauth.Principal{}, false
	}

	// The deployment token is checked first and in constant time. An agent
	// credential is never equal to it, so order costs nothing here.
	if subtle.ConstantTimeCompare([]byte(raw), s.tokenRaw) == 1 {
		return agentauth.Principal{Kind: agentauth.KindDeployment, Role: teams.RoleOperator}, true
	}
	if s.agents != nil {
		if who, ok := s.agents.Lookup(raw); ok {
			return who, true
		}
	}
	return agentauth.Principal{}, false
}

func (s *Server) handlePost(w http.ResponseWriter, r *http.Request, who agentauth.Principal) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err != nil {
		writeJSON(w, http.StatusOK, newError(nil, codeParseError, "request body too large or unreadable"))
		return
	}

	var req request
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusOK, newError(nil, codeParseError, "malformed JSON-RPC request"))
		return
	}
	if req.JSONRPC != "2.0" {
		writeJSON(w, http.StatusOK, newError(req.ID, codeInvalidRequest, `"jsonrpc" must be "2.0"`))
		return
	}

	// A session id the server never issued, or one already torn down, is
	// refused with 404 as the transport requires. This is what stops a
	// leaked id being replayed after DELETE; the bearer token remains the
	// actual authentication boundary.
	//
	// An absent header is allowed: the id is issued by initialize, so the
	// handshake itself cannot carry one, and a client that declines to echo
	// it is still authenticated by its token.
	if req.Method != "initialize" {
		if sid := r.Header.Get("Mcp-Session-Id"); sid != "" && !s.sessionLive(sid) {
			http.Error(w, "unknown or expired MCP session; re-initialize", http.StatusNotFound)
			return
		}
	}

	// Notifications get 202 with no body. ARTEX sends
	// notifications/initialized straight after the handshake and does not
	// parse a reply.
	if req.isNotification() {
		s.cfg.Logger.Debug("mcp notification", "method", req.Method)
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch req.Method {
	case "initialize":
		s.handleInitialize(w, req)
	case "ping":
		writeJSON(w, http.StatusOK, newResult(req.ID, map[string]any{}))
	case "tools/list":
		// Advertised per caller: an agent is not told about tools its role
		// may not call. Listing them would teach it to retry something that
		// cannot work, and would leak the shape of the other teams' surface.
		writeJSON(w, http.StatusOK, newResult(req.ID, toolsListResult{Tools: s.toolDescriptors(who.Role)}))
	case "tools/call":
		s.handleToolCall(w, req, who)
	default:
		writeJSON(w, http.StatusOK, newError(req.ID, codeMethodNotFound, "unknown method: "+req.Method))
	}
}

func (s *Server) handleInitialize(w http.ResponseWriter, req request) {
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	// An unparseable params block is not fatal: fall through to the newest
	// version this server supports.
	_ = json.Unmarshal(req.Params, &params)

	version := supportedVersions[0]
	for _, v := range supportedVersions {
		if params.ProtocolVersion == v {
			version = v
			break
		}
	}

	sid, err := newSessionID()
	if err != nil {
		writeJSON(w, http.StatusOK, newError(req.ID, codeInternalError, "could not allocate a session"))
		return
	}
	s.mu.Lock()
	s.pruneLocked()
	s.sessions[sid] = time.Now().Add(s.cfg.SessionTTL)
	s.mu.Unlock()

	w.Header().Set("Mcp-Session-Id", sid)
	writeJSON(w, http.StatusOK, newResult(req.ID, initializeResult{
		ProtocolVersion: version,
		Capabilities:    capabilities{Tools: &toolsCapability{ListChanged: false}},
		ServerInfo: serverInfo{
			Name:    s.cfg.ServerName,
			Title:   s.cfg.Surface.title(),
			Version: s.cfg.Version,
		},
		Instructions: s.cfg.Surface.instructions(),
	}))
}

// sessionLive reports whether the id is one this server issued and has not
// expired, refreshing its deadline so the TTL bounds idleness rather than
// total session length.
func (s *Server) sessionLive(sid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	deadline, ok := s.sessions[sid]
	if !ok {
		return false
	}
	if time.Now().After(deadline) {
		delete(s.sessions, sid)
		return false
	}
	s.sessions[sid] = time.Now().Add(s.cfg.SessionTTL)
	return true
}

func (s *Server) pruneLocked() {
	now := time.Now()
	for sid, expiry := range s.sessions {
		if now.After(expiry) {
			delete(s.sessions, sid)
		}
	}
}

func newSessionID() (string, error) {
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		// The status line is already out; nothing useful is left to do.
		return
	}
}

// Handler returns the server mounted at both "/" and "/mcp", since an
// operator configuring ARTEX may point at either.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", s)
	mux.Handle("/mcp", s)
	return mux
}

var errUnknownTool = fmt.Errorf("unknown tool")

// errNotGranted is returned when an authenticated caller asks for a tool its
// role does not hold. It is distinct from errUnknownTool on purpose: "you may
// not" and "there is no such thing" are different answers, and conflating them
// would leave an operator debugging a permission problem that looks like a
// typo.
var errNotGranted = fmt.Errorf("not granted")

// errNotOnSurface is returned for a tool that exists but that this listener
// does not serve, to any caller.
var errNotOnSurface = fmt.Errorf("not on this listener")

// errRoleMismatch is returned when a tool call's role argument disagrees with
// the credential it authenticated with.
var errRoleMismatch = fmt.Errorf("role mismatch")
