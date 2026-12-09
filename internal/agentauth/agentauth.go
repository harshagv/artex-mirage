// Package agentauth holds per-agent credentials for the MCP endpoint.
//
// P1b enforced the separation of duties against the *role* on a tool call, and
// the role arrived in the call's arguments. That made every guarantee
// conditional on the caller telling the truth about who it was: a single
// bearer token authenticated the ARTEX deployment, not the agent inside it, so
// a compromised ARTEX — or one misbehaving agent with the shared token — could
// claim role "qa" and pass its own verification.
//
// This package closes that. Each agent gets its own credential, the server
// derives the role from the credential rather than from the request body, and
// the finding log records which agent acted, not merely which role.
//
// What it does not do: an agent that leaks its own token is indistinguishable
// from the thief. Per-agent credentials bound the damage to one role, they do
// not eliminate it. Rotation is therefore part of the design, not an
// afterthought — see Revoke and Rotate.
package agentauth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/harshagv/artex-mirage/internal/teams"
)

// TokenPrefix marks a credential so a leaked string is recognisable in a log
// or a paste. Secret scanners key off fixed prefixes; a bare base64 blob is
// invisible to them.
const TokenPrefix = "mirage-agent-"

// tokenBytes is the entropy behind a credential. 32 bytes is far past the
// point where guessing is the attacker's best move.
const tokenBytes = 32

// Kind distinguishes how a request authenticated.
type Kind string

const (
	// KindAgent is a per-agent credential: the role is the credential's.
	KindAgent Kind = "agent"

	// KindDeployment is the operator's deployment-wide token. It carries the
	// operator role and nothing else, because the operator is a human running
	// the daemon rather than one of the three teams.
	KindDeployment Kind = "deployment"
)

// Principal is an authenticated caller. The role here is established by the
// credential, never by the request body — that distinction is the whole point
// of this package.
type Principal struct {
	Kind    Kind
	AgentID string
	Role    teams.Role
}

// String renders a principal for a log line. It can never contain a secret,
// because a Principal never holds one.
func (p Principal) String() string {
	if p.AgentID == "" {
		return fmt.Sprintf("%s/%s", p.Kind, p.Role)
	}
	return fmt.Sprintf("%s/%s/%s", p.Kind, p.Role, p.AgentID)
}

// Credential is one agent's entry in the registry. The token itself is not
// here and is not recoverable: only its SHA-256 digest is stored, so a stolen
// registry file yields no usable credential.
//
// SHA-256 rather than a password KDF is deliberate. A KDF buys resistance to
// guessing low-entropy secrets; these are 256 bits of rand. There is nothing
// to guess, so the cost of bcrypt would buy nothing and would be paid on every
// request.
type Credential struct {
	AgentID   string     `json:"agent_id"`
	Role      teams.Role `json:"role"`
	Digest    string     `json:"token_sha256"`
	Created   time.Time  `json:"created"`
	Revoked   bool       `json:"revoked,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	Note      string     `json:"note,omitempty"`
}

// Registry is a set of agent credentials, persisted as JSON.
//
// The file is the source of truth, not this struct. Credential administration
// happens in a separate process -- `deceptiond -revoke-agent` is run by an
// operator while the daemon is serving -- so a registry that trusted its own
// memory would ignore a revocation until the next restart. It would do that
// silently, and the one moment an operator needs revocation to work is during
// an incident. So Lookup checks whether the file changed and reloads it.
//
// This was a real defect, not a hypothetical: the first version cached, the
// CLI printed "it will be refused from the next request", and the revoked
// token kept authenticating against the running daemon.
type Registry struct {
	path string

	mu    sync.RWMutex
	creds []Credential

	// stamp identifies the file contents last loaded, so a change made by
	// another process is noticed.
	stamp fileStamp
}

// fileStamp is the cheap identity of a file: enough to notice a replacement
// without reading it. Size is included because a same-size rewrite within the
// filesystem's timestamp granularity is otherwise invisible.
type fileStamp struct {
	modTime time.Time
	size    int64
	missing bool
}

func stampOf(path string) fileStamp {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{missing: true}
	}
	return fileStamp{modTime: fi.ModTime(), size: fi.Size()}
}

type registryFile struct {
	Version     int          `json:"version"`
	Credentials []Credential `json:"credentials"`
}

// ErrNoSuchAgent is returned when an agent id is not in the registry.
var ErrNoSuchAgent = errors.New("agentauth: no such agent")

// Digest returns the stored form of a token.
func Digest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NewToken mints a credential secret. The caller is responsible for showing it
// to the operator exactly once; nothing in this package can recover it.
func NewToken() (string, error) {
	buf := make([]byte, tokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("agentauth: read random: %w", err)
	}
	return TokenPrefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// Load reads a registry. A missing file is an empty registry, so a deployment
// can be brought up before any agent exists.
func Load(path string) (*Registry, error) {
	creds, stamp, err := readFile(path)
	if err != nil {
		return nil, err
	}
	return &Registry{path: path, creds: creds, stamp: stamp}, nil
}

// readFile parses a registry file and returns its credentials with the stamp
// of the contents read.
//
// It is separate from Load because reloading must not go through Load: a
// reload has to install the credentials and their stamp together, under the
// registry's lock, and a function that allocates a new Registry cannot do
// that.
func readFile(path string) ([]Credential, fileStamp, error) {
	// Stamped before the read: if the file is replaced between the two, the
	// stamp belongs to the older contents and the next check reloads. The
	// other order could cache a stamp that matches contents never read.
	stamp := stampOf(path)
	body, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, stampOf(path), nil
		}
		return nil, fileStamp{}, fmt.Errorf("agentauth: read %s: %w", path, err)
	}
	var f registryFile
	if err := json.Unmarshal(body, &f); err != nil {
		return nil, fileStamp{}, fmt.Errorf("agentauth: parse %s: %w", path, err)
	}
	if f.Version != 0 && f.Version != 1 {
		return nil, fileStamp{}, fmt.Errorf("agentauth: %s is version %d, which this build does not understand", path, f.Version)
	}
	seen := map[string]bool{}
	for i, c := range f.Credentials {
		switch {
		case c.AgentID == "":
			return nil, fileStamp{}, fmt.Errorf("agentauth: %s credential %d has no agent_id", path, i)
		case seen[c.AgentID]:
			return nil, fileStamp{}, fmt.Errorf("agentauth: %s lists agent %q twice", path, c.AgentID)
		case !teams.ValidRole(c.Role):
			return nil, fileStamp{}, fmt.Errorf("agentauth: %s agent %q has unknown role %q", path, c.AgentID, c.Role)
		case len(c.Digest) != 64:
			return nil, fileStamp{}, fmt.Errorf("agentauth: %s agent %q has a malformed token digest", path, c.AgentID)
		}
		if _, err := hex.DecodeString(c.Digest); err != nil {
			return nil, fileStamp{}, fmt.Errorf("agentauth: %s agent %q has a non-hex token digest", path, c.AgentID)
		}
		seen[c.AgentID] = true
	}
	return f.Credentials, stamp, nil
}

// reloadIfChanged re-reads the registry when the file has changed.
//
// The whole check-and-install runs under the write lock, and saveLocked
// refreshes the stamp after writing. Neither is incidental. With the read done
// outside the lock, and a stamp left stale after a write, every write makes the
// file look foreign, the reload runs constantly, and a snapshot read before a
// change gets installed after it. Measured on that combination:
//
//   - of 400 credentials issued concurrently, 89 to 113 survived in memory;
//   - a credential authenticated 4 to 11 times *after* Revoke returned,
//     because a stale snapshot undid the revocation.
//
// The second is the one that matters. The whole point of this package is that
// an operator can revoke a leaked credential during an incident, and a
// revocation that can be undone by concurrent traffic is not a revocation.
// TestConcurrentAddAndLookupLosesNothing and
// TestARevocationIsNeverUndoneByAConcurrentLookup both fail on that variant.
//
// Holding the write lock across a stat and an occasional read serialises
// lookups. At this scale -- a handful of agents, not a web tier -- that is the
// right trade for a credential check that cannot go backwards.
//
// A failed reload keeps the credentials already in memory. Refusing every
// agent because a file is briefly unreadable would turn a transient problem
// into an outage, and saveLocked replaces the file by rename, so a reader sees
// either the whole old file or the whole new one -- never a partial write.
func (r *Registry) reloadIfChanged() {
	if r.path == "" {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	now := stampOf(r.path)
	if now == r.stamp {
		return
	}
	creds, stamp, err := readFile(r.path)
	if err != nil {
		// The daemon's own startup already validated this file; a parse
		// failure here means somebody has just written a bad one.
		return
	}
	r.creds = creds
	r.stamp = stamp
}

// Path reports where the registry is persisted.
func (r *Registry) Path() string { return r.path }

// Lookup resolves a presented token to a principal.
//
// It compares against every credential and accumulates the result rather than
// returning on the first match, so the time taken does not reveal where in the
// file a credential sits — or, for a token that matches nothing, how many
// credentials exist.
func (r *Registry) Lookup(token string) (Principal, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return Principal{}, false
	}
	r.reloadIfChanged()
	want := []byte(Digest(token))

	r.mu.RLock()
	defer r.mu.RUnlock()

	match := -1
	for i, c := range r.creds {
		eq := subtle.ConstantTimeCompare([]byte(c.Digest), want)
		if c.Revoked {
			// A revoked credential must not authenticate. Comparing anyway
			// keeps the work uniform; the result is simply never selected.
			eq = 0
		}
		match = subtle.ConstantTimeSelect(eq, i, match)
	}
	if match < 0 {
		return Principal{}, false
	}
	c := r.creds[match]
	return Principal{Kind: KindAgent, AgentID: c.AgentID, Role: c.Role}, true
}

// Add mints a credential for a role and persists it. It returns the agent id
// and the secret; the secret is returned once and never stored.
func (r *Registry) Add(role teams.Role, note string) (string, string, error) {
	if !teams.ValidRole(role) {
		return "", "", fmt.Errorf("agentauth: unknown role %q", role)
	}
	token, err := NewToken()
	if err != nil {
		return "", "", err
	}

	// Pick up anything another process wrote, so this Add extends the current
	// file rather than overwriting it with a stale view.
	r.reloadIfChanged()

	r.mu.Lock()
	defer r.mu.Unlock()

	id := r.nextIDLocked(role)
	r.creds = append(r.creds, Credential{
		AgentID: id,
		Role:    role,
		Digest:  Digest(token),
		Created: time.Now().UTC(),
		Note:    note,
	})
	if err := r.saveLocked(); err != nil {
		// Do not hand back a token the registry does not know about: it would
		// look valid to the operator and be refused by the server.
		r.creds = r.creds[:len(r.creds)-1]
		return "", "", err
	}
	return id, token, nil
}

// nextIDLocked names agents after their role, so a log line says what the
// agent was for without a lookup: research-1, qa-2, and so on. Numbers are
// never reused, including across revocations, because an audit trail that
// reuses identifiers is not one.
func (r *Registry) nextIDLocked(role teams.Role) string {
	n := 0
	for _, c := range r.creds {
		if c.Role == role {
			n++
		}
	}
	for {
		n++
		id := fmt.Sprintf("%s-%d", role, n)
		taken := false
		for _, c := range r.creds {
			if c.AgentID == id {
				taken = true
				break
			}
		}
		if !taken {
			return id
		}
	}
}

// Revoke marks a credential unusable. The entry stays in the file: the record
// that an agent existed and was revoked is worth more than a tidy file.
func (r *Registry) Revoke(agentID string) error {
	r.reloadIfChanged()

	r.mu.Lock()
	defer r.mu.Unlock()

	for i := range r.creds {
		if r.creds[i].AgentID != agentID {
			continue
		}
		if r.creds[i].Revoked {
			return nil
		}
		now := time.Now().UTC()
		r.creds[i].Revoked = true
		r.creds[i].RevokedAt = &now
		return r.saveLocked()
	}
	return fmt.Errorf("%w: %s", ErrNoSuchAgent, agentID)
}

// Rotate revokes an agent's credential and issues a fresh one for the same
// role, returning the new agent id and secret. Rotation is a first-class
// operation because the realistic incident is a leaked agent token, and an
// operator who has to improvise a response will instead do nothing.
func (r *Registry) Rotate(agentID string) (string, string, error) {
	r.reloadIfChanged()

	r.mu.RLock()
	var role teams.Role
	found := false
	for _, c := range r.creds {
		if c.AgentID == agentID {
			role, found = c.Role, true
			break
		}
	}
	r.mu.RUnlock()
	if !found {
		return "", "", fmt.Errorf("%w: %s", ErrNoSuchAgent, agentID)
	}
	if err := r.Revoke(agentID); err != nil {
		return "", "", err
	}
	return r.Add(role, "rotated from "+agentID)
}

// List returns the credentials, newest last, with no secrets in them.
func (r *Registry) List() []Credential {
	r.reloadIfChanged()

	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]Credential, len(r.creds))
	copy(out, r.creds)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// Active reports how many credentials can currently authenticate.
func (r *Registry) Active() int {
	r.reloadIfChanged()
	r.mu.RLock()
	defer r.mu.RUnlock()

	n := 0
	for _, c := range r.creds {
		if !c.Revoked {
			n++
		}
	}
	return n
}

// RolesPresent reports which roles have at least one usable credential, so a
// daemon can say at startup which teams can actually act.
func (r *Registry) RolesPresent() []teams.Role {
	r.reloadIfChanged()
	r.mu.RLock()
	defer r.mu.RUnlock()

	seen := map[teams.Role]bool{}
	for _, c := range r.creds {
		if !c.Revoked {
			seen[c.Role] = true
		}
	}
	out := make([]teams.Role, 0, len(seen))
	for _, role := range teams.AllRoles {
		if seen[role] {
			out = append(out, role)
		}
	}
	return out
}

// saveLocked writes the registry atomically, 0600. The file is a set of
// authenticators: a partial write would lock every agent out, and a
// world-readable one would hand an attacker the ability to forge a role.
func (r *Registry) saveLocked() error {
	if r.path == "" {
		return errors.New("agentauth: registry has no path; it cannot be saved")
	}
	body, err := json.MarshalIndent(registryFile{Version: 1, Credentials: r.creds}, "", "  ")
	if err != nil {
		return fmt.Errorf("agentauth: encode registry: %w", err)
	}
	body = append(body, '\n')

	dir := filepath.Dir(r.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("agentauth: create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".agents-*.tmp")
	if err != nil {
		return fmt.Errorf("agentauth: create temp in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("agentauth: chmod temp: %w", err)
	}
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return fmt.Errorf("agentauth: write temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("agentauth: sync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("agentauth: close temp: %w", err)
	}
	if err := os.Rename(tmpName, r.path); err != nil {
		return fmt.Errorf("agentauth: replace %s: %w", r.path, err)
	}
	r.stamp = stampOf(r.path)
	return nil
}
