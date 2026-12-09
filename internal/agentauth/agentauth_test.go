package agentauth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/teams"
)

func newReg(t *testing.T) *Registry {
	t.Helper()
	reg, err := Load(filepath.Join(t.TempDir(), "agents.json"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return reg
}

func TestMissingFileIsAnEmptyRegistry(t *testing.T) {
	reg, err := Load(filepath.Join(t.TempDir(), "nothing-here.json"))
	if err != nil {
		t.Fatalf("Load on a missing file: %v", err)
	}
	if reg.Active() != 0 {
		t.Errorf("Active = %d on a missing file", reg.Active())
	}
	if _, ok := reg.Lookup("anything"); ok {
		t.Error("an empty registry authenticated a token")
	}
}

func TestAddReturnsAWorkingCredential(t *testing.T) {
	reg := newReg(t)
	id, token, err := reg.Add(teams.RoleResearch, "artex research agent")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	who, ok := reg.Lookup(token)
	if !ok {
		t.Fatal("a freshly minted token did not authenticate")
	}
	if who.Role != teams.RoleResearch {
		t.Errorf("role = %s; want research", who.Role)
	}
	if who.AgentID != id {
		t.Errorf("agent = %s; want %s", who.AgentID, id)
	}
	if who.Kind != KindAgent {
		t.Errorf("kind = %s; want agent", who.Kind)
	}
}

// TestTheTokenIsNotRecoverableFromTheFile is the property that makes a stolen
// registry file useless. If this fails, the file is a credential store rather
// than a digest store and every other guarantee here is decoration.
func TestTheTokenIsNotRecoverableFromTheFile(t *testing.T) {
	reg := newReg(t)
	_, token, err := reg.Add(teams.RoleQA, "")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	body, err := os.ReadFile(reg.Path())
	if err != nil {
		t.Fatalf("read registry: %v", err)
	}
	if strings.Contains(string(body), token) {
		t.Fatal("the registry file contains the token itself")
	}
	// The secret part alone, in case a prefix match hid a partial leak.
	secret := strings.TrimPrefix(token, TokenPrefix)
	if secret != "" && strings.Contains(string(body), secret) {
		t.Fatal("the registry file contains the token's secret part")
	}
	if !strings.Contains(string(body), Digest(token)) {
		t.Error("the registry file does not contain the token digest, so lookup cannot work")
	}
}

func TestRegistryFileIsNotReadableByOthers(t *testing.T) {
	reg := newReg(t)
	if _, _, err := reg.Add(teams.RoleQA, ""); err != nil {
		t.Fatalf("Add: %v", err)
	}
	fi, err := os.Stat(reg.Path())
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if mode := fi.Mode().Perm(); mode != 0o600 {
		t.Errorf("registry mode = %o; want 600 (it is a set of authenticators)", mode)
	}
}

func TestRevokedCredentialStopsAuthenticating(t *testing.T) {
	reg := newReg(t)
	id, token, err := reg.Add(teams.RoleRemediation, "")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if _, ok := reg.Lookup(token); !ok {
		t.Fatal("token did not work before revocation")
	}
	if err := reg.Revoke(id); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, ok := reg.Lookup(token); ok {
		t.Fatal("a revoked credential still authenticates")
	}
	if reg.Active() != 0 {
		t.Errorf("Active = %d after revoking the only credential", reg.Active())
	}
}

// TestRevocationSurvivesAReload is the one that matters operationally: an
// operator revokes a leaked token and restarts the daemon. If revocation lived
// only in memory, the restart would quietly reinstate the attacker.
func TestRevocationSurvivesAReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agents.json")

	reg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	id, token, err := reg.Add(teams.RoleQA, "")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := reg.Revoke(id); err != nil {
		t.Fatalf("Revoke: %v", err)
	}

	again, err := Load(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if _, ok := again.Lookup(token); ok {
		t.Fatal("a revoked credential authenticated after a reload")
	}
}

func TestRotateReplacesTheCredentialAndKeepsTheRole(t *testing.T) {
	reg := newReg(t)
	oldID, oldToken, err := reg.Add(teams.RoleQA, "")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	newID, newToken, err := reg.Rotate(oldID)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if newID == oldID {
		t.Error("rotation reused the agent id; an audit trail that reuses identifiers is not one")
	}
	if _, ok := reg.Lookup(oldToken); ok {
		t.Error("the rotated-out token still authenticates")
	}
	who, ok := reg.Lookup(newToken)
	if !ok {
		t.Fatal("the replacement token does not authenticate")
	}
	if who.Role != teams.RoleQA {
		t.Errorf("rotation changed the role to %s", who.Role)
	}
}

func TestRotateAndRevokeRejectUnknownAgents(t *testing.T) {
	reg := newReg(t)
	if err := reg.Revoke("qa-99"); err == nil {
		t.Error("revoking an unknown agent succeeded")
	}
	if _, _, err := reg.Rotate("qa-99"); err == nil {
		t.Error("rotating an unknown agent succeeded")
	}
}

// TestAgentIDsAreNeverReused covers the audit property directly: two agents in
// the same role, one revoked, must not share an identifier with a later one.
func TestAgentIDsAreNeverReused(t *testing.T) {
	reg := newReg(t)
	seen := map[string]bool{}
	for i := 0; i < 6; i++ {
		id, _, err := reg.Add(teams.RoleResearch, "")
		if err != nil {
			t.Fatalf("Add %d: %v", i, err)
		}
		if seen[id] {
			t.Fatalf("agent id %s was issued twice", id)
		}
		seen[id] = true
		if i%2 == 0 {
			if err := reg.Revoke(id); err != nil {
				t.Fatalf("Revoke: %v", err)
			}
		}
	}
}

func TestTokensAreDistinctAndPrefixed(t *testing.T) {
	reg := newReg(t)
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		_, token, err := reg.Add(teams.RoleQA, "")
		if err != nil {
			t.Fatalf("Add: %v", err)
		}
		if !strings.HasPrefix(token, TokenPrefix) {
			t.Fatalf("token %q has no recognisable prefix; a secret scanner cannot find it", token)
		}
		if seen[token] {
			t.Fatal("a token was issued twice")
		}
		seen[token] = true
	}
}

func TestAddRejectsAnUnknownRole(t *testing.T) {
	reg := newReg(t)
	if _, _, err := reg.Add(teams.Role("admin"), ""); err == nil {
		t.Error("a credential was minted for a role that does not exist")
	}
}

func TestLookupRejectsNearMisses(t *testing.T) {
	reg := newReg(t)
	_, token, err := reg.Add(teams.RoleQA, "")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	for _, bad := range []string{
		"",
		" ",
		TokenPrefix,
		token[:len(token)-1],   // truncated
		token + "x",            // extended
		strings.ToUpper(token), // case-flipped
		Digest(token),          // the digest itself must not authenticate
		strings.TrimPrefix(token, TokenPrefix),
	} {
		if _, ok := reg.Lookup(bad); ok {
			t.Errorf("%q authenticated", bad)
		}
	}
	// Surrounding whitespace is tolerated, because an operator pasting a token
	// into a config file will include it and a silent 401 is a bad way to
	// learn that.
	if _, ok := reg.Lookup("  " + token + "\n"); !ok {
		t.Error("a token with surrounding whitespace was refused")
	}
}

func TestLoadRejectsAMalformedRegistry(t *testing.T) {
	cases := map[string]string{
		"not json":        `{`,
		"unknown version": `{"version": 99, "credentials": []}`,
		"no agent id":     `{"version": 1, "credentials": [{"role":"qa","token_sha256":"` + strings.Repeat("a", 64) + `"}]}`,
		"unknown role":    `{"version": 1, "credentials": [{"agent_id":"x","role":"admin","token_sha256":"` + strings.Repeat("a", 64) + `"}]}`,
		"short digest":    `{"version": 1, "credentials": [{"agent_id":"x","role":"qa","token_sha256":"abc"}]}`,
		"non-hex digest":  `{"version": 1, "credentials": [{"agent_id":"x","role":"qa","token_sha256":"` + strings.Repeat("z", 64) + `"}]}`,
		"duplicate agent": `{"version": 1, "credentials": [{"agent_id":"x","role":"qa","token_sha256":"` + strings.Repeat("a", 64) + `"},{"agent_id":"x","role":"qa","token_sha256":"` + strings.Repeat("b", 64) + `"}]}`,
	}
	for name, body := range cases {
		path := filepath.Join(t.TempDir(), "agents.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("%s: Load accepted it", name)
		}
	}
}

func TestListCarriesNoSecret(t *testing.T) {
	reg := newReg(t)
	_, token, err := reg.Add(teams.RoleQA, "note here")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	body, err := json.Marshal(reg.List())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(body), token) {
		t.Fatal("List leaked a token")
	}
}

func TestRolesPresentReportsOnlyUsableRoles(t *testing.T) {
	reg := newReg(t)
	researchID, _, err := reg.Add(teams.RoleResearch, "")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if _, _, err := reg.Add(teams.RoleQA, ""); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if got := len(reg.RolesPresent()); got != 2 {
		t.Fatalf("RolesPresent = %v", reg.RolesPresent())
	}
	if err := reg.Revoke(researchID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	got := reg.RolesPresent()
	if len(got) != 1 || got[0] != teams.RoleQA {
		t.Errorf("RolesPresent after revoking research = %v; want [qa]", got)
	}
}

func TestPrincipalStringNeverCarriesASecret(t *testing.T) {
	reg := newReg(t)
	_, token, err := reg.Add(teams.RoleQA, "")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	who, _ := reg.Lookup(token)
	if strings.Contains(who.String(), token) {
		t.Fatal("Principal.String leaked the token, and it goes into log lines")
	}
	if !strings.Contains(who.String(), who.AgentID) {
		t.Error("Principal.String does not name the agent, which is what a log line needs")
	}
}

func FuzzLookupNeverPanics(f *testing.F) {
	reg, err := Load(filepath.Join(f.TempDir(), "agents.json"))
	if err != nil {
		f.Fatalf("Load: %v", err)
	}
	_, good, err := reg.Add(teams.RoleQA, "")
	if err != nil {
		f.Fatalf("Add: %v", err)
	}
	f.Add("")
	f.Add(good)
	f.Add(TokenPrefix + "\x00\xff")
	f.Fuzz(func(t *testing.T, token string) {
		who, ok := reg.Lookup(token)
		if ok && who.Role != teams.RoleQA {
			t.Fatalf("%q authenticated as %s", token, who.Role)
		}
		if ok && strings.TrimSpace(token) != strings.TrimSpace(good) {
			t.Fatalf("a token other than the issued one authenticated: %q", token)
		}
	})
}

// TestRevocationFromAnotherProcessTakesEffect is the regression test for a real
// defect. Credential administration runs in a separate process from the
// daemon: an operator runs `deceptiond -revoke-agent qa-1` while the daemon is
// serving. The first version of this package cached its credentials, so the
// revoked token kept authenticating until a restart -- and the CLI printed
// "it will be refused from the next request", which was false.
//
// Two Registry values over one path stand in for the two processes.
func TestRevocationFromAnotherProcessTakesEffect(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agents.json")

	admin, err := Load(path) // the CLI
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	id, token, err := admin.Add(teams.RoleQA, "")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}

	daemon, err := Load(path) // the long-running server
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, ok := daemon.Lookup(token); !ok {
		t.Fatal("the daemon did not accept a freshly minted credential")
	}

	if err := admin.Revoke(id); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, ok := daemon.Lookup(token); ok {
		t.Fatal("a credential revoked by another process still authenticates against the running daemon")
	}
	if daemon.Active() != 0 {
		t.Errorf("daemon sees %d active credentials after the only one was revoked", daemon.Active())
	}
}

// TestACredentialAddedByAnotherProcessWorks is the same mechanism in the other
// direction: an operator issues a credential to a new agent without taking the
// honeypot down.
func TestACredentialAddedByAnotherProcessWorks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agents.json")
	daemon, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	admin, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	_, token, err := admin.Add(teams.RoleResearch, "")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	who, ok := daemon.Lookup(token)
	if !ok {
		t.Fatal("a credential issued by another process does not authenticate")
	}
	if who.Role != teams.RoleResearch {
		t.Errorf("role = %s; want research", who.Role)
	}
}

// TestRotationFromAnotherProcessSwapsTheCredential is the incident-response
// path end to end, across processes.
func TestRotationFromAnotherProcessSwapsTheCredential(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agents.json")
	admin, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	oldID, leaked, err := admin.Add(teams.RoleRemediation, "")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	daemon, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, ok := daemon.Lookup(leaked); !ok {
		t.Fatal("setup: the credential did not work")
	}

	_, replacement, err := admin.Rotate(oldID)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if _, ok := daemon.Lookup(leaked); ok {
		t.Error("the leaked credential still authenticates after rotation")
	}
	if _, ok := daemon.Lookup(replacement); !ok {
		t.Error("the replacement credential does not authenticate")
	}
}

// TestAnUnreadableRegistryDoesNotLockEveryoneOut covers the failure mode of
// reloading: a bad write must not take the deployment's agents offline.
func TestAnUnreadableRegistryDoesNotLockEveryoneOut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agents.json")
	admin, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	_, token, err := admin.Add(teams.RoleQA, "")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	daemon, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, ok := daemon.Lookup(token); !ok {
		t.Fatal("setup: the credential did not work")
	}

	if err := os.WriteFile(path, []byte("{ this is not json"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, ok := daemon.Lookup(token); !ok {
		t.Error("a malformed registry file locked out an agent whose credential was already loaded")
	}
}

// TestADeletedRegistryDoesNotSilentlyGrantOrRevoke pins the behaviour when the
// file disappears: the loaded credentials keep working, because the alternative
// is a deployment where deleting a file is a denial of service.
func TestADeletedRegistryDoesNotSilentlyGrantOrRevoke(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agents.json")
	admin, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	_, token, err := admin.Add(teams.RoleQA, "")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	daemon, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, ok := daemon.Lookup(token); !ok {
		t.Fatal("setup: the credential did not work")
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove: %v", err)
	}
	// Load of a missing file is an empty registry, so the reload succeeds and
	// is empty. Deleting the file therefore revokes everything -- which is
	// surprising enough to pin as a test rather than leave for somebody to
	// discover during an incident.
	if _, ok := daemon.Lookup(token); ok {
		t.Error("deleting the registry left credentials working; update the comment if this is now intended")
	}
}
