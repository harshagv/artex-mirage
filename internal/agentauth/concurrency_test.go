package agentauth

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/harshagv/artex-mirage/internal/teams"
)

// TestConcurrentAddAndLookupLosesNothing is a regression test for a real
// defect, and it is the test that found it.
//
// A reload that reads the file outside the lock, combined with a stamp that is
// not refreshed after a write, installs snapshots older than the state they
// replace. Credentials issued while a read is in flight are dropped from
// memory. Measured on that variant: of 400 credentials issued, 89 to 113
// survived.
func TestConcurrentAddAndLookupLosesNothing(t *testing.T) {
	reg, err := Load(filepath.Join(t.TempDir(), "agents.json"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	const workers, each = 16, 25

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < each; j++ {
				_, token, err := reg.Add(teams.RoleQA, "")
				if err != nil {
					t.Errorf("Add: %v", err)
					return
				}
				if _, ok := reg.Lookup(token); !ok {
					t.Error("a token did not authenticate immediately after being issued")
					return
				}
			}
		}()
	}
	wg.Wait()

	if got := reg.Active(); got != workers*each {
		t.Errorf("Active = %d; want %d -- credentials were lost", got, workers*each)
	}
}

// TestARevocationIsNeverUndoneByAConcurrentLookup is the security consequence
// of the same defect, stated directly.
//
// A stale snapshot installed after a revocation resurrects the revoked
// credential until the next reload notices. That is a window in which a token
// the operator has just revoked still authenticates, during exactly the
// incident where that must not happen. Measured on the faulty variant: 4 to 11
// successful authentications after Revoke returned.
//
// Once Revoke returns, no amount of concurrent traffic may bring the
// credential back.
func TestARevocationIsNeverUndoneByAConcurrentLookup(t *testing.T) {
	reg, err := Load(filepath.Join(t.TempDir(), "agents.json"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	id, token, err := reg.Add(teams.RoleQA, "")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}

	var revoked atomic.Bool
	var afterRevocation atomic.Int64

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 400; j++ {
				_, ok := reg.Lookup(token)
				if ok && revoked.Load() {
					afterRevocation.Add(1)
				}
			}
		}()
	}

	// Churn the file alongside, so reloads are actually happening.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 20; j++ {
			if _, _, err := reg.Add(teams.RoleResearch, ""); err != nil {
				t.Errorf("Add: %v", err)
				return
			}
		}
	}()

	if err := reg.Revoke(id); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	revoked.Store(true)
	wg.Wait()

	if n := afterRevocation.Load(); n > 0 {
		t.Errorf("a revoked credential authenticated %d times after Revoke returned", n)
	}
	if _, ok := reg.Lookup(token); ok {
		t.Error("the revoked credential still authenticates")
	}
}
