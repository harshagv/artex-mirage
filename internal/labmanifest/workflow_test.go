package labmanifest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The tests workflow fetches ARTEX's ATT&CK corpus at the commit the lab
// pins, so moving the pin without moving the workflow would check the
// technique IDs against another ARTEX's corpus.
func TestTheTestsWorkflowUsesThePinnedARTEX(t *testing.T) {
	m, err := Load("../../deploy/lab/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../../.github/workflows/tests.yml")
	if err != nil {
		t.Fatal(err)
	}
	if want := "ARTEX_COMMIT: " + m.ARTEXCommit + "\n"; !strings.Contains(string(b), want) {
		t.Errorf("tests.yml has no %q", want)
	}
}

// A tag can be moved to other code; a full commit SHA cannot.
func TestWorkflowsPinTheirActions(t *testing.T) {
	files, err := filepath.Glob("../../.github/workflows/*.yml")
	if err != nil || len(files) < 2 {
		t.Fatalf("workflows %v, %v", files, err)
	}
	uses := regexp.MustCompile(`(?m)^\s*(?:- )?uses:\s*(\S+)`)
	pinned := regexp.MustCompile(`^[\w./-]+@[0-9a-f]{40}$`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		found := uses.FindAllStringSubmatch(string(b), -1)
		if len(found) == 0 {
			t.Errorf("%s uses no action: the pattern no longer matches", f)
		}
		for _, u := range found {
			if !pinned.MatchString(u[1]) {
				t.Errorf("%s: %s is not pinned to a full commit SHA", f, u[1])
			}
		}
	}
}
