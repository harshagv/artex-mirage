package agent

import (
	"go/format"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The agent reaches the network in two ways: the MCP client, and a model
// client whose only dialer is the scope's private one. It runs no program
// and writes no file but its transcript. This holds the source to that.
func TestTheAgentHasNoOtherWayOut(t *testing.T) {
	imports := map[string]bool{"os/exec": true, "plugin": true, "syscall": true, "unsafe": true, "net": true, "net/rpc": true, "crypto/tls": true}
	forbidden := regexp.MustCompile(`\bhttp\.(Get|Post|Head|PostForm|DefaultClient|DefaultTransport|ProxyFromEnvironment)\b` +
		`|\bos\.(Create|WriteFile|Remove[A-Za-z]*|Rename|Mkdir[A-Za-z]*|StartProcess|Setenv|Root|OpenRoot)\b`)
	count := map[string]int{}
	files, _ := filepath.Glob("*.go")
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		// Parsed without comments and printed again: cutting lines at "//"
		// would also hide whatever follows a URL.
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); imports[p] {
				t.Errorf("%s imports %s", f, p)
			}
		}
		var b strings.Builder
		if err := format.Node(&b, fset, parsed); err != nil {
			t.Fatal(err)
		}
		code := b.String()
		if m := forbidden.FindString(code); m != "" {
			t.Errorf("%s uses %s", f, m)
		}
		for _, once := range []string{"http.Client{", "http.Transport{", "scope.PrivateDialContext(", "os.OpenFile("} {
			count[once] += strings.Count(code, once)
		}
		checked++
	}
	if checked < 5 {
		t.Fatalf("checked %d files", checked)
	}
	for what, n := range count {
		if n != 1 {
			t.Errorf("%s appears %d times, want 1", what, n)
		}
	}
}
