package scenario

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The runner reaches the network only through internal/scope: every socket
// comes from the scope's dialer and every HTTP client from its HTTPClient.
// This holds the source to that, so a later change cannot add a second way
// out without failing here.
func TestTheOnlyWayOutIsTheScope(t *testing.T) {
	forbiddenImports := map[string]bool{"os/exec": true, "plugin": true, "syscall": true, "unsafe": true, "net/rpc": true}
	forbidden := regexp.MustCompile(`\bnet\.(Dial[A-Za-z]*|Listen[A-Za-z]*|Lookup[A-Za-z]*|Resolve[A-Za-z]*|Resolver)\b` +
		`|\bssh\.Dial\b` +
		`|\bhttp\.(Get|Post|Head|PostForm|DefaultClient|DefaultTransport|Client\s*\{|Transport)\b` +
		`|\btls\.Dial\b|\bnet\.Dialer\b`)
	dial := regexp.MustCompile(`[A-Za-z_.]*\.(Dial[A-Za-z]*|HTTPClient)\(`)
	files, _ := filepath.Glob("*.go")
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), f, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); forbiddenImports[p] {
				t.Errorf("%s imports %s", f, p)
			}
		}
		code := regexp.MustCompile(`(?m)//.*$`).ReplaceAllString(string(src), "")
		if m := forbidden.FindString(code); m != "" {
			t.Errorf("%s uses %s", f, m)
		}
		for _, m := range dial.FindAllString(code, -1) {
			if m != "ru.r.Dialer.Dial(" && m != "ru.r.Dialer.HTTPClient(" {
				t.Errorf("%s dials with %s, not the scope's dialer", f, m)
			}
		}
		checked++
	}
	if checked < 4 {
		t.Fatalf("checked %d files", checked)
	}
}
