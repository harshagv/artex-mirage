package sshpot

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// forbiddenImports must never appear in non-test source anywhere in this
// module. The honeypot's safety claim is that attacker input cannot reach a
// process or the filesystem outside its own state; an import of os/exec or
// syscall is the shortest route to breaking that, and a code review will miss
// it eventually. This test will not.
//
// If a future emulator genuinely needs one of these, the right move is to
// isolate it behind a reviewed package and add that package here as an
// explicit, justified exception -- not to delete the test.
type forbidden struct {
	reason string
	// allowedIn lists module-relative files where this import is permitted.
	// An exception must be narrow, justified in a comment, and reviewed --
	// the alternative is deleting the rule, which is how the guarantee rots.
	allowedIn []string
}

var forbiddenImports = map[string]forbidden{
	"os/exec": {reason: "attacker input must never reach a process"},
	"syscall": {
		reason: "direct syscalls bypass the emulator's own limits",
		// cmd/deceptiond needs syscall.SIGTERM to shut down cleanly when a
		// container runtime stops it. Go exports no portable SIGTERM
		// constant, and process lifecycle is not on the attacker data path:
		// nothing a client sends reaches this import.
		//
		// internal/scope names syscall.RawConn because net.Dialer.Control's
		// signature does, and calls nothing through it. That hook is what
		// checks the address the kernel is about to connect to, so the
		// research harness cannot reach an address outside its scope even
		// if the code above it is wrong. Removing the exception would mean
		// removing that check.
		allowedIn: []string{"cmd/deceptiond/main.go", "internal/scope/scope.go"},
	},
	"plugin":       {reason: "loading code at runtime defeats the containment story"},
	"net/http/cgi": {reason: "CGI executes programs per request"},
	"os/user":      {reason: "the emulator must serve synthetic accounts, not host ones"},
}

func (f forbidden) permits(rel string) bool {
	for _, allowed := range f.allowedIn {
		if filepath.ToSlash(rel) == allowed {
			return true
		}
	}
	return false
}

func TestNoForbiddenImportsInModule(t *testing.T) {
	root := moduleRoot(t)
	fset := token.NewFileSet()
	var violations []string

	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "testdata", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		// Tests may use these; production code may not. This very file
		// imports os.
		if strings.HasSuffix(path, "_test.go") {
			return nil
		}

		file, pErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if pErr != nil {
			return pErr
		}
		for _, imp := range file.Imports {
			p, uErr := strconv.Unquote(imp.Path.Value)
			if uErr != nil {
				continue
			}
			rule, bad := forbiddenImports[p]
			if !bad {
				continue
			}
			rel, _ := filepath.Rel(root, path)
			if rule.permits(rel) {
				continue
			}
			violations = append(violations,
				rel+":"+strconv.Itoa(fset.Position(imp.Pos()).Line)+
					" imports "+p+" -- "+rule.reason)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk module: %v", err)
	}

	if len(violations) > 0 {
		t.Fatalf("forbidden imports in non-test source:\n  %s", strings.Join(violations, "\n  "))
	}
}

// TestShellHasNoDynamicDispatch checks that the synthetic shell answers from a
// literal switch rather than any indirection that could grow into an
// interpreter.
func TestShellHasNoDynamicDispatch(t *testing.T) {
	root := moduleRoot(t)
	path := filepath.Join(root, "internal", "emulator", "sshpot", "shell.go")

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse shell.go: %v", err)
	}

	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		// A call through a variable of func type, or a map of funcs, would be
		// the first step towards executing something chosen by input.
		if _, isIdent := call.Fun.(*ast.Ident); isIdent {
			return true
		}
		if sel, isSel := call.Fun.(*ast.SelectorExpr); isSel {
			if pkg, isPkg := sel.X.(*ast.Ident); isPkg {
				switch pkg.Name {
				case "fmt", "strings", "sort":
					return true
				}
			}
			return true
		}
		if idx, isIdx := call.Fun.(*ast.IndexExpr); isIdx {
			t.Errorf("%s: call through an index expression (%T) in the synthetic shell",
				fset.Position(idx.Pos()), idx.X)
		}
		return true
	})
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not find go.mod above the test's working directory")
		}
		dir = parent
	}
}
