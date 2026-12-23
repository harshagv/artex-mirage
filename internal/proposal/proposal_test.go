package proposal

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/trace"
)

const (
	xgo = "internal/emulator/xpot/x.go"
	src = `package xpot

import "strings"

//go:noinline
func one() int {
	return 1
}

func two(s string) bool {
	return strings.Contains(s, "2")
}
`
)

// desk is a small checkout and an empty directory beside it.
func desk(t *testing.T) (d *Desk, repo, out string) {
	t.Helper()
	base := t.TempDir()
	repo, out = filepath.Join(base, "repo"), filepath.Join(base, "out")
	for path, body := range map[string]string{
		xgo:                                 src,
		"internal/emulator/xpot/y.go":       "package xpot\n\nimport \"fmt\"\n\nvar _ = fmt.Sprint\n",
		"internal/emulator/xpot/x_test.go":  "package xpot\n\nimport \"os\"\n\nvar _ = os.Args\n",
		"internal/emulator/ypot/y.go":       "package ypot\n\nimport \"net\"\n\nvar _ net.Conn\n",
		"internal/emulator/xpot/secret.txt": "not source",
		"internal/mcp/server.go":            "package mcp\n",
	} {
		p := filepath.Join(repo, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := Open(repo, out)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return d, repo, out
}

// apply applies a unified diff to one file, as patch does with no fuzz.
func apply(t *testing.T, was, diff string) string {
	t.Helper()
	lines := strings.SplitAfter(was, "\n")
	var out strings.Builder
	at := 0
	hunk := regexp.MustCompile(`^@@ -(\d+),(\d+) \+(\d+),(\d+) @@\n$`)
	var n, m int // still to come in this hunk
	for i, l := range strings.SplitAfter(diff, "\n") {
		if i < 2 || l == "" {
			continue
		}
		if h := hunk.FindStringSubmatch(l); h != nil {
			if n != 0 || m != 0 {
				t.Fatalf("a hunk's counts are wrong before line %d:\n%s", i, diff)
			}
			from, _ := strconv.Atoi(h[1])
			to, _ := strconv.Atoi(h[3])
			n, _ = strconv.Atoi(h[2])
			m, _ = strconv.Atoi(h[4])
			for ; at < from-1; at++ {
				out.WriteString(lines[at])
			}
			if got := strings.Count(out.String(), "\n") + 1; got != to {
				t.Fatalf("the hunk says new line %d and it is %d:\n%s", to, got, diff)
			}
			continue
		}
		if l[0] != '+' {
			if at >= len(lines) || lines[at] != l[1:] {
				t.Fatalf("line %d of the diff does not match the file:\n%s", i, diff)
			}
			at, n = at+1, n-1
		}
		if l[0] != '-' {
			out.WriteString(l[1:])
			m--
		}
	}
	if n != 0 || m != 0 {
		t.Fatalf("the last hunk's counts are wrong:\n%s", diff)
	}
	return out.String() + strings.Join(lines[at:], "")
}

func FuzzADiffAppliesBack(f *testing.F) {
	f.Add("a\nb\nc\n", "a\nc\n")
	f.Add("1\n2\n3\n4\n5\n6\n7\n8\n9\n", "0\n2\n3\n4\n5\n6\n7\n9\n")
	f.Add("1\n2\n3\n4\n5\n6\n7\n8\n9\n", "x\n2\n3\n4\n5\n6\n7\n8\ny\n")
	f.Add("a\na\na\n", "a\n")
	for gap := range 9 { // changes that share context, touch, or stand apart
		mid := strings.Repeat("same\n", gap)
		f.Add("top\n\n\n\n1\n"+mid+"2\nend", "top\n\n\n\nx\n"+mid+"y\nend")
	}
	f.Add("- x\n+ y\n@@ -1 +1 @@\n", "--- x\n")
	f.Fuzz(func(t *testing.T, a, b string) {
		if len(a) > 2000 || len(b) > 2000 {
			return
		}
		a, b = a+"\n", b+"\n"
		diff, added, removed, err := unified("f", a, b)
		if err != nil {
			t.Fatal(err)
		}
		if (diff == "") != (a == b) {
			t.Fatalf("%q to %q: %q", a, b, diff)
		}
		if diff == "" {
			return
		}
		if got := apply(t, a, diff); got != b {
			t.Fatalf("%q to %q gives %q:\n%s", a, b, got, diff)
		}
		if strings.Count(b, "\n")-strings.Count(a, "\n") != added-removed {
			t.Fatalf("+%d -%d", added, removed)
		}
	})
}

func TestADiffIsShort(t *testing.T) {
	var a []string
	for i := range 40 {
		a = append(a, fmt.Sprintf("line %d\n", i))
	}
	b := slices.Clone(a)
	b[5], b[12], b[30] = "five\n", "twelve\n", "thirty\n"
	diff, added, removed, err := unified("f", strings.Join(a, ""), strings.Join(b, ""))
	if err != nil || added != 3 || removed != 3 {
		t.Fatalf("+%d -%d, %v", added, removed, err)
	}
	// Six lines lie between 5 and 12: two hunks that touch, and one apart.
	if n := strings.Count(diff, "@@ -"); n != 3 {
		t.Errorf("%d hunks:\n%s", n, diff)
	}
	if n := strings.Count(diff, "\n"); n != 2+3+3*8 {
		t.Errorf("%d lines:\n%s", n, diff)
	}
	if _, _, _, err := unified("f", "a\n", "b"); err == nil {
		t.Error("a text with no last newline")
	}
	big := strings.Repeat("a\n", 3000)
	if _, _, _, err := unified("f", "x\n"+big+"x\n", "y\n"+strings.Repeat("b\n", 3000)+"y\n"); err == nil {
		t.Error("compared a table of nine million")
	}
}

func TestAProposalIsAPatchFileAndNothingElse(t *testing.T) {
	d, repo, out := desk(t)
	c, err := d.Change([]Edit{
		{xgo, "	return 1\n", "    return 11 // badly indented\n"},
		{xgo, "return 11", "return 111"}, // sees the first edit
		{"internal/emulator/xpot/y.go", "fmt.Sprint", "fmt.Sprintf"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Files, []string{xgo, "internal/emulator/xpot/y.go"}) || c.Added != 2 || c.Removed != 2 {
		t.Errorf("%v +%d -%d", c.Files, c.Added, c.Removed)
	}
	first, _, _ := strings.Cut(c.Diff, "--- a/internal/emulator/xpot/y.go")
	if got, want := apply(t, src, first), strings.Replace(src, "return 1", "return 111 // badly indented", 1); got != want {
		t.Errorf("applied:\n%s", got)
	}

	at := time.Date(2026, 12, 23, 1, 2, 3, 4, time.UTC)
	name, sum, err := d.Write("F-abc", "because\n--- a/evil\n+++ b/evil\n@@ -1 +1 @@", c, at)
	if err != nil {
		t.Fatal(err)
	}
	if name != "F-abc-20261223T010203.000000004Z.patch" {
		t.Errorf("name %s", name)
	}
	b, err := os.ReadFile(filepath.Join(out, name))
	if err != nil {
		t.Fatal(err)
	}
	if h := sha256.Sum256(b); hex.EncodeToString(h[:]) != sum {
		t.Error("the SHA-256 is not the file's")
	}
	was := sha256.Sum256([]byte(src))
	for _, want := range []string{"PROPOSED PATCH for F-abc", "Nobody has reviewed, compiled or tested it", "\n# because\n# --- a/evil\n", hex.EncodeToString(was[:]) + "  " + xgo, "\n\n" + c.Diff} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the file lacks %q:\n%s", want, b)
		}
	}
	// What reads patches here sees only the diff's files.
	if paths, err := trace.PatchPaths(b); err != nil || !slices.Equal(paths, c.Files) {
		t.Errorf("paths %v, %v", paths, err)
	}
	if fi, _ := os.Stat(filepath.Join(out, name)); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if _, _, err := d.Write("F-abc", "again", c, at); err == nil {
		t.Error("overwrote a proposal")
	}
	if now, _ := os.ReadFile(filepath.Join(repo, xgo)); string(now) != src {
		t.Error("the source changed")
	}
	for id, note := range map[string]string{"../F-x": "n", "F-a/b": "n", "": "n", "F-ok": "hidden \u202e"} {
		if _, _, err := d.Write(id, note, c, at); err == nil {
			t.Errorf("wrote for %q, %q", id, note)
		}
	}
	if left, _ := os.ReadDir(out); len(left) != 1 {
		t.Errorf("%d files written", len(left))
	}
}

func TestWhatAProposalMayNotDo(t *testing.T) {
	d, _, _ := desk(t)
	one := func(path, old, new string) []Edit { return []Edit{{path, old, new}} }
	many := make([]Edit, maxEdits+1)
	for name, c := range map[string]struct {
		edits []Edit
		want  string
	}{
		"nothing":                  {nil, "0 edits"},
		"too many":                 {many, "11 edits"},
		"a test":                   {one("internal/emulator/xpot/x_test.go", "os.Args", "os.Args[0]"), "is a test"},
		"another package":          {one("internal/mcp/server.go", "mcp", "x"), "not a Go file of an emulator"},
		"up and out":               {one("internal/emulator/xpot/../../mcp/server.go", "mcp", "x"), "not a Go file of an emulator"},
		"not Go":                   {one("internal/emulator/xpot/secret.txt", "not", "x"), "not a Go file of an emulator"},
		"no such file":             {one("internal/emulator/xpot/none.go", "a", "b"), "no file"},
		"text that is not in":      {one(xgo, "return 9", "return 1"), "is there 0 times"},
		"text that is twice":       {one(xgo, "return", "panic"), "is there 2 times"},
		"no old text":              {one(xgo, "", "x"), "exactly once"},
		"no change":                {one(xgo, "return 1", "return 1"), "as it was"},
		"broken Go":                {one(xgo, "return 1", "return ("), "not Go after"},
		"a new import":             {one(xgo, `import "strings"`, "import (\n\t\"os/exec\"\n\t\"strings\"\n)"), `import "os/exec"`},
		"an import of a test":      {one(xgo, `import "strings"`, "import (\n\t\"os\"\n\t\"strings\"\n)"), `import "os"`},
		"another package's import": {one(xgo, `import "strings"`, "import (\n\t\"net\"\n\t\"strings\"\n)"), `import "net"`},
		"a directive":              {one(xgo, "func two", "//go:linkname two os.Exit\nfunc two"), "adds the directive"},
		"a line directive":         {one(xgo, "return 1", "return 1\n//line other.go:1"), "directive"},
		"a bidi character":         {one(xgo, "return 1", "return 1 // \u202e x"), "U+202E"},
		"a control character":      {one(xgo, "return 1", "return 1 // \x1b[2J"), "U+001B"},
		"a carriage return":        {one(xgo, "return 1", "return 1\r"), "U+000D"},
		"bytes that are not text":  {one(xgo, "return 1", "return 1 // \xff"), "not UTF-8"},
		"a rewrite":                {one(xgo, "return 1", "return 1"+strings.Repeat(" +\n1", maxChanged)), "the smallest fix"},
	} {
		if _, err := d.Change(c.edits); err == nil || !strings.Contains(err.Error(), strings.Replace(c.want, "adds the", "add the", 1)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An import another file of the package has is no new reach.
	if _, err := d.Change(one(xgo, `import "strings"`, "import (\n\t\"fmt\"\n\t\"strings\"\n)\n\nvar _ = fmt.Sprint")); err != nil {
		t.Errorf("an import the package has: %v", err)
	}
	// A directive that was there may stay.
	if _, err := d.Change(one(xgo, "return 1", "return 3")); err != nil {
		t.Errorf("beside a directive: %v", err)
	}
}

func TestReadingStaysInTheEmulators(t *testing.T) {
	d, repo, _ := desk(t)
	outside := filepath.Join(filepath.Dir(repo), "outside.go")
	if err := os.WriteFile(outside, []byte("package secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, "internal/emulator/xpot/link.go")); err != nil {
		t.Fatal(err)
	}
	files, err := d.Files()
	want := []string{xgo, "internal/emulator/xpot/x_test.go", "internal/emulator/xpot/y.go", "internal/emulator/ypot/y.go"}
	if err != nil || !slices.Equal(files, want) {
		t.Errorf("files %v, %v", files, err)
	}
	for _, p := range []string{"internal/emulator/xpot/link.go", "internal/emulator/xpot", outside, "../outside.go", "internal/mcp/server.go", "internal/emulator/xpot/secret.txt"} {
		if s, err := d.Read(p); err == nil {
			t.Errorf("read %s: %q", p, s)
		}
	}
	if s, err := d.Read(xgo); err != nil || s != src {
		t.Errorf("%q, %v", s, err)
	}
	if err := os.WriteFile(filepath.Join(repo, "internal/emulator/xpot/big.go"), make([]byte, maxFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Read("internal/emulator/xpot/big.go"); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("a huge file: %v", err)
	}
}

func TestSearch(t *testing.T) {
	d, repo, _ := desk(t)
	lines, more, err := d.Search("strings")
	if err != nil || more || !slices.Equal(lines, []string{xgo + `:3: import "strings"`, xgo + `:11: 	return strings.Contains(s, "2")`}) {
		t.Errorf("%q, %v, %v", lines, more, err)
	}
	if err := os.WriteFile(filepath.Join(repo, "internal/emulator/xpot/z.go"), []byte(strings.Repeat("// zz\n", maxMatches+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if lines, more, err := d.Search("zz"); err != nil || !more || len(lines) != maxMatches {
		t.Errorf("%d lines, more %v, %v", len(lines), more, err)
	}
}

func TestWhereADeskMayBe(t *testing.T) {
	_, repo, out := desk(t)
	inside := filepath.Join(repo, "patches")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(repo), "link")
	if err := os.Symlink(inside, link); err != nil {
		t.Fatal(err)
	}
	empty := t.TempDir()
	if err := os.MkdirAll(filepath.Join(empty, Dir), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ repo, out, want string }{
		"an empty directory":       {empty, out, "no Go source"},
		"patches in the checkout":  {repo, inside, "inside the source"},
		"the checkout itself":      {repo, repo, "inside the source"},
		"a link into the checkout": {repo, link, "inside the source"},
		"no source":                {out, t.TempDir(), "no Go source"},
		"no checkout":              {filepath.Join(repo, "none"), out, "no such file"},
		"no directory":             {repo, filepath.Join(out, "none"), "no such file"},
	} {
		if _, err := Open(c.repo, c.out); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A sibling whose name only starts with dots is outside too.
	dots := filepath.Join(filepath.Dir(repo), "repo-patches")
	if err := os.Mkdir(dots, 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := Open(repo, dots)
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
}

// This package reads through one Root, writes through another, one file at
// a time, and runs nothing. This holds the source to that.
func TestItWritesOneFileAndRunsNothing(t *testing.T) {
	allowed := regexp.MustCompile(`^os\.(Root|OpenRoot|O_WRONLY|O_CREATE|O_EXCL)$`)
	files, _ := filepath.Glob("*.go")
	creates, checked := 0, 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); strings.HasPrefix(p, "os/") || strings.HasPrefix(p, "net") || p == "syscall" || p == "unsafe" || p == "plugin" {
				t.Errorf("%s imports %s", f, p)
			}
		}
		var b strings.Builder
		if err := format.Node(&b, fset, parsed); err != nil {
			t.Fatal(err)
		}
		for _, use := range regexp.MustCompile(`\bos\.[A-Za-z_]+`).FindAllString(b.String(), -1) {
			if !allowed.MatchString(use) {
				t.Errorf("%s uses %s", f, use)
			}
		}
		if m := regexp.MustCompile(`\.(Create|WriteFile|Remove|RemoveAll|Rename|Mkdir|MkdirAll|Chmod|Link|Symlink)\(`).FindString(b.String()); m != "" {
			t.Errorf("%s calls %s", f, m)
		}
		creates += strings.Count(b.String(), "d.out.OpenFile(")
		if n := strings.Count(b.String(), ".OpenFile("); n != strings.Count(b.String(), "d.out.OpenFile(") {
			t.Errorf("%s opens a file to write elsewhere", f)
		}
		checked++
	}
	if creates != 1 || checked != 2 {
		t.Errorf("%d places create a file, in %d files checked", creates, checked)
	}
}
