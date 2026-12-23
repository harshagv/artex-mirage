// Package proposal turns edits someone suggests into a patch file for a
// person to review (P11, docs/P11-TEAM-AGENTS.md).
//
// It reads the emulators' Go source in one checkout and writes new files in
// one directory outside it. It never writes to the source, and it runs
// nothing: a patch is parsed and formatted, not compiled or tested. Applying
// it, testing it and committing it are a person's to do.
//
// The edits come from a model that has read what attackers typed, so they
// are held to rules that make a bad one easier to see: no file but the
// emulators' own code, no new import, no compiler directive, no invisible
// character, and not much of it.
package proposal

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// Dir is the only part of the repository that can be read or patched.
	Dir = "internal/emulator"

	maxFile    = 1 << 20
	maxEdits   = 10
	maxChanged = 200 // lines, added and removed
	maxMatches = 40
)

var (
	sourceFile  = regexp.MustCompile(`^internal/emulator/[a-z0-9]+/[a-z0-9_]+\.go$`)
	findingName = regexp.MustCompile(`^F-[A-Za-z0-9_-]{1,64}$`)
)

// Desk is where proposals are made: a checkout to read and a directory to
// write patches in.
type Desk struct {
	src *os.Root
	out *os.Root
}

// Open takes the repository's root and an existing directory outside it. A
// patch inside the checkout could be committed by accident.
func Open(repo, out string) (*Desk, error) {
	real := func(p string) (string, error) {
		p, err := filepath.Abs(p)
		if err != nil {
			return "", err
		}
		return filepath.EvalSymlinks(p)
	}
	r, err := real(repo)
	if err != nil {
		return nil, err
	}
	o, err := real(out)
	if err != nil {
		return nil, err
	}
	if rel, err := filepath.Rel(r, o); err != nil || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
		return nil, fmt.Errorf("%s is inside the source %s: keep proposals out of the checkout", out, repo)
	}
	d := &Desk{}
	// A Root refuses a path or a symbolic link that leads out of it.
	if d.src, err = os.OpenRoot(r); err != nil {
		return nil, err
	}
	if d.out, err = os.OpenRoot(o); err != nil {
		d.Close()
		return nil, err
	}
	if files, err := d.Files(); err != nil || len(files) == 0 {
		d.Close()
		return nil, fmt.Errorf("%s has no Go source under %s", repo, Dir)
	}
	return d, nil
}

// Close closes both directories.
func (d *Desk) Close() {
	for _, r := range []*os.Root{d.src, d.out} {
		if r != nil {
			r.Close()
		}
	}
}

// Files are the paths that can be read, tests included.
func (d *Desk) Files() ([]string, error) {
	var out []string
	err := fs.WalkDir(d.src.FS(), Dir, func(p string, e fs.DirEntry, err error) error {
		if err == nil && e.Type().IsRegular() && sourceFile.MatchString(p) {
			out = append(out, p)
		}
		return err
	})
	return out, err
}

// Read returns one file.
func (d *Desk) Read(path string) (string, error) {
	if !sourceFile.MatchString(path) {
		return "", fmt.Errorf("%q is not a Go file of an emulator, %s/NAME/FILE.go", path, Dir)
	}
	f, err := d.src.Open(path)
	if err != nil {
		return "", fmt.Errorf("no file %s", path)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxFile {
		return "", fmt.Errorf("%s is larger than %d bytes", path, maxFile)
	}
	return string(b), nil
}

// Search returns the lines that hold text, as "path:line: text", and whether
// there were more.
func (d *Desk) Search(text string) (lines []string, more bool, err error) {
	files, err := d.Files()
	if err != nil {
		return nil, false, err
	}
	for _, p := range files {
		src, err := d.Read(p)
		if err != nil {
			return nil, false, err
		}
		for i, l := range strings.Split(src, "\n") {
			if !strings.Contains(l, text) {
				continue
			}
			if len(lines) == maxMatches {
				return lines, true, nil
			}
			lines = append(lines, fmt.Sprintf("%s:%d: %s", p, i+1, l))
		}
	}
	return lines, false, nil
}

// Edit replaces Old, which must be in the file exactly once, with New.
type Edit struct {
	Path string `json:"path"`
	Old  string `json:"old"`
	New  string `json:"new"`
}

// Change is what a set of edits comes to.
type Change struct {
	Files          []string
	Diff           string
	Added, Removed int

	before map[string]string // path to the SHA-256 of the file it was made from
}

// Change applies the edits in order to the source as it is now, in memory.
func (d *Desk) Change(edits []Edit) (Change, error) {
	c := Change{before: map[string]string{}}
	if len(edits) == 0 || len(edits) > maxEdits {
		return c, fmt.Errorf("%d edits: a proposal has 1 to %d", len(edits), maxEdits)
	}
	was, now := map[string]string{}, map[string]string{}
	for i, e := range edits {
		if _, ok := was[e.Path]; !ok {
			if strings.HasSuffix(e.Path, "_test.go") {
				return c, fmt.Errorf("edit %d: %s is a test, and a fix may not change what judges it", i+1, e.Path)
			}
			src, err := d.Read(e.Path)
			if err != nil {
				return c, fmt.Errorf("edit %d: %w", i+1, err)
			}
			was[e.Path], now[e.Path] = src, src
			c.Files = append(c.Files, e.Path)
		}
		if err := Plain(e.New); err != nil {
			return c, fmt.Errorf("edit %d: %w", i+1, err)
		}
		if n := strings.Count(now[e.Path], e.Old); e.Old == "" || n != 1 {
			return c, fmt.Errorf("edit %d: old must be in %s exactly once, and is there %d times; copy it from read_source, with enough lines around it", i+1, e.Path, n)
		}
		now[e.Path] = strings.Replace(now[e.Path], e.Old, e.New, 1)
	}
	slices.Sort(c.Files)
	for _, p := range c.Files {
		src, err := format.Source([]byte(now[p]))
		if err != nil {
			return c, fmt.Errorf("%s is not Go after the edits: %w", p, err)
		}
		if err := d.additions(p, was[p], string(src)); err != nil {
			return c, err
		}
		diff, added, removed, err := unified(p, was[p], string(src))
		if err != nil {
			return c, err
		}
		if diff == "" {
			return c, fmt.Errorf("the edits leave %s as it was", p)
		}
		sum := sha256.Sum256([]byte(was[p]))
		c.before[p] = hex.EncodeToString(sum[:])
		c.Diff += diff
		c.Added, c.Removed = c.Added+added, c.Removed+removed
	}
	if n := c.Added + c.Removed; n > maxChanged {
		return c, fmt.Errorf("the edits change %d lines and may change %d: propose the smallest fix", n, maxChanged)
	}
	return c, nil
}

// Plain refuses text a reviewer could not see as it is.
func Plain(s string) error {
	if !utf8.ValidString(s) {
		return errors.New("the text is not UTF-8")
	}
	for _, r := range s {
		if (unicode.IsControl(r) && r != '\n' && r != '\t') || unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("the text holds the invisible character %U; write it as an escape", r)
		}
	}
	return nil
}

// additions refuses what a fix to an emulator has no need to add: an import
// its package does not have, and a compiler directive.
func (d *Desk) additions(path, was, now string) error {
	had := map[string]bool{}
	files, err := d.Files()
	if err != nil {
		return err
	}
	for _, f := range files {
		if pathpkg.Dir(f) != pathpkg.Dir(path) || strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := d.Read(f)
		if err != nil {
			return err
		}
		imports, _, err := parts(src)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		for _, i := range imports {
			had[i] = true
		}
	}
	_, before, err := parts(was)
	if err != nil {
		return err
	}
	imports, after, err := parts(now)
	if err != nil {
		return err
	}
	for _, i := range imports {
		if !had[i] {
			return fmt.Errorf("the edits import %s, which %s does not use: a new import is a person's decision", i, pathpkg.Dir(path))
		}
	}
	for _, a := range after {
		if !slices.Contains(before, a) {
			return fmt.Errorf("the edits add the directive %q", a)
		}
	}
	return nil
}

// parts are a file's import paths and compiler directives.
func parts(src string) (imports, directives []string, err error) {
	f, err := parser.ParseFile(token.NewFileSet(), "", src, parser.ParseComments)
	if err != nil {
		return nil, nil, err
	}
	for _, i := range f.Imports {
		imports = append(imports, i.Path.Value)
	}
	for _, g := range f.Comments {
		for _, c := range g.List {
			if directive(c) {
				directives = append(directives, c.Text)
			}
		}
	}
	return imports, directives, nil
}

func directive(c *ast.Comment) bool {
	for _, p := range []string{"//go:", "//line ", "/*line ", "//export ", "// +build"} {
		if strings.HasPrefix(c.Text, p) {
			return true
		}
	}
	return false
}

// Write saves a change as a new patch file, and returns its name and
// SHA-256. The note, which a model wrote, goes above the diff with every
// line marked, where git apply does not read it.
func (d *Desk) Write(finding, note string, c Change, at time.Time) (name, sum string, err error) {
	if !findingName.MatchString(finding) {
		return "", "", fmt.Errorf("%q is not a finding ID", finding)
	}
	if err := Plain(note); err != nil {
		return "", "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# PROPOSED PATCH for %s. A model wrote it.\n# Nobody has reviewed, compiled or tested it.\n#\n", finding)
	for _, l := range strings.Split(strings.TrimSpace(note), "\n") {
		b.WriteString(strings.TrimRight("# "+l, " \t") + "\n")
	}
	b.WriteString("#\n# Made from:\n")
	for _, p := range c.Files {
		fmt.Fprintf(&b, "#   %s  %s\n", c.before[p], p)
	}
	b.WriteString("\n" + c.Diff)

	name = finding + "-" + at.UTC().Format("20060102T150405.000000000Z") + ".patch"
	f, err := d.out.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", "", err
	}
	_, err = f.WriteString(b.String())
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", "", err
	}
	h := sha256.Sum256([]byte(b.String()))
	return name, hex.EncodeToString(h[:]), nil
}
