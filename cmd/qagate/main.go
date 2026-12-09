// Command qagate is Team 1's release gate.
//
// It reads the output of a test run and two trees -- the base revision and the
// working tree -- and prints a verdict: READY or NOT_READY, with every reason.
//
//	go test -json -coverprofile=cover.out ./... > test.json
//	qagate -test-json test.json -coverprofile cover.out -base-dir /tmp/base
//
// It never runs a command itself: the module forbids os/exec outside tests
// (see the guard in internal/emulator/sshpot), and a gate that shells out to
// git is a gate whose input an attacker-influenced environment can change.
// `make qa` produces the inputs and calls it.
//
// Exit status: 0 READY, 1 NOT_READY, 2 the gate could not run.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/agentauth"
	"github.com/harshagv/artex-mirage/internal/coverage"
	"github.com/harshagv/artex-mirage/internal/readiness"
	"github.com/harshagv/artex-mirage/internal/teams"
	"github.com/harshagv/artex-mirage/internal/testintegrity"
)

const (
	exitReady    = 0
	exitNotReady = 1
	exitError    = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("qagate", flag.ContinueOnError)
	fl.SetOutput(stderr)
	var (
		testJSON   = fl.String("test-json", "", "output of `go test -json`; - for stdin (required unless -ratchet)")
		coverFile  = fl.String("coverprofile", "", "cover profile from the same run")
		headDir    = fl.String("head-dir", ".", "the tree under test")
		baseDir    = fl.String("base-dir", "", "the base revision's tree, to compare the suite against (required unless -ratchet)")
		baseRev    = fl.String("base-rev", "", "label for the base revision in the report")
		headRev    = fl.String("head-rev", "", "label for the head revision in the report")
		floorsRel  = fl.String("floors", "qa/coverage-floors.json", "coverage floors, relative to each tree")
		waiversRel = fl.String("waivers", "qa/waivers.json", "waivers, relative to -head-dir")
		agentsFile = fl.String("agents-file", "", "credential registry; when set, every waiver's approver must be a qa or operator agent, or human:<name>")
		reportJSON = fl.String("report-json", "", "write the report as JSON here")
		reportMD   = fl.String("report-md", "", "write the report as Markdown here (default: stdout)")
		ratchet    = fl.Bool("ratchet", false, "raise -floors in -head-dir to the coverage in -coverprofile, never lowering one, then exit")
		margin     = fl.Float64("ratchet-margin", 2, "percentage points below current coverage to set a ratcheted floor")
	)
	if err := fl.Parse(args); err != nil {
		return exitError
	}
	if fl.NArg() > 0 {
		fmt.Fprintf(stderr, "qagate: unexpected arguments: %v\n", fl.Args())
		return exitError
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "qagate: "+format+"\n", a...)
		return exitError
	}

	floorsPath := filepath.Join(*headDir, *floorsRel)

	if *ratchet {
		if *coverFile == "" {
			return fail("-ratchet needs -coverprofile")
		}
		if *margin < 0 || *margin > 50 {
			return fail("-ratchet-margin %v is outside 0-50", *margin)
		}
		prof, err := loadProfile(*coverFile)
		if err != nil {
			return fail("%v", err)
		}
		old, err := coverage.LoadFloors(floorsPath)
		if err != nil {
			return fail("%v", err)
		}
		next := coverage.Ratchet(prof, old, *margin)
		if err := next.Save(floorsPath); err != nil {
			return fail("save floors: %v", err)
		}
		pkgs := make([]string, 0, len(next))
		for pkg := range next {
			pkgs = append(pkgs, pkg)
		}
		sort.Strings(pkgs)
		raised := 0
		for _, pkg := range pkgs {
			prev, had := old[pkg]
			if had && next[pkg] <= prev {
				continue
			}
			raised++
			from := "  none"
			if had {
				from = fmt.Sprintf("%5.1f%%", prev)
			}
			fmt.Fprintf(stdout, "%-60s %s -> %5.1f%%\n", pkg, from, next[pkg])
		}
		fmt.Fprintf(stdout, "%d floors raised or added in %s; none lowered\n", raised, floorsPath)
		return exitReady
	}

	if *testJSON == "" {
		return fail("-test-json is required")
	}
	if *baseDir == "" {
		return fail("-base-dir is required: without a base there is nothing to say the suite was not weakened against")
	}

	module, err := modulePath(*headDir)
	if err != nil {
		return fail("%v", err)
	}

	var events io.Reader
	if *testJSON == "-" {
		events = os.Stdin
	} else {
		f, err := os.Open(*testJSON)
		if err != nil {
			return fail("%v", err)
		}
		defer f.Close()
		events = f
	}
	runResult, err := readiness.ParseEvents(events)
	if err != nil {
		return fail("%v", err)
	}

	head, err := snapshotTree(*headDir)
	if err != nil {
		return fail("head: %v", err)
	}
	base, err := snapshotTree(*baseDir)
	if err != nil {
		return fail("base: %v", err)
	}
	if len(base.Funcs) == 0 {
		return fail("the base tree %s has no test files; is it the right directory?", *baseDir)
	}

	headFloors, err := coverage.LoadFloors(floorsPath)
	if err != nil {
		return fail("head floors: %v", err)
	}
	baseFloors, err := coverage.LoadFloors(filepath.Join(*baseDir, *floorsRel))
	if err != nil {
		return fail("base floors: %v", err)
	}
	waivers, err := testintegrity.LoadWaivers(filepath.Join(*headDir, *waiversRel))
	if err != nil {
		return fail("%v", err)
	}

	in := readiness.Input{
		Module:  module,
		BaseRev: *baseRev, HeadRev: *headRev,
		Base: base, Head: head,
		Run:        runResult,
		BaseFloors: baseFloors, HeadFloors: headFloors,
		Waivers: waivers,
		Now:     time.Now(),
	}
	if *coverFile != "" {
		prof, err := loadProfile(*coverFile)
		if err != nil {
			return fail("%v", err)
		}
		in.Profile = &prof
	}
	if *agentsFile != "" {
		check, err := approverCheck(*agentsFile)
		if err != nil {
			return fail("%v", err)
		}
		in.Approvers = check
	}

	report, err := readiness.Evaluate(in)
	if err != nil {
		return fail("%v", err)
	}

	if *reportJSON != "" {
		body, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return fail("marshal report: %v", err)
		}
		if err := writeFile(*reportJSON, append(body, '\n')); err != nil {
			return fail("%v", err)
		}
	}
	if *reportMD != "" {
		var b strings.Builder
		if err := report.WriteMarkdown(&b); err != nil {
			return fail("%v", err)
		}
		if err := writeFile(*reportMD, []byte(b.String())); err != nil {
			return fail("%v", err)
		}
	} else if err := report.WriteMarkdown(stdout); err != nil {
		return fail("%v", err)
	}

	fmt.Fprintf(stderr, "qagate: %s (%d blockers, %d deliberate weakenings, %d warnings)\n",
		report.Verdict, len(report.Blockers), len(report.Waived), len(report.Warnings))
	if report.Verdict != readiness.Ready {
		return exitNotReady
	}
	return exitReady
}

// modulePath reads the module line of go.mod. It does not parse the rest:
// the gate needs the path to map directories to import paths, nothing more.
func modulePath(dir string) (string, error) {
	f, err := os.Open(filepath.Join(dir, "go.mod"))
	if err != nil {
		return "", fmt.Errorf("read go.mod: %w", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if rest, ok := strings.CutPrefix(line, "module "); ok {
			rest = strings.Trim(strings.TrimSpace(rest), `"`)
			if rest != "" {
				return rest, nil
			}
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", errors.New("go.mod has no module line")
}

// skipDirs are never part of the suite. testdata holds fixtures, which can
// include Go files that are not tests of this module; the gate's own tests
// keep sample suites there.
var skipDirs = map[string]bool{".git": true, "testdata": true, "vendor": true, "bin": true, ".state": true, "node_modules": true}

// maxTestFile bounds a single test file. The largest in this module is under
// 40 KB; a file a thousand times that is not a test file.
const maxTestFile = 8 << 20

func snapshotTree(root string) (testintegrity.Suite, error) {
	info, err := os.Stat(root)
	if err != nil {
		return testintegrity.Suite{}, err
	}
	if !info.IsDir() {
		return testintegrity.Suite{}, fmt.Errorf("%s is not a directory", root)
	}
	files := map[string][]byte{}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		// Symlinks are not followed: a link out of the tree would let the
		// tree under test supply a test file from anywhere.
		if !d.Type().IsRegular() || !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if fi.Size() > maxTestFile {
			return fmt.Errorf("%s is %d bytes; refusing to parse a test file that large", p, fi.Size())
		}
		body, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = body
		return nil
	})
	if err != nil {
		return testintegrity.Suite{}, err
	}
	return testintegrity.Snapshot(files)
}

func loadProfile(p string) (coverage.Profile, error) {
	f, err := os.Open(p)
	if err != nil {
		return coverage.Profile{}, err
	}
	defer f.Close()
	return coverage.Parse(f)
}

// approverCheck accepts a waiver approved by a qa or operator agent in the
// registry, or by a person written as human:<name>.
//
// Research and remediation may not approve. Remediation is the team whose
// fixes the tests check; letting it waive a test is letting it mark its own
// work. That is the rule the ARTEX brief states as "Do not modify Team 1's
// tests to bypass failures", made checkable.
//
// A revoked agent's approval still counts: it was valid when given, and
// revoking a credential is not retracting what it did. The registry is
// opened read-only; nothing here can add or change a credential.
func approverCheck(agentsFile string) (readiness.ApproverCheck, error) {
	if _, err := os.Stat(agentsFile); err != nil {
		return nil, fmt.Errorf("agents file: %w", err)
	}
	reg, err := agentauth.Load(agentsFile)
	if err != nil {
		return nil, err
	}
	roles := map[string]teams.Role{}
	for _, c := range reg.List() {
		roles[c.AgentID] = c.Role
	}
	return func(by string) error {
		if name, ok := strings.CutPrefix(by, "human:"); ok {
			if strings.TrimSpace(name) == "" {
				return errors.New("human: with no name")
			}
			return nil
		}
		role, ok := roles[by]
		if !ok {
			return fmt.Errorf("approved_by %q is not an agent in the registry and not human:<name>", by)
		}
		if role != teams.RoleQA && role != teams.RoleOperator {
			return fmt.Errorf("approved_by %q is a %s agent; only qa, operator or a human may approve weakening the suite", by, role)
		}
		return nil
	}, nil
}

func writeFile(p string, body []byte) error {
	if dir := filepath.Dir(p); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, body, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
