package readiness

import (
	"fmt"
	"io"
	"strings"
)

// WriteMarkdown renders the report for a person.
//
// Test output and skip reasons are written inside fenced code blocks, never
// as prose. They are produced by test code, and a test in this module can
// print evidence an attacker wrote; in a code block it renders as data and
// cannot add headings, links or images to the report.
func (r Report) WriteMarkdown(w io.Writer) error {
	var b strings.Builder

	fmt.Fprintf(&b, "# Release readiness: %s\n\n", r.Verdict)
	fmt.Fprintf(&b, "| | |\n|---|---|\n")
	fmt.Fprintf(&b, "| Base | `%s` |\n", orUnknown(r.BaseRev))
	fmt.Fprintf(&b, "| Head | `%s` |\n", orUnknown(r.HeadRev))
	fmt.Fprintf(&b, "| Suite fingerprint | `%s` |\n", r.SuiteFingerprint)
	fmt.Fprintf(&b, "| Generated | %s |\n", r.GeneratedAt.Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(&b, "| Tests | %d passed, %d failed, %d skipped, %d did not finish (%d packages) |\n\n",
		r.Totals.Passed, r.Totals.Failed, r.Totals.Skipped, r.Totals.Incomplete, r.Totals.Packages)

	if len(r.Blockers) == 0 {
		b.WriteString("No blockers.\n\n")
	} else {
		fmt.Fprintf(&b, "## Blockers (%d)\n\n", len(r.Blockers))
		b.WriteString("| Kind | Subject | Detail |\n|---|---|---|\n")
		for _, x := range r.Blockers {
			fmt.Fprintf(&b, "| %s | `%s` | %s |\n", x.Kind, cell(x.Subject), cell(x.Detail))
		}
		b.WriteString("\n")
	}

	if len(r.Regressions) > 0 {
		fmt.Fprintf(&b, "## Regressions (%d)\n\nTests that existed at base and now fail:\n\n", len(r.Regressions))
		for _, t := range r.Regressions {
			fmt.Fprintf(&b, "- `%s`\n", cell(t))
		}
		b.WriteString("\n")
	}

	if len(r.Waived) > 0 {
		fmt.Fprintf(&b, "## Deliberate weakenings (%d)\n\n", len(r.Waived))
		b.WriteString("These passed the gate on a waiver. Each is a test or floor that now accepts more than it did; read the reason.\n\n")
		b.WriteString("| Weakening | Detail | Reason | Approved by | Finding |\n|---|---|---|---|---|\n")
		for _, w := range r.Waived {
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s |\n",
				cell(w.ID()), cell(w.Detail), cell(w.Waiver.Reason), cell(w.Waiver.ApprovedBy), cell(w.Waiver.Finding))
		}
		b.WriteString("\n")
	}

	if len(r.Warnings) > 0 {
		fmt.Fprintf(&b, "## Warnings (%d)\n\n", len(r.Warnings))
		for _, s := range r.Warnings {
			fmt.Fprintf(&b, "- %s\n", cell(s))
		}
		b.WriteString("\n")
	}

	if len(r.Coverage) > 0 {
		b.WriteString("## Coverage\n\n| Package | Statements | Coverage | Floor | |\n|---|---:|---:|---:|---|\n")
		for _, c := range r.Coverage {
			floor, mark := "none", ""
			if c.Floor != nil {
				floor = fmt.Sprintf("%.1f%%", *c.Floor)
				mark = "ok"
				if !c.OK {
					mark = "**below**"
				}
			}
			fmt.Fprintf(&b, "| `%s` | %d | %.1f%% | %s | %s |\n", cell(c.ImportPath), c.Statements, c.Percent, floor, mark)
		}
		b.WriteString("\n")
	}

	for _, section := range []struct {
		title string
		runs  []TestRun
	}{{"Failures", r.Failures}, {"Skips", r.Skips}} {
		if len(section.runs) == 0 {
			continue
		}
		fmt.Fprintf(&b, "## %s (%d)\n\n", section.title, len(section.runs))
		for _, t := range section.runs {
			fmt.Fprintf(&b, "### `%s.%s`\n\n", cell(t.Package), cell(t.Name))
			if t.Output != "" {
				fence := codeFence(t.Output)
				fmt.Fprintf(&b, "%stext\n%s\n%s\n\n", fence, strings.TrimRight(t.Output, "\n"), fence)
			}
		}
	}

	_, err := io.WriteString(w, b.String())
	return err
}

// cell makes a string safe inside one table cell: no pipe to split the row,
// no newline to end it.
func cell(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "`", "'")
	return s
}

// codeFence returns a backtick fence longer than any run of backticks in s,
// so the content cannot close the block it is in.
func codeFence(s string) string {
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	if longest < 3 {
		return "```"
	}
	return strings.Repeat("`", longest+1)
}
