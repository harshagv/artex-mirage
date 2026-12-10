package correlate

import (
	"strings"
	"testing"
)

// Whatever a client sent, lit gives one code span with nothing in it that
// could act as Markdown or HTML, on one line.
func FuzzLitIsInert(f *testing.F) {
	for _, s := range []string{"", "id", "a`b", "x\n# h", "<script>", "[a](b)", "a|b", "‮", "\x00", strings.Repeat("é", 300), "A-ssh-auth"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := lit(s)
		body := strings.TrimSuffix(out, " (cut)")
		if len(body) < 2 || body[0] != '`' || body[len(body)-1] != '`' {
			t.Fatalf("not one code span: %q", out)
		}
		inner := body[1 : len(body)-1]
		if strings.ContainsAny(inner, "`|<>[]\n\r") {
			t.Fatalf("markup inside the span: %q", out)
		}
		for _, r := range out {
			if r < 0x20 || r > 0x7e {
				t.Fatalf("a non-printable or non-ASCII character in %q", out)
			}
		}
	})
}
