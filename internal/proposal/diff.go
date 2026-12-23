package proposal

import (
	"fmt"
	"strings"
)

const (
	context  = 3
	maxCells = 8 << 20 // of the table below
)

// unified is the unified diff of two texts that both end in a newline, as
// gofmt leaves them, and how many lines it adds and removes. It is empty
// when they are the same.
func unified(path, a, b string) (diff string, added, removed int, err error) {
	if a == b {
		return "", 0, 0, nil
	}
	if !strings.HasSuffix(a, "\n") || !strings.HasSuffix(b, "\n") {
		return "", 0, 0, fmt.Errorf("%s does not end in a newline", path)
	}
	x, y := strings.SplitAfter(a, "\n"), strings.SplitAfter(b, "\n")
	x, y = x[:len(x)-1], y[:len(y)-1]
	ops, err := script(x, y)
	if err != nil {
		return "", 0, 0, fmt.Errorf("%s: %w", path, err)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "--- a/%s\n+++ b/%s\n", path, path)
	for i := 0; i < len(ops); {
		if ops[i].kind == ' ' {
			i++
			continue
		}
		// A hunk runs on while the next change is near enough to share
		// context with this one.
		start, end := max(0, i-context), i
		for j := i; j < len(ops) && j <= end+2*context; j++ {
			if ops[j].kind != ' ' {
				end = j
			}
		}
		stop := min(len(ops), end+context+1)
		n, m := 0, 0
		var body strings.Builder
		for _, o := range ops[start:stop] {
			body.WriteString(string(o.kind) + o.line)
			switch o.kind {
			case ' ':
				n, m = n+1, m+1
			case '-':
				n, removed = n+1, removed+1
			case '+':
				m, added = m+1, added+1
			}
		}
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n%s", ops[start].x+1, n, ops[start].y+1, m, body.String())
		i = stop
	}
	return out.String(), added, removed, nil
}

// op is one line of a diff, and how many lines of each side precede it.
type op struct {
	kind rune // ' ', '-' or '+'
	line string
	x, y int
}

// script is a shortest edit script from x to y, by longest common
// subsequence of what is left once the equal ends are set aside.
func script(x, y []string) ([]op, error) {
	head := 0
	for head < len(x) && head < len(y) && x[head] == y[head] {
		head++
	}
	tail := 0
	for tail < len(x)-head && tail < len(y)-head && x[len(x)-1-tail] == y[len(y)-1-tail] {
		tail++
	}
	n, m := len(x)-head-tail, len(y)-head-tail
	if (n+1)*(m+1) > maxCells {
		return nil, fmt.Errorf("the changes are too far apart to compare")
	}
	w := m + 1
	lcs := make([]int32, (n+1)*w)
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if x[head+i] == y[head+j] {
				lcs[i*w+j] = lcs[(i+1)*w+j+1] + 1
			} else {
				lcs[i*w+j] = max(lcs[(i+1)*w+j], lcs[i*w+j+1])
			}
		}
	}
	var ops []op
	i, j := 0, 0
	keep := func() { ops = append(ops, op{' ', x[i], i, j}); i, j = i+1, j+1 }
	for i < head {
		keep()
	}
	for i < head+n || j < head+m {
		switch p, q := i-head, j-head; {
		case p < n && q < m && x[i] == y[j]:
			keep()
		case q == m || (p < n && lcs[(p+1)*w+q] >= lcs[p*w+q+1]):
			ops = append(ops, op{'-', x[i], i, j})
			i++
		default:
			ops = append(ops, op{'+', y[j], i, j})
			j++
		}
	}
	for i < len(x) {
		keep()
	}
	return ops, nil
}
