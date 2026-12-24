package k8spot

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A label selector, read token by token as the API server reads one, because
// what it says about a bad one is which token it stopped at.

const (
	badLabelKey   = "name part must consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character (e.g. 'MyName',  or 'my.name',  or '123-abc', regex used for validation is '([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]')"
	badLabelValue = "a valid label must be an empty string or consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character (e.g. 'MyValue',  or 'my_value',  or '12345', regex used for validation is '(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?')"
)

var (
	labelKey   = regexp.MustCompile(`^([a-z0-9]([-a-z0-9.]*[a-z0-9])?/)?([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]$`)
	labelValue = regexp.MustCompile(`^(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?$`)
)

// operators are the signs a selector is made of. A run of signs is cut into
// the longest of these.
var operators = []string{"==", "!=", "=", "!", "<", ">", "(", ")", ","}

type labelLexer []string // the tokens left, "" at the end

func lexLabels(s string) (out labelLexer) {
	for s = strings.TrimLeft(s, " \t\r\n"); s != ""; s = strings.TrimLeft(s, " \t\r\n") {
		i := slices.IndexFunc(operators, func(op string) bool { return strings.HasPrefix(s, op) })
		n := strings.IndexAny(s, " \t\r\n=!<>(),")
		switch {
		case i >= 0:
			n = len(operators[i])
		case n < 0:
			n = len(s)
		}
		out, s = append(out, s[:n]), s[n:]
	}
	return out
}

func (l labelLexer) peek() string {
	if len(l) == 0 {
		return ""
	}
	return l[0]
}

func (l *labelLexer) next() string {
	t := l.peek()
	if len(*l) > 0 {
		*l = (*l)[1:]
	}
	return t
}

func isWord(token string) bool { return token != "" && !slices.Contains(operators, token) }

func found(token, expected string) error {
	return fmt.Errorf("found '%s'%s", clip(token, 256), expected)
}

// labelSelector is a test of an object's labels for each requirement.
func labelSelector(s string) (out []func(*object) bool, err error) {
	l := lexLabels(s)
	for {
		if t := l.peek(); t == "" {
			return out, nil
		} else if !isWord(t) && t != "!" {
			return nil, found(t, ", expected: !, identifier, or 'end of string'")
		}
		f, err := l.requirement()
		if err != nil {
			return nil, fmt.Errorf("unable to parse requirement: %w", err)
		}
		out = append(out, f)
		switch t := l.next(); t {
		case "":
			return out, nil
		case ",":
			if t := l.peek(); !isWord(t) && t != "!" {
				return nil, found(t, ", expected: identifier after ','")
			}
		default:
			return nil, found(t, ", expected: ',' or 'end of string'")
		}
	}
}

func (l *labelLexer) requirement() (func(*object) bool, error) {
	absent := l.peek() == "!"
	if absent {
		l.next()
	}
	key := l.next()
	if !isWord(key) {
		return nil, found(key, ", expected: identifier")
	}
	if !labelKey.MatchString(key) {
		return nil, fmt.Errorf("<nil>: Invalid value: %q: %s", clip(key, 256), badLabelKey)
	}
	label := func(o *object) (string, bool) {
		m := o.at("metadata", "labels")
		return m.str(key), m != nil && m.has(key)
	}
	if t := l.peek(); t == "" || t == "," {
		return func(o *object) bool { _, has := label(o); return has != absent }, nil
	}
	op := l.next()
	var values []string
	switch op {
	case "in", "notin":
		if t := l.next(); t != "(" {
			return nil, found(t, " expected: '('")
		}
		var err error
		if values, err = l.set(); err != nil {
			return nil, err
		}
	case "=", "==", "!=", "<", ">":
		values = []string{""}
		if t := l.peek(); t != "" && t != "," {
			if values[0] = l.next(); !isWord(t) {
				return nil, found(t, ", expected: identifier")
			}
		}
	default:
		return nil, found(op, ", expected: in, notin, =, ==, !=, gt, lt")
	}
	if op == "<" || op == ">" {
		want, err := strconv.ParseInt(values[0], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("values[0]: Invalid value: %q: for 'Gt', 'Lt' operators, the value must be an integer", clip(values[0], 256))
		}
		return func(o *object) bool {
			v, _ := label(o)
			n, err := strconv.ParseInt(v, 10, 64)
			return err == nil && (op == ">" && n > want || op == "<" && n < want)
		}, nil
	}
	for i, v := range values {
		if !labelValue.MatchString(v) || len(v) > 63 {
			return nil, fmt.Errorf("values[%d][%s]: Invalid value: %q: %s", i, clip(key, 256), clip(v, 256), badLabelValue)
		}
	}
	want := op == "in" || op == "=" || op == "=="
	return func(o *object) bool {
		v, has := label(o)
		return (has && slices.Contains(values, v)) == want
	}, nil
}

// set is what is between the brackets of "in (a, b)", and the last bracket.
func (l *labelLexer) set() (out []string, err error) {
	for {
		t := l.next()
		switch {
		case t == ")":
			return append(out, ""), nil // nothing, or nothing after a comma
		case t == ",":
			out = append(out, "")
			continue
		case !isWord(t):
			return nil, found(t, ", expected: ',', ')' or identifier")
		}
		out = append(out, t)
		switch t := l.next(); t {
		case ")":
			return out, nil
		case ",":
		default:
			return nil, found(t, ", expected: ',' or ')'")
		}
	}
}
