package sshpot

import (
	"errors"
	"io"
)

var (
	errBudgetExhausted = errors.New("session_input_budget_exhausted")
	errLineTooLong     = errors.New("session_input_line_too_long")
)

// byteBudget caps how much shell input one connection may send. It is shared
// across a connection's session channels so that opening several channels does
// not multiply the allowance.
type byteBudget struct {
	remaining int64
}

func (b *byteBudget) take(n int64) bool {
	if b.remaining <= 0 {
		return false
	}
	b.remaining -= n
	return true
}

// lineReader reads newline-terminated input one byte at a time.
//
// Byte-at-a-time is deliberate rather than lazy: an interactive SSH channel
// delivers keystrokes, so there is no buffering to win, and a bufio.Reader
// over the channel would happily read past the budget before we could check
// it. The per-line and per-session caps are enforced as the bytes arrive.
type lineReader struct {
	r       io.Reader
	maxLine int
	buf     []byte
	oneByte [1]byte
}

func newLineReader(r io.Reader, maxLine int) *lineReader {
	return &lineReader{r: r, maxLine: maxLine, buf: make([]byte, 0, 256)}
}

// readLine returns one line without its terminator. Carriage returns are
// dropped, so both CR and CRLF terminate a line.
func (l *lineReader) readLine(budget *byteBudget) (string, error) {
	l.buf = l.buf[:0]
	for {
		n, err := l.r.Read(l.oneByte[:])
		if n == 1 {
			if !budget.take(1) {
				return "", errBudgetExhausted
			}
			c := l.oneByte[0]
			switch c {
			case '\n':
				return string(l.buf), nil
			case '\r':
				// Wait for the LF, or treat a lone CR as the terminator on the
				// next byte. Returning here matches what a client sending CRLF
				// expects, and a client sending bare CR gets the same.
				return string(l.buf), nil
			case 0x7f, 0x08: // DEL, BS
				if len(l.buf) > 0 {
					l.buf = l.buf[:len(l.buf)-1]
				}
			case 0x04, 0x03: // EOT (Ctrl-D), ETX (Ctrl-C)
				return "", io.EOF
			default:
				if len(l.buf) >= l.maxLine {
					return "", errLineTooLong
				}
				l.buf = append(l.buf, c)
			}
		}
		if err != nil {
			if len(l.buf) > 0 && errors.Is(err, io.EOF) {
				return string(l.buf), nil
			}
			return "", err
		}
	}
}
