package main

import (
	"errors"
	"os"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReadPassword(t *testing.T) {
	long := strings.Repeat("p", maxPassword)
	for in, want := range map[string]string{"pw\n": "pw", "pw\r\n": "pw", "pw": "pw", "pw\nrest\n": "pw", long + "\n": long} {
		if got, err := readPassword(strings.NewReader(in)); err != nil || got != want {
			t.Errorf("%.20q: %q %v", in, got, err)
		}
	}
	for in, want := range map[string]string{"": "no password", "\n": "no password", long + "p\n": "over 1024 bytes"} {
		if _, err := readPassword(strings.NewReader(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.20q: %v, want %q", in, err, want)
		}
	}
	if _, err := readPassword(iotest.ErrReader(errors.New("boom"))); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("a failing reader: %v", err)
	}
}

// -operator with nothing on standard input stops before a log is made.
func TestOperatorNeedsAPassword(t *testing.T) {
	e := newEnv(t)
	sc := e.write(t, "s.json", strings.Replace(scenarioJSON, "%d", "200", 1))
	code, _, errs := mirage("run", "-scope", e.scope, "-scenario", sc, "-log", e.path("run.jsonl"), "-operator", "ARTEX")
	if code != exitError || !strings.Contains(errs, "no password on standard input") {
		t.Errorf("%d %s", code, errs)
	}
	if _, err := os.Stat(e.path("run.jsonl")); err == nil {
		t.Error("a log was left behind")
	}
}
