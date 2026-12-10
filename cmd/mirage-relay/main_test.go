package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestUsageIsRefusedBeforeListening(t *testing.T) {
	for name, args := range map[string][]string{
		"nothing":       {},
		"no target":     {"-listen", "127.0.0.1:0"},
		"public target": {"-listen", "127.0.0.1:0", "-to", "1.1.1.1:443"},
		"a name":        {"-listen", "127.0.0.1:0", "-to", "ollama:11434"},
		"bad allow":     {"-listen", "127.0.0.1:0", "-to", "127.0.0.1:1", "-allow", "10.0.0.0/33"},
		"no cap":        {"-listen", "127.0.0.1:0", "-to", "127.0.0.1:1", "-max-conns", "0"},
		"extra":         {"-listen", "127.0.0.1:0", "-to", "127.0.0.1:1", "stray"},
		"unknown flag":  {"-connect-to-anything"},
	} {
		var errb bytes.Buffer
		if code := run(args, &errb); code != 2 {
			t.Errorf("%s: exit %d (%s)", name, code, strings.TrimSpace(errb.String()))
		}
		if strings.Contains(errb.String(), "relay listening") {
			t.Errorf("%s: it listened", name)
		}
	}
}
