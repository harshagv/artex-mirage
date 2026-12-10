package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/chainlog"
	"github.com/harshagv/artex-mirage/internal/netcheck"
)

func TestProbeAndVerifyThroughTheCLI(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	os.WriteFile(plan, []byte(`{"from":"T","checks":[{"name":"open","addr":"`+ln.Addr().String()+`","expect":"reach"}]}`), 0o600)

	var out, errb bytes.Buffer
	if code := run([]string{"probe", "-plan", plan}, &out, &errb); code != exitOK {
		t.Fatalf("probe: %d %s", code, errb.String())
	}
	log := filepath.Join(dir, "log.jsonl")
	os.WriteFile(log, out.Bytes(), 0o600)
	var vout bytes.Buffer
	if code := run([]string{"verify", log}, &vout, &errb); code != exitOK || !strings.Contains(vout.String(), "chain intact, 1 records") {
		t.Fatalf("verify: %d %s %s", code, vout.String(), errb.String())
	}

	// A failing check exits 1, and so does verifying its log.
	os.WriteFile(plan, []byte(`{"from":"T","checks":[{"name":"open","addr":"`+ln.Addr().String()+`","expect":"isolated"}]}`), 0o600)
	out.Reset()
	if code := run([]string{"probe", "-plan", plan}, &out, &errb); code != exitFailed {
		t.Errorf("a reachable 'isolated' target: exit %d", code)
	}
	os.WriteFile(log, out.Bytes(), 0o600)
	if code := run([]string{"verify", log}, &vout, &errb); code != exitFailed {
		t.Errorf("verifying a log with a failure: exit %d", code)
	}

	// A verdict that does not follow from its outcome fails verification,
	// even with its hash recomputed to match.
	res := netcheck.Result{At: "t", From: "T", Check: "c", Addr: "10.0.0.1:1", Expect: "isolated", Outcome: "refused-by-host", Pass: true}
	h, _ := chainlog.Hash(1, chainlog.GenesisHash, res)
	forged, _ := json.Marshal(netcheck.Record{Seq: 1, PrevHash: chainlog.GenesisHash, Hash: h, Result: res})
	os.WriteFile(log, append(forged, '\n'), 0o600)
	errb.Reset()
	if code := run([]string{"verify", log}, &vout, &errb); code != exitError || !strings.Contains(errb.String(), "does not follow") {
		t.Errorf("a forged verdict: exit %d %s", code, errb.String())
	}
}

func TestUsageIsRefused(t *testing.T) {
	dir := t.TempDir()
	plan := filepath.Join(dir, "p.json")
	os.WriteFile(plan, []byte(`{"from":"T","checks":[{"name":"x","addr":"1.1.1.1:443","expect":"isolated"}]}`), 0o600)
	unknown := filepath.Join(dir, "u.json")
	os.WriteFile(unknown, []byte(`{"from":"T","checks":[],"extra":1}`), 0o600)
	empty := filepath.Join(dir, "empty.jsonl")
	os.WriteFile(empty, nil, 0o600)
	for name, args := range map[string][]string{
		"nothing":          {},
		"unknown command":  {"scan"},
		"probe, no plan":   {"probe"},
		"public target":    {"probe", "-plan", plan},
		"unknown field":    {"probe", "-plan", unknown},
		"huge timeout":     {"probe", "-plan", plan, "-timeout", "1h"},
		"verify, no logs":  {"verify"},
		"verify, empty":    {"verify", empty},
		"listen, no addr":  {"listen"},
		"listen, bad line": {"listen", "-addr", "127.0.0.1:0", "-banner", "a\nb"},
		"listen, long":     {"listen", "-addr", "127.0.0.1:0", "-banner", strings.Repeat("x", 65)},
	} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != exitError {
			t.Errorf("%s: exit %d", name, code)
		}
		if out.Len() != 0 && name == "public target" {
			t.Errorf("%s: wrote a log", name)
		}
	}
}
