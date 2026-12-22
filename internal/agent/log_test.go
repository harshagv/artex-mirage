package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harshagv/artex-mirage/internal/teams"
)

func start(run string) Entry {
	return Entry{RunID: run, At: time.Now(), Kind: RecStart, Role: teams.RoleQA, Model: &ModelID{Name: "m"}, Limits: &DefaultLimits}
}

func write(t *testing.T, entries ...Entry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "t.jsonl")
	l, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	return path
}

func TestATranscriptIsPrivateAndNeverOverwritten(t *testing.T) {
	path := write(t, start("A-1"))
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, %v", fi.Mode(), err)
	}
	if _, err := Create(path); err == nil {
		t.Error("an existing transcript was opened for writing")
	}
}

func TestAnEditedTranscriptDoesNotVerify(t *testing.T) {
	path := write(t, start("A-1"), Entry{RunID: "A-1", Kind: RecAnswer, Content: "held"}, Entry{RunID: "A-1", Kind: RecEnd, End: EndReported})
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLog(strings.NewReader(string(raw))); err != nil {
		t.Fatalf("unedited: %v", err)
	}
	lines := strings.SplitAfter(string(raw), "\n")
	for name, s := range map[string]string{
		"a word changed":  strings.Replace(string(raw), "held", "used", 1),
		"a record gone":   lines[0] + lines[2],
		"the start gone":  lines[1] + lines[2],
		"a field added":   strings.Replace(string(raw), `{"seq":1,`, `{"seq":1,"note":"x",`, 1),
		"an empty file":   "",
		"something else":  "{}\n",
		"a record copied": string(raw) + lines[2],
	} {
		if _, err := ReadLog(strings.NewReader(s)); err == nil {
			t.Errorf("%s: it verified", name)
		}
	}
}

// Each record of the splice is whole; only the link to the one before it says
// it came from another file.
func TestASplicedTranscriptDoesNotVerify(t *testing.T) {
	split := func(answer string) []string {
		raw, err := os.ReadFile(write(t, start("A-1"), Entry{RunID: "A-1", Kind: RecAnswer, Content: answer}))
		if err != nil {
			t.Fatal(err)
		}
		return strings.SplitAfter(string(raw), "\n")
	}
	a := split("one")
	time.Sleep(time.Millisecond) // the starts differ by their time
	b := split("two")
	if _, err := ReadLog(strings.NewReader(a[0] + b[1])); err == nil || !strings.Contains(err.Error(), "chain is broken") {
		t.Errorf("err = %v", err)
	}
}

func TestATranscriptHoldsOneRun(t *testing.T) {
	end := Entry{RunID: "A-1", Kind: RecEnd, End: EndReported}
	for name, entries := range map[string][]Entry{
		"no start":        {{RunID: "A-1", Kind: RecAnswer}},
		"another run":     {start("A-1"), {RunID: "A-2", Kind: RecAnswer}},
		"started twice":   {start("A-1"), start("A-1")},
		"after the end":   {start("A-1"), end, {RunID: "A-1", Kind: RecAnswer}},
		"no model at all": {{RunID: "A-1", Kind: RecStart, Limits: &DefaultLimits}},
	} {
		if _, err := ReadLogFile(write(t, entries...)); err == nil {
			t.Errorf("%s: it verified", name)
		}
	}
	// A killed run has no end, and what it did can still be read.
	if recs, err := ReadLogFile(write(t, start("A-1"), Entry{RunID: "A-1", Kind: RecAnswer})); err != nil || len(recs) != 2 {
		t.Errorf("a killed run: %d records, %v", len(recs), err)
	}
}

// Attacker bytes that are not UTF-8 reach the model, and may come back.
func TestTextThatIsNotUTF8StillVerifies(t *testing.T) {
	bad := "a\xff\xfeb\u2028<script>"
	path := write(t, start("A-1"), Entry{RunID: "A-1", Kind: RecAnswer, Content: bad, Thinking: bad, Calls: []Call{{Tool: bad, Arguments: "{}"}}},
		Entry{RunID: "A-1", Kind: RecTool, Tool: bad, Arguments: bad, Detail: bad}, Entry{RunID: "A-1", Kind: RecEnd, Report: bad})
	if _, err := ReadLogFile(path); err != nil {
		t.Error(err)
	}
}

func TestARecordTooLongToReadBackIsRefused(t *testing.T) {
	l, err := Create(filepath.Join(t.TempDir(), "t"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.Append(Entry{Kind: RecAnswer, Content: strings.Repeat("x", maxLine)}); err == nil {
		t.Error("written")
	}
	if _, err := json.Marshal(l.seq); err != nil || l.seq != 0 {
		t.Errorf("the refused record moved the chain to %d", l.seq)
	}
}
