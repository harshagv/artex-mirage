package observer

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpenAtDatesTheStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "o.jsonl")
	at := time.Date(2026, 12, 1, 2, 3, 4, 0, time.UTC)
	o, err := OpenAt(path, strings.Repeat("a", 64), strings.Repeat("b", 40), func() time.Time { return at })
	if err != nil {
		t.Fatal(err)
	}
	o.Close()
	recs, err := ReadLogFile(path)
	if err != nil || len(recs) != 1 || recs[0].Entry.Kind != KindStart || !recs[0].Entry.At.Equal(at) {
		t.Fatalf("%v %+v", err, recs)
	}
	if _, err := OpenAt(path, strings.Repeat("a", 64), strings.Repeat("b", 40), nil); err == nil {
		t.Error("a nil clock was taken")
	}
}
