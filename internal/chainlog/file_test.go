package chainlog

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// faulty is a real file whose next flush or cut fails.
type faulty struct {
	*os.File
	sync, cut error
	syncs     int
}

func (d *faulty) Sync() error {
	d.syncs++
	err := d.sync
	d.sync = nil
	return err
}

func (d *faulty) Truncate(n int64) error {
	if d.cut != nil {
		return d.cut
	}
	return d.File.Truncate(n)
}

func created(t *testing.T) (*File, *faulty, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "log")
	o, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f, err := NewFile(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	d := &faulty{File: f.d.(*os.File)}
	f.d = d
	return f, d, path
}

func put(t *testing.T, f *File, line string) {
	t.Helper()
	if err := f.Append([]byte(line)); err != nil {
		t.Fatal(err)
	}
}

func holds(t *testing.T, path, want string) {
	t.Helper()
	if b, err := os.ReadFile(path); err != nil || string(b) != want {
		t.Errorf("the log holds %q, %v; want %q", b, err, want)
	}
}

func TestAppendFlushesEachLine(t *testing.T) {
	f, d, path := created(t)
	line := append(make([]byte, 0, 8), "one"...)
	put(t, f, string(line))
	if err := f.Append(line); err != nil {
		t.Fatal(err)
	}
	if line[:4][3] != 0 {
		t.Error("Append wrote into the caller's slice")
	}
	holds(t, path, "one\none\n")
	if d.syncs != 2 {
		t.Errorf("%d flushes for 2 lines", d.syncs)
	}
}

func TestAFailedAppendIsTakenBack(t *testing.T) {
	f, d, path := created(t)
	put(t, f, "one")
	HalfWrite(t, path, func() error { return f.Append([]byte(strings.Repeat("x", 50))) })
	put(t, f, "two")
	d.sync = errors.New("the disk failed")
	if err := f.Append([]byte("lost")); err == nil || !strings.Contains(err.Error(), "the disk failed") {
		t.Errorf("err = %v", err)
	}
	holds(t, path, "one\ntwo\n")
	put(t, f, "three")
	holds(t, path, "one\ntwo\nthree\n")
}

func TestNewFileKeepsWhatIsThere(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	if err := os.WriteFile(path, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	f, err := NewFile(o)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	HalfWrite(t, path, func() error { return f.Append([]byte(strings.Repeat("x", 50))) })
	put(t, f, "two")
	holds(t, path, "one\ntwo\n")
}

func TestAFileThatCannotBePutBackIsLeftAlone(t *testing.T) {
	f, d, path := created(t)
	put(t, f, "one")
	d.sync, d.cut = errors.New("the disk failed"), errors.New("nor can it be cut")
	if err := f.Append([]byte("lost")); err == nil || !strings.Contains(err.Error(), "the disk failed") {
		t.Errorf("err = %v", err)
	}
	d.cut = nil
	if err := f.Append([]byte("after")); err == nil || !strings.Contains(err.Error(), "nor can it be cut") {
		t.Errorf("a later append: %v", err)
	}
	holds(t, path, "one\nlost\n")
}
