//go:build unix

package chainlog

import (
	"os"
	"os/signal"
	"syscall"
	"testing"
)

// HalfWrite calls appendOne while the file at path can grow by only a few
// bytes, so that the kernel stores the start of the record and refuses the
// rest. It fails the test unless appendOne reports that and the file is then
// exactly as it was.
//
// The limit holds for the whole process: not for parallel tests. macOS counts
// it from where the log's own descriptor last wrote, so a log that was opened
// again takes a record first, or the one that fails must exceed the file.
func HalfWrite(t *testing.T, path string, appendOne func() error) {
	t.Helper()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	signal.Ignore(syscall.SIGXFSZ) // the kernel also signals, which would end the test
	defer signal.Reset(syscall.SIGXFSZ)
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	small := old
	small.Cur = uint64(len(before)) + 10
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &small); err != nil {
		t.Fatal(err)
	}
	got := appendOne()
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Error("a record that did not fit was reported as saved")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Errorf("the failed record left the log at %d bytes; it had %d", len(after), len(before))
	}
}
