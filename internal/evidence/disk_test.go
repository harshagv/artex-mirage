package evidence

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// disk is a log file whose disk stalls and fails when told to.
type disk struct {
	*os.File
	mu       sync.Mutex
	size     int64 // written
	safe     int64 // flushed
	syncs    int
	entered  chan struct{} // when set, each Sync says it began and waits
	release  chan struct{}
	syncErr  error // for the next Sync
	short    bool  // the next Write stores half and fails
	truncErr error
}

var errDisk = errors.New("the disk failed")

func (d *disk) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.short {
		d.short = false
		n, _ := d.File.Write(p[:len(p)/2])
		d.size += int64(n)
		return n, errDisk
	}
	n, err := d.File.Write(p)
	d.size += int64(n)
	return n, err
}

func (d *disk) Sync() error {
	d.mu.Lock()
	d.syncs++
	at, entered, release := d.size, d.entered, d.release
	d.mu.Unlock()
	if entered != nil {
		entered <- struct{}{}
		<-release
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, err := d.File.Stat(); err != nil {
		return err // closed
	}
	if err := d.syncErr; err != nil {
		d.syncErr = nil
		return err
	}
	d.safe = max(d.safe, at)
	return nil
}

func (d *disk) Truncate(n int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.truncErr != nil {
		return d.truncErr
	}
	d.size = n
	return d.File.Truncate(n)
}

func (d *disk) flushed() int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.safe
}

func onDisk(t *testing.T) (*Store, *disk, string) {
	t.Helper()
	s, path := openTemp(t)
	d := &disk{File: s.f.(*os.File)}
	s.f = d
	t.Cleanup(func() { // before the store is closed, which may flush
		d.mu.Lock()
		defer d.mu.Unlock()
		d.entered = nil
	})
	return s, d, path
}

func add(t *testing.T, s *Store, line string) Record {
	t.Helper()
	rec, err := s.Append(testEvent(line))
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// whole checks that the log verifies, holds want, and can be opened again.
func whole(t *testing.T, s *Store, path string, want ...string) {
	t.Helper()
	var got []string
	n, head, err := ReadVerified(path, func(r Record) error {
		got = append(got, r.Event.Detail["line"])
		return nil
	})
	if err != nil || strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("the log holds %v, %v; want %v", got, err, want)
	}
	if hn, hh := s.Head(); hn != n || hh != head {
		t.Errorf("Head says %d %.8s; the log ends at %d %.8s", hn, hh, n, head)
	}
	again, err := Open(path)
	if err != nil {
		t.Fatalf("a restart: %v", err)
	}
	again.Close()
}

// written waits until the store has written n records.
func written(t *testing.T, s *Store, n uint64) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		s.mu.Lock()
		seq := s.written.seq
		s.mu.Unlock()
		if seq == n {
			return
		}
	}
	t.Fatalf("%d records were never written", n)
}

func TestRecordsWaitingForTheDiskShareAFlush(t *testing.T) {
	s, d, path := onDisk(t)
	d.entered, d.release = make(chan struct{}), make(chan struct{})
	results := make(chan error, 11)
	put := func(i int) {
		rec, err := s.Append(testEvent(fmt.Sprint("c", i)))
		// What Append returns is on the disk, whichever flush took it.
		if n, _ := s.Head(); err == nil && n < rec.Seq {
			err = fmt.Errorf("record %d returned with %d on the disk", rec.Seq, n)
		}
		results <- err
	}
	go put(0)
	<-d.entered // the first flush is under way
	for i := 1; i <= 10; i++ {
		go put(i)
	}
	written(t, s, 11) // and does not hold up the writing
	if n, _ := s.Head(); n != 0 || len(results) != 0 {
		t.Errorf("Head says %d and %d appends returned before anything was flushed", n, len(results))
	}
	d.release <- struct{}{}
	<-d.entered
	d.release <- struct{}{}
	for range 11 {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if d.syncs != 2 {
		t.Errorf("%d flushes for 11 records; want 2", d.syncs)
	}
	if n, err := VerifyFile(path); err != nil || n != 11 {
		t.Errorf("%d records, %v", n, err)
	}
	if d.flushed() != d.size {
		t.Errorf("%d bytes flushed of %d", d.flushed(), d.size)
	}
}

func TestHalfALineIsTakenBack(t *testing.T) {
	s, d, path := onDisk(t)
	add(t, s, "one")
	d.short = true
	if _, err := s.Append(testEvent("lost")); !errors.Is(err, errDisk) {
		t.Fatalf("err = %v", err)
	}
	whole(t, s, path, "one")
	if rec := add(t, s, "two"); rec.Seq != 2 {
		t.Errorf("seq %d", rec.Seq)
	}
	whole(t, s, path, "one", "two")
}

// Half a line must not cost the whole ones that still wait for their flush.
func TestHalfALineLeavesTheOnesBeforeIt(t *testing.T) {
	s, d, path := onDisk(t)
	d.entered, d.release = make(chan struct{}), make(chan struct{})
	first := make(chan error, 1)
	go func() { _, err := s.Append(testEvent("one")); first <- err }()
	<-d.entered
	d.mu.Lock()
	d.short = true
	d.mu.Unlock()
	if _, err := s.Append(testEvent("lost")); !errors.Is(err, errDisk) {
		t.Fatalf("err = %v", err)
	}
	d.release <- struct{}{}
	if err := <-first; err != nil {
		t.Errorf("the record before it: %v", err)
	}
	whole(t, s, path, "one")
}

// Nobody is told that a record is safe when its flush failed, and a later
// record with the same number must not make it look so.
func TestAFailedFlushTakesBackAllItsRecords(t *testing.T) {
	s, d, path := onDisk(t)
	add(t, s, "one")
	d.entered, d.release = make(chan struct{}), make(chan struct{})
	d.syncErr = errDisk
	results := make(chan error, 3)
	go func() { _, err := s.Append(testEvent("lost")); results <- err }()
	<-d.entered
	for range 2 {
		go func() { _, err := s.Append(testEvent("lost")); results <- err }()
	}
	written(t, s, 4)
	d.mu.Lock()
	d.entered = nil // later flushes do not wait
	d.mu.Unlock()
	d.release <- struct{}{}
	for range 3 {
		if err := <-results; !errors.Is(err, errDisk) {
			t.Errorf("err = %v; want the disk's", err)
		}
	}
	whole(t, s, path, "one")
	for i, c := range []string{"two", "three", "four"} {
		if rec := add(t, s, c); rec.Seq != uint64(i+2) {
			t.Errorf("%s is record %d", c, rec.Seq)
		}
	}
	whole(t, s, path, "one", "two", "three", "four")
}

// One waiter of a failed flush can be slow to hear of it. By then other
// records have its number, and are on the disk.
func TestALateWaiterIsNotTakenForItsSuccessor(t *testing.T) {
	s, d, _ := onDisk(t)
	rec, undone, err := s.write(testEvent("lost"))
	if err != nil {
		t.Fatal(err)
	}
	d.syncErr = errDisk
	if _, err := s.Append(testEvent("lost too")); !errors.Is(err, errDisk) {
		t.Fatalf("err = %v", err)
	}
	if again := add(t, s, "one"); again.Seq != rec.Seq {
		t.Fatalf("the number was not used again (%d, %d), so this tests nothing", again.Seq, rec.Seq)
	}
	if err := s.settle(rec.Seq, undone); !errors.Is(err, errDisk) {
		t.Errorf("err = %v; the record is gone", err)
	}
}

func TestALogThatCannotBePutRightIsLeftAlone(t *testing.T) {
	for name, fail := range map[string]func(*disk){
		"half a line":    func(d *disk) { d.short = true },
		"a failed flush": func(d *disk) { d.syncErr = errDisk },
	} {
		s, d, path := onDisk(t)
		add(t, s, "one")
		fail(d)
		d.truncErr = errors.New("nor can it be cut")
		if _, err := s.Append(testEvent("lost")); !errors.Is(err, errDisk) {
			t.Errorf("%s: %v", name, err)
		}
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		d.truncErr = nil
		if _, err := s.Append(testEvent("after")); err == nil || !strings.Contains(err.Error(), "taken back to record 1") {
			t.Errorf("%s: a later append: %v", name, err)
		}
		if after, _ := os.ReadFile(path); string(after) != string(before) {
			t.Errorf("%s: something was added", name)
		}
		if n, _ := s.Head(); n != 1 {
			t.Errorf("%s: Head says %d", name, n)
		}
	}
}

// A log that was there already is taken back to its own end, not to nothing.
func TestAnOpenedLogKeepsItsRecords(t *testing.T) {
	s, _, path := onDisk(t)
	add(t, s, "one")
	add(t, s, "two")
	s.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	d := &disk{File: s.f.(*os.File), short: true}
	s.f = d
	if _, err := s.Append(testEvent("lost")); err == nil {
		t.Fatal("no error")
	}
	whole(t, s, path, "one", "two")
	d.syncErr = errDisk
	if _, err := s.Append(testEvent("lost")); err == nil {
		t.Fatal("no error")
	}
	whole(t, s, path, "one", "two")
}

// A record written but not yet flushed when the log is closed is not lost,
// and its writer is not told that it was.
func TestCloseFlushesWhatWaits(t *testing.T) {
	s, d, path := onDisk(t)
	rec, undone, err := s.write(testEvent("last"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if d.flushed() != d.size || d.size == 0 {
		t.Errorf("%d bytes flushed of %d", d.flushed(), d.size)
	}
	if err := s.settle(rec.Seq, undone); err != nil {
		t.Errorf("its writer hears: %v", err)
	}
	whole(t, s, path, "last")
}

func TestCloseSaysWhenTheLastRecordsMayBeLost(t *testing.T) {
	s, d, _ := onDisk(t)
	rec, undone, err := s.write(testEvent("last"))
	if err != nil {
		t.Fatal(err)
	}
	d.syncErr = errDisk
	if err := s.Close(); !errors.Is(err, errDisk) {
		t.Errorf("Close: %v", err)
	}
	if err := s.settle(rec.Seq, undone); !errors.Is(err, errDisk) {
		t.Errorf("its writer hears: %v", err)
	}
}

func TestCloseWaitsForAFlushInProgress(t *testing.T) {
	s, d, _ := onDisk(t)
	d.entered, d.release = make(chan struct{}), make(chan struct{})
	appended, closed := make(chan error, 1), make(chan error, 1)
	go func() { _, err := s.Append(testEvent("last")); appended <- err }()
	<-d.entered
	go func() { closed <- s.Close() }()
	select {
	case <-closed:
		t.Error("closed during a flush")
	case <-d.entered:
		t.Error("a second flush during the first")
	case <-time.After(50 * time.Millisecond):
	}
	close(d.release)
	if err := <-appended; err != nil {
		t.Error(err)
	}
}
