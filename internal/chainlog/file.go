package chainlog

import (
	"fmt"
	"io"
	"os"
)

// disk is what a File needs of *os.File.
type disk interface {
	io.WriteCloser
	Sync() error
	Truncate(size int64) error
}

// File appends whole lines to a chained log and keeps it readable when the
// disk fails. A write that fails halfway, on a full disk for one, leaves half
// a line, and one such line makes the whole log unreadable: nothing after it
// verifies, and nothing opens the log to append again.
//
// It is not safe for concurrent use. The evidence log has its own writer,
// which does the same for records that share a flush.
type File struct {
	d      disk
	size   int64 // of the good lines
	broken error // set for good when the file could not be put right
}

// NewFile continues f after what it holds, which the caller has verified. f
// must be open with O_APPEND: without it, the record after a failed write
// would go where the failed one ended, and leave a hole.
func NewFile(f *os.File) (*File, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return &File{d: f, size: fi.Size()}, nil
}

// Append adds line and a newline, and returns once they are on the disk.
// After an error the file is as it was before, and can be appended to again:
// the caller must not count the record. If the file cannot be put back,
// every later Append fails and changes nothing.
func (f *File) Append(line []byte) error {
	if f.broken != nil {
		return f.broken
	}
	b := append(line[:len(line):len(line)], '\n')
	_, err := f.d.Write(b)
	if err != nil {
		err = fmt.Errorf("write record: %w", err)
	} else if err = f.d.Sync(); err != nil {
		// Nobody can say now which bytes reached the disk, and a second
		// flush may report success without them.
		err = fmt.Errorf("sync record: %w", err)
	}
	if err != nil {
		if cut := f.d.Truncate(f.size); cut != nil {
			f.broken = fmt.Errorf("the log could not be put back after a failed write, so nothing more is added to it: %w", cut)
		}
		return err
	}
	f.size += int64(len(b))
	return nil
}

// Close closes the file.
func (f *File) Close() error { return f.d.Close() }
