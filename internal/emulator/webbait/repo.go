package webbait

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// repository is a git repository's directory as git itself lays it out, made
// in memory. Tools that rebuild a site's source from an exposed /.git/ find
// every object there, whole, down to a password that a later commit removed.
type repository struct {
	files map[string][]byte // by path below .git
	when  map[string]time.Time
	plain map[string]string // an object before compression
}

type commit struct {
	at      time.Time
	message string
	files   map[string]string // the whole tree: a flat one
}

func newRepository(author, remote string, commits []commit) *repository {
	r := &repository{files: map[string][]byte{}, when: map[string]time.Time{}, plain: map[string]string{}}
	var parent, log string
	var last commit
	for _, c := range commits {
		var tree bytes.Buffer
		for _, name := range slices.Sorted(maps.Keys(c.files)) {
			sum := r.object("blob", []byte(c.files[name]), c.at)
			fmt.Fprintf(&tree, "100644 %s\x00%s", name, sum[:])
		}
		root := r.object("tree", tree.Bytes(), c.at)
		who := fmt.Sprintf("%s %d +0000", author, c.at.Unix())
		text := "tree " + short(root[:]) + "\n"
		was, action := strings.Repeat("0", 40), "commit (initial)"
		if parent != "" {
			text += "parent " + parent + "\n"
			was, action = parent, "commit"
		}
		text += "author " + who + "\ncommitter " + who + "\n\n" + c.message + "\n"
		sum := r.object("commit", []byte(text), c.at)
		parent, last = short(sum[:]), c
		log += was + " " + parent + " " + who + "\t" + action + ": " + c.message + "\n"
	}
	put := func(name, text string, at time.Time) { r.files[name], r.when[name] = []byte(text), at }
	first := commits[0].at
	put("HEAD", "ref: refs/heads/main\n", first)
	put("config", "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n"+
		"[remote \"origin\"]\n\turl = "+remote+"\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"+
		"[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n", first)
	put("description", "Unnamed repository; edit this file 'description' to name the repository.\n", first)
	put("info/exclude", "# git ls-files --others --exclude-from=.git/info/exclude\n# Lines that start with '#' are comments.\n"+
		"# For a project mostly in C, the following would be a good set of\n# exclude patterns (uncomment them if you want to use them):\n# *.[oa]\n# *~\n", first)
	put("COMMIT_EDITMSG", last.message+"\n", last.at)
	put("refs/heads/main", parent+"\n", last.at)
	put("refs/remotes/origin/main", parent+"\n", last.at)
	put("logs/HEAD", log, last.at)
	put("logs/refs/heads/main", log, last.at)
	r.files["index"], r.when["index"] = index(last), last.at
	return r
}

// object stores a loose object and returns its name.
func (r *repository) object(kind string, body []byte, at time.Time) [20]byte {
	raw := append(fmt.Appendf(nil, "%s %d\x00", kind, len(body)), body...)
	sum := sha1.Sum(raw)
	name := short(sum[:])
	name = "objects/" + name[:2] + "/" + name[2:]
	if _, ok := r.files[name]; !ok {
		var z bytes.Buffer
		w, _ := zlib.NewWriterLevel(&z, zlib.BestSpeed) // git's own level for these
		_, _ = w.Write(raw)
		_ = w.Close()
		r.files[name], r.when[name], r.plain[name] = z.Bytes(), at, string(body)
	}
	return sum
}

// index is the staging area, version 2: what is checked out.
func index(c commit) []byte {
	out := []byte("DIRC\x00\x00\x00\x02")
	out = binary.BigEndian.AppendUint32(out, uint32(len(c.files)))
	for i, name := range slices.Sorted(maps.Keys(c.files)) {
		sum := sha1.Sum(fmt.Appendf(nil, "blob %d\x00%s", len(c.files[name]), c.files[name]))
		start := len(out)
		for _, v := range []uint32{
			uint32(c.at.Unix()), 0, uint32(c.at.Unix()), 0, // changed, modified
			0xfd01, uint32(262146 + i), 0o100644, 1000, 1000, uint32(len(c.files[name])), // device, inode, mode, uid, gid, size
		} {
			out = binary.BigEndian.AppendUint32(out, v)
		}
		out = append(out, sum[:]...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(name)))
		out = append(out, name...)
		out = append(out, make([]byte, 8-(len(out)-start)%8)...) // one to eight NULs
	}
	sum := sha1.Sum(out)
	return append(out, sum[:]...)
}
