package dockerpot

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/netweb"
	"github.com/harshagv/artex-mirage/internal/emulator/potnet"
	"github.com/harshagv/artex-mirage/internal/event"
)

const (
	maxUnpacked = 64 << 20 // a compressed upload is read no further than this
	maxFiles    = 16       // recorded one by one
	maxKept     = 64 << 10 // of a file that is read: a Dockerfile, a manifest
)

// upload is a tar that was sent: hashed whole, its files hashed one by one,
// and dropped. Nothing is written anywhere.
type upload struct {
	files []uploaded
	more  int
	kept  map[string][]byte
	err   error // why reading it stopped, but for its end
}

type uploaded struct {
	name string
	size int64
	sum  string
	mode int64
}

type counted struct {
	r io.Reader
	h hash.Hash
	n int64
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.h.Write(p[:n])
	c.n += int64(n)
	return n, err
}

// readUpload reads the request's body as a tar, packed or not. want names
// the files whose content is needed.
func (q *call) readUpload(want func(name string) bool) upload {
	body := &counted{r: q.r.Body, h: sha256.New()}
	head := bufio.NewReader(body)
	first, _ := head.Peek(512)
	first = slices.Clone(first)
	var in io.Reader = head
	if bytes.HasPrefix(first, []byte{0x1f, 0x8b}) {
		if z, err := gzip.NewReader(head); err == nil {
			in = z
		}
	}
	up := upload{kept: map[string][]byte{}}
	tr := tar.NewReader(io.LimitReader(in, maxUnpacked))
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := strings.TrimPrefix(path.Clean("/"+h.Name), "/")
		sum := sha256.New()
		var keep bytes.Buffer
		var w io.Writer = sum
		if want != nil && want(name) && len(up.kept) < maxFiles {
			w = io.MultiWriter(sum, &limited{&keep, maxKept})
		}
		n, err := io.Copy(w, tr)
		if keep.Len() > 0 {
			up.kept[name] = keep.Bytes()
		}
		if len(up.files) < maxFiles {
			up.files = append(up.files, uploaded{netweb.Clip(name, recordValue), n, hex.EncodeToString(sum.Sum(nil)), h.Mode})
		} else {
			up.more++
		}
		if err != nil {
			break
		}
	}
	if _, err := io.Copy(io.Discard, head); err != nil { // what follows the tar, or is not one
		up.err = err
	}
	var sum [32]byte
	copy(sum[:], body.h.Sum(nil))
	q.keep(first, body.n, sum)
	return up
}

type limited struct {
	b    *bytes.Buffer
	left int
}

func (l *limited) Write(p []byte) (int, error) {
	n := min(len(p), l.left)
	l.b.Write(p[:n])
	l.left -= n
	return len(p), nil
}

// recordFiles records each file of an upload, and the upload itself if it
// held none.
func (q *call) recordFiles(up upload, dir string, detail map[string]string) {
	put := func(name string, size int64, sum string, mode int64) {
		d := map[string]string{"file": name, "bytes": strconv.FormatInt(size, 10), "sha256": sum}
		if mode != 0 {
			d["mode"] = "0" + strconv.FormatInt(mode&0o7777, 8)
		}
		for k, v := range detail {
			d[k] = netweb.Clip(v, recordValue)
		}
		if up.more > 0 {
			d["more_files"] = strconv.Itoa(up.more)
		}
		if up.err != nil {
			d["error"] = potnet.ReasonFor(up.err)
		}
		q.put(event.KindFileUpload, d)
	}
	if len(up.files) == 0 && q.bodySize > 0 {
		put(dir, q.bodySize, q.bodySum, 0)
	}
	for _, f := range up.files {
		put(path.Join(dir, f.name), f.size, f.sum, f.mode)
	}
}

func (q *call) putArchive() *apiError {
	up := q.readUpload(nil)
	dir := q.form.Get("path")
	name := q.vars[0]
	w := q.lock()
	c, err := w.find(name)
	if err == nil {
		name = c.name
	}
	w.mu.Unlock()
	q.record()
	q.recordFiles(up, dir, map[string]string{"container": name})
	switch {
	case dir == "":
		return errorf(400, "bad parameter: pathcannot be empty")
	case err != nil:
		return err
	case up.err != nil:
		return errorf(500, "unexpected EOF")
	}
	return q.status(200)
}

// archive is docker cp out of a container, and the question before one in.
func (q *call) archive() *apiError {
	p := q.form.Get("path")
	if p == "" {
		return errorf(400, "bad parameter: pathcannot be empty")
	}
	w := q.lock()
	c, err := w.find(q.vars[0])
	if err != nil {
		w.mu.Unlock()
		return err
	}
	b := c.box(w.h)
	w.mu.Unlock()
	stat := struct {
		Name       string      `json:"name"`
		Size       int64       `json:"size"`
		Mode       os.FileMode `json:"mode"`
		Mtime      time.Time   `json:"mtime"`
		LinkTarget string      `json:"linkTarget"`
	}{Name: path.Base(path.Clean("/" + p)), Mtime: c.created.Truncate(time.Second)}
	text, problem := b.file(p)
	if problem != "" {
		if _, ok := b.list(p); !ok || problem == "Permission denied" {
			return errorf(404, "Could not find the file %s in container %s", p, q.vars[0])
		}
		stat.Mode, stat.Size = os.ModeDir|0o755, 4096
	} else {
		stat.Mode, stat.Size = 0o644, int64(len(text))
	}
	js, _ := json.Marshal(stat)
	q.w.Header().Set("X-Docker-Container-Path-Stat", base64.StdEncoding.EncodeToString(js))
	if q.r.Method == "HEAD" {
		return q.status(200)
	}
	name := stat.Name
	if problem != "" {
		name += "/"
	}
	return q.bytes(200, "application/x-tar", pack(tarFile{name, text, stat.Mtime}))
}

type tarFile struct {
	name, text string
	at         time.Time
}

func pack(files ...tarFile) []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, f := range files {
		h := &tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.text)), ModTime: f.at, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}
		if strings.HasSuffix(f.name, "/") {
			h.Typeflag, h.Mode = tar.TypeDir, 0o755
		}
		if tw.WriteHeader(h) == nil {
			_, _ = tw.Write([]byte(f.text))
		}
	}
	_ = tw.Close()
	return b.Bytes()
}

func (q *call) export() *apiError {
	w := q.lock()
	c, err := w.find(q.vars[0])
	if err != nil {
		w.mu.Unlock()
		return err
	}
	b := c.box(w.h)
	w.mu.Unlock()
	b.root = ""
	var files []tarFile
	names, _ := b.list("/")
	for _, n := range names {
		files = append(files, tarFile{n + "/", "", c.created})
	}
	for _, p := range []string{"/etc/hostname", "/etc/passwd", "/etc/shadow"} {
		text, _ := b.file(p)
		files = append(files, tarFile{p[1:], text, c.created})
	}
	return q.bytes(200, "application/x-tar", pack(files...))
}

// --- build --------------------------------------------------------------------

// build reads the Dockerfile, answers each step as done, and does none.
func (q *call) build() *apiError {
	name := q.form.Get("dockerfile")
	if name == "" {
		name = "Dockerfile"
	}
	name = strings.TrimPrefix(path.Clean("/"+name), "/")
	up := q.readUpload(func(n string) bool { return n == name })
	text := string(up.kept[name])
	steps := parseDockerfile(text)
	var run []string
	for _, s := range steps {
		if w, rest, _ := strings.Cut(s, " "); strings.EqualFold(w, "RUN") {
			run = append(run, strings.TrimSpace(rest))
		}
	}
	remote := q.form.Get("remote")
	d := map[string]string{"tag": strings.Join(q.form["t"], " "), "dockerfile": text, "command": strings.Join(run, "\n"), "remote": remote, "build_args": q.form.Get("buildargs"), "network": q.form.Get("networkmode")}
	q.deny("docker_image_build", d)
	q.record()
	q.recordFiles(up, "", map[string]string{"part_of": "build_context"})
	switch {
	case up.err != nil && !errors.Is(up.err, io.EOF):
		return errorf(500, "unexpected EOF")
	case remote != "" && remote != "client-session":
		host := strings.TrimPrefix(strings.TrimPrefix(remote, "https://"), "http://")
		host, _, _ = strings.Cut(host, "/")
		return errorf(500, "failed to download remote context %s: dial tcp: lookup %s: i/o timeout", remote, host)
	case len(steps) == 0 && text == "":
		return errorf(500, "Cannot locate specified Dockerfile: %s", name)
	case len(steps) == 0:
		return errorf(400, "the Dockerfile (%s) cannot be empty", name)
	}

	w := q.lock()
	img := &image{id: hex.EncodeToString(randomBytes(32)), created: q.now, size: 7_377_000, bytes: 1024 + int64(len(text)), config: &config{Env: []string{defaults}, Cmd: strSlice{"/bin/sh"}}, shell: "ash"}
	if f := strings.Fields(steps[0]); len(f) > 1 && strings.EqualFold(f[0], "FROM") {
		if base, err := w.findImage(f[1]); err == nil {
			cfg := *base.config
			img.config, img.size, img.shell, img.layers = &cfg, base.size, base.shell, slices.Clone(base.layers)
		}
	}
	for _, s := range steps {
		word, rest, _ := strings.Cut(s, " ")
		argv := strSlice{"/bin/sh", "-c", rest}
		if json.Unmarshal([]byte(rest), (*[]string)(&argv)) != nil {
			argv = strSlice{"/bin/sh", "-c", rest}
		}
		switch strings.ToUpper(word) {
		case "CMD":
			img.config.Cmd = argv
		case "ENTRYPOINT":
			img.config.Entrypoint, img.config.Cmd = argv, nil
		}
	}
	var tagged []string
	for i, t := range q.form["t"] {
		r, err := parseRef(t)
		if err != nil {
			w.mu.Unlock()
			return err.(*apiError)
		}
		if i == 0 {
			img.ref = r
		}
		tagged = append(tagged, r.String())
	}
	if img.ref == (ref{}) {
		img.ref = ref{domain: hub, path: "<none>", tag: "<none>"}
	}
	w.addImage(img)
	w.mu.Unlock()

	q.w.Header().Set("Content-Type", "application/json")
	say := func(s string) { q.emit(map[string]string{"stream": s}) }
	if q.yes("q") {
		say("sha256:" + img.id + "\n")
		return nil
	}
	for i, s := range steps {
		say("Step " + strconv.Itoa(i+1) + "/" + strconv.Itoa(len(steps)) + " : " + s)
		say("\n")
		if w, _, _ := strings.Cut(s, " "); strings.EqualFold(w, "RUN") {
			tmp := hex.EncodeToString(randomBytes(6))
			say(" ---> Running in " + tmp + "\n")
			if !q.pause(q.e.cfg.PullTime / 4) {
				return nil
			}
			say("Removing intermediate container " + tmp + "\n")
		}
		id := hex.EncodeToString(randomBytes(6))
		if i == len(steps)-1 {
			id = img.id[:12]
		}
		say(" ---> " + id + "\n")
	}
	q.emit(map[string]any{"aux": map[string]string{"ID": "sha256:" + img.id}})
	say("Successfully built " + img.id[:12] + "\n")
	for _, t := range tagged {
		say("Successfully tagged " + t + "\n")
	}
	return nil
}

// parseDockerfile joins continued lines and drops comments.
func parseDockerfile(text string) []string {
	var out []string
	part := ""
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if rest, ok := strings.CutSuffix(l, "\\"); ok {
			part += rest
			continue
		}
		if out = append(out, part+l); len(out) == 64 {
			return out
		}
		part = ""
	}
	if part != "" {
		out = append(out, part)
	}
	return out
}

// emit sends one line of a progress stream.
func (q *call) emit(v any) {
	_, _ = q.w.Write(bytes.ReplaceAll(encode(v), []byte("\n"), []byte("\r\n")))
	q.flush()
}

// pause waits, and reports false if the client left.
func (q *call) pause(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-q.r.Context().Done():
		return false
	case <-t.C:
		return true
	}
}
