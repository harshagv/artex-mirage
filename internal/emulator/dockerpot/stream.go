package dockerpot

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"path"
	"strconv"
	"strings"

	"github.com/harshagv/artex-mirage/internal/event"
)

const (
	rawStream = "application/vnd.docker.raw-stream"
	muxStream = "application/vnd.docker.multiplexed-stream"
	maxLine   = 4096
	maxDepth  = 8 // shells started in shells
)

// frame wraps output as the engine multiplexes it.
func frame(text string, stderr bool) []byte {
	b := make([]byte, 8, 8+len(text))
	if b[0] = 1; stderr {
		b[0] = 2
	}
	binary.BigEndian.PutUint32(b[4:], uint32(len(text)))
	return append(b, text...)
}

// stream is a connection after the HTTP on it has ended.
type stream struct {
	conn net.Conn
	tty  bool
	in   chan []byte // closed at the end of the client's input
	err  error       // why it ended; read it only after in is closed
	quit chan struct{}
}

// hijack takes the connection and answers with head, which has the content
// type to fill in.
func (q *call) hijack(tty, asExec bool) (*stream, error) {
	conn, rd, err := q.Hijack(q.w)
	if err != nil {
		return nil, err
	}
	kind := rawStream
	var head string
	if _, ok := q.r.Header["Upgrade"]; ok {
		if !tty && !versionLess(q.version, "1.42") {
			kind = muxStream
		}
		head = "HTTP/1.1 101 UPGRADED\r\nContent-Type: " + kind + "\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n"
	} else {
		head = "HTTP/1.1 200 OK\r\nContent-Type: " + kind + "\r\n"
	}
	if asExec {
		var h strings.Builder
		_ = q.w.Header().Write(&h)
		head += h.String()
	}
	if _, err := io.WriteString(conn, head+"\r\n"); err != nil {
		return nil, err
	}
	s := &stream{conn: conn, tty: tty, in: make(chan []byte), quit: make(chan struct{})}
	go s.pump(rd)
	return s, nil
}

// pump reads what the client sends until it ends or the stream is over.
func (s *stream) pump(rd *bufio.Reader) {
	defer close(s.in)
	for {
		b := make([]byte, 512)
		n, err := rd.Read(b)
		if n > 0 {
			select {
			case s.in <- b[:n]:
			case <-s.quit:
				return
			}
		}
		if err != nil {
			s.err = err
			return
		}
	}
}

func (s *stream) write(text string, stderr bool) {
	if text == "" {
		return
	}
	b := []byte(strings.ReplaceAll(text, "\n", "\r\n"))
	if !s.tty {
		b = frame(text, stderr)
	}
	_, _ = s.conn.Write(b)
}

// attach joins a container's input and output, which may not have started.
func (q *call) attach() *apiError {
	w := q.lock()
	c, err := w.find(q.vars[0])
	if err == nil && c.paused {
		err = errorf(409, "Container %s is paused, unpause the container before attach", c.id)
	}
	if err != nil {
		w.mu.Unlock()
		return err
	}
	// Taken before the client is told it is attached: it starts the container
	// at once then.
	sent, exits := 0, c.exits
	if !q.yes("logs") {
		sent = len(c.logs)
	}
	w.mu.Unlock()
	q.record()
	s, herr := q.hijack(c.config.Tty, false)
	if herr != nil {
		return nil
	}
	defer close(s.quit)
	ctx, cancel := context.WithCancel(q.ctx)
	defer cancel()

	typing := q.yes("stdin") && q.yes("stream")
	if !typing {
		go func() { // what they send goes nowhere, but must be read
			for range s.in {
			}
			if s.err != nil && !errors.Is(s.err, io.EOF) {
				cancel()
			}
		}()
	}
	if !q.yes("stream") {
		w.show(s, c, &sent)
		return nil
	}
	if !w.until(ctx.Done(), q.e.now, func() bool { return c.running || c.gone || c.exits > exits }) {
		return nil
	}
	w.mu.Lock()
	interactive, bx := c.interactive && c.running, c.box(w.h)
	w.mu.Unlock()
	if interactive && typing {
		code, left := q.shell(ctx, s, bx, "attach")
		w.mu.Lock()
		if c.running && (!left || c.config.StdinOnce) {
			w.stop(c, q.e.now(), code)
		}
		w.mu.Unlock()
		return nil
	}
	w.until(ctx.Done(), q.e.now, func() bool { return !c.running })
	w.show(s, c, &sent)
	return nil
}

// show sends the log lines that have not been sent.
func (w *world) show(s *stream, c *container, sent *int) {
	w.mu.Lock()
	lines := c.logs[min(*sent, len(c.logs)):]
	*sent = len(c.logs)
	w.mu.Unlock()
	for _, l := range lines {
		s.write(l.text, l.stderr)
	}
}

// shell is a person, or a script, typing into a container. Each line is
// recorded before it is answered. left reports that the client went without
// ending the shell.
func (q *call) shell(ctx context.Context, s *stream, b box, how string) (code int, left bool) {
	c, stack := b.c, []box{b}
	var line []byte
	prompt := func() {
		if s.tty {
			s.write(stack[len(stack)-1].prompt(), false)
		}
	}
	prompt()
	typed := 0
	for {
		var chunk []byte
		var ok bool
		select {
		case <-ctx.Done():
			return code, true
		case chunk, ok = <-s.in:
		}
		if !ok {
			return code, true
		}
		for i, ch := range chunk {
			switch {
			case ch == '\r' && s.tty, ch == '\n':
				if s.tty {
					s.write("\n", false)
				}
				text := strings.TrimSpace(string(line))
				line = line[:0]
				if text != "" {
					if typed++; typed > q.e.cfg.MaxTyped {
						q.CloseReason("max_commands")
						return code, true
					}
					q.put(event.KindSessionExec, map[string]string{"command": text, "container": c.name, "container_id": c.id[:12], "via": how})
					if code, stack = q.typed(s, stack, text); len(stack) == 0 {
						return code, false
					}
				}
				prompt()
			case ch == 4 && s.tty: // ctrl-D
				if len(line) == 0 {
					if stack = stack[:len(stack)-1]; len(stack) == 0 {
						return code, false
					}
					s.write("\n", false)
					prompt()
				}
			case ch == 3 && s.tty: // ctrl-C
				line = line[:0]
				s.write("^C\n", false)
				prompt()
			case (ch == 8 || ch == 127) && s.tty:
				if len(line) > 0 {
					line = line[:len(line)-1]
					s.write("\b \b", false)
				}
			case ch == 27 && s.tty: // an arrow key: drop the sequence
				if rest := chunk[i+1:]; len(rest) > 0 && rest[0] == '[' {
					clear(rest[:min(2, len(rest))])
				}
			case ch < 32 && ch != '\t':
			case len(line) < maxLine:
				line = append(line, ch)
				if s.tty {
					_, _ = s.conn.Write([]byte{ch})
				}
			}
		}
	}
}

// typed answers one line. The stack is the shells they are in: chroot or
// another shell adds one, exit takes one off.
func (q *call) typed(s *stream, stack []box, text string) (int, []box) {
	b := &stack[len(stack)-1]
	f := strings.Fields(text)
	switch f[0] {
	case "exit", "logout":
		code := 0
		if len(f) > 1 {
			code, _ = strconv.Atoi(f[1])
		}
		return code & 0xff, stack[:len(stack)-1]
	case "cd":
		dir := ""
		if len(f) > 1 {
			dir = f[1]
		}
		if compound(dir) {
			return 0, stack
		}
		out, code := b.cd(dir)
		s.write(out, true)
		return code, stack
	}
	if isShell(f) {
		if len(stack) < maxDepth {
			next, argv := b.into(f)
			if path.Base(argv[0]) == "bash" {
				next.kind = "bash"
			}
			stack = append(stack, next)
		}
		return 0, stack
	}
	if strings.ContainsAny(text, "|&;<>$`") {
		return 0, stack // what it would print, or write where, is not worked out
	}
	out, code, known := b.run(f)
	if !known && !compound(text) {
		out, code = b.missing(f[0])
	}
	s.write(out, code != 0)
	return code, stack
}

// --- exec -------------------------------------------------------------------

func (q *call) createExec() *apiError {
	var b execConfig
	if err := q.decode(&b, false); err != nil {
		return err
	}
	if len(b.Cmd) == 0 {
		return errorf(400, "No exec command specified")
	}
	w := q.lock()
	defer w.mu.Unlock()
	c, err := w.findRunning(q.vars[0])
	d := map[string]string{"container": q.vars[0], "command": strings.Join(b.Cmd, " "), "run_as": b.User, "env": strings.Join(b.Env, " ")}
	if b.Privileged {
		d["privileged"] = "true"
	}
	if c != nil {
		d["container"], d["image"] = c.name, c.config.Image
	}
	q.deny("docker_exec", d)
	if err != nil {
		return err
	}
	x := &execInstance{id: hex.EncodeToString(randomBytes(32)), c: c, cfg: b, bytes: q.bodySize + 512}
	w.addExec(x)
	return q.json(201, struct {
		ID string `json:"Id"`
	}{x.id})
}

func (q *call) startExec() *apiError {
	var b struct{ Detach, Tty bool }
	if err := q.decode(&b, false); err != nil {
		return err
	}
	w := q.lock()
	x, err := w.findExec(q.vars[0])
	if err == nil {
		switch {
		case x.started:
			err = errorf(409, "Error: Exec command %s has already run", x.id)
		case !x.c.running:
			err = errorf(409, "Container %s is not running", x.c.id)
		}
	}
	if err != nil {
		w.mu.Unlock()
		return err
	}
	w.made++
	x.started, x.running, x.pid = true, true, 214000+w.made*37
	bx := x.c.box(w.h)
	w.mu.Unlock()

	code := 0
	defer func() {
		w.mu.Lock()
		x.running, x.code = false, code
		w.mu.Unlock()
	}()
	if x.cfg.WorkingDir != "" {
		bx.cwd = x.cfg.WorkingDir
	}
	var out string
	out, code, _ = bx.run(x.cfg.Cmd)
	if b.Detach {
		return q.status(200)
	}
	q.record()
	s, herr := q.hijack(b.Tty, true)
	if herr != nil {
		return nil
	}
	defer close(s.quit)
	if isShell(x.cfg.Cmd) {
		if x.cfg.AttachStdin {
			code, _ = q.shell(q.ctx, s, bx, "exec")
		}
		return nil
	}
	s.write(out, code != 0)
	return nil
}

func (q *call) inspectExec() *apiError {
	w := q.lock()
	defer w.mu.Unlock()
	x, err := w.findExec(q.vars[0])
	if err != nil {
		return err
	}
	type process struct {
		Tty        bool     `json:"tty"`
		Entrypoint string   `json:"entrypoint"`
		Arguments  []string `json:"arguments"`
		Privileged bool     `json:"privileged"`
		User       string   `json:"user,omitempty"`
	}
	out := struct {
		ID            string
		Running       bool
		ExitCode      *int
		ProcessConfig process
		OpenStdin     bool
		OpenStderr    bool
		OpenStdout    bool
		CanRemove     bool
		ContainerID   string
		DetachKeys    string
		Pid           int
	}{ID: x.id, Running: x.running, ProcessConfig: process{x.cfg.Tty, x.cfg.Cmd[0], x.cfg.Cmd[1:], x.cfg.Privileged, x.cfg.User},
		OpenStdin: x.cfg.AttachStdin, OpenStderr: x.cfg.AttachStderr, OpenStdout: x.cfg.AttachStdout, ContainerID: x.c.id, Pid: x.pid}
	if x.started && !x.running {
		out.ExitCode = &x.code
	}
	return q.json(200, out)
}

// --- logs ---------------------------------------------------------------------

func (q *call) logs() *apiError {
	stdout, stderr := q.yes("stdout"), q.yes("stderr")
	if !stdout && !stderr {
		return errorf(400, "Bad parameters: you must choose at least one stream")
	}
	w := q.lock()
	c, err := w.find(q.vars[0])
	if err != nil {
		w.mu.Unlock()
		return err
	}
	from := 0
	if n, err := strconv.Atoi(q.form.Get("tail")); err == nil && n >= 0 {
		from = max(0, len(c.logs)-n)
	}
	w.mu.Unlock()
	since, _ := strconv.ParseFloat(q.form.Get("since"), 64)
	q.record()
	kind := rawStream
	if !c.config.Tty && !versionLess(q.version, "1.42") {
		kind = muxStream
	}
	q.w.Header().Set("Content-Type", kind)
	q.w.WriteHeader(200)
	show := func() {
		w.mu.Lock()
		lines := c.logs[min(from, len(c.logs)):]
		from = len(c.logs)
		w.mu.Unlock()
		for _, l := range lines {
			if l.stderr && !stderr || !l.stderr && !stdout || float64(l.at.Unix()) < since {
				continue
			}
			text := l.text
			if q.yes("timestamps") {
				text = l.at.UTC().Format("2006-01-02T15:04:05.000000000Z07:00") + " " + text
			}
			if c.config.Tty {
				_, _ = io.WriteString(q.w, strings.ReplaceAll(text, "\n", "\r\n"))
			} else {
				_, _ = q.w.Write(frame(text, l.stderr))
			}
		}
		q.flush()
	}
	show()
	if q.yes("follow") {
		w.until(q.r.Context().Done(), q.e.now, func() bool { return !c.running })
		show()
	}
	return nil
}
