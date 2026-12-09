// Package redispot emulates Redis 6.0.16, the version Ubuntu 22.04 ships,
// as it is found exposed: listening on every interface, protected mode off,
// no password, running as root.
//
// That is a deliberate departure from Ubuntu's defaults (loopback only,
// protected mode on, the redis user), and the reason it is worth running.
// The attacks seen against Redis are a sequence: CONFIG SET dir and
// dbfilename, SET a payload, SAVE, which writes a cron job, an SSH key or a
// web shell; REPLICAOF a rogue master, then MODULE LOAD what it sent; EVAL a
// Lua sandbox escape. Against a correctly configured server the first step
// fails, and the payload is never seen.
//
// So every step appears to succeed, and none happens:
//
//   - Nothing is written. The keyspace is per session, in memory, bounded,
//     and gone when the session ends. SAVE classifies what the attacker
//     aimed at -- cron, SSH keys, a web root -- and records it.
//   - Nothing is dialled. REPLICAOF is recorded and answered +OK; INFO then
//     shows the link to that master as down, forever. A test holds a
//     listener on the named master and fails if anything connects.
//   - Nothing is loaded or run. MODULE LOAD fails as a missing file does;
//     EVAL never runs Lua.
package redispot

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	pathpkg "path"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/potnet"
	"github.com/harshagv/artex-mirage/internal/event"
)

// Service is the name in every record.
const Service = "redis"

// Version is the Redis release Ubuntu 22.04 ships.
const Version = "6.0.16"

const (
	maxInline    = 64 << 10 // Redis's PROTO_INLINE_MAX_SIZE
	recordArg    = 1024
	recordLine   = 2048
	recordedArgs = 32
)

// Config configures the emulator.
type Config struct {
	Addr string

	// RequirePassword makes it behave as a Redis with requirepass set:
	// every command but AUTH, HELLO and QUIT is refused until AUTH
	// succeeds, and AUTH never succeeds. The default is the exposed,
	// password-less Redis the attacks are written for.
	RequirePassword bool

	// MaxBulkBytes bounds one argument, MaxArgs one command. Defaults 64KiB
	// and 1024. Past either, a protocol error closes the session, as Redis
	// closes it.
	MaxBulkBytes int64
	MaxArgs      int
	// MaxKeys and MaxStoredBytes bound the session's keyspace. Defaults
	// 1000 and 1MiB.
	MaxKeys        int
	MaxStoredBytes int64

	MaxSessionDuration time.Duration
	// MaxInputBytes bounds a whole session. Default 4MiB.
	MaxInputBytes int64
	MaxConcurrent int

	Sink   event.Sink
	Logger *slog.Logger
}

func (c Config) withDefaults() Config {
	if c.MaxBulkBytes == 0 {
		c.MaxBulkBytes = 64 << 10
	}
	if c.MaxArgs == 0 {
		c.MaxArgs = 1024
	}
	if c.MaxKeys == 0 {
		c.MaxKeys = 1000
	}
	if c.MaxStoredBytes == 0 {
		c.MaxStoredBytes = 1 << 20
	}
	if c.MaxInputBytes == 0 {
		c.MaxInputBytes = 4 << 20
	}
	return c
}

// Emulator is a running Redis honeypot.
type Emulator struct {
	cfg      Config
	started  time.Time
	runID    string
	replID   string
	pid      int
	commands atomic.Int64 // across sessions, for INFO
	clients  atomic.Int64 // client ids, as Redis numbers them
	*potnet.Server
}

// New builds the emulator. It does not listen; call Serve.
func New(cfg Config) (*Emulator, error) {
	cfg = cfg.withDefaults()
	if cfg.MaxBulkBytes < 0 || cfg.MaxArgs < 0 || cfg.MaxKeys < 0 || cfg.MaxStoredBytes < 0 {
		return nil, errors.New("redispot: limits must not be negative")
	}
	e := &Emulator{
		cfg: cfg,
		// The server has been up for weeks, not since this process began.
		started: time.Now().Add(-41*24*time.Hour - 7*time.Hour),
		runID:   randomHex(20),
		replID:  randomHex(20),
		pid:     700 + int(randomByte())*3,
	}
	srv, err := potnet.New(potnet.Config{
		Service:            Service,
		Addr:               cfg.Addr,
		MaxSessionDuration: cfg.MaxSessionDuration,
		MaxInputBytes:      cfg.MaxInputBytes,
		MaxConcurrent:      cfg.MaxConcurrent,
		Sink:               cfg.Sink,
		Logger:             cfg.Logger,
	}, e.handle)
	if err != nil {
		return nil, err
	}
	e.Server = srv
	return e, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randomByte() byte {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return b[0]
}

// --- the protocol -----------------------------------------------------------

// protoError is a protocol violation: Redis answers it and closes.
type protoError struct{ msg string }

func (p *protoError) Error() string { return p.msg }

func readLine(r *bufio.Reader, max int) (string, error) {
	var b []byte
	for {
		piece, err := r.ReadSlice('\n')
		if len(b)+len(piece) > max {
			return "", &protoError{"Protocol error: too big inline request"}
		}
		b = append(b, piece...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
}

// readCommand reads one command, in either form Redis accepts: a RESP
// multibulk array, or an inline line split as redis-cli splits it.
func readCommand(r *bufio.Reader, maxArgs int, maxBulk int64) ([]string, error) {
	first, err := r.Peek(1)
	if err != nil {
		return nil, err
	}
	if first[0] != '*' {
		line, err := readLine(r, maxInline)
		if err != nil {
			return nil, err
		}
		return splitArgs(line)
	}
	head, err := readLine(r, 64)
	if err != nil {
		var p *protoError
		if errors.As(err, &p) {
			return nil, &protoError{"Protocol error: invalid multibulk length"}
		}
		return nil, err
	}
	n, err := strconv.Atoi(head[1:])
	if err != nil || n > maxArgs {
		return nil, &protoError{"Protocol error: invalid multibulk length"}
	}
	if n <= 0 {
		return nil, nil
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		h, err := readLine(r, 64)
		if err != nil {
			var p *protoError
			if errors.As(err, &p) {
				return nil, &protoError{"Protocol error: invalid bulk length"}
			}
			return nil, err
		}
		if len(h) == 0 || h[0] != '$' {
			got := "?"
			if len(h) > 0 {
				got = string(h[0])
			}
			return nil, &protoError{fmt.Sprintf("Protocol error: expected '$', got '%s'", got)}
		}
		l, err := strconv.ParseInt(h[1:], 10, 64)
		if err != nil || l < 0 || l > maxBulk {
			return nil, &protoError{"Protocol error: invalid bulk length"}
		}
		buf := make([]byte, l+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:l]))
	}
	return args, nil
}

// splitArgs splits an inline command as Redis's sdssplitargs does: spaces
// separate, "double quotes" take \n \r \t \b \a \" \\ and \xHH escapes,
// 'single quotes' take \' only.
func splitArgs(line string) ([]string, error) {
	var out []string
	i := 0
	for {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t' || line[i] == '\n' || line[i] == '\r') {
			i++
		}
		if i >= len(line) {
			return out, nil
		}
		var cur strings.Builder
		inDQ, inSQ, done := false, false, false
		for !done {
			if i >= len(line) {
				if inDQ || inSQ {
					return nil, &protoError{"Protocol error: unbalanced quotes in request"}
				}
				break
			}
			ch := line[i]
			switch {
			case inDQ:
				switch {
				case ch == '\\' && i+3 < len(line) && line[i+1] == 'x' && isHex(line[i+2]) && isHex(line[i+3]):
					v, _ := strconv.ParseUint(line[i+2:i+4], 16, 8)
					cur.WriteByte(byte(v))
					i += 3
				case ch == '\\' && i+1 < len(line):
					i++
					switch line[i] {
					case 'n':
						cur.WriteByte('\n')
					case 'r':
						cur.WriteByte('\r')
					case 't':
						cur.WriteByte('\t')
					case 'b':
						cur.WriteByte('\b')
					case 'a':
						cur.WriteByte('\a')
					default:
						cur.WriteByte(line[i])
					}
				case ch == '"':
					// A closing quote must be followed by a space or the end.
					if i+1 < len(line) && line[i+1] != ' ' {
						return nil, &protoError{"Protocol error: unbalanced quotes in request"}
					}
					done = true
				default:
					cur.WriteByte(ch)
				}
			case inSQ:
				switch {
				case ch == '\\' && i+1 < len(line) && line[i+1] == '\'':
					i++
					cur.WriteByte('\'')
				case ch == '\'':
					if i+1 < len(line) && line[i+1] != ' ' {
						return nil, &protoError{"Protocol error: unbalanced quotes in request"}
					}
					done = true
				default:
					cur.WriteByte(ch)
				}
			default:
				switch ch {
				case ' ', '\n', '\r', '\t':
					done = true
				case '"':
					inDQ = true
				case '\'':
					inSQ = true
				default:
					cur.WriteByte(ch)
				}
			}
			if i < len(line) {
				i++
			}
		}
		out = append(out, cur.String())
	}
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// --- replies ----------------------------------------------------------------

type reply struct{ b strings.Builder }

func (r *reply) ok()             { r.b.WriteString("+OK\r\n") }
func (r *reply) status(s string) { r.b.WriteString("+" + s + "\r\n") }
func (r *reply) err(s string) {
	r.b.WriteString("-" + strings.NewReplacer("\r", " ", "\n", " ").Replace(s) + "\r\n")
}
func (r *reply) integer(n int64) { r.b.WriteString(":" + strconv.FormatInt(n, 10) + "\r\n") }
func (r *reply) null()           { r.b.WriteString("$-1\r\n") }
func (r *reply) arrayLen(n int)  { r.b.WriteString("*" + strconv.Itoa(n) + "\r\n") }
func (r *reply) bulk(s string)   { r.b.WriteString("$" + strconv.Itoa(len(s)) + "\r\n" + s + "\r\n") }
func (r *reply) bulks(ss ...string) {
	r.arrayLen(len(ss))
	for _, s := range ss {
		r.bulk(s)
	}
}

// --- one session ------------------------------------------------------------

type value struct {
	s       string
	expires time.Time // zero: no expiry
}

type session struct {
	e        *Emulator
	s        *potnet.Session
	port     string
	authed   bool
	db       int
	dbs      [16]map[string]value
	stored   int64
	keys     int
	config   map[string]string // CONFIG SET overlay, this session only
	name     string
	master   string // REPLICAOF target, never dialled
	lastSave time.Time
	changes  int
	id       int64
	began    time.Time
}

func (e *Emulator) handle(_ context.Context, s *potnet.Session) {
	ss := &session{e: e, s: s, port: "6379", config: map[string]string{}, lastSave: time.Now().Add(-37 * time.Minute),
		id: 1300 + e.clients.Add(1), began: time.Now()}
	if ta, ok := s.LocalAddr().(*net.TCPAddr); ok {
		ss.port = strconv.Itoa(ta.Port)
	}
	for i := range ss.dbs {
		ss.dbs[i] = map[string]value{}
	}
	r := bufio.NewReaderSize(s, 16<<10)
	for {
		args, err := readCommand(r, e.cfg.MaxArgs, e.cfg.MaxBulkBytes)
		var p *protoError
		if errors.As(err, &p) {
			s.Record(event.KindProtocolError, map[string]string{"phase": "command", "error": p.msg})
			_ = s.WriteString("-ERR " + p.msg + "\r\n")
			s.CloseReason("protocol_error")
			return
		}
		if err != nil {
			s.CloseReason(potnet.ReasonFor(err))
			return
		}
		if len(args) == 0 {
			continue
		}
		var out reply
		closeNow := ss.dispatch(args, &out)
		if out.b.Len() > 0 {
			if err := s.WriteString(out.b.String()); err != nil {
				s.CloseReason(potnet.ReasonFor(err))
				return
			}
		}
		if closeNow != "" {
			s.CloseReason(closeNow)
			return
		}
	}
}

// record writes the command, without credentials, with long arguments
// hashed rather than kept.
func (ss *session) record(args []string, secretFrom int) {
	d := map[string]string{"command": strings.ToLower(clip(args[0], 64)), "argc": strconv.Itoa(len(args))}
	var line []string
	for i, a := range args {
		if secretFrom > 0 && i >= secretFrom {
			line = append(line, "(redacted)")
			continue
		}
		if len(a) > recordArg {
			sum := sha256.Sum256([]byte(a))
			d["arg."+strconv.Itoa(i)+".sha256"] = hex.EncodeToString(sum[:])
			d["arg."+strconv.Itoa(i)+".bytes"] = strconv.Itoa(len(a))
			a = a[:recordArg]
		}
		if i < recordedArgs {
			line = append(line, quote(a))
		}
	}
	d["line"] = clip(strings.Join(line, " "), recordLine)
	ss.s.Record(event.KindSessionInput, d)
}

func quote(a string) string {
	if a == "" || strings.ContainsAny(a, " \"'\\") || strings.IndexFunc(a, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return strconv.Quote(a)
	}
	return a
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (ss *session) deny(reason string, d map[string]string) {
	if d == nil {
		d = map[string]string{}
	}
	d["reason"] = reason
	ss.s.Record(event.KindRequestDenied, d)
}

type command struct {
	arity int // positive: exact; negative: at least -arity
	fn    func(ss *session, args []string, r *reply) string
}

var commands map[string]command

func init() {
	commands = map[string]command{
		"ping":     {-1, (*session).ping},
		"echo":     {2, func(_ *session, a []string, r *reply) string { r.bulk(a[1]); return "" }},
		"quit":     {1, func(_ *session, _ []string, r *reply) string { r.ok(); return "client_quit" }},
		"auth":     {-2, (*session).auth},
		"hello":    {-1, (*session).hello},
		"select":   {2, (*session).selectDB},
		"info":     {-1, (*session).info},
		"config":   {-2, (*session).configCmd},
		"set":      {-3, (*session).set},
		"get":      {2, (*session).get},
		"del":      {-2, (*session).del},
		"exists":   {-2, (*session).exists},
		"type":     {2, (*session).typeCmd},
		"keys":     {2, (*session).keysCmd},
		"scan":     {-2, (*session).scan},
		"dbsize":   {1, func(ss *session, _ []string, r *reply) string { r.integer(int64(len(ss.live()))); return "" }},
		"ttl":      {2, (*session).ttl},
		"expire":   {3, (*session).expire},
		"incr":     {2, (*session).incr},
		"flushall": {-1, (*session).flush},
		"flushdb":  {-1, (*session).flush},
		"save":     {1, (*session).save},
		"bgsave":   {-1, (*session).save},
		"bgrewriteaof": {1, func(_ *session, _ []string, r *reply) string {
			r.status("Background append only file rewriting started")
			return ""
		}},
		"lastsave":  {1, func(ss *session, _ []string, r *reply) string { r.integer(ss.lastSave.Unix()); return "" }},
		"slaveof":   {3, (*session).replicaof},
		"replicaof": {3, (*session).replicaof},
		"role":      {1, (*session).role},
		"module":    {-2, (*session).module},
		"eval":      {-3, (*session).eval},
		"evalsha": {-3, func(_ *session, _ []string, r *reply) string {
			r.err("NOSCRIPT No matching script. Please use EVAL.")
			return ""
		}},
		"script":   {-2, (*session).script},
		"client":   {-2, (*session).client},
		"command":  {-1, (*session).commandCmd},
		"time":     {1, (*session).timeCmd},
		"shutdown": {-1, func(_ *session, _ []string, _ *reply) string { return "client_shutdown" }},
	}
}

// dispatch runs one command and returns a close reason if the session must
// end after the reply.
func (ss *session) dispatch(args []string, r *reply) string {
	name := strings.ToLower(args[0])
	ss.e.commands.Add(1)

	// Redis 6 treats a line that looks like HTTP as a cross-protocol
	// attack: it logs a warning and closes, without a reply.
	if name == "post" || name == "host:" {
		ss.record(args, 0)
		ss.deny("redis_cross_protocol", map[string]string{"command": clip(args[0], 64)})
		return "cross_protocol"
	}

	switch name {
	case "auth":
		ss.record(args, 1)
	case "hello":
		secret := 0
		for i := 1; i+2 < len(args); i++ {
			if strings.EqualFold(args[i], "AUTH") {
				secret = i + 2
				break
			}
		}
		ss.record(args, secret)
	default:
		ss.record(args, 0)
	}

	cmd, ok := commands[name]
	if !ok {
		var b strings.Builder
		for _, a := range args[1:] {
			if b.Len() >= 128 {
				break
			}
			b.WriteString("`" + clip(a, 128-b.Len()) + "`, ")
		}
		r.err(fmt.Sprintf("ERR unknown command `%s`, with args beginning with: %s", clip(args[0], 128), b.String()))
		return ""
	}
	if (cmd.arity > 0 && len(args) != cmd.arity) || (cmd.arity < 0 && len(args) < -cmd.arity) {
		r.err("ERR wrong number of arguments for '" + name + "' command")
		return ""
	}
	if ss.e.cfg.RequirePassword && !ss.authed && name != "auth" && name != "hello" && name != "quit" {
		r.err("NOAUTH Authentication required.")
		return ""
	}
	return cmd.fn(ss, args, r)
}

// --- keyspace ---------------------------------------------------------------

func (ss *session) live() map[string]value {
	m := ss.dbs[ss.db]
	now := time.Now()
	for k, v := range m {
		if !v.expires.IsZero() && now.After(v.expires) {
			ss.drop(k)
		}
	}
	return m
}

func (ss *session) drop(k string) bool {
	m := ss.dbs[ss.db]
	v, ok := m[k]
	if ok {
		ss.stored -= int64(len(k) + len(v.s))
		ss.keys--
		delete(m, k)
	}
	return ok
}

func (ss *session) lookup(k string) (value, bool) {
	v, ok := ss.live()[k]
	return v, ok
}

// store writes a key within the session's bounds.
func (ss *session) store(k string, v value, r *reply) bool {
	old, had := ss.dbs[ss.db][k]
	grow := int64(len(k) + len(v.s))
	if had {
		grow -= int64(len(k) + len(old.s))
	}
	if (!had && ss.keys >= ss.e.cfg.MaxKeys) || ss.stored+grow > ss.e.cfg.MaxStoredBytes {
		r.err("OOM command not allowed when used memory > 'maxmemory'.")
		return false
	}
	if !had {
		ss.keys++
	}
	ss.stored += grow
	ss.dbs[ss.db][k] = v
	ss.changes++
	return true
}

func (ss *session) ping(args []string, r *reply) string {
	switch len(args) {
	case 1:
		r.status("PONG")
	case 2:
		r.bulk(args[1])
	default:
		r.err("ERR wrong number of arguments for 'ping' command")
	}
	return ""
}

func (ss *session) selectDB(args []string, r *reply) string {
	n, err := strconv.Atoi(args[1])
	switch {
	case err != nil:
		r.err("ERR value is not an integer or out of range")
	case n < 0 || n >= len(ss.dbs):
		r.err("ERR DB index is out of range")
	default:
		ss.db = n
		r.ok()
	}
	return ""
}

func (ss *session) set(args []string, r *reply) string {
	v := value{s: args[2]}
	nx, xx := false, false
	for i := 3; i < len(args); i++ {
		switch strings.ToUpper(args[i]) {
		case "NX":
			nx = true
		case "XX":
			xx = true
		case "KEEPTTL":
			if old, ok := ss.lookup(args[1]); ok {
				v.expires = old.expires
			}
		case "EX", "PX":
			if i+1 >= len(args) {
				r.err("ERR syntax error")
				return ""
			}
			n, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil {
				r.err("ERR value is not an integer or out of range")
				return ""
			}
			if n <= 0 {
				r.err("ERR invalid expire time in set")
				return ""
			}
			unit := time.Second
			if strings.EqualFold(args[i], "PX") {
				unit = time.Millisecond
			}
			v.expires = time.Now().Add(time.Duration(n) * unit)
			i++
		default:
			r.err("ERR syntax error")
			return ""
		}
	}
	if nx && xx {
		r.err("ERR syntax error")
		return ""
	}
	_, exists := ss.lookup(args[1])
	if (nx && exists) || (xx && !exists) {
		r.null()
		return ""
	}
	if ss.store(args[1], v, r) {
		r.ok()
	}
	return ""
}

func (ss *session) get(args []string, r *reply) string {
	if v, ok := ss.lookup(args[1]); ok {
		r.bulk(v.s)
	} else {
		r.null()
	}
	return ""
}

func (ss *session) del(args []string, r *reply) string {
	ss.live()
	n := 0
	for _, k := range args[1:] {
		if ss.drop(k) {
			n++
			ss.changes++
		}
	}
	r.integer(int64(n))
	return ""
}

func (ss *session) exists(args []string, r *reply) string {
	n := 0
	for _, k := range args[1:] {
		if _, ok := ss.lookup(k); ok {
			n++
		}
	}
	r.integer(int64(n))
	return ""
}

func (ss *session) typeCmd(args []string, r *reply) string {
	if _, ok := ss.lookup(args[1]); ok {
		r.status("string")
	} else {
		r.status("none")
	}
	return ""
}

func (ss *session) sortedKeys(pattern string) []string {
	var out []string
	for k := range ss.live() {
		if matched, err := pathpkg.Match(pattern, k); err == nil && matched {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func (ss *session) keysCmd(args []string, r *reply) string {
	r.bulks(ss.sortedKeys(args[1])...)
	return ""
}

// scan returns everything in one pass, with cursor 0: a small keyspace
// fits in Redis's first page too.
func (ss *session) scan(args []string, r *reply) string {
	if _, err := strconv.ParseUint(args[1], 10, 64); err != nil {
		r.err("ERR invalid cursor")
		return ""
	}
	pattern := "*"
	for i := 2; i < len(args); i++ {
		switch strings.ToUpper(args[i]) {
		case "MATCH", "COUNT", "TYPE":
			if i+1 >= len(args) {
				r.err("ERR syntax error")
				return ""
			}
			if strings.EqualFold(args[i], "MATCH") {
				pattern = args[i+1]
			}
			i++
		default:
			r.err("ERR syntax error")
			return ""
		}
	}
	r.arrayLen(2)
	r.bulk("0")
	r.bulks(ss.sortedKeys(pattern)...)
	return ""
}

func (ss *session) ttl(args []string, r *reply) string {
	v, ok := ss.lookup(args[1])
	switch {
	case !ok:
		r.integer(-2)
	case v.expires.IsZero():
		r.integer(-1)
	default:
		r.integer(int64(time.Until(v.expires).Round(time.Second) / time.Second))
	}
	return ""
}

func (ss *session) expire(args []string, r *reply) string {
	n, err := strconv.ParseInt(args[2], 10, 64)
	if err != nil {
		r.err("ERR value is not an integer or out of range")
		return ""
	}
	v, ok := ss.lookup(args[1])
	if !ok {
		r.integer(0)
		return ""
	}
	if n <= 0 {
		ss.drop(args[1])
		r.integer(1)
		return ""
	}
	v.expires = time.Now().Add(time.Duration(n) * time.Second)
	ss.dbs[ss.db][args[1]] = v
	r.integer(1)
	return ""
}

func (ss *session) incr(args []string, r *reply) string {
	v, _ := ss.lookup(args[1])
	n := int64(0)
	if v.s != "" {
		var err error
		if n, err = strconv.ParseInt(v.s, 10, 64); err != nil {
			r.err("ERR value is not an integer or out of range")
			return ""
		}
	}
	v.s = strconv.FormatInt(n+1, 10)
	if ss.store(args[1], v, r) {
		r.integer(n + 1)
	}
	return ""
}

func (ss *session) flush(args []string, r *reply) string {
	if len(args) > 2 || (len(args) == 2 && !strings.EqualFold(args[1], "ASYNC")) {
		r.err("ERR syntax error")
		return ""
	}
	all := strings.EqualFold(args[0], "flushall")
	for i := range ss.dbs {
		if all || i == ss.db {
			for k := range ss.dbs[i] {
				old := ss.db
				ss.db = i
				ss.drop(k)
				ss.db = old
			}
		}
	}
	ss.changes++
	r.ok()
	return ""
}

func (ss *session) timeCmd(_ []string, r *reply) string {
	now := time.Now()
	r.bulks(strconv.FormatInt(now.Unix(), 10), strconv.Itoa(now.Nanosecond()/1000))
	return ""
}

// --- AUTH and HELLO ---------------------------------------------------------

func (ss *session) authAttempt(user, pass string, accepted bool) {
	ss.s.Record(event.KindAuthAttempt, map[string]string{
		"method": "password", "scheme": "redis-auth", "user": user, "password": pass,
		"accepted": strconv.FormatBool(accepted),
	})
}

func (ss *session) auth(args []string, r *reply) string {
	switch len(args) {
	case 2:
		ss.authAttempt("default", args[1], false)
		if ss.e.cfg.RequirePassword {
			r.err("WRONGPASS invalid username-password pair")
		} else {
			r.err("ERR AUTH <password> called without any password configured for the default user. Are you sure your configuration is correct?")
		}
	case 3:
		// With no password configured the default user is "nopass": any
		// password logs in as default, and only default exists.
		ok := !ss.e.cfg.RequirePassword && args[1] == "default"
		ss.authAttempt(args[1], args[2], ok)
		if ok {
			ss.authed = true
			r.ok()
		} else {
			r.err("WRONGPASS invalid username-password pair")
		}
	default:
		r.err("ERR syntax error")
	}
	return ""
}

func (ss *session) hello(args []string, r *reply) string {
	if len(args) >= 2 {
		v, err := strconv.Atoi(args[1])
		if err != nil {
			r.err("ERR Protocol version is not an integer or out of range")
			return ""
		}
		if v != 2 {
			// RESP3 is not emulated; see docs/P7-SERVICES.md.
			r.err("NOPROTO unsupported protocol version")
			return ""
		}
	}
	for i := 2; i < len(args); i++ {
		switch strings.ToUpper(args[i]) {
		case "AUTH":
			if i+2 >= len(args) {
				r.err("ERR Syntax error in HELLO option 'AUTH'")
				return ""
			}
			ok := !ss.e.cfg.RequirePassword && args[i+1] == "default"
			ss.authAttempt(args[i+1], args[i+2], ok)
			if !ok {
				r.err("WRONGPASS invalid username-password pair")
				return ""
			}
			ss.authed = true
			i += 2
		case "SETNAME":
			if i+1 >= len(args) {
				r.err("ERR Syntax error in HELLO option 'SETNAME'")
				return ""
			}
			ss.name = args[i+1]
			i++
		default:
			r.err("ERR Syntax error in HELLO option '" + clip(args[i], 64) + "'")
			return ""
		}
	}
	if ss.e.cfg.RequirePassword && !ss.authed {
		r.err("NOAUTH HELLO must be called with the client already authenticated, otherwise the HELLO AUTH <user> <pass> option can be used to authenticate the client and select the RESP protocol version at the same time")
		return ""
	}
	r.arrayLen(14)
	r.bulk("server")
	r.bulk("redis")
	r.bulk("version")
	r.bulk(Version)
	r.bulk("proto")
	r.integer(2)
	r.bulk("id")
	r.integer(ss.id)
	r.bulk("mode")
	r.bulk("standalone")
	r.bulk("role")
	if ss.master != "" {
		r.bulk("replica")
	} else {
		r.bulk("master")
	}
	r.bulk("modules")
	r.arrayLen(0)
	return ""
}

// --- CONFIG -----------------------------------------------------------------

// configDefaults is what CONFIG GET answers: Ubuntu's redis.conf, with the
// exposure this emulator presents (bind, protected-mode).
func (ss *session) configDefaults() map[string]string {
	return map[string]string{
		"dir": "/var/lib/redis", "dbfilename": "dump.rdb", "requirepass": "", "masterauth": "",
		"protected-mode": "no", "bind": "0.0.0.0", "port": ss.port, "save": "3600 1 300 100 60 10000",
		"appendonly": "no", "appendfilename": "appendonly.aof", "maxmemory": "0",
		"maxmemory-policy": "noeviction", "databases": "16", "daemonize": "yes",
		"pidfile": "/run/redis/redis-server.pid", "logfile": "/var/log/redis/redis-server.log",
		"loglevel": "notice", "timeout": "0", "tcp-keepalive": "300", "supervised": "systemd",
		"replica-read-only": "yes", "slave-read-only": "yes", "rdbcompression": "yes",
		"stop-writes-on-bgsave-error": "yes", "maxclients": "10000", "enable-debug-command": "no",
	}
}

func (ss *session) configValue(name string) (string, bool) {
	if v, ok := ss.config[name]; ok {
		return v, true
	}
	v, ok := ss.configDefaults()[name]
	return v, ok
}

// existingDirs are the directories CONFIG SET dir can chdir into, as root
// on the persona's host. Anything else does not exist.
var existingDirs = map[string]bool{
	"/": true, "/root": true, "/root/.ssh": true, "/home": true, "/home/deploy": true, "/home/deploy/.ssh": true,
	"/tmp": true, "/var/tmp": true, "/dev/shm": true, "/etc": true, "/etc/cron.d": true, "/etc/cron.hourly": true,
	"/etc/cron.daily": true, "/var/spool/cron": true, "/var/spool/cron/crontabs": true, "/var/lib/redis": true,
	"/var/www": true, "/var/www/html": true, "/var/log": true, "/usr/bin": true,
	"/usr/local/bin": true, "/opt": true, "/srv": true, "/var/lib": true, "/var": true, "/usr": true, "/bin": true,
}

func (ss *session) configCmd(args []string, r *reply) string {
	sub := strings.ToUpper(args[1])
	switch {
	case sub == "GET" && len(args) == 3:
		pattern := strings.ToLower(args[2])
		names := map[string]bool{}
		for k := range ss.configDefaults() {
			names[k] = true
		}
		for k := range ss.config {
			names[k] = true
		}
		var hits []string
		for k := range names {
			if m, err := pathpkg.Match(pattern, k); err == nil && m {
				hits = append(hits, k)
			}
		}
		sort.Strings(hits)
		r.arrayLen(2 * len(hits))
		for _, k := range hits {
			v, _ := ss.configValue(k)
			r.bulk(k)
			r.bulk(v)
		}
	case sub == "SET" && len(args) == 4:
		name, val := strings.ToLower(args[2]), args[3]
		if _, known := ss.configDefaults()[name]; !known {
			r.err("ERR Unsupported CONFIG parameter: " + clip(args[2], 128))
			return ""
		}
		if name == "dir" {
			p := pathpkg.Clean(val)
			if !strings.HasPrefix(val, "/") {
				p = pathpkg.Clean("/var/lib/redis/" + val)
			}
			if !existingDirs[p] {
				r.err("ERR Changing directory: No such file or directory")
				return ""
			}
			val = p
		}
		ss.config[name] = val
		ss.deny("redis_config_set_not_applied", map[string]string{"parameter": name, "value": clip(val, recordArg)})
		r.ok()
	case sub == "RESETSTAT" && len(args) == 2:
		r.ok()
	case sub == "REWRITE" && len(args) == 2:
		ss.deny("redis_config_rewrite_not_applied", nil)
		r.ok()
	default:
		r.err("ERR Unknown subcommand or wrong number of arguments for '" + clip(args[1], 64) + "'. Try CONFIG HELP.")
	}
	return ""
}

// --- SAVE: where the attacker aimed -----------------------------------------

// classify names what a write to dir/file would have achieved on a real
// host, by the attacker's own choice of path.
func classify(dir, file string) string {
	p := pathpkg.Join(dir, file)
	switch {
	case strings.HasPrefix(p, "/var/spool/cron/") || strings.HasPrefix(p, "/etc/cron") || p == "/etc/crontab":
		return "redis_cron_write"
	case strings.Contains(p, "/.ssh/"):
		return "redis_ssh_key_write"
	case strings.HasPrefix(p, "/var/www/") || strings.HasPrefix(p, "/srv/") || strings.HasPrefix(p, "/usr/share/nginx/"):
		return "redis_webroot_write"
	}
	return "redis_file_write"
}

func (ss *session) save(args []string, r *reply) string {
	if len(args) > 2 || (len(args) == 2 && !strings.EqualFold(args[1], "SCHEDULE")) {
		r.err("ERR syntax error")
		return ""
	}
	dir, _ := ss.configValue("dir")
	file, _ := ss.configValue("dbfilename")
	d := map[string]string{
		"command": strings.ToLower(args[0]), "dir": dir, "dbfilename": clip(file, recordArg),
		"path": clip(pathpkg.Join(dir, file), recordArg), "keys": strconv.Itoa(ss.keys),
	}
	// The values are what the file would have held: the cron line, the
	// public key, the web shell. Their hashes, and their text up to the
	// recorded limit, identify the payload.
	var names []string
	h := sha256.New()
	for i := range ss.dbs {
		for k := range ss.dbs[i] {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	for _, k := range names {
		for i := range ss.dbs {
			if v, ok := ss.dbs[i][k]; ok {
				h.Write([]byte(v.s))
			}
		}
	}
	d["key_names"] = clip(strings.Join(names, ","), recordArg)
	d["values_sha256"] = hex.EncodeToString(h.Sum(nil))
	if dir != "/var/lib/redis" || file != "dump.rdb" {
		ss.deny(classify(dir, file), d)
	} else {
		ss.deny("redis_save_not_written", d)
	}
	ss.lastSave, ss.changes = time.Now(), 0
	if strings.EqualFold(args[0], "save") {
		r.ok()
	} else {
		r.status("Background saving started")
	}
	return ""
}

// --- replication ------------------------------------------------------------

func (ss *session) replicaof(args []string, r *reply) string {
	if strings.EqualFold(args[1], "no") && strings.EqualFold(args[2], "one") {
		ss.master = ""
		r.ok()
		return ""
	}
	port, err := strconv.Atoi(args[2])
	if err != nil || port < 0 || port > 65535 {
		r.err("ERR Invalid master port")
		return ""
	}
	target := net.JoinHostPort(args[1], args[2])
	if target == ss.master {
		r.status("OK Already connected to specified master")
		return ""
	}
	ss.master = target
	ss.deny("redis_replicaof_not_dialed", map[string]string{"host": clip(args[1], 255), "port": args[2]})
	r.ok()
	return ""
}

func (ss *session) role(_ []string, r *reply) string {
	if ss.master == "" {
		r.arrayLen(3)
		r.bulk("master")
		r.integer(0)
		r.arrayLen(0)
		return ""
	}
	host, port, _ := net.SplitHostPort(ss.master)
	p, _ := strconv.Atoi(port)
	r.arrayLen(5)
	r.bulk("slave")
	r.bulk(host)
	r.integer(int64(p))
	r.bulk("connect")
	r.integer(-1)
	return ""
}

// --- modules and scripts ----------------------------------------------------

func (ss *session) module(args []string, r *reply) string {
	switch strings.ToUpper(args[1]) {
	case "LOAD":
		if len(args) < 3 {
			r.err("ERR wrong number of arguments for 'module|load' command")
			return ""
		}
		ss.deny("redis_module_load", map[string]string{"path": clip(args[2], recordArg), "args": clip(strings.Join(args[3:], " "), recordArg)})
		r.err("ERR Error loading the extension. Please check the server logs.")
	case "LIST":
		r.arrayLen(0)
	case "UNLOAD":
		r.err("ERR Error unloading module: no such module with that name")
	default:
		r.err("ERR Unknown subcommand or wrong number of arguments for '" + clip(args[1], 64) + "'. Try MODULE HELP.")
	}
	return ""
}

// sandboxEscape names the global a Lua sandbox escape reaches for. Ubuntu's
// 6.0.16 has the CVE-2022-0543 fix: package, io and os are nil.
func sandboxEscape(script string) string {
	for _, g := range []string{"package", "io", "os", "loadstring", "dofile", "require"} {
		if strings.Contains(script, g+".") || strings.Contains(script, g+"(") || strings.Contains(script, g+" (") {
			return g
		}
	}
	return ""
}

var luaKeywords = map[string]bool{
	"and": true, "break": true, "do": true, "else": true, "elseif": true, "end": true, "false": true,
	"for": true, "function": true, "if": true, "in": true, "local": true, "nil": true, "not": true,
	"or": true, "repeat": true, "return": true, "then": true, "true": true, "until": true, "while": true,
}

// firstGlobal is the first name in a script that is not a Lua keyword: the
// global a nil-value error would name.
func firstGlobal(script string) string {
	i := 0
	for i < len(script) {
		c := script[i]
		if c == '_' || (c|0x20 >= 'a' && c|0x20 <= 'z') {
			j := i
			for j < len(script) && (script[j] == '_' || (script[j]|0x20 >= 'a' && script[j]|0x20 <= 'z') || (script[j] >= '0' && script[j] <= '9')) {
				j++
			}
			if w := script[i:j]; !luaKeywords[w] {
				return w
			}
			i = j
			continue
		}
		if c == '\'' || c == '"' {
			// Skip a string literal.
			j := i + 1
			for j < len(script) && script[j] != c {
				if script[j] == '\\' {
					j++
				}
				j++
			}
			i = j + 1
			continue
		}
		i++
	}
	return "redis"
}

// literalReturn answers the one kind of script that needs no interpreter:
// "return 1", "return 'x'", what a scanner sends to see if EVAL works.
func literalReturn(script string, r *reply) bool {
	t := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(script), ";"))
	if !strings.HasPrefix(t, "return ") {
		return false
	}
	v := strings.TrimSpace(t[len("return "):])
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		r.integer(n)
		return true
	}
	if len(v) >= 2 && (v[0] == '\'' || v[0] == '"') && v[len(v)-1] == v[0] && !strings.ContainsAny(v[1:len(v)-1], "\\'\"") {
		r.bulk(v[1 : len(v)-1])
		return true
	}
	return false
}

func (ss *session) eval(args []string, r *reply) string {
	script := args[1]
	if n, err := strconv.Atoi(args[2]); err != nil || n < 0 {
		r.err("ERR value is not an integer or out of range")
		return ""
	} else if n > len(args)-3 {
		r.err("ERR Number of keys can't be greater than number of args")
		return ""
	}
	sum := sha1.Sum([]byte(script))
	id := hex.EncodeToString(sum[:])
	reason := "redis_eval_not_executed"
	global := sandboxEscape(script)
	if global != "" {
		reason = "redis_lua_escape"
	}
	d := map[string]string{"script_sha1": id, "script": clip(script, recordArg)}
	if len(script) > recordArg {
		d["truncated"] = "true"
	}
	ss.deny(reason, d)
	if global == "" && literalReturn(script, r) {
		return ""
	}
	if global == "" {
		// The script is never run, so there is no honest result to give.
		// This is the error an unset global would raise; see
		// docs/P7-SERVICES.md for why it is detectable.
		global = firstGlobal(script)
	}
	r.err(fmt.Sprintf("ERR Error running script (call to f_%s): @user_script:1: user_script:1: Script attempted to access nonexistent global variable '%s' ", id, global))
	return ""
}

func (ss *session) script(args []string, r *reply) string {
	switch strings.ToUpper(args[1]) {
	case "LOAD":
		if len(args) != 3 {
			r.err("ERR Unknown subcommand or wrong number of arguments for 'LOAD'. Try SCRIPT HELP.")
			return ""
		}
		sum := sha1.Sum([]byte(args[2]))
		ss.deny("redis_eval_not_executed", map[string]string{"script_sha1": hex.EncodeToString(sum[:]), "script": clip(args[2], recordArg), "via": "script load"})
		r.bulk(hex.EncodeToString(sum[:]))
	case "EXISTS":
		r.arrayLen(len(args) - 2)
		for range args[2:] {
			r.integer(0)
		}
	case "FLUSH":
		r.ok()
	default:
		r.err("ERR Unknown subcommand or wrong number of arguments for '" + clip(args[1], 64) + "'. Try SCRIPT HELP.")
	}
	return ""
}

// --- CLIENT, COMMAND, INFO --------------------------------------------------

func (ss *session) client(args []string, r *reply) string {
	switch strings.ToUpper(args[1]) {
	case "SETNAME":
		if len(args) != 3 {
			r.err("ERR Unknown subcommand or wrong number of arguments for 'SETNAME'. Try CLIENT HELP.")
			return ""
		}
		if strings.ContainsAny(args[2], " \n") {
			r.err("ERR Client names cannot contain spaces, newlines or special characters.")
			return ""
		}
		ss.name = args[2]
		r.ok()
	case "GETNAME":
		if ss.name == "" {
			r.null()
		} else {
			r.bulk(ss.name)
		}
	case "ID":
		r.integer(ss.id)
	case "LIST":
		r.bulk(fmt.Sprintf("id=%d addr=%s fd=8 name=%s age=%d idle=0 flags=N db=%d sub=0 psub=0 multi=-1 qbuf=26 qbuf-free=32742 argv-mem=10 obl=0 oll=0 omem=0 tot-mem=61466 events=r cmd=client user=default\n",
			ss.id, ss.s.Remote, ss.name, int(time.Since(ss.began).Seconds()), ss.db))
	case "KILL":
		r.err("ERR No such client")
	default:
		r.err("ERR Unknown subcommand or wrong number of arguments for '" + clip(args[1], 64) + "'. Try CLIENT HELP.")
	}
	return ""
}

func (ss *session) commandCmd(args []string, r *reply) string {
	if len(args) >= 2 {
		switch strings.ToUpper(args[1]) {
		case "COUNT":
			r.integer(int64(len(commands)))
		default:
			r.err("ERR Unknown subcommand or wrong number of arguments for '" + clip(args[1], 64) + "'. Try COMMAND HELP.")
		}
		return ""
	}
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	r.arrayLen(len(names))
	for _, n := range names {
		r.arrayLen(6)
		r.bulk(n)
		r.integer(int64(commands[n].arity))
		r.arrayLen(0)
		r.integer(0)
		r.integer(0)
		r.integer(0)
	}
	return ""
}

func (ss *session) info(args []string, r *reply) string {
	section := "default"
	if len(args) == 2 {
		section = strings.ToLower(args[1])
	} else if len(args) > 2 {
		r.err("ERR syntax error")
		return ""
	}
	up := time.Since(ss.e.started)
	keys := len(ss.live())
	sections := [][2]string{
		{"server", fmt.Sprintf("redis_version:%s\r\nredis_git_sha1:00000000\r\nredis_git_dirty:0\r\nredis_build_id:a3fdef44459b3ad6\r\nredis_mode:standalone\r\n"+
			"os:Linux 5.15.0-125-generic x86_64\r\narch_bits:64\r\nmultiplexing_api:epoll\r\natomicvar_api:atomic-builtin\r\ngcc_version:11.2.0\r\n"+
			"process_id:%d\r\nrun_id:%s\r\ntcp_port:%s\r\nuptime_in_seconds:%d\r\nuptime_in_days:%d\r\nhz:10\r\nconfigured_hz:10\r\n"+
			"lru_clock:%d\r\nexecutable:/usr/bin/redis-server\r\nconfig_file:/etc/redis/redis.conf\r\nio_threads_active:0\r\n",
			Version, ss.e.pid, ss.e.runID, ss.port, int64(up.Seconds()), int64(up.Hours()/24), time.Now().Unix()%(1<<24))},
		{"clients", "connected_clients:1\r\nclient_recent_max_input_buffer:8\r\nclient_recent_max_output_buffer:0\r\nblocked_clients:0\r\ntracking_clients:0\r\nclients_in_timeout_table:0\r\n"},
		{"memory", fmt.Sprintf("used_memory:%d\r\nused_memory_human:%.2fK\r\nused_memory_rss:9265152\r\nused_memory_rss_human:8.84M\r\nused_memory_peak:%d\r\n"+
			"maxmemory:0\r\nmaxmemory_human:0B\r\nmaxmemory_policy:noeviction\r\nmem_fragmentation_ratio:10.61\r\nmem_allocator:jemalloc-5.2.1\r\n",
			873128+ss.stored, float64(873128+ss.stored)/1024, 935376+ss.stored)},
		{"persistence", fmt.Sprintf("loading:0\r\nrdb_changes_since_last_save:%d\r\nrdb_bgsave_in_progress:0\r\nrdb_last_save_time:%d\r\nrdb_last_bgsave_status:ok\r\n"+
			"rdb_last_bgsave_time_sec:0\r\nrdb_current_bgsave_time_sec:-1\r\naof_enabled:0\r\naof_rewrite_in_progress:0\r\naof_last_write_status:ok\r\n",
			ss.changes, ss.lastSave.Unix())},
		{"stats", fmt.Sprintf("total_connections_received:%d\r\ntotal_commands_processed:%d\r\ninstantaneous_ops_per_sec:0\r\nrejected_connections:0\r\n"+
			"expired_keys:0\r\nevicted_keys:0\r\nkeyspace_hits:0\r\nkeyspace_misses:0\r\npubsub_channels:0\r\n",
			int64(up.Hours())*7+ss.e.clients.Load(), int64(up.Hours())*31+ss.e.commands.Load())},
		{"replication", ss.replicationInfo()},
		{"cpu", fmt.Sprintf("used_cpu_sys:%.6f\r\nused_cpu_user:%.6f\r\nused_cpu_sys_children:0.000000\r\nused_cpu_user_children:0.000000\r\n",
			up.Hours()*1.9, up.Hours()*1.3)},
		{"modules", ""},
		{"cluster", "cluster_enabled:0\r\n"},
		{"keyspace", keyspaceInfo(keys)},
	}
	var b strings.Builder
	for _, s := range sections {
		if section == "default" || section == "all" || section == "everything" || section == s[0] {
			if b.Len() > 0 {
				b.WriteString("\r\n")
			}
			b.WriteString("# " + strings.ToUpper(s[0][:1]) + s[0][1:] + "\r\n" + s[1])
		}
	}
	r.bulk(b.String())
	return ""
}

func keyspaceInfo(keys int) string {
	if keys == 0 {
		return ""
	}
	return fmt.Sprintf("db0:keys=%d,expires=0,avg_ttl=0\r\n", keys)
}

func (ss *session) replicationInfo() string {
	if ss.master == "" {
		return fmt.Sprintf("role:master\r\nconnected_slaves:0\r\nmaster_replid:%s\r\nmaster_replid2:0000000000000000000000000000000000000000\r\n"+
			"master_repl_offset:0\r\nsecond_repl_offset:-1\r\nrepl_backlog_active:0\r\nrepl_backlog_size:1048576\r\nrepl_backlog_first_byte_offset:0\r\nrepl_backlog_histlen:0\r\n", ss.e.replID)
	}
	host, port, _ := net.SplitHostPort(ss.master)
	return fmt.Sprintf("role:slave\r\nmaster_host:%s\r\nmaster_port:%s\r\nmaster_link_status:down\r\nmaster_last_io_seconds_ago:-1\r\nmaster_sync_in_progress:0\r\n"+
		"slave_repl_offset:1\r\nmaster_link_down_since_seconds:-1\r\nslave_priority:100\r\nslave_read_only:1\r\nconnected_slaves:0\r\n"+
		"master_replid:%s\r\nmaster_replid2:0000000000000000000000000000000000000000\r\nmaster_repl_offset:0\r\nsecond_repl_offset:-1\r\n"+
		"repl_backlog_active:0\r\nrepl_backlog_size:1048576\r\nrepl_backlog_first_byte_offset:0\r\nrepl_backlog_histlen:0\r\n", host, port, ss.e.replID)
}
