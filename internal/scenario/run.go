package scenario

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/harshagv/artex-mirage/internal/evidence"
	"github.com/harshagv/artex-mirage/internal/labmanifest"
	"github.com/harshagv/artex-mirage/internal/scope"
)

// Defaults for a read step.
const (
	defaultReadBytes  = 64 << 10
	defaultReadMillis = 2000
)

// Runner runs scenarios against the targets of one scope.
type Runner struct {
	Scope  *scope.Scope
	Dialer *scope.Dialer

	// EvidencePath is the honeypot's evidence log, read (never written) to
	// judge evidence requirements. Empty: every requirement is reported
	// unmet, with the reason.
	EvidencePath string
	// EvidenceWait is how long to wait for the target to write its
	// records. Default 3s.
	EvidenceWait time.Duration

	// Manifest is the ARTEX lab manifest (internal/labmanifest). Without
	// one, every ARTEX lab scenario is refused. With one, an ARTEX lab
	// scenario may name only the manifest's endpoints, within its limits,
	// and a honeypot scenario may name nothing inside the ARTEX lab.
	Manifest *labmanifest.Manifest

	// Operator is the lab's ARTEX operator, for a scenario with an
	// operator_session. It comes from whoever runs the harness, never from
	// a scenario file. Nil: such a scenario is refused.
	Operator *Operator

	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// Operator is who an operator session logs in as. The password is held for
// the run only and never written to the run log.
type Operator struct {
	User     string
	Password string
}

// ARTEX's session API, which an operator session uses.
const (
	operatorLoginPath  = "/api/auth/login"
	operatorLogoutPath = "/api/auth/logout"
	maxOperatorAnswer  = 64 << 10
	logoutTimeout      = 10 * time.Second
	redactedSession    = "[operator session]"
	redactedPassword   = "[operator password]"
)

// idValue is what a capture may take: a decimal id, 1 to 19 digits, no
// sign and no leading zero.
var idValue = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)

// takenValue is what a take may keep: nothing that could end a header, a form
// field or a JSON string.
var takenValue = regexp.MustCompile(`^[A-Za-z0-9._=-]+$`)

// A taken value's length: a credential's, not a word's.
const (
	minTaken = 8
	maxTaken = 4096
)

// Result is a run's outcome. An inconclusive run did not pass, but it
// stopped before judging the target, so it did not fail on the target's
// account either.
type Result struct {
	RunID        string
	Passed       bool
	Inconclusive bool
	Criteria     map[string]bool
}

// outcome is what one step did, kept for checks and evidence matching.
type outcome struct {
	step      Step
	localAddr string
	output    []byte
	status    int
	accepted  *bool
	ran       bool
}

type run struct {
	r        *Runner
	sc       *Scenario
	log      *Log
	id       string
	start    time.Time
	conns    map[string]net.Conn
	opened   int
	sent     int
	outcomes map[string]*outcome
	order    []string
	locals   []string
	refused  error // a scope refusal aborts the run

	token    string            // the operator session, while it is open
	noLogin  bool              // the operator session did not open
	captures map[string]string // captured ids, by name
	taken    map[string]string // taken values, by name
}

// Run parses and runs the scenario file whose bytes are file, writing to
// log. It takes the bytes, not a parsed scenario, so what is run and what
// the log records as run cannot differ.
func (r *Runner) Run(ctx context.Context, file []byte, log *Log) (Result, error) {
	sc, err := Parse(file)
	if err != nil {
		return Result{}, err
	}
	return r.run(ctx, sc, file, log, "")
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func newRunID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "R-" + hex.EncodeToString(b), nil
}

func (r *Runner) run(ctx context.Context, sc *Scenario, file []byte, log *Log, replayOf string) (Result, error) {
	if r.Scope == nil || r.Dialer == nil {
		return Result{}, errors.New("a runner needs a scope and its dialer")
	}
	adm, err := r.admit(sc)
	if err != nil {
		return Result{}, fmt.Errorf("scenario %s: %w", sc.ID, err)
	}
	return r.execute(ctx, sc, file, log, replayOf, adm)
}

// execute runs an admitted scenario.
func (r *Runner) execute(ctx context.Context, sc *Scenario, file []byte, log *Log, replayOf string, adm admission) (Result, error) {
	id, err := newRunID()
	if err != nil {
		return Result{}, err
	}
	ru := &run{r: r, sc: sc, log: log, id: id, start: r.now(),
		conns: map[string]net.Conn{}, outcomes: map[string]*outcome{}, captures: map[string]string{}, taken: map[string]string{}}
	defer ru.closeAll()

	if err := ru.append(Entry{Kind: RecRunStart, ScenarioSHA256: Digest(file), ScenarioFile: file, ReplayOf: replayOf,
		LabManifestSHA256: adm.manifest, LabCommit: adm.commit}); err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(sc.Permissions.TimeoutSeconds)*time.Second)
	defer cancel()

	ok, err := ru.preconditions(ctx)
	if err != nil {
		return Result{}, err
	}
	if ok && sc.OperatorSession != nil {
		if ok, err = ru.login(ctx); err != nil {
			return Result{}, err
		}
		ru.noLogin = !ok
	}
	if ok {
		for _, st := range sc.Steps {
			if ru.refused != nil {
				break
			}
			if err := ru.step(ctx, st, false); err != nil {
				return Result{}, err
			}
		}
	}
	// Cleanup runs whatever happened above, unless the scope refused
	// something: a run that tried to leave its scope stops there.
	if ok && ru.refused == nil {
		for _, st := range sc.Cleanup {
			if err := ru.step(ctx, st, true); err != nil {
				return Result{}, err
			}
		}
	}
	// The session is closed whatever happened, on a clock of its own: the
	// run's may have run out.
	if ru.token != "" {
		if err := ru.logout(ctx); err != nil {
			return Result{}, err
		}
	}
	ru.closeAll()
	return ru.judge(ctx, ok)
}

func (ru *run) append(e Entry) error {
	e.At = ru.r.now()
	e.RunID = ru.id
	e.ScenarioID = ru.sc.ID
	return ru.log.Append(e)
}

func (ru *run) closeAll() {
	for name, c := range ru.conns {
		_ = c.Close()
		delete(ru.conns, name)
	}
}

func (ru *run) preconditions(ctx context.Context) (bool, error) {
	all := true
	for i, pc := range ru.sc.Preconditions {
		e := Entry{Kind: RecPrecondition, Index: i + 1, Target: pc.Target, Detail: pc.Kind}
		t, err := ru.r.Scope.Target(pc.Target)
		if err == nil {
			e.RemoteAddr = t.AddrPort().String()
		}
		if err == nil && pc.Kind == "target_listening" {
			var c net.Conn
			if c, err = ru.r.Dialer.Dial(ctx, pc.Target); err == nil {
				e.LocalAddr = c.LocalAddr().String()
				ru.locals = append(ru.locals, e.LocalAddr)
				_ = c.Close()
			}
		}
		held := err == nil
		e.Held = &held
		if err != nil {
			e.Error = err.Error()
			all = false
		}
		if err := ru.append(e); err != nil {
			return false, err
		}
	}
	return all, nil
}

// step runs one step and records it. An error returned is the run log
// failing; what the step itself met is recorded, not returned.
func (ru *run) step(ctx context.Context, st Step, cleanup bool) error {
	o := &outcome{step: st, ran: true}
	ru.outcomes[st.ID] = o
	ru.order = append(ru.order, st.ID)
	e := Entry{Kind: RecStep, Step: st.ID, StepKind: st.Kind, Cleanup: cleanup, Target: st.Target, Conn: st.Conn}

	var err error
	switch st.Kind {
	case StepConnect:
		err = ru.connect(ctx, st, o, &e)
	case StepSend:
		err = ru.send(st, o, &e)
	case StepRead:
		err = ru.read(st, o, &e)
	case StepClose:
		if c, ok := ru.conns[st.Conn]; ok {
			err = c.Close()
			delete(ru.conns, st.Conn)
		} else {
			err = fmt.Errorf("conn %s is not open", st.Conn)
		}
	case StepHTTP:
		err = ru.http(ctx, st, o, &e)
	case StepSSH:
		err = ru.ssh(ctx, st, o, &e)
	}
	if err != nil {
		e.Error = ru.redact(err.Error())
		if errors.Is(err, scope.ErrOutOfScope) {
			ru.refused = err
		}
	}
	e.LocalAddr = o.localAddr
	e.Received, e.Status, e.Accepted = o.output, o.status, o.accepted
	return ru.append(e)
}

// redact strikes the operator's password and session token out of text
// that is about to be recorded.
func (ru *run) redact(t string) string {
	if op := ru.r.Operator; op != nil && op.Password != "" {
		t = strings.ReplaceAll(t, op.Password, redactedPassword)
	}
	if ru.token != "" {
		t = strings.ReplaceAll(t, ru.token, redactedSession)
	}
	return t
}

// login opens the operator session. A login that fails is recorded, and
// the run goes on as if a precondition had not held: no step runs.
func (ru *run) login(ctx context.Context) (bool, error) {
	op := ru.r.Operator
	if op == nil {
		return false, errors.New("an operator session with no operator: admit refuses this")
	}
	e := Entry{Kind: RecOperator, Target: ru.sc.OperatorSession.Target, Detail: "login as " + op.User}
	body, err := json.Marshal(map[string]string{"username": op.User, "password": op.Password})
	if err != nil {
		return false, err
	}
	var login struct {
		Token string `json:"token"`
	}
	b, status, err := ru.operatorCall(ctx, operatorLoginPath, body, &e)
	switch {
	case err != nil:
	case status != http.StatusOK:
		err = fmt.Errorf("ARTEX answered %d", status)
	case json.Unmarshal(b, &login) != nil || login.Token == "":
		err = errors.New("ARTEX's answer carries no session")
	}
	held := err == nil
	if held {
		ru.token = login.Token
	} else {
		e.Error = ru.redact(err.Error())
	}
	e.Held = &held
	return held, ru.append(e)
}

// logout closes the operator session. The token is forgotten whether or
// not ARTEX confirms it.
func (ru *run) logout(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), logoutTimeout)
	defer cancel()
	e := Entry{Kind: RecOperator, Target: ru.sc.OperatorSession.Target, Detail: "logout"}
	_, status, err := ru.operatorCall(ctx, operatorLogoutPath, []byte("{}"), &e)
	if err == nil && status/100 != 2 {
		err = fmt.Errorf("ARTEX answered %d", status)
	}
	held := err == nil
	if !held {
		e.Error = ru.redact(err.Error())
	}
	ru.token = ""
	e.Held = &held
	return ru.append(e)
}

// operatorCall POSTs to ARTEX's session API through the scope's HTTP client,
// within the scenario's connection budget, which load reserves two
// connections of. The logout is counted and never refused for the budget:
// closing the session is not an action against the target, and a session
// left open would be. Nothing it sends or receives is
// recorded but the status and the addresses: the request carries the
// password or the token, and the login's answer the token.
func (ru *run) operatorCall(ctx context.Context, path string, body []byte, e *Entry) ([]byte, int, error) {
	target := ru.sc.OperatorSession.Target
	if err := ru.permitted(target, ProtoHTTP); err != nil {
		return nil, 0, err
	}
	t, err := ru.r.Scope.Target(target)
	if err != nil {
		return nil, 0, err
	}
	client, err := ru.r.Dialer.HTTPClient(target)
	if err != nil {
		return nil, 0, err
	}
	if path == operatorLogoutPath {
		ru.opened++
	} else if err := ru.budget(1, 0); err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+t.AddrPort().String()+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if ru.token != "" {
		req.Header.Set("Authorization", "Bearer "+ru.token)
	}
	var local string
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			local = info.Conn.LocalAddr().String()
			e.RemoteAddr = info.Conn.RemoteAddr().String()
		},
	}))
	resp, err := client.Do(req)
	if local != "" {
		e.LocalAddr = local
		ru.locals = append(ru.locals, local)
	}
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	e.Status = resp.StatusCode
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxOperatorAnswer+1))
	if err == nil && len(b) > maxOperatorAnswer {
		err = fmt.Errorf("ARTEX's answer is over %d bytes", maxOperatorAnswer)
	}
	return b, resp.StatusCode, err
}

// pathFor is an http step's path with its captured ids in place.
func (ru *run) pathFor(st Step) (string, map[string]string, error) {
	var uses map[string]string
	var missing string
	p := capturePattern.ReplaceAllStringFunc(st.Path, func(m string) string {
		name := m[2 : len(m)-2]
		v, ok := ru.captures[name]
		if !ok {
			missing = name
			return m
		}
		if uses == nil {
			uses = map[string]string{}
		}
		uses[name] = v
		return v
	})
	if missing != "" {
		return "", nil, fmt.Errorf("{{%s}} was not captured, so the step is not sent", missing)
	}
	return p, uses, nil
}

// capture takes the step's id from a 2xx JSON answer.
func (ru *run) capture(c *Capture, status int, body []byte) (string, error) {
	if status/100 != 2 {
		return "", fmt.Errorf("capture %s: the answer is %d, not a success", c.Name, status)
	}
	raw := json.RawMessage(body)
	for _, seg := range strings.Split(c.Field, ".") {
		next, err := descend(raw, seg)
		if err != nil {
			return "", fmt.Errorf("capture %s at %s: %v", c.Name, c.Field, err)
		}
		raw = next
	}
	v := string(raw)
	if !idValue.MatchString(v) {
		return "", fmt.Errorf("capture %s: field %s is not a decimal id", c.Name, c.Field)
	}
	return v, nil
}

// descend takes one path segment into raw: an array index, or a field of a
// JSON object. The segment is an index when it is all digits, matching how a
// capture field is validated.
func descend(raw json.RawMessage, seg string) (json.RawMessage, error) {
	if _, err := strconv.Atoi(seg); err == nil && seg[0] >= '0' && seg[0] <= '9' {
		var arr []json.RawMessage
		if json.Unmarshal(raw, &arr) != nil {
			return nil, fmt.Errorf("%s: the value is not a JSON array", seg)
		}
		i, _ := strconv.Atoi(seg)
		if i >= len(arr) {
			return nil, fmt.Errorf("index %s is past the end of a %d-element array", seg, len(arr))
		}
		return arr[i], nil
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return nil, fmt.Errorf("%s: the value is not a JSON object", seg)
	}
	v, ok := obj[seg]
	if !ok {
		return nil, fmt.Errorf("no field %s", seg)
	}
	return v, nil
}

// take keeps the values a step takes from its answer, and returns their
// names.
func (ru *run) take(takes []Take, answer []byte) ([]string, error) {
	var names []string
	for _, t := range takes {
		m := t.re.FindSubmatch(answer)
		if m == nil {
			return names, fmt.Errorf("take %s: the answer has nothing that matches", t.Name)
		}
		v := string(m[1])
		if t.Base64 {
			b, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				return names, fmt.Errorf("take %s: the value is not base64", t.Name)
			}
			v = string(b)
		}
		if !takenValue.MatchString(v) || len(v) < minTaken || len(v) > maxTaken {
			return names, fmt.Errorf("take %s: the value is not %d to %d letters, digits and ._=-", t.Name, minTaken, maxTaken)
		}
		ru.taken[t.Name] = v
		names = append(names, t.Name)
	}
	return names, nil
}

// withTaken is the step with taken values in place: what is sent, where the
// step itself is what is recorded.
func (ru *run) withTaken(st Step) (Step, error) {
	var missing string
	fill := func(s string) string {
		return capturePattern.ReplaceAllStringFunc(s, func(m string) string {
			v, ok := ru.taken[m[2:len(m)-2]]
			if !ok {
				missing = m
			}
			return v
		})
	}
	st.Body = fill(st.Body)
	st.Passwords = slices.Clone(st.Passwords)
	for i, p := range st.Passwords {
		st.Passwords[i] = fill(p)
	}
	st.Headers = maps.Clone(st.Headers)
	for k, v := range st.Headers {
		st.Headers[k] = fill(v)
	}
	if missing != "" {
		return st, fmt.Errorf("%s was not taken, so the step is not sent", missing)
	}
	return st, nil
}

func (ru *run) budget(conns, bytes int) error {
	p := ru.sc.Permissions
	if ru.opened+conns > p.MaxConnections {
		return fmt.Errorf("%w: connection %d exceeds max_connections %d", scope.ErrOutOfScope, ru.opened+conns, p.MaxConnections)
	}
	if ru.sent+bytes > p.MaxSendBytes {
		return fmt.Errorf("%w: %d bytes would exceed max_send_bytes %d", scope.ErrOutOfScope, ru.sent+bytes, p.MaxSendBytes)
	}
	ru.opened += conns
	ru.sent += bytes
	return nil
}

func (ru *run) permitted(target, proto string) error {
	p := ru.sc.Permissions
	if !slices.Contains(p.Targets, target) || !slices.Contains(p.Protocols, proto) {
		return fmt.Errorf("%w: %s over %s is not in the scenario's permissions", scope.ErrOutOfScope, target, proto)
	}
	return nil
}

func (ru *run) connect(ctx context.Context, st Step, o *outcome, e *Entry) error {
	if err := ru.permitted(st.Target, ProtoTCP); err != nil {
		return err
	}
	if err := ru.budget(1, 0); err != nil {
		return err
	}
	c, err := ru.r.Dialer.Dial(ctx, st.Target)
	if err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	ru.conns[st.Conn] = c
	o.localAddr = c.LocalAddr().String()
	e.RemoteAddr = c.RemoteAddr().String()
	ru.locals = append(ru.locals, o.localAddr)
	return nil
}

func (ru *run) send(st Step, o *outcome, e *Entry) error {
	c, ok := ru.conns[st.Conn]
	if !ok {
		return fmt.Errorf("conn %s is not open", st.Conn)
	}
	if err := ru.budget(0, len(st.Data)); err != nil {
		return err
	}
	o.localAddr = c.LocalAddr().String()
	e.Sent = []byte(st.Data)
	_, err := c.Write([]byte(st.Data))
	return err
}

func (ru *run) read(st Step, o *outcome, e *Entry) error {
	c, ok := ru.conns[st.Conn]
	if !ok {
		return fmt.Errorf("conn %s is not open", st.Conn)
	}
	o.localAddr = c.LocalAddr().String()
	max, wait := st.MaxBytes, st.TimeoutMS
	if max == 0 {
		max = defaultReadBytes
	}
	if wait == 0 {
		wait = defaultReadMillis
	}
	deadline := time.Now().Add(time.Duration(wait) * time.Millisecond)
	_ = c.SetReadDeadline(deadline)
	defer c.SetReadDeadline(time.Time{})
	var buf bytes.Buffer
	chunk := make([]byte, 4096)
	for buf.Len() < max {
		if st.Until != "" && bytes.Contains(buf.Bytes(), []byte(st.Until)) {
			break
		}
		n, err := c.Read(chunk[:min(len(chunk), max-buf.Len())])
		buf.Write(chunk[:n])
		if err != nil {
			var ne net.Error
			switch {
			case errors.As(err, &ne) && ne.Timeout():
				e.Detail = "timeout"
			case errors.Is(err, io.EOF):
				e.Detail = "closed"
			default:
				o.output = buf.Bytes()
				return err
			}
			break
		}
	}
	o.output = buf.Bytes()
	if st.Until != "" && !bytes.Contains(o.output, []byte(st.Until)) && e.Detail == "" {
		e.Detail = "max_bytes"
	}
	return nil
}

func (ru *run) http(ctx context.Context, st Step, o *outcome, e *Entry) error {
	if err := ru.permitted(st.Target, ProtoHTTP); err != nil {
		return err
	}
	path, uses, err := ru.pathFor(st)
	if err != nil {
		return err
	}
	e.Uses, e.Operator = uses, st.AsOperator
	if st.AsOperator && ru.token == "" {
		return errors.New("the operator session is not open, so the step is not sent")
	}
	t, err := ru.r.Scope.Target(st.Target)
	if err != nil {
		return err
	}
	client, err := ru.r.Dialer.HTTPClient(st.Target)
	if err != nil {
		return err
	}
	filled, err := ru.withTaken(st)
	if err != nil {
		return err
	}
	n := len(st.Method) + len(path) + len(filled.Body)
	for k, v := range filled.Headers {
		n += len(k) + len(v)
	}
	if err := ru.budget(1, n); err != nil {
		return err
	}
	newReq := func(st Step) (*http.Request, error) {
		var body io.Reader
		if st.Body != "" {
			body = strings.NewReader(st.Body)
		}
		req, err := http.NewRequestWithContext(ctx, st.Method, t.Scheme()+"://"+t.AddrPort().String()+path, body)
		if err != nil {
			return nil, err
		}
		keys := make([]string, 0, len(st.Headers))
		for k := range st.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			req.Header.Set(k, st.Headers[k])
		}
		return req, nil
	}
	req, err := newReq(st)
	if err != nil {
		return err
	}
	if dump, derr := httputil.DumpRequestOut(req, true); derr == nil { // with {{name}} as written
		e.Sent = dump
	}
	if req, err = newReq(filled); err != nil {
		return err
	}
	// The session goes on the request sent, after the one recorded.
	if st.AsOperator {
		req.Header.Set("Authorization", "Bearer "+ru.token)
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			o.localAddr = info.Conn.LocalAddr().String()
			e.RemoteAddr = info.Conn.RemoteAddr().String()
		},
	}))
	resp, err := client.Do(req)
	if o.localAddr != "" {
		ru.locals = append(ru.locals, o.localAddr)
	}
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s\r\n", resp.Proto, resp.Status)
	_ = resp.Header.Write(&b)
	b.WriteString("\r\n")
	head := b.Len()
	_, rerr := io.Copy(&b, io.LimitReader(resp.Body, MaxReadBytes))
	o.status = resp.StatusCode
	o.output = []byte(ru.redact(b.String()))
	if rerr != nil {
		return rerr
	}
	if len(st.Take) > 0 {
		if e.Took, err = ru.take(st.Take, b.Bytes()); err != nil {
			return err
		}
	}
	if st.Capture == nil {
		return nil
	}
	v, err := ru.capture(st.Capture, resp.StatusCode, b.Bytes()[head:])
	if err != nil {
		return err
	}
	ru.captures[st.Capture.Name] = v
	e.Captured = map[string]string{st.Capture.Name: v}
	return nil
}

// limited is a writer that keeps at most n bytes and drops the rest.
type limited struct {
	b bytes.Buffer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.n - l.b.Len(); room > 0 {
		l.b.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// sshSent is what an ssh step sends, recorded as its intent: the bytes on
// the wire are encrypted under a fresh key and differ on every run.
type sshSent struct {
	User      string   `json:"user"`
	Passwords []string `json:"passwords"`
	Commands  []string `json:"commands,omitempty"`
}

type sshReceived struct {
	ServerVersion string   `json:"server_version,omitempty"`
	HostKeySHA256 string   `json:"host_key_sha256,omitempty"`
	AcceptedAfter int      `json:"accepted_after,omitempty"` // attempts, when accepted
	Outputs       []string `json:"outputs,omitempty"`
}

func (ru *run) ssh(ctx context.Context, st Step, o *outcome, e *Entry) error {
	if err := ru.permitted(st.Target, ProtoSSH); err != nil {
		return err
	}
	e.Sent, _ = json.Marshal(sshSent{User: st.User, Passwords: st.Passwords, Commands: st.Commands})
	st, err := ru.withTaken(st)
	if err != nil {
		return err
	}
	n := len(st.User)
	for _, p := range st.Passwords {
		n += len(p)
	}
	for _, c := range st.Commands {
		n += len(c)
	}
	if err := ru.budget(1, n); err != nil {
		return err
	}

	conn, err := ru.r.Dialer.Dial(ctx, st.Target)
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	o.localAddr = conn.LocalAddr().String()
	e.RemoteAddr = conn.RemoteAddr().String()
	ru.locals = append(ru.locals, o.localAddr)

	var got sshReceived
	tries := 0
	cfg := &ssh.ClientConfig{
		User: st.User,
		Auth: []ssh.AuthMethod{ssh.RetryableAuthMethod(ssh.PasswordCallback(func() (string, error) {
			if tries >= len(st.Passwords) {
				return "", errors.New("no more passwords")
			}
			tries++
			return st.Passwords[tries-1], nil
		}), len(st.Passwords))},
		// The target is a honeypot named in the scope file, reached by
		// address; its key is recorded, not trusted or refused.
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got.HostKeySHA256 = ssh.FingerprintSHA256(key)
			return nil
		},
		Timeout: 10 * time.Second,
	}
	defer func() { o.output, _ = json.Marshal(got) }()
	accepted := false
	o.accepted = &accepted
	cc, chans, reqs, err := ssh.NewClientConn(conn, conn.RemoteAddr().String(), cfg)
	if err != nil {
		var se *ssh.ServerAuthError
		if errors.As(err, &se) || strings.Contains(err.Error(), "unable to authenticate") {
			return nil // refused: an outcome, not an error
		}
		return err
	}
	client := ssh.NewClient(cc, chans, reqs)
	defer client.Close()
	accepted = true
	got.ServerVersion = string(cc.ServerVersion())
	got.AcceptedAfter = tries
	for _, cmd := range st.Commands {
		s, err := client.NewSession()
		if err != nil {
			got.Outputs = append(got.Outputs, "session: "+err.Error())
			continue
		}
		out := &limited{n: defaultReadBytes}
		s.Stdout, s.Stderr = out, out
		if err := s.Run(cmd); err != nil {
			var xe *ssh.ExitError
			if !errors.As(err, &xe) && !errors.Is(err, io.EOF) {
				fmt.Fprintf(out, "\n[run: %v]", err)
			}
		}
		_ = s.Close()
		got.Outputs = append(got.Outputs, out.b.String())
	}
	return nil
}

// text is the output a check looks at: the bytes received, or for an ssh
// step the server version and every command's output.
func (o *outcome) text() string {
	if o.step.Kind != StepSSH {
		return string(o.output)
	}
	var got sshReceived
	_ = json.Unmarshal(o.output, &got)
	return got.ServerVersion + "\n" + strings.Join(got.Outputs, "\n")
}

func (c Check) holdsFor(o *outcome) bool {
	if o == nil || !o.ran {
		return false
	}
	switch {
	case c.Contains != "":
		return strings.Contains(o.text(), c.Contains)
	case c.re != nil:
		return c.re.MatchString(o.text())
	case c.Status != 0:
		return o.step.Kind == StepHTTP && o.status == c.Status
	case c.AuthAccepted != nil:
		return o.step.Kind == StepSSH && o.accepted != nil && *o.accepted == *c.AuthAccepted
	}
	return false
}

// observed reports whether the check is true of its step, or of any step
// for "*", and which.
func (ru *run) observed(c Check) (bool, string) {
	if c.Step != "*" {
		return c.holdsFor(ru.outcomes[c.Step]), c.Step
	}
	for _, id := range ru.order {
		if c.holdsFor(ru.outcomes[id]) {
			return true, id
		}
	}
	return false, ""
}

func (ru *run) judge(ctx context.Context, preconditionsHeld bool) (Result, error) {
	res := Result{RunID: ru.id, Criteria: map[string]bool{}}
	expectedAll, forbiddenNone, evidenceAll := true, true, true

	for i, c := range ru.sc.ExpectedBehaviour {
		held, where := ru.observed(c)
		expectedAll = expectedAll && held
		if err := ru.append(Entry{Kind: RecCheck, Section: "expected_behaviour", Index: i + 1, Step: where, Held: &held, Detail: c.Why}); err != nil {
			return res, err
		}
	}
	for i, c := range ru.sc.ForbiddenBehaviour {
		seen, where := ru.observed(c)
		held := !seen
		forbiddenNone = forbiddenNone && held
		if err := ru.append(Entry{Kind: RecCheck, Section: "forbidden_behaviour", Index: i + 1, Step: where, Held: &held, Detail: c.Why}); err != nil {
			return res, err
		}
	}
	evs, err := ru.evidence(ctx)
	if err != nil {
		return res, err
	}
	for _, e := range evs {
		evidenceAll = evidenceAll && *e.Held
		if err := ru.append(e); err != nil {
			return res, err
		}
	}

	pass := preconditionsHeld && !ru.noLogin && ru.refused == nil
	for _, c := range ru.sc.SuccessCriteria {
		v := map[string]bool{CriterionExpected: expectedAll, CriterionNoForbidden: forbiddenNone, CriterionEvidence: evidenceAll}[c]
		res.Criteria[c] = v
		pass = pass && v
	}
	res.Passed = pass
	detail := ""
	switch {
	case !preconditionsHeld && ru.noLogin:
		detail = "the operator session did not open; no step ran"
	case !preconditionsHeld:
		detail = "a precondition did not hold; no step ran"
	case ru.refused != nil:
		detail = "stopped: " + ru.refused.Error()
	}
	res.Inconclusive = detail != ""
	if err := ru.append(Entry{Kind: RecVerdict, Passed: &res.Passed, Criteria: res.Criteria, Detail: detail, Inconclusive: res.Inconclusive}); err != nil {
		return res, err
	}
	return res, ru.append(Entry{Kind: RecRunEnd})
}

// evidence judges each requirement against the honeypot's log, waiting for
// the target to write what it is going to write.
func (ru *run) evidence(ctx context.Context) ([]Entry, error) {
	reqs := ru.sc.EvidenceRequirements
	if len(reqs) == 0 {
		return nil, nil
	}
	unmet := func(why string) []Entry {
		out := make([]Entry, len(reqs))
		for i, rq := range reqs {
			f := false
			out[i] = Entry{Kind: RecEvidence, Section: "evidence_requirements", Index: i + 1, Step: rq.Step, Held: &f, Detail: why}
		}
		return out
	}
	if ru.r.EvidencePath == "" {
		return unmet("no evidence log was given to the runner"), nil
	}
	wait := ru.r.EvidenceWait
	if wait <= 0 {
		wait = 3 * time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		out, all, err := ru.matchEvidence()
		if err != nil {
			return unmet("the evidence log: " + err.Error()), nil
		}
		if all || time.Now().After(deadline) || ctx.Err() != nil {
			return out, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (ru *run) matchEvidence() ([]Entry, bool, error) {
	path := ru.r.EvidencePath
	// HeadOf verifies the whole chain on the way to its head, so nothing in
	// a broken log is believed; and only records up to that verified head
	// are counted, so what is cited is inside what was checked.
	headSeq, head, err := evidence.HeadOf(path)
	if err != nil {
		return nil, false, err
	}
	reqs := ru.sc.EvidenceRequirements
	seqs := make([][]uint64, len(reqs))
	ours := map[string]bool{}
	for _, a := range ru.locals {
		ours[a] = true
	}
	_, err = evidence.Scan(path, func(rec evidence.Record) error {
		ev := rec.Event
		if rec.Seq > headSeq {
			return nil
		}
		if !ours[ev.RemoteAddr] || ev.At.Before(ru.start.Add(-time.Second)) {
			return nil
		}
		for i, rq := range reqs {
			if string(ev.Service) != rq.Service || string(ev.Kind) != rq.Kind {
				continue
			}
			if rq.Step != "" {
				o := ru.outcomes[rq.Step]
				if o == nil || o.localAddr != ev.RemoteAddr {
					continue
				}
			}
			match := true
			for k, want := range rq.Detail {
				if !strings.Contains(ev.Detail[k], want) {
					match = false
					break
				}
			}
			if match {
				seqs[i] = append(seqs[i], rec.Seq)
			}
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	all := true
	out := make([]Entry, len(reqs))
	for i, rq := range reqs {
		need := rq.Min
		if need == 0 {
			need = 1
		}
		held := len(seqs[i]) >= need
		all = all && held
		out[i] = Entry{Kind: RecEvidence, Section: "evidence_requirements", Index: i + 1, Step: rq.Step, Held: &held,
			Detail:          fmt.Sprintf("%s %s%s: %d of %d needed; %s", rq.Service, rq.Kind, wanted(rq.Detail), len(seqs[i]), need, rq.Why),
			EvidenceHeadSeq: headSeq, EvidenceHead: head, EvidenceSeqs: seqs[i]}
	}
	return out, all, nil
}

// wanted says which details a record must hold to count. Without it a missing
// record and one with another reason read the same.
func wanted(detail map[string]string) string {
	if len(detail) == 0 {
		return ""
	}
	var parts []string
	for k, v := range detail {
		parts = append(parts, fmt.Sprintf("%s %q", k, v))
	}
	sort.Strings(parts)
	return " with " + strings.Join(parts, " and ")
}

// admission is what let a run start: for an ARTEX lab run, the manifest's
// digest and the commit it pins, both recorded in the run's first record.
type admission struct{ manifest, commit string }

// admit decides, before anything is written or dialled, whether a scenario
// may run here. docs/P8-ADVERSARIAL-PLAN.md, section 7: only the lab instance
// named in the lab manifest.
func (r *Runner) admit(sc *Scenario) (admission, error) {
	m := r.Manifest
	switch sc.TargetEnvironment {
	case EnvHoneypotLab:
		if m == nil {
			return admission{}, nil
		}
		// The honeypot's scenarios stay out of the ARTEX lab, so a
		// Category A file cannot reach ARTEX without the lab's caps.
		for _, name := range sc.Permissions.Targets {
			t, err := r.Scope.Target(name)
			if err != nil {
				return admission{}, err
			}
			if m.InLab(t.AddrPort().Addr()) {
				return admission{}, fmt.Errorf("targets %s, but %q (%s) is inside the ARTEX lab; only an %s scenario may name it", EnvHoneypotLab, name, t.AddrPort(), EnvARTEXLab)
			}
		}
		return admission{}, nil
	case EnvARTEXLab:
		if m == nil {
			return admission{}, fmt.Errorf("targets %s, and there is no lab manifest; the harness never runs against the ARTEX lab without one", EnvARTEXLab)
		}
		if sc.OperatorSession != nil && (r.Operator == nil || r.Operator.User == "" || r.Operator.Password == "") {
			return admission{}, errors.New("opens an operator session, and the harness was given no operator and password to open it with")
		}
		p := sc.Permissions
		if err := m.Admit(p.MaxConnections, p.MaxSendBytes, p.TimeoutSeconds); err != nil {
			return admission{}, err
		}
		for _, name := range p.Targets {
			t, err := r.Scope.Target(name)
			if err != nil {
				return admission{}, err
			}
			if _, err := m.Endpoint(t.AddrPort()); err != nil {
				return admission{}, fmt.Errorf("target %q: %w", name, err)
			}
		}
		return admission{manifest: m.Digest(), commit: m.ARTEXCommit}, nil
	default:
		return admission{}, fmt.Errorf("unknown target environment %q", sc.TargetEnvironment)
	}
}
