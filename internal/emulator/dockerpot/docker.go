// Package dockerpot emulates a Docker Engine (24.0.7, API 1.43) whose API was
// opened to the network without TLS: the mistake that hands a host to anyone
// who finds port 2375.
//
// An attacker can list and inspect containers, pull and build images, create
// a privileged container with the host's disk in it, start it, and type into
// it. They are told it worked. Nothing is pulled, built, mounted or run, and
// nothing is dialled: a container is a record in memory that only their own
// address sees, and what they type is answered from a small fixed table.
//
// The real engine's API is a Go net/http server, so this one is too, on a
// potnet connection whose byte budget and deadline hold underneath.
package dockerpot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/netweb"
	"github.com/harshagv/artex-mirage/internal/emulator/potnet"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/planted"
)

// Service is the name in every record.
const Service = "docker"

const (
	recordValue = 512
	recordBody  = 4096
)

// Config configures the emulator.
type Config struct {
	Addr     string
	Hostname string
	// Identity is this installation's seed. Required.
	Identity *Identity

	// MaxBodyBytes is how much of a JSON body is read. Default 64KiB. An
	// upload (an image, a build context, files for a container) is read to
	// its end or to the connection's budget, hashed and dropped.
	MaxBodyBytes int64
	// MaxRequests bounds the requests on one connection. Default 250.
	MaxRequests int
	// MaxTyped bounds the lines answered in one interactive stream.
	// Default 250.
	MaxTyped int
	// PullTime is how long a pull seems to take. Default 2s.
	PullTime time.Duration

	MaxSessionDuration time.Duration
	// MaxInputBytes bounds a whole connection. Default 8MiB: enough for the
	// tools attackers copy in to be hashed whole.
	MaxInputBytes int64
	MaxConcurrent int

	Sink   event.Sink
	Logger *slog.Logger
}

func (c Config) withDefaults() Config {
	if c.Hostname == "" {
		c.Hostname = "srv-prod-01"
	}
	if c.MaxBodyBytes == 0 {
		c.MaxBodyBytes = 64 << 10
	}
	if c.MaxRequests == 0 {
		c.MaxRequests = 250
	}
	if c.MaxTyped == 0 {
		c.MaxTyped = 250
	}
	if c.PullTime == 0 {
		c.PullTime = 2 * time.Second
	}
	if c.MaxInputBytes == 0 {
		c.MaxInputBytes = 8 << 20
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return c
}

// Emulator is a running Docker API honeypot.
type Emulator struct {
	cfg    Config
	host   *host
	worlds *worlds
	now    func() time.Time
	*potnet.Server
}

// New builds the emulator. It does not listen; call Serve.
func New(cfg Config) (*Emulator, error) {
	cfg = cfg.withDefaults()
	if cfg.Identity == nil {
		return nil, errors.New("dockerpot: Config.Identity is required")
	}
	if cfg.MaxBodyBytes < 0 || cfg.MaxRequests < 0 || cfg.MaxTyped < 0 || cfg.PullTime < 0 {
		return nil, errors.New("dockerpot: limits must not be negative")
	}
	port := "2375"
	if _, p, err := net.SplitHostPort(cfg.Addr); err == nil && p != "0" {
		port = p
	}
	h := &host{id: cfg.Identity, hostname: cfg.Hostname, listen: "0.0.0.0:" + port}
	e := &Emulator{cfg: cfg, host: h, worlds: newWorlds(h), now: time.Now}
	var err error
	e.Server, err = potnet.New(potnet.Config{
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
	return e, nil
}

func (e *Emulator) handle(ctx context.Context, s *potnet.Session) {
	ctx, cancel := context.WithDeadline(ctx, s.Deadline())
	defer cancel()
	c := netweb.New(s, netweb.Config{
		ReadHeaderTimeout: 5 * time.Minute, // the engine's
		MaxHeaderBytes:    64 << 10,
		MaxRequests:       e.cfg.MaxRequests,
		Logger:            e.cfg.Logger,
	})
	c.Serve(func(w http.ResponseWriter, r *http.Request, _ int) {
		q := &call{Conn: c, ctx: ctx, e: e, w: w, r: r, now: e.now(), put: s.Record}
		q.serve()
	})
}

// call is one request on its way to an answer.
type call struct {
	*netweb.Conn
	ctx context.Context // the session's, for a stream net/http no longer watches
	e   *Emulator
	w   http.ResponseWriter
	r   *http.Request
	now time.Time
	put func(event.Kind, map[string]string) // records

	form    url.Values
	version string // the API version asked for
	vars    []string
	world   *world

	body     []byte
	bodySum  string
	bodySize int64
	denied   []denial
	gave     string // the planted credentials in the answer
	recorded bool
}

// denial is something asked for and not done.
type denial struct {
	reason string
	detail map[string]string
}

type route struct {
	method string
	re     *regexp.Regexp
	fn     func(*call) *apiError
	upload bool // its body is not JSON: the handler reads it
}

// routes are the engine's, in its order. {} is a name, which may hold
// slashes.
var routes []route

func init() {
	add := func(method, pattern string, fn func(*call) *apiError) {
		re := "^" + strings.ReplaceAll(regexp.QuoteMeta(pattern), `\{\}`, `(.*)`) + "$"
		routes = append(routes, route{method: method, re: regexp.MustCompile(re), fn: fn})
	}
	upload := func(method, pattern string, fn func(*call) *apiError) {
		add(method, pattern, fn)
		routes[len(routes)-1].upload = true
	}
	add("GET", "/_ping", (*call).ping)
	add("HEAD", "/_ping", (*call).ping)
	add("GET", "/events", (*call).events)
	add("GET", "/info", (*call).getInfo)
	add("GET", "/version", func(q *call) *apiError { return q.json(200, q.e.host.version()) })
	add("GET", "/system/df", (*call).diskUsage)
	add("POST", "/auth", (*call).login)

	add("HEAD", "/containers/{}/archive", (*call).archive)
	add("GET", "/containers/json", (*call).listContainers)
	add("GET", "/containers/{}/export", (*call).export)
	add("GET", "/containers/{}/changes", (*call).changes)
	add("GET", "/containers/{}/json", (*call).inspectContainer)
	add("GET", "/containers/{}/top", (*call).top)
	add("GET", "/containers/{}/logs", (*call).logs)
	add("GET", "/containers/{}/stats", (*call).stats)
	add("GET", "/exec/{}/json", (*call).inspectExec)
	add("GET", "/containers/{}/archive", (*call).archive)
	add("POST", "/containers/create", (*call).createContainer)
	add("POST", "/containers/prune", (*call).pruneContainers)
	for _, verb := range []string{"kill", "pause", "unpause", "restart", "start", "stop"} {
		add("POST", "/containers/{}/"+verb, func(q *call) *apiError { return q.signal(verb) })
	}
	add("POST", "/containers/{}/wait", (*call).wait)
	add("POST", "/containers/{}/resize", (*call).resize)
	add("POST", "/containers/{}/attach", (*call).attach)
	add("POST", "/containers/{}/exec", (*call).createExec)
	add("POST", "/exec/{}/start", (*call).startExec)
	add("POST", "/exec/{}/resize", (*call).resize)
	add("POST", "/containers/{}/rename", (*call).rename)
	add("POST", "/containers/{}/update", (*call).update)
	add("POST", "/commit", (*call).commit)
	upload("PUT", "/containers/{}/archive", (*call).putArchive)
	add("DELETE", "/containers/{}", (*call).removeContainer)

	add("GET", "/images/json", (*call).listImages)
	add("GET", "/images/search", (*call).searchImages)
	add("GET", "/images/get", (*call).saveImages)
	add("GET", "/images/{}/get", (*call).saveImages)
	add("GET", "/images/{}/history", (*call).imageHistory)
	add("GET", "/images/{}/json", (*call).inspectImage)
	upload("POST", "/images/load", (*call).loadImage)
	upload("POST", "/images/create", (*call).pullImage)
	add("POST", "/images/prune", (*call).pruneOthers)
	add("POST", "/images/{}/push", (*call).pushImage)
	add("POST", "/images/{}/tag", (*call).tagImage)
	add("DELETE", "/images/{}", (*call).removeImage)
	add("GET", "/distribution/{}/json", (*call).distribution)
	upload("POST", "/build", (*call).build)
	add("POST", "/build/prune", (*call).pruneOthers)
	add("POST", "/build/cancel", func(q *call) *apiError { return q.status(204) })

	add("GET", "/networks", (*call).listNetworks)
	add("GET", "/networks/", (*call).listNetworks)
	add("GET", "/networks/{}", (*call).inspectNetwork)
	add("POST", "/networks/create", (*call).createNetwork)
	add("POST", "/networks/{}/connect", (*call).connectNetwork)
	add("POST", "/networks/{}/disconnect", (*call).connectNetwork)
	add("POST", "/networks/prune", (*call).pruneOthers)
	add("DELETE", "/networks/{}", (*call).removeNetwork)
	add("GET", "/volumes", (*call).listVolumes)
	add("GET", "/volumes/{}", (*call).inspectVolume)
	add("POST", "/volumes/create", (*call).createVolume)
	add("POST", "/volumes/prune", (*call).pruneOthers)
	add("DELETE", "/volumes/{}", (*call).removeVolume)

	add("GET", "/plugins", func(q *call) *apiError { return q.json(200, []any{}) })
	add("POST", "/swarm/init", (*call).swarmInit)
	add("POST", "/swarm/join", (*call).swarmJoin)
	add("POST", "/swarm/leave", func(*call) *apiError { return errorf(503, "This node is not part of a swarm") })
	for _, p := range []string{"/swarm", "/services", "/nodes", "/tasks", "/secrets", "/configs"} {
		for _, m := range []string{"GET", "POST", "DELETE"} {
			add(m, p, (*call).notSwarm)
			add(m, p+"/{}", (*call).notSwarm)
		}
	}
}

var versioned = regexp.MustCompile(`^/v([0-9.]+)(/.*)$`)

// serve answers the request, recording it before the answer is sent.
func (q *call) serve() {
	p := q.r.URL.Path
	if clean := cleanPath(p); clean != p && q.r.Method != http.MethodConnect {
		// The engine's router sends a path it would write otherwise there.
		u := *q.r.URL
		u.Path = clean
		q.readJSON()
		q.record()
		q.w.Header().Set("Location", u.String())
		q.w.WriteHeader(http.StatusMovedPermanently)
		return
	}
	hasVersion := false
	if m := versioned.FindStringSubmatch(p); m != nil {
		q.version, p, hasVersion = m[1], m[2], true
	}
	q.form, _ = url.ParseQuery(q.r.URL.RawQuery)
	var found *route
	for i := range routes {
		if routes[i].method != q.r.Method {
			continue
		}
		if m := routes[i].re.FindStringSubmatch(p); m != nil {
			found, q.vars = &routes[i], m[1:]
			break
		}
	}
	if found == nil && q.r.Method == http.MethodOptions {
		found = &route{fn: func(q *call) *apiError { return q.status(200) }}
	}
	if found == nil {
		q.readJSON()
		q.fail(errorf(404, "page not found"))
		return
	}
	h := q.w.Header()
	h.Set("Server", "Docker/"+Version+" (linux)")
	h.Set("Api-Version", apiVersion)
	h.Set("Ostype", "linux")
	if !found.upload && !q.readJSON() {
		q.record()
		panic(http.ErrAbortHandler)
	}
	if !hasVersion {
		q.version = apiVersion
	}
	if versionLess(q.version, minAPIVersion) {
		h.Set("X-Content-Type-Options", "nosniff")
		q.fail(errorf(400, "client version %s is too old. Minimum supported API version is %s, please upgrade your client to a newer version", q.version, minAPIVersion))
		return
	}
	if versionLess(apiVersion, q.version) {
		q.fail(errorf(400, "client version %s is too new. Maximum supported API version is %s", q.version, apiVersion))
		return
	}
	h.Set("Docker-Experimental", "false")
	q.world = q.e.worlds.of(q.Source, q.now)
	if err := found.fn(q); err != nil {
		q.fail(err)
	}
}

// cleanPath is the router's idea of a path.
func cleanPath(p string) string {
	if p == "" {
		return "/"
	}
	if p[0] != '/' {
		p = "/" + p
	}
	clean := path.Clean(p)
	if p[len(p)-1] == '/' && clean != "/" {
		clean += "/"
	}
	return clean
}

func versionLess(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(x), len(y)) {
		var m, n int
		if i < len(x) {
			m, _ = strconv.Atoi(x[i])
		}
		if i < len(y) {
			n, _ = strconv.Atoi(y[i])
		}
		if m != n {
			return m < n
		}
	}
	return false
}

// --- reading ----------------------------------------------------------------

// readJSON reads the body, up to the limit. It reports whether it came.
func (q *call) readJSON() bool {
	b, err := io.ReadAll(io.LimitReader(q.r.Body, q.e.cfg.MaxBodyBytes))
	q.keep(b, int64(len(b)), sha256.Sum256(b))
	return err == nil
}

func (q *call) keep(b []byte, size int64, sum [32]byte) {
	q.body, q.bodySize, q.bodySum = b, size, hex.EncodeToString(sum[:])
}

// decode reads the JSON body into v, with the engine's complaints.
func (q *call) decode(v any, required bool) *apiError {
	ct := q.r.Header.Get("Content-Type")
	if ct != "" || len(q.body) > 0 {
		media, _, err := mime.ParseMediaType(ct)
		if err != nil {
			return errorf(400, "malformed Content-Type header (%s): %v", ct, err)
		}
		if media != "application/json" {
			return errorf(400, "unsupported Content-Type header (%s): must be 'application/json'", ct)
		}
	}
	if len(q.body) == 0 {
		if required {
			return errorf(400, "invalid JSON: got EOF while reading request body")
		}
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(q.body))
	switch err := dec.Decode(v); {
	case errors.Is(err, io.EOF):
		return errorf(400, "invalid JSON: got EOF while reading request body")
	case err != nil:
		return errorf(400, "invalid JSON: %v", err)
	case dec.More():
		return errorf(400, "unexpected content after JSON")
	}
	return nil
}

// yes is the engine's idea of a true parameter.
func (q *call) yes(name string) bool {
	switch strings.ToLower(strings.TrimSpace(q.form.Get(name))) {
	case "", "0", "no", "false", "none":
		return false
	}
	return true
}

// credentials decodes X-Registry-Auth.
func credentials(header string) registryAuth {
	var a registryAuth
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(header), "="))
	if err == nil {
		_ = json.Unmarshal(b, &a)
	}
	return a
}

// detail is what is kept of a registry login. The attacker may have it from
// another victim, so its secret is kept only as a hash.
func (a registryAuth) detail(d map[string]string) {
	put := func(k, v string) {
		if v != "" {
			d[k] = v
		}
	}
	secret := a.Password
	for _, s := range []string{a.IdentityToken, a.RegistryToken, a.Auth} {
		if secret == "" {
			secret = s
		}
	}
	put("registry_user", a.Username)
	put("registry", a.ServerAddress)
	if secret != "" {
		sum := sha256.Sum256([]byte(secret))
		d["registry_secret_sha256"] = hex.EncodeToString(sum[:])
	}
}

// --- recording --------------------------------------------------------------

// deny notes something asked for and not done.
func (q *call) deny(reason string, detail map[string]string) {
	q.denied = append(q.denied, denial{reason, detail})
}

// record writes the request down, once, before it is answered.
func (q *call) record() {
	if q.recorded {
		return
	}
	q.recorded = true
	d := netweb.Describe(q.r)
	if _, ok := d["header.x-registry-auth"]; ok {
		d["header.x-registry-auth"] = "[a credential: only its hash is kept]"
	}
	if q.bodySize > 0 {
		d["body_bytes"], d["body_sha256"] = strconv.FormatInt(q.bodySize, 10), q.bodySum
		if q.r.URL.Path != "" && strings.HasSuffix(q.r.URL.Path, "/auth") {
			d["body"] = "[a credential: only its hash is kept]"
		} else {
			d["body"] = netweb.Clip(string(q.body), recordBody)
		}
	}
	if q.gave != "" {
		d[planted.Gave] = q.gave
	}
	q.put(event.KindSessionInput, d)
	for _, x := range q.denied {
		out := map[string]string{"reason": x.reason, "line": netweb.Line(q.r)}
		for k, v := range x.detail {
			if v != "" {
				out[k] = netweb.Clip(v, recordBody)
			}
		}
		q.put(event.KindRequestDenied, out)
	}
}

// --- answering --------------------------------------------------------------

func encode(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v) // no value given here fails
	return b.Bytes()
}

func (q *call) json(status int, v any) *apiError {
	return q.bytes(status, "application/json", encode(v))
}

func (q *call) bytes(status int, contentType string, b []byte) *apiError {
	q.gave = planted.Within(q.e.cfg.Identity.Planted(), b)
	q.record()
	if contentType != "" {
		q.w.Header().Set("Content-Type", contentType)
	}
	q.w.WriteHeader(status)
	_, _ = q.w.Write(b)
	return nil
}

func (q *call) status(code int) *apiError {
	q.record()
	q.w.WriteHeader(code)
	return nil
}

func (q *call) fail(err *apiError) {
	if err.status == http.StatusNotModified {
		_ = q.status(err.status)
		return
	}
	if q.version != "" && versionLess(q.version, "1.24") {
		_ = q.bytes(err.status, "text/plain; charset=utf-8", []byte(err.message+"\n"))
		return
	}
	_ = q.json(err.status, struct {
		Message string `json:"message"`
	}{err.message})
}

// flush sends what is written so far.
func (q *call) flush() { _ = http.NewResponseController(q.w).Flush() }

// --- the system ---------------------------------------------------------------

func (q *call) ping() *apiError {
	h := q.w.Header()
	h.Set("Cache-Control", "no-cache, no-store, must-revalidate")
	h.Set("Pragma", "no-cache")
	h.Set("Builder-Version", "1") // BuildKit is off in this daemon's configuration
	h.Set("Swarm", "inactive")
	if q.r.Method == http.MethodHead {
		h.Set("Content-Length", "0")
		return q.bytes(200, "text/plain; charset=utf-8", nil)
	}
	return q.bytes(200, "", []byte("OK")) // net/http puts the type in, and last
}

func (q *call) getInfo() *apiError {
	w := q.lock()
	info := w.info(q.now)
	w.mu.Unlock()
	return q.json(200, info)
}

// lock takes the source's world, brought up to date.
func (q *call) lock() *world {
	q.world.mu.Lock()
	q.world.settle(q.e.now())
	return q.world
}

// events answers GET /events: nothing happens here, so nothing is said until
// the client leaves or its time is up.
func (q *call) events() *apiError {
	for _, k := range []string{"since", "until"} {
		// Seconds, with a fraction or without, or a time of day.
		v := q.form.Get(k)
		whole, _, _ := strings.Cut(v, ".")
		if _, err := strconv.ParseInt(whole, 10, 64); v != "" && err != nil {
			if _, bad := time.Parse(time.RFC3339Nano, v); bad != nil {
				return errorf(500, "%v", err)
			}
		}
	}
	q.record()
	q.w.Header().Set("Content-Type", "application/json")
	q.w.WriteHeader(200)
	q.flush()
	limit := time.Hour // the session's deadline is sooner
	if until, err := strconv.ParseFloat(q.form.Get("until"), 64); err == nil {
		limit = max(0, time.Unix(int64(until), 0).Sub(q.now))
	}
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case <-q.r.Context().Done():
	case <-t.C:
	}
	return nil
}

func (q *call) login() *apiError {
	var a registryAuth
	if err := json.Unmarshal(q.body, &a); err != nil {
		return errorf(500, "%v", err)
	}
	server := a.ServerAddress
	if server == "" || strings.Contains(server, "index.docker.io") {
		server = "https://registry-1.docker.io/v2/"
	} else if !strings.Contains(server, "://") {
		server = "https://" + strings.TrimSuffix(server, "/") + "/v2/"
	}
	d := map[string]string{}
	a.detail(d)
	q.deny("docker_registry_login", d)
	return errorf(401, "Get %q: unauthorized: incorrect username or password", server)
}

func (q *call) notSwarm() *apiError {
	if q.r.Method != http.MethodGet {
		q.deny("docker_write", nil)
	}
	return errorf(503, "This node is not a swarm manager. Use \"docker swarm init\" or \"docker swarm join\" to connect this node to swarm and try again.")
}

func (q *call) swarmInit() *apiError {
	var b struct{ ListenAddr, AdvertiseAddr string }
	if err := q.decode(&b, true); err != nil {
		return err
	}
	q.deny("docker_swarm_init", map[string]string{"advertise": b.AdvertiseAddr, "listen": b.ListenAddr})
	if b.AdvertiseAddr == "" {
		return errorf(400, "could not choose an IP address to advertise since this system has multiple addresses on different interfaces (10.0.2.15 on ens5 and 10.244.0.1 on cni0) - specify one with --advertise-addr")
	}
	return errorf(500, "manager stopped: can't initialize raft node: rpc error: code = Unknown desc = could not connect to prospective new cluster member using its advertised address: rpc error: code = DeadlineExceeded desc = context deadline exceeded")
}

// swarmJoin is how a host is taken into an attacker's swarm. The manager they
// name is never dialled.
func (q *call) swarmJoin() *apiError {
	var b struct {
		ListenAddr, AdvertiseAddr, JoinToken string
		RemoteAddrs                          []string
	}
	if err := q.decode(&b, true); err != nil {
		return err
	}
	q.deny("docker_swarm_join", map[string]string{"managers": strings.Join(b.RemoteAddrs, " "), "join_token": b.JoinToken, "advertise": b.AdvertiseAddr})
	if len(b.RemoteAddrs) == 0 {
		return errorf(400, "at least 1 RemoteAddr is required to join")
	}
	return errorf(500, "rpc error: code = Unavailable desc = connection error: desc = \"transport: Error while dialing: dial tcp %s: connect: connection refused\"", b.RemoteAddrs[0])
}
