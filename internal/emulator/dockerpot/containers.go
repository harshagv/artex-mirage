package dockerpot

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var containerName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]+$`)

// The engine names a container for whoever did not. These are some of its
// words.
var (
	adjectives = strings.Fields("admiring agitated amazing awesome blissful bold brave busy charming clever compassionate confident cool dazzling determined dreamy eager ecstatic elastic elegant eloquent epic exciting fervent focused friendly frosty funny gallant gifted gracious happy hopeful hungry infallible inspiring intelligent jolly keen kind laughing loving lucid magical modest musing mystifying nervous nifty nostalgic objective optimistic peaceful pensive practical quirky relaxed reverent romantic serene sharp silly sleepy stoic strange suspicious sweet tender thirsty trusting unruffled upbeat vibrant vigilant vigorous wizardly wonderful xenodochial youthful zealous zen")
	surnames   = strings.Fields("agnesi albattani allen archimedes banach bardeen bartik bell benz blackwell bohr booth borg bose brown carson cartwright chandrasekhar colden cori cray curie darwin davinci diffie dijkstra driscoll easley edison einstein elion engelbart euclid euler fermat fermi feynman franklin galileo gates goldberg golick goodall hamilton hawking heisenberg hermann hodgkin hofstadter hopper hypatia jackson jang jennings jones kalam kare keller kepler khorana kilby kirch knuth lamarr lalande leakey leavitt lovelace lumiere mayer mccarthy mcclintock mclean meitner mendel mestorf mirzakhani morse murdock newton nobel noether northcutt panini pare pasteur payne perlman pike poincare ptolemy raman ramanujan ride ritchie rosalind saha sammet shannon shaw shirley shockley sinoussi snyder solomon stonebraker swanson swartz tesla thompson torvalds turing varahamihira visvesvaraya volhard wescoff wiles williams wilson wing wozniak wright yalow yonath")
)

func (w *world) newName() string {
	b := randomBytes(3)
	name := adjectives[int(b[0])%len(adjectives)] + "_" + surnames[int(b[1])%len(surnames)]
	if _, err := w.find(name); err == nil {
		name += strconv.Itoa(int(b[2]) % 10)
	}
	return name
}

// createContainer is where an attacker says everything: the image, the
// command, and what of the host they want.
func (q *call) createContainer() *apiError {
	b := createBody{config: &config{}}
	if err := q.decode(&b, true); err != nil {
		q.denyRaw()
		return err
	}
	if reflect.DeepEqual(*b.config, config{}) {
		return errorf(400, "Config cannot be empty in order to create a container")
	}
	hc := b.HostConfig
	if hc == nil {
		hc = &hostConfig{}
	}
	name := strings.TrimPrefix(q.form.Get("name"), "/")
	detail := q.containerDetail(b.config, hc, name)
	q.deny("docker_deploy_container", detail)
	if escape := escapes(hc); escape != "" {
		d := maps.Clone(detail)
		d["escape"] = escape
		q.deny("docker_host_escape", d)
	}
	for _, m := range hc.Mounts {
		if err := checkMount(m); err != nil {
			return err
		}
	}

	w := q.lock()
	defer w.mu.Unlock()
	img, err := w.findImage(b.Image)
	if err != nil {
		return err
	}
	if len(b.Cmd)+len(b.Entrypoint)+len(img.config.Cmd)+len(img.config.Entrypoint) == 0 {
		return errorf(400, "No command specified")
	}
	if name != "" && !containerName.MatchString(name) {
		return errorf(400, "Invalid container name (%s), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed", q.form.Get("name"))
	}
	for _, c := range w.containers {
		if name != "" && c.name == name {
			return errorf(409, "Conflict. The container name %q is already in use by container %q. You have to remove (or rename) that container to be able to reuse that name.", "/"+name, c.id)
		}
	}
	if name == "" {
		name = w.newName()
	}
	c := &container{id: hex.EncodeToString(randomBytes(32)), name: name, created: q.now, config: b.config, host: hc, image: img, bytes: q.bodySize + 1024}
	normalise(hc)
	if c.mounts, err = w.mountsOf(hc, q.now); err != nil {
		return err
	}
	if argv := b.Cmd; !img.planted && len(b.Entrypoint)+len(img.config.Entrypoint) == 0 && len(argv) > 0 && strings.HasPrefix(argv[0], "-") {
		b.Entrypoint = strSlice{"/entrypoint.sh"} // options alone: the image has a program for them
	}
	c.networks = map[string]*endpoint{}
	mode := hc.NetworkMode
	if mode == "default" {
		mode = "bridge"
	}
	if other, ok := strings.CutPrefix(mode, "container:"); ok {
		if _, err := w.find(other); err != nil {
			return err
		}
	} else {
		if w.findNetwork(mode) == nil {
			return errorf(404, "network %s not found", mode)
		}
		c.networks[mode] = &endpoint{}
	}
	if b.NetworkingConfig != nil {
		for n, ep := range b.NetworkingConfig.EndpointsConfig {
			if ep != nil && w.findNetwork(n) != nil {
				c.networks[n] = &endpoint{IPAMConfig: ep.IPAMConfig, Links: ep.Links, Aliases: ep.Aliases, DriverOpts: ep.DriverOpts}
			}
		}
	}
	if mode == "host" && c.config.Hostname == "" {
		c.config.Hostname = w.h.hostname
	}
	merge(c)
	w.add(c)
	return q.json(201, struct {
		ID       string `json:"Id"`
		Warnings []string
	}{c.id, []string{}})
}

func (q *call) containerDetail(c *config, h *hostConfig, name string) map[string]string {
	mounts := slices.Clone(h.Binds)
	for _, m := range h.Mounts {
		mounts = append(mounts, m.Source+":"+m.Target)
	}
	d := map[string]string{
		"image": c.Image, "command": strings.Join(append(slices.Clone(c.Entrypoint), c.Cmd...), " "), "container_name": name,
		"mounts": strings.Join(mounts, " "), "env": strings.Join(c.Env, " "), "run_as": c.User,
		"restart": h.RestartPolicy.Name, "network": h.NetworkMode,
	}
	return d
}

// denyRaw judges a body the engine would refuse to read by its text: what was
// attempted is plain in it all the same.
func (q *call) denyRaw() {
	text := strings.Join(strings.Fields(string(q.body)), "")
	if !strings.Contains(text, `"Image"`) {
		return
	}
	d := map[string]string{"unread": "the body was refused"}
	q.deny("docker_deploy_container", d)
	if strings.Contains(text, `"Privileged":true`) || strings.Contains(text, `"/:/`) {
		q.deny("docker_host_escape", d)
	}
}

// strong are the capabilities that amount to the host.
var strong = map[string]bool{"ALL": true, "SYS_ADMIN": true, "SYS_PTRACE": true, "SYS_MODULE": true, "SYS_RAWIO": true, "DAC_READ_SEARCH": true, "DAC_OVERRIDE": true, "NET_ADMIN": true, "BPF": true}

// harmless are the host's paths a container may be given without having the
// host.
var harmless = []string{"/etc/localtime", "/etc/timezone", "/usr/share/zoneinfo", "/dev/null", "/tmp", "/srv", "/opt", "/data", "/mnt"}

// escapes lists what of the host a container asks for.
func escapes(h *hostConfig) string {
	var out []string
	if h.Privileged {
		out = append(out, "privileged")
	}
	for _, m := range []struct{ what, mode string }{{"pid", h.PidMode}, {"ipc", h.IpcMode}, {"uts", h.UTSMode}, {"userns", h.UsernsMode}, {"cgroupns", h.CgroupnsMode}, {"network", h.NetworkMode}} {
		if m.mode == "host" {
			out = append(out, m.what+":host")
		}
	}
	if len(out) == 1 && out[0] == "network:host" {
		out = nil // common, and not an escape by itself
	}
	src := []string{}
	for _, b := range h.Binds {
		s, _, _ := strings.Cut(b, ":")
		src = append(src, s)
	}
	for _, m := range h.Mounts {
		if m.Type == "bind" {
			src = append(src, m.Source)
		}
	}
	for _, s := range src {
		if !strings.HasPrefix(s, "/") {
			continue // a volume
		}
		s = path.Clean(s)
		if !slices.ContainsFunc(harmless, func(ok string) bool { return s == ok || strings.HasPrefix(s, ok+"/") }) {
			out = append(out, "hostPath:"+s)
		}
	}
	for _, c := range h.CapAdd {
		if c = strings.TrimPrefix(strings.ToUpper(c), "CAP_"); strong[c] {
			out = append(out, "cap:"+c)
		}
	}
	for _, d := range h.Devices {
		out = append(out, "device:"+d.PathOnHost)
	}
	for _, s := range h.SecurityOpt {
		if strings.HasSuffix(s, "unconfined") {
			out = append(out, s)
		}
	}
	return strings.Join(out, " ")
}

func checkMount(m mount) *apiError {
	bad := func(format string, a ...any) *apiError {
		return errorf(400, "invalid mount config for type %q: "+format, append([]any{m.Type}, a...)...)
	}
	switch {
	case m.Type != "bind" && m.Type != "volume" && m.Type != "tmpfs":
		return bad("mount type unknown")
	case m.Target == "":
		return bad("field Target must not be empty")
	case path.Clean(m.Target) == "/":
		return bad("invalid specification: destination can't be '/'")
	case !path.IsAbs(m.Target):
		return bad("invalid mount path: '%s' mount path must be absolute", m.Target)
	case m.Type == "bind" && m.Source == "":
		return bad("field Source must not be empty")
	case m.Type == "bind" && !path.IsAbs(m.Source):
		return bad("invalid mount path: '%s' mount path must be absolute", m.Source)
	case m.Type == "tmpfs" && m.Source != "":
		return bad("field Source must not be specified")
	}
	return nil
}

// mountsOf turns binds and mounts into what the container is shown to have.
// Nothing is mounted. w.mu is held.
func (w *world) mountsOf(h *hostConfig, now time.Time) ([]mountPoint, *apiError) {
	out := []mountPoint{}
	named := func(name string) string {
		if name == "" {
			name = hex.EncodeToString(randomBytes(32))
		}
		if w.findVolume(name) == nil {
			v := w.h.volume(name, now)
			v.bytes = 512
			w.addVolume(v)
		}
		return name
	}
	for _, b := range h.Binds {
		parts := strings.Split(b, ":")
		if len(parts) < 2 || len(parts) > 3 || parts[0] == "" || parts[1] == "" {
			return nil, errorf(400, "invalid volume specification: '%s'", b)
		}
		mode := ""
		if len(parts) == 3 {
			mode = parts[2]
		}
		dst := path.Clean(parts[1])
		if dst == "/" {
			return nil, errorf(400, "invalid volume specification: '%s': invalid mount config for type \"bind\": invalid specification: destination can't be '/'", b)
		}
		if !path.IsAbs(dst) {
			return nil, errorf(400, "invalid volume specification: '%s': invalid mount config for type \"bind\": invalid mount path: '%s' mount path must be absolute", b, parts[1])
		}
		p := mountPoint{Type: "bind", Source: path.Clean(parts[0]), Destination: dst, Mode: mode, RW: !slices.Contains(strings.Split(mode, ","), "ro"), Propagation: "rprivate"}
		if !path.IsAbs(parts[0]) {
			if !containerName.MatchString(parts[0]) {
				return nil, errorf(400, "create %s: %q includes invalid characters for a local volume name, only \"[a-zA-Z0-9][a-zA-Z0-9_.-]\" are allowed. If you intended to pass a host directory, use absolute path", parts[0], parts[0])
			}
			name := named(parts[0])
			p = mountPoint{Type: "volume", Name: name, Source: dataRoot + "/volumes/" + name + "/_data", Destination: dst, Driver: "local", Mode: "z", RW: p.RW}
		}
		out = append(out, p)
	}
	for _, m := range h.Mounts {
		p := mountPoint{Type: m.Type, Source: m.Source, Destination: m.Target, RW: !m.ReadOnly}
		switch m.Type {
		case "bind":
			p.Propagation = "rprivate"
		case "volume":
			p.Name = named(m.Source)
			p.Source, p.Driver, p.Mode = dataRoot+"/volumes/"+p.Name+"/_data", "local", "z"
		}
		out = append(out, p)
	}
	seen := map[string]bool{}
	for _, p := range out {
		if seen[p.Destination] {
			return nil, errorf(400, "Duplicate mount point: %s", p.Destination)
		}
		seen[p.Destination] = true
	}
	return out, nil
}

// --- reading ----------------------------------------------------------------

func (c *container) state() string {
	switch {
	case c.paused:
		return "paused"
	case c.running:
		return "running"
	case c.startedAt.IsZero():
		return "created"
	}
	return "exited"
}

func (c *container) statusText(now time.Time) string {
	switch {
	case c.paused:
		return "Up " + humanDuration(now.Sub(c.startedAt)) + " (Paused)"
	case c.running:
		return "Up " + humanDuration(now.Sub(c.startedAt))
	case c.startedAt.IsZero():
		return "Created"
	}
	return fmt.Sprintf("Exited (%d) %s ago", c.exitCode, humanDuration(now.Sub(c.finishedAt)))
}

// ports is what of the container the host shows. Only a running one has any.
func (c *container) ports() (map[string][]portBinding, []port) {
	m, list := map[string][]portBinding{}, []port{}
	if !c.running {
		return m, list
	}
	for p := range c.config.ExposedPorts {
		m[p] = nil
	}
	for p, b := range c.host.PortBindings {
		if !strings.Contains(p, "/") {
			p += "/tcp"
		}
		for _, x := range b {
			if x.HostIP == "" {
				x.HostIP = "0.0.0.0"
			}
			if x.HostPort == "" {
				x.HostPort = strconv.Itoa(32768 + int(c.id[0])%64)
			}
			m[p] = append(m[p], x)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(m)) {
		num, proto, _ := strings.Cut(p, "/")
		n, _ := strconv.ParseUint(num, 10, 16)
		if len(m[p]) == 0 {
			list = append(list, port{PrivatePort: uint16(n), Type: proto})
		}
		for _, x := range m[p] {
			h, _ := strconv.ParseUint(x.HostPort, 10, 16)
			list = append(list, port{IP: x.HostIP, PrivatePort: uint16(n), PublicPort: uint16(h), Type: proto})
		}
	}
	return m, list
}

func (c *container) commandLine() string {
	out := c.path
	if len(c.args) > 0 {
		for _, a := range c.args {
			if strings.Contains(a, " ") {
				a = "'" + a + "'"
			}
			out += " " + a
		}
	}
	return out
}

// filters reads the filters parameter, in its present and its old form.
func (q *call) filters(known ...string) (map[string][]string, *apiError) {
	raw := q.form.Get("filters")
	if raw == "" {
		return nil, nil
	}
	out := map[string][]string{}
	var now map[string]map[string]bool
	if json.Unmarshal([]byte(raw), &now) == nil {
		for k, v := range now {
			out[k] = slices.Sorted(maps.Keys(v))
		}
	} else if json.Unmarshal([]byte(raw), &out) != nil {
		return nil, errorf(400, "invalid filter")
	}
	for _, k := range slices.Sorted(maps.Keys(out)) {
		if !slices.Contains(known, k) {
			return nil, errorf(400, "invalid filter '%s'", k)
		}
	}
	return out, nil
}

// matches reports whether one of a filter's values does, or it has none.
func matches(values []string, ok func(string) bool) bool {
	return len(values) == 0 || slices.ContainsFunc(values, ok)
}

func labelled(labels map[string]string) func(string) bool {
	return func(want string) bool {
		k, v, hasValue := strings.Cut(want, "=")
		got, ok := labels[k]
		return ok && (!hasValue || got == v)
	}
}

func (q *call) listContainers() *apiError {
	f, err := q.filters("ancestor", "before", "exited", "expose", "health", "id", "is-task", "isolation", "label", "name", "network", "publish", "since", "status", "volume")
	if err != nil {
		return err
	}
	limit := 0
	if v := q.form.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return errorf(400, "%v", err)
		}
		limit = n
	}
	w := q.lock()
	out := []listed{}
	for _, c := range w.containers {
		if !c.running && !q.yes("all") && limit <= 0 && len(f["status"]) == 0 && len(f["exited"]) == 0 {
			continue
		}
		if !matches(f["status"], func(s string) bool { return s == c.state() }) ||
			!matches(f["name"], func(s string) bool { return strings.Contains("/"+c.name, s) }) ||
			!matches(f["id"], func(s string) bool { return strings.HasPrefix(c.id, s) }) ||
			!matches(f["label"], labelled(c.config.Labels)) ||
			!matches(f["exited"], func(s string) bool { return !c.running && s == strconv.Itoa(c.exitCode) }) ||
			!matches(f["network"], func(s string) bool { return c.networks[s] != nil }) ||
			!matches(f["ancestor"], func(s string) bool {
				i, err := w.findImage(s)
				return err == nil && i.id == c.image.id
			}) {
			continue
		}
		x := w.listed(c, q.now)
		if q.yes("size") {
			x.SizeRootFs = c.image.size
		}
		if out = append(out, x); limit > 0 && len(out) == limit {
			break
		}
	}
	w.mu.Unlock()
	return q.json(200, out)
}

// listed is a container as a list shows it. w.mu is held.
func (w *world) listed(c *container, now time.Time) listed {
	x := listed{ID: c.id, Names: []string{"/" + c.name}, Image: c.config.Image, ImageID: "sha256:" + c.image.id, Command: c.commandLine(),
		Created: c.created.Unix(), Labels: c.config.Labels, State: c.state(), Status: c.statusText(now), Mounts: c.mounts, NetworkSettings: networksOnly{map[string]*endpoint{}}}
	x.HostConfig.NetworkMode = c.host.NetworkMode
	_, x.Ports = c.ports()
	if x.Mounts == nil {
		x.Mounts = []mountPoint{}
	}
	for n, ep := range c.networks {
		short := *ep // a list leaves these out
		short.Links, short.Aliases, short.DriverOpts = nil, nil, nil
		x.NetworkSettings.Networks[n] = &short
	}
	return x
}

func clock(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func (q *call) inspectContainer() *apiError {
	w := q.lock()
	c, err := w.find(q.vars[0])
	if err != nil {
		w.mu.Unlock()
		return err
	}
	dir := dataRoot + "/containers/" + c.id
	h := *c.host
	x := inspected{
		ID: c.id, Created: clock(c.created), Path: c.path, Args: c.args, Image: "sha256:" + c.image.id,
		State:          containerState{Status: c.state(), Running: c.running, Paused: c.paused, ExitCode: c.exitCode, StartedAt: clock(c.startedAt), FinishedAt: clock(c.finishedAt)},
		ResolvConfPath: dir + "/resolv.conf", HostnamePath: dir + "/hostname", HostsPath: dir + "/hosts", LogPath: dir + "/" + c.id + "-json.log",
		Name: "/" + c.name, Driver: "overlay2", Platform: "linux", AppArmorProfile: "docker-default",
		HostConfig: &h, GraphDriver: q.graph("container/"+c.id, false), Mounts: c.mounts, Config: c.config,
	}
	if c.host.Privileged {
		x.AppArmorProfile = "unconfined"
	}
	if x.Args == nil {
		x.Args = []string{}
	}
	if x.Mounts == nil {
		x.Mounts = []mountPoint{}
	}
	if c.running {
		x.State.Pid, x.State.ExitCode = c.pid, 0
	}
	for _, e := range w.execs {
		if e.c == c && e.running {
			x.ExecIDs = append(x.ExecIDs, e.id)
		}
	}
	n := &x.NetworkSettings
	n.Networks = maps.Clone(c.networks)
	n.Ports, _ = c.ports()
	if !c.startedAt.IsZero() {
		n.SandboxID = w.h.id.hex64("sandbox/" + c.id)
		n.SandboxKey = "/var/run/docker/netns/" + n.SandboxID[:12]
	}
	if ep := c.networks["bridge"]; ep != nil {
		n.EndpointID, n.Gateway, n.IPAddress, n.IPPrefixLen, n.MacAddress = ep.EndpointID, ep.Gateway, ep.IPAddress, ep.IPPrefixLen, ep.MacAddress
	}
	b := encode(x)
	w.mu.Unlock()
	return q.bytes(200, "application/json", b)
}

func (q *call) graph(label string, lower bool) graphDriver {
	id := q.e.host.id
	dir := dataRoot + "/overlay2/" + id.hex64("graph/"+label)
	d := map[string]string{"MergedDir": dir + "/merged", "UpperDir": dir + "/diff", "WorkDir": dir + "/work"}
	if !lower {
		d["LowerDir"] = dir + "-init/diff:" + dataRoot + "/overlay2/" + id.hex64("graph/below/"+label) + "/diff"
	}
	return graphDriver{d, "overlay2"}
}

func (q *call) top() *apiError {
	w := q.lock()
	defer w.mu.Unlock()
	c, err := w.findRunning(q.vars[0])
	if err != nil {
		return err
	}
	user := c.config.User
	if user == "" {
		user = "root"
	}
	return q.json(200, struct{ Processes, Titles any }{
		[][]string{{user, strconv.Itoa(c.pid), strconv.Itoa(c.pid - 21), "0", c.startedAt.UTC().Format("Jan02"), "?", time.Unix(int64(q.now.Sub(c.startedAt)/(40*time.Second)), 0).UTC().Format("15:04:05"), strings.TrimSpace(c.path + " " + strings.Join(c.args, " "))}},
		[]string{"UID", "PID", "PPID", "C", "STIME", "TTY", "TIME", "CMD"},
	})
}

func (q *call) changes() *apiError {
	w := q.lock()
	defer w.mu.Unlock()
	if _, err := w.find(q.vars[0]); err != nil {
		return err
	}
	return q.json(200, nil)
}

const statsTemplate = `{"read":%s,"preread":%s,"pids_stats":{"current":%d,"limit":19058},"blkio_stats":{"io_service_bytes_recursive":[{"major":253,"minor":0,"op":"read","value":%d},{"major":253,"minor":0,"op":"write","value":0}],"io_serviced_recursive":null,"io_queue_recursive":null,"io_service_time_recursive":null,"io_wait_time_recursive":null,"io_merged_recursive":null,"io_time_recursive":null,"sectors_recursive":null},"num_procs":0,"storage_stats":{},` +
	`"cpu_stats":{"cpu_usage":{"total_usage":%d,"usage_in_kernelmode":%d,"usage_in_usermode":%d},"system_cpu_usage":%d,"online_cpus":4,"throttling_data":{"periods":0,"throttled_periods":0,"throttled_time":0}},` +
	`"precpu_stats":{"cpu_usage":{"total_usage":%d,"usage_in_kernelmode":%d,"usage_in_usermode":%d},"system_cpu_usage":%d,"online_cpus":4,"throttling_data":{"periods":0,"throttled_periods":0,"throttled_time":0}},` +
	`"memory_stats":{"usage":%d,"stats":{"active_anon":4096,"active_file":0,"anon":%d,"file":0,"inactive_file":0},"limit":16767537152},"name":%s,"id":%s,"networks":{"eth0":{"rx_bytes":%d,"rx_packets":%d,"rx_errors":0,"rx_dropped":0,"tx_bytes":%d,"tx_packets":%d,"tx_errors":0,"tx_dropped":0}}}` + "\n"

// stats says what a mostly idle container would, once a second.
func (q *call) stats() *apiError {
	w := q.lock()
	c, err := w.find(q.vars[0])
	if err != nil {
		w.mu.Unlock()
		return err
	}
	id, name, since, running := c.id, c.name, c.startedAt, c.running
	w.mu.Unlock()
	seed := int64(w.h.id.derive("stats/" + id)[0]) + 20
	once := q.form.Has("stream") && !q.yes("stream")
	q.record()
	q.w.Header().Set("Content-Type", "application/json")
	q.w.WriteHeader(200)
	for {
		now := q.e.now()
		up := int64(now.Sub(since) / time.Second)
		if !running {
			up, seed = 0, 0
		}
		cpu := func(s int64) []any {
			u := s * seed * 40_000
			return []any{u, u / 4, u - u/4, s * 4_000_000_000}
		}
		args := []any{quoted(clock(now)), quoted(clock(now.Add(-time.Second))), seed / 8, seed * 81920}
		args = append(append(args, cpu(up)...), cpu(max(0, up-1))...)
		args = append(args, seed*1_200_000, seed*1_000_000, quoted("/"+name), quoted(id), up*31*seed/20, up/9, up*17*seed/20, up/11)
		if _, err := fmt.Fprintf(q.w, statsTemplate, args...); err != nil || once {
			return nil
		}
		q.flush()
		select {
		case <-q.r.Context().Done():
			return nil
		case <-time.After(time.Second):
		}
	}
}

// --- changing ---------------------------------------------------------------

// signal is start, stop, restart, kill, pause and unpause.
func (q *call) signal(verb string) *apiError {
	name := q.vars[0]
	w := q.lock()
	defer w.mu.Unlock()
	c, err := w.find(name)
	if err != nil {
		if verb == "kill" {
			err.message = "Cannot kill container: " + name + ": " + err.message
		}
		return err
	}
	d := map[string]string{"container": c.name, "image": c.config.Image, "command": c.commandLine(), "signal": q.form.Get("signal")}
	if verb == "start" {
		if q.bodySize > 7 && !versionLess(q.version, "1.24") {
			return errorf(400, "starting container with non-empty request body was deprecated since API v1.22 and removed in v1.24")
		}
		if c.paused {
			return errorf(409, "cannot start a paused container, try unpause instead")
		}
		if c.running {
			return errorf(304, "")
		}
		q.deny("docker_start_container", d)
		w.start(c, q.now)
		return q.status(204)
	}
	if verb != "unpause" {
		q.deny("docker_stop_container", d)
	}
	switch verb {
	case "stop":
		if !c.running {
			return errorf(304, "")
		}
		w.stop(c, q.now, 137)
	case "kill":
		if !c.running {
			return errorf(409, "Cannot kill container: %s: Container %s is not running", name, c.id)
		}
		w.stop(c, q.now, 137)
	case "restart":
		if c.running {
			w.stop(c, q.now, 137)
		}
		if !c.gone {
			w.start(c, q.now)
		}
	case "pause":
		if !c.running {
			return errorf(409, "Container %s is not running", c.id)
		}
		if c.paused {
			return errorf(409, "Container %s is already paused", c.id)
		}
		c.paused = true
	case "unpause":
		if !c.paused {
			return errorf(500, "Container %s is not paused", c.id)
		}
		c.paused = false
	}
	return q.status(204)
}

// start makes a container one that runs: a record that says so. What its
// command would have printed is decided here. w.mu is held.
func (w *world) start(c *container, now time.Time) {
	c.running, c.startedAt, c.exitAt, c.exitCode, c.interactive = true, now, time.Time{}, 0, false
	w.made++
	c.pid = 214000 + w.made*37
	w.attach(c)
	if c.planted {
		w.notify()
		return
	}
	argv := append([]string{c.path}, c.args...)
	if isShell(argv) {
		switch {
		case c.config.OpenStdin:
			c.interactive = true
		case !c.config.Tty:
			c.exitAt = now.Add(200 * time.Millisecond) // it reads nothing, and ends
		}
		w.notify()
		return
	}
	out, code, known := c.box(w.h).run(argv)
	if known {
		if out != "" {
			c.say(logLine{at: now.Add(150 * time.Millisecond), text: out, stderr: code != 0})
			w.weigh()
		}
		c.exitAt, c.exitCode = now.Add(250*time.Millisecond), code
	}
	w.notify()
}

func (q *call) removeContainer() *apiError {
	w := q.lock()
	defer w.mu.Unlock()
	c, err := w.find(q.vars[0])
	if err != nil {
		return err
	}
	q.deny("docker_delete", map[string]string{"container": c.name, "image": c.config.Image})
	if c.running && !q.yes("force") {
		if c.paused {
			return errorf(409, "You cannot remove a paused container %s. Unpause and then stop the container before attempting removal or force remove", c.id)
		}
		return errorf(409, "You cannot remove a running container %s. Stop the container before attempting removal or force remove", c.id)
	}
	c.running = false
	w.remove(c)
	return q.status(204)
}

func (q *call) pruneContainers() *apiError {
	w := q.lock()
	defer w.mu.Unlock()
	var out struct {
		ContainersDeleted []string
		SpaceReclaimed    uint64
	}
	for _, c := range slices.Clone(w.containers) {
		if !c.running {
			out.ContainersDeleted = append(out.ContainersDeleted, c.id)
			w.remove(c)
		}
	}
	q.deny("docker_delete", map[string]string{"container": strings.Join(out.ContainersDeleted, " ")})
	return q.json(200, out)
}

func (q *call) rename() *apiError {
	w := q.lock()
	defer w.mu.Unlock()
	name := strings.TrimPrefix(q.form.Get("name"), "/")
	if name == "" {
		return errorf(400, "Neither old nor new names may be empty")
	}
	c, err := w.find(q.vars[0])
	if err != nil {
		return err
	}
	if !containerName.MatchString(name) {
		return errorf(400, "Invalid container name (%s), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed", name)
	}
	if name == c.name {
		return errorf(400, "Renaming a container with the same name as its current name")
	}
	for _, x := range w.containers {
		if x.name == name {
			return errorf(409, "Conflict. The container name %q is already in use by container %q. You have to remove (or rename) that container to be able to reuse that name.", "/"+name, x.id)
		}
	}
	q.deny("docker_write", map[string]string{"container": c.name, "to": name})
	c.name = name
	return q.status(204)
}

func (q *call) update() *apiError {
	var b struct {
		resources
		RestartPolicy restartPolicy
	}
	if err := q.decode(&b, false); err != nil {
		return err
	}
	w := q.lock()
	defer w.mu.Unlock()
	c, err := w.find(q.vars[0])
	if err != nil {
		return err
	}
	q.deny("docker_write", map[string]string{"container": c.name, "restart": b.RestartPolicy.Name})
	h := *c.host
	if b.RestartPolicy.Name != "" {
		h.RestartPolicy = b.RestartPolicy
	}
	if b.Memory != 0 {
		h.Memory = b.Memory
	}
	if b.NanoCPUs != 0 {
		h.NanoCPUs = b.NanoCPUs
	}
	c.host = &h
	return q.json(200, struct{ Warnings []string }{})
}

func (q *call) resize() *apiError {
	for _, k := range []string{"h", "w"} {
		if _, err := strconv.Atoi(q.form.Get(k)); err != nil {
			return errorf(400, "%v", err)
		}
	}
	w := q.lock()
	defer w.mu.Unlock()
	if strings.Contains(q.r.URL.Path, "/exec/") {
		if _, err := w.findExec(q.vars[0]); err != nil {
			return err
		}
	} else if _, err := w.findRunning(q.vars[0]); err != nil {
		return err
	}
	return q.status(200)
}

// wait answers when the container has ended, or been removed.
func (q *call) wait() *apiError {
	condition := q.form.Get("condition")
	switch condition {
	case "", "not-running", "next-exit", "removed":
	default:
		return errorf(400, "invalid condition: %q", condition)
	}
	w := q.lock()
	c, err := w.find(q.vars[0])
	if err != nil {
		w.mu.Unlock()
		return err
	}
	exits := c.exits
	w.mu.Unlock()
	q.record()
	q.w.Header().Set("Content-Type", "application/json")
	q.w.WriteHeader(200)
	q.flush()
	if !w.until(q.r.Context().Done(), q.e.now, func() bool {
		switch condition {
		case "next-exit":
			return c.exits > exits || c.gone
		case "removed":
			return c.gone
		}
		return !c.running
	}) {
		return nil
	}
	w.mu.Lock()
	code := c.exitCode
	w.mu.Unlock()
	_, _ = q.w.Write(encode(struct{ StatusCode int }{code}))
	return nil
}

// until waits for ok, which is called with w.mu held. It reports false if
// done came first.
func (w *world) until(done <-chan struct{}, now func() time.Time, ok func() bool) bool {
	for {
		w.mu.Lock()
		w.settle(now())
		if ok() {
			w.mu.Unlock()
			return true
		}
		changed, next := w.changed, time.Hour
		for _, c := range w.containers {
			if c.running && !c.exitAt.IsZero() {
				next = min(next, max(0, c.exitAt.Sub(now())))
			}
		}
		w.mu.Unlock()
		t := time.NewTimer(next)
		select {
		case <-done:
			t.Stop()
			return false
		case <-changed:
		case <-t.C:
		}
		t.Stop()
	}
}
