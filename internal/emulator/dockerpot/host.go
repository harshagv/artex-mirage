package dockerpot

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"time"
)

const (
	// Version is what Ubuntu 22.04's own docker.io package installed in 2024.
	// Its containerd is the one the Kubernetes emulator's node reports.
	Version       = "24.0.7"
	apiVersion    = "1.43"
	minAPIVersion = "1.12"
	packageRev    = "24.0.7-0ubuntu2~22.04.1"
	buildTime     = "2024-03-13T20:23:54.000000000+00:00"
	goVersion     = "go1.21.1"
	kernel        = "5.15.0-125-generic"

	registry = "registry.prod.internal"
	dataRoot = "/var/lib/docker"
	defaults = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	day      = 24 * time.Hour
)

// host is the daemon before anyone changed it.
type host struct {
	id       *Identity
	hostname string
	listen   string // as the daemon's -H would say it
}

// boot is when the machine last started: the persona has been up 61 days.
func (h *host) boot() time.Time { return h.id.first.Add(-61*day - 3*time.Hour) }

func (h *host) image(name string, age time.Duration, size int64, layers int, shell string, c config) *image {
	r, err := parseRef(name)
	if err != nil {
		panic(err) // a constant of this package
	}
	i := &image{
		ref: r, id: h.id.hex64("image/" + name), digest: h.id.hex64("digest/" + name),
		created: h.id.first.Add(-age), size: size, config: &c, planted: true, shell: shell,
	}
	for n := range layers {
		i.layers = append(i.layers, h.id.hex64(fmt.Sprintf("layer/%s/%d", name, n)))
	}
	return i
}

// planted is a container that was there before the attacker.
func (h *host) planted(name string, img *image, age time.Duration, c config, hc hostConfig, mounts []mountPoint, network string) *container {
	c.Image = img.ref.String()
	x := &container{
		id: h.id.hex64("container/" + name), name: name, created: h.id.first.Add(-age),
		config: &c, host: &hc, image: img, mounts: mounts, planted: true,
		networks: map[string]*endpoint{network: {}},
	}
	merge(x)
	hc.NetworkMode = network
	x.running, x.startedAt = true, x.created
	if x.startedAt.Before(h.boot()) {
		x.startedAt = h.boot() // it came back with the machine
	}
	x.startedAt = x.startedAt.Add(time.Duration(len(name)) * 70 * time.Millisecond)
	x.pid = 1400 + int(h.id.derive("pid/" + name)[0])*7
	return x
}

func (h *host) world(now time.Time) *world {
	w := &world{h: h, changed: make(chan struct{})}
	first := h.id.first

	alpine := h.image("alpine:latest", 141*day, 7_377_000, 1, "ash", config{Env: []string{defaults}, Cmd: strSlice{"/bin/sh"}})
	ubuntu := h.image("ubuntu:22.04", 152*day, 77_850_000, 1, "bash", config{Env: []string{defaults}, Cmd: strSlice{"/bin/bash"},
		Labels: map[string]string{"org.opencontainers.image.ref.name": "ubuntu", "org.opencontainers.image.version": "22.04"}})
	runner := h.image("gitlab/gitlab-runner:alpine-v16.5.0", 210*day, 88_140_000, 7, "ash", config{
		Env: []string{defaults}, Cmd: strSlice{"run", "--user=gitlab-runner", "--working-directory=/home/gitlab-runner"},
		Entrypoint: strSlice{"/usr/bin/dumb-init", "/entrypoint"}, Volumes: map[string]struct{}{"/etc/gitlab-runner": {}, "/home/gitlab-runner": {}}, StopSignal: "SIGQUIT"})
	pg := h.image("postgres:15-alpine", 118*day, 239_600_000, 8, "ash", config{
		ExposedPorts: map[string]struct{}{"5432/tcp": {}}, Env: []string{defaults, "LANG=en_US.utf8", "PG_MAJOR=15", "PG_VERSION=15.5", "PGDATA=/var/lib/postgresql/data"},
		Cmd: strSlice{"postgres"}, Entrypoint: strSlice{"docker-entrypoint.sh"}, Volumes: map[string]struct{}{"/var/lib/postgresql/data": {}}, StopSignal: "SIGINT"})
	reports := h.image(registry+"/billing-reports:2026.11.2", 46*day, 164_200_000, 6, "ash", config{
		ExposedPorts: map[string]struct{}{"8080/tcp": {}}, Env: []string{defaults, "NODE_VERSION=18.18.2"},
		Cmd: strSlice{"node", "server.js"}, WorkingDir: "/app", User: "node"})
	w.images = []*image{reports, pg, alpine, ubuntu, runner}

	w.networks = []*network{
		h.network("bridge", "bridge", "172.17", h.boot(), map[string]string{
			"com.docker.network.bridge.default_bridge": "true", "com.docker.network.bridge.enable_icc": "true", "com.docker.network.bridge.enable_ip_masquerade": "true",
			"com.docker.network.bridge.host_binding_ipv4": "0.0.0.0", "com.docker.network.bridge.name": "docker0", "com.docker.network.driver.mtu": "1500"}),
		h.network("host", "host", "", first.Add(-120*day), nil),
		h.network("none", "null", "", first.Add(-120*day), nil),
		h.network("reports", "bridge", "172.18", first.Add(-117*day), nil),
	}
	w.volumes = []*volume{h.volume("reports-db-data", first.Add(-117*day)), h.volume("runner-cache", first.Add(-119*day))}

	secret := h.id.Planted()
	hc := func(f func(*hostConfig)) hostConfig {
		x := hostConfig{RestartPolicy: restartPolicy{Name: "unless-stopped"}}
		f(&x)
		normalise(&x)
		return x
	}
	vol := func(name, dst string) mountPoint {
		return mountPoint{Type: "volume", Name: name, Source: dataRoot + "/volumes/" + name + "/_data", Destination: dst, Driver: "local", Mode: "z", RW: true}
	}
	bind := func(src, dst string) mountPoint {
		return mountPoint{Type: "bind", Source: src, Destination: dst, RW: true, Propagation: "rprivate"}
	}
	dsn := "postgres://reports:" + secret["docker/reports-db"] + "@reports-db:5432/reports"
	db := h.planted("reports-db", pg, 117*day, config{Env: []string{"POSTGRES_USER=reports", "POSTGRES_PASSWORD=" + secret["docker/reports-db"], "POSTGRES_DB=reports"}},
		hc(func(x *hostConfig) {
			x.Binds = []string{"reports-db-data:/var/lib/postgresql/data"}
			x.PortBindings = map[string][]portBinding{"5432/tcp": {{"127.0.0.1", "5432"}}}
		}), []mountPoint{vol("reports-db-data", "/var/lib/postgresql/data")}, "reports")
	app := h.planted("billing-reports", reports, 45*day, config{Env: []string{"NODE_ENV=production", "DATABASE_URL=" + dsn,
		"SMTP_HOST=srv-prod-01", "SMTP_USER=reports", "SMTP_PASSWORD=" + secret["docker/reports-smtp-key"]}},
		hc(func(x *hostConfig) { x.PortBindings = map[string][]portBinding{"8080/tcp": {{"127.0.0.1", "8081"}}} }), nil, "reports")
	ci := h.planted("ci-runner", runner, 119*day, config{Env: []string{"CI_SERVER_URL=https://git.prod.internal/", "CI_SERVER_TOKEN=" + secret["docker/ci-runner-token"]}},
		hc(func(x *hostConfig) {
			x.Binds = []string{"/srv/gitlab-runner/config:/etc/gitlab-runner", "/var/run/docker.sock:/var/run/docker.sock", "runner-cache:/cache"}
		}), []mountPoint{bind("/srv/gitlab-runner/config", "/etc/gitlab-runner"), bind("/var/run/docker.sock", "/var/run/docker.sock"), vol("runner-cache", "/cache")}, "bridge")
	migrate := h.planted("reports-migrate", reports, 45*day+4*time.Minute, config{Env: []string{"NODE_ENV=production", "DATABASE_URL=" + dsn}, Cmd: strSlice{"node", "migrate.js", "--to", "latest"}},
		hc(func(x *hostConfig) { x.RestartPolicy.Name = "no" }), nil, "reports")
	migrate.running, migrate.startedAt, migrate.finishedAt = false, migrate.created.Add(time.Second), migrate.created.Add(9*time.Second)

	say := func(c *container, at time.Time, lines ...string) {
		for i, l := range lines {
			c.logs = append(c.logs, logLine{at: at.Add(time.Duration(i) * 137 * time.Millisecond), text: l + "\n"})
		}
	}
	say(migrate, migrate.startedAt.Add(time.Second), "> connecting to reports-db:5432", "> 3 migrations pending", "> 0041_invoice_index ... ok", "> 0042_report_owner ... ok", "> 0043_drop_legacy_totals ... ok", "> done")
	say(app, app.startedAt.Add(2*time.Second), "billing-reports 2026.11.2", "connected to reports-db:5432 as reports", "listening on :8080")
	say(db, db.startedAt.Add(time.Second), "", "PostgreSQL Database directory appears to contain a database; Skipping initialization", "",
		db.startedAt.UTC().Format("2006-01-02 15:04:05.000 UTC")+" [1] LOG:  listening on IPv4 address \"0.0.0.0\", port 5432",
		db.startedAt.UTC().Format("2006-01-02 15:04:05.000 UTC")+" [1] LOG:  database system is ready to accept connections")
	say(ci, ci.startedAt.Add(time.Second), "Runtime platform                                    arch=amd64 os=linux pid=7 revision=853330f9 version=16.5.0",
		"Starting multi-runner from /etc/gitlab-runner/config.toml...  builds=0 max_builds=0", "Running in system-mode.")

	w.containers = []*container{app, migrate, db, ci}
	for i := len(w.containers) - 1; i >= 0; i-- {
		if c := w.containers[i]; c.running {
			w.attach(c)
		} else {
			detach(c)
		}
	}
	for _, c := range w.containers {
		for n, ep := range c.networks {
			ep.NetworkID = w.findNetwork(n).ID
			if ep.IPAddress != "" {
				ep.EndpointID = h.id.hex64("endpoint/" + c.name)
			}
			if n != "bridge" {
				ep.Aliases = []string{c.id[:12]}
			}
		}
	}
	return w
}

func (h *host) network(name, driver, prefix string, at time.Time, options map[string]string) *network {
	n := &network{Name: name, ID: h.id.hex64("network/" + name), Created: at, Scope: "local", Driver: driver,
		IPAM: ipam{Driver: "default", Config: []ipamConfig{}}, Options: map[string]string{}, Labels: map[string]string{}}
	if options != nil {
		n.Options = options
	}
	if prefix != "" {
		n.IPAM.Config = []ipamConfig{{Subnet: prefix + ".0.0/16", Gateway: prefix + ".0.1"}}
	}
	return n
}

func (h *host) volume(name string, at time.Time) *volume {
	return &volume{CreatedAt: at.UTC().Format(time.RFC3339), Driver: "local", Mountpoint: dataRoot + "/volumes/" + name + "/_data", Name: name, Scope: "local"}
}

// normalise fills in what the daemon does.
func normalise(h *hostConfig) {
	set := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
	}
	set(&h.LogConfig.Type, "json-file")
	if h.LogConfig.Config == nil {
		h.LogConfig.Config = map[string]string{}
	}
	set(&h.NetworkMode, "default")
	set(&h.IpcMode, "private")
	set(&h.CgroupnsMode, "private")
	set(&h.Runtime, "runc")
	set(&h.RestartPolicy.Name, "no")
	if h.ShmSize == 0 {
		h.ShmSize = 64 << 20
	}
	if h.PortBindings == nil {
		h.PortBindings = map[string][]portBinding{}
	}
	if h.Privileged {
		h.CgroupnsMode = "private"
		return
	}
	if h.MaskedPaths == nil {
		h.MaskedPaths = []string{"/proc/asound", "/proc/acpi", "/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/timer_list", "/proc/timer_stats", "/proc/sched_debug", "/proc/scsi", "/sys/firmware", "/sys/devices/virtual/powercap"}
	}
	if h.ReadonlyPaths == nil {
		h.ReadonlyPaths = []string{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"}
	}
}

// merge completes a container's configuration from its image.
func merge(c *container) {
	x, i := c.config, c.image.config
	if len(x.Entrypoint) == 0 {
		if len(x.Cmd) == 0 {
			x.Cmd = i.Cmd
		}
		x.Entrypoint = i.Entrypoint
	}
	have := map[string]bool{}
	for _, e := range x.Env {
		k, _, _ := strings.Cut(e, "=")
		have[k] = true
	}
	for _, e := range i.Env {
		if k, _, _ := strings.Cut(e, "="); !have[k] {
			x.Env = append(x.Env, e)
		}
	}
	if x.Env == nil {
		x.Env = []string{}
	}
	if x.WorkingDir == "" {
		x.WorkingDir = i.WorkingDir
	}
	if x.User == "" {
		x.User = i.User
	}
	if x.ExposedPorts == nil && len(i.ExposedPorts) > 0 {
		x.ExposedPorts = maps.Clone(i.ExposedPorts)
	}
	if x.StopSignal == "" {
		x.StopSignal = i.StopSignal
	}
	if x.Volumes == nil {
		x.Volumes = i.Volumes
	}
	labels := maps.Clone(i.Labels)
	if labels == nil {
		labels = map[string]string{}
	}
	maps.Copy(labels, x.Labels)
	x.Labels = labels
	if x.Hostname == "" {
		x.Hostname = c.id[:12]
	}
	argv := append(append([]string{}, x.Entrypoint...), x.Cmd...)
	if len(argv) > 0 {
		c.path, c.args = argv[0], argv[1:]
	}
}

func (h *host) version() any {
	type component struct {
		Name, Version string
		Details       map[string]string `json:",omitempty"`
	}
	return struct {
		Platform      struct{ Name string }
		Components    []component
		Version       string
		APIVersion    string `json:"ApiVersion"`
		MinAPIVersion string
		GitCommit     string
		GoVersion     string
		Os            string
		Arch          string
		KernelVersion string
		BuildTime     string
	}{
		Components: []component{
			{"Engine", Version, map[string]string{"ApiVersion": apiVersion, "Arch": "amd64", "BuildTime": buildTime, "Experimental": "false",
				"GitCommit": packageRev, "GoVersion": goVersion, "KernelVersion": kernel, "MinAPIVersion": minAPIVersion, "Os": "linux"}},
			{"containerd", "1.7.12", map[string]string{"GitCommit": ""}},
			{"runc", "1.1.12-0ubuntu2~22.04.1", map[string]string{"GitCommit": ""}},
			{"docker-init", "0.19.0", map[string]string{"GitCommit": ""}},
		},
		Version: Version, APIVersion: apiVersion, MinAPIVersion: minAPIVersion, GitCommit: packageRev, GoVersion: goVersion,
		Os: "linux", Arch: "amd64", KernelVersion: kernel, BuildTime: buildTime,
	}
}

const infoTemplate = `{"ID":%s,"Containers":%d,"ContainersRunning":%d,"ContainersPaused":%d,"ContainersStopped":%d,"Images":%d,"Driver":"overlay2",` +
	`"DriverStatus":[["Backing Filesystem","extfs"],["Supports d_type","true"],["Using metacopy","false"],["Native Overlay Diff","true"],["userxattr","false"]],` +
	`"Plugins":{"Volume":["local"],"Network":["bridge","host","ipvlan","macvlan","null","overlay"],"Authorization":null,"Log":["awslogs","fluentd","gcplogs","gelf","journald","json-file","local","logentries","splunk","syslog"]},` +
	`"MemoryLimit":true,"SwapLimit":true,"CpuCfsPeriod":true,"CpuCfsQuota":true,"CPUShares":true,"CPUSet":true,"PidsLimit":true,"IPv4Forwarding":true,"BridgeNfIptables":true,"BridgeNfIp6tables":true,` +
	`"Debug":false,"NFd":%d,"OomKillDisable":false,"NGoroutines":%d,"SystemTime":%s,"LoggingDriver":"json-file","CgroupDriver":"systemd","CgroupVersion":"2","NEventsListener":0,` +
	`"KernelVersion":"` + kernel + `","OperatingSystem":"Ubuntu 22.04.5 LTS","OSVersion":"22.04","OSType":"linux","Architecture":"x86_64","IndexServerAddress":"https://index.docker.io/v1/",` +
	`"RegistryConfig":{"AllowNondistributableArtifactsCIDRs":null,"AllowNondistributableArtifactsHostnames":null,"InsecureRegistryCIDRs":["127.0.0.0/8"],"IndexConfigs":{"docker.io":{"Name":"docker.io","Mirrors":[],"Secure":true,"Official":true},` +
	`"` + registry + `":{"Name":"` + registry + `","Mirrors":[],"Secure":false,"Official":false}},"Mirrors":null},` +
	`"NCPU":4,"MemTotal":16767537152,"GenericResources":null,"DockerRootDir":"` + dataRoot + `","HttpProxy":"http://proxy.prod.internal:3128","HttpsProxy":"http://proxy.prod.internal:3128","NoProxy":"localhost,127.0.0.1,.prod.internal",` +
	`"Name":%s,"Labels":[],"ExperimentalBuild":false,"ServerVersion":"` + Version + `","Runtimes":{"io.containerd.runc.v2":{"path":"runc"},"runc":{"path":"runc"}},"DefaultRuntime":"runc",` +
	`"Swarm":{"NodeID":"","NodeAddr":"","LocalNodeState":"inactive","ControlAvailable":false,"Error":"","RemoteManagers":null},"LiveRestoreEnabled":false,"Isolation":"","InitBinary":"docker-init",` +
	`"ContainerdCommit":{"ID":"","Expected":""},"RuncCommit":{"ID":"","Expected":""},"InitCommit":{"ID":"","Expected":""},"SecurityOptions":["name=apparmor","name=seccomp,profile=builtin","name=cgroupns"],` +
	`"Warnings":[%s]}`

func quoted(s string) string { b, _ := json.Marshal(s); return string(b) }

// info is GET /info. w.mu is held.
func (w *world) info(now time.Time) json.RawMessage {
	running, paused, stopped := 0, 0, 0
	for _, c := range w.containers {
		switch {
		case c.paused:
			paused++
		case c.running:
			running++
		default:
			stopped++
		}
	}
	warning := "WARNING: API is accessible on http://" + w.h.listen + ` without encryption.
         Access to the remote API is equivalent to root access on the host. Refer
         to the 'Docker daemon attack surface' section in the documentation for
         more information: https://docs.docker.com/go/attack-surface/`
	b := fmt.Sprintf(infoTemplate, quoted(uuid(w.h.id.derive("daemon"))), len(w.containers), running, paused, stopped, len(w.images),
		30+6*running, 44+9*running, quoted(now.Format(time.RFC3339Nano)), quoted(w.h.hostname), quoted(warning))
	return json.RawMessage(b)
}

func uuid(b []byte) string {
	x := fmt.Sprintf("%x", b[:16])
	return x[:8] + "-" + x[8:12] + "-4" + x[13:16] + "-a" + x[17:20] + "-" + x[20:]
}
