package dockerpot

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// What an attacker "creates" is remembered so that it is there when they look
// again. These bound what that can cost.
const (
	maxSources    = 1024
	maxBytes      = 32 << 20 // of request bodies kept, over all sources
	keptFor       = 24 * time.Hour
	maxContainers = 32 // a source's own, and so for the rest
	maxImages     = 32
	maxExecs      = 64
	maxNetworks   = 16
	maxVolumes    = 32
	maxLogLines   = 64
	maxLogBytes   = 128 << 10

	plantedNetworks = 4
	plantedVolumes  = 2
)

// worlds holds, for each source address, the daemon as that source has left
// it. No source sees another's changes: one attacker's container is not
// another's evidence.
type worlds struct {
	h  *host
	mu sync.Mutex
	by map[string]*world
}

// world is one source's view. It begins as a copy of the host.
type world struct {
	h    *host
	used time.Time // guarded by worlds.mu

	bytes atomic.Int64 // read without mu: a source that stalls holds up only itself

	mu         sync.Mutex
	containers []*container // newest first, as they are listed
	images     []*image     // newest first
	networks   []*network
	volumes    []*volume
	execs      []*execInstance
	made       int
	changed    chan struct{} // closed when something changes, and replaced
}

func newWorlds(h *host) *worlds { return &worlds{h: h, by: map[string]*world{}} }

// of returns a source's world, and forgets those over the limits.
func (ws *worlds) of(source string, now time.Time) *world {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	w := ws.by[source]
	if w != nil && now.Sub(w.used) > keptFor {
		w = nil
	}
	if w == nil {
		w = ws.h.world(now)
		ws.by[source] = w
	}
	w.used = now
	var total int64
	for s, x := range ws.by {
		if now.Sub(x.used) > keptFor {
			delete(ws.by, s)
			continue
		}
		total += x.bytes.Load()
	}
	for len(ws.by) > maxSources || total > maxBytes {
		oldest := ""
		for s, x := range ws.by {
			if x != w && (oldest == "" || x.used.Before(ws.by[oldest].used)) {
				oldest = s
			}
		}
		if oldest == "" {
			break
		}
		total -= ws.by[oldest].bytes.Load()
		delete(ws.by, oldest)
	}
	return w
}

// container is one that exists. None ever runs: a "running" one is a record
// that says so.
type container struct {
	id, name string
	created  time.Time
	config   *config
	host     *hostConfig
	image    *image
	mounts   []mountPoint
	networks map[string]*endpoint
	path     string
	args     []string
	planted  bool
	bytes    int64 // of the request that made it

	running, paused, gone bool
	startedAt, finishedAt time.Time
	// exitAt is when a running one will have ended. Zero: it goes on.
	exitAt      time.Time
	exitCode    int
	failed      string // why it could not start
	exits       int    // how often it ended
	pid         int
	interactive bool // a shell that waits for someone to type
	logs        []logLine
}

// say adds to a container's log. A full one takes no more.
func (c *container) say(l logLine) {
	size := len(l.text)
	for _, x := range c.logs {
		size += len(x.text)
	}
	if len(c.logs) < maxLogLines && size <= maxLogBytes {
		c.logs = append(c.logs, l)
	}
}

type logLine struct {
	at     time.Time
	text   string
	stderr bool
}

type execInstance struct {
	id      string
	c       *container
	cfg     execConfig
	bytes   int64
	started bool
	running bool
	code    int
	pid     int
}

// notify wakes what waits for a change. w.mu is held.
func (w *world) notify() {
	close(w.changed)
	w.changed = make(chan struct{})
}

// settle ends what has run its time. w.mu is held.
func (w *world) settle(now time.Time) {
	for _, c := range slices.Clone(w.containers) {
		if c.running && !c.exitAt.IsZero() && !now.Before(c.exitAt) {
			w.stop(c, c.exitAt, c.exitCode)
		}
	}
}

// stop marks a container as ended. w.mu is held.
func (w *world) stop(c *container, at time.Time, code int) {
	c.running, c.paused, c.exitAt, c.finishedAt, c.exitCode = false, false, time.Time{}, at, code
	c.exits++
	detach(c)
	if c.host.AutoRemove {
		w.remove(c)
	}
	w.notify()
}

func (w *world) remove(c *container) {
	c.gone, c.running = true, false
	w.containers = slices.DeleteFunc(w.containers, func(x *container) bool { return x == c })
	w.execs = slices.DeleteFunc(w.execs, func(x *execInstance) bool { return x.c == c })
	w.weigh()
	w.notify()
}

// add puts a new container first, and forgets the source's oldest over the
// limit.
func (w *world) add(c *container) {
	own := 0
	for _, x := range slices.Clone(w.containers) {
		if x.planted {
			continue
		}
		if own++; own >= maxContainers {
			w.remove(x)
		}
	}
	w.containers = slices.Insert(w.containers, 0, c)
	w.weigh()
	w.notify()
}

// find looks a container up as the engine does: id, name, then id prefix.
func (w *world) find(name string) (*container, *apiError) {
	plain := strings.TrimPrefix(name, "/")
	for _, c := range w.containers {
		if c.id == name || c.name == plain {
			return c, nil
		}
	}
	var found *container
	if name != "" && hexID.MatchString(name) {
		for _, c := range w.containers {
			if strings.HasPrefix(c.id, name) {
				if found != nil {
					return nil, errorf(400, "Multiple IDs found with provided prefix: %s", name)
				}
				found = c
			}
		}
	}
	if found == nil {
		return nil, errorf(404, "No such container: %s", name)
	}
	return found, nil
}

// running finds a container that a command can run in.
func (w *world) findRunning(name string) (*container, *apiError) {
	c, err := w.find(name)
	switch {
	case err != nil:
		return nil, err
	case !c.running:
		return nil, errorf(409, "Container %s is not running", c.id)
	case c.paused:
		return nil, errorf(409, "Container %s is paused, unpause the container before exec", c.id)
	}
	return c, nil
}

func (w *world) findExec(id string) (*execInstance, *apiError) {
	for _, x := range w.execs {
		if x.id == id {
			return x, nil
		}
	}
	return nil, errorf(404, "No such exec instance: %s", id)
}

func (w *world) addExec(x *execInstance) {
	if len(w.execs) >= maxExecs {
		w.execs = w.execs[1:]
	}
	w.execs = append(w.execs, x)
	w.weigh()
}

func (w *world) findNetwork(name string) *network {
	for _, n := range w.networks {
		if n.Name == name || n.ID == name {
			return n
		}
	}
	for _, n := range w.networks {
		if len(name) > 0 && hexID.MatchString(name) && strings.HasPrefix(n.ID, name) {
			return n
		}
	}
	return nil
}

// addVolume and addNetwork forget the source's oldest over the limit: the
// planted ones come first and stay.
func (w *world) addVolume(v *volume) {
	if len(w.volumes) >= plantedVolumes+maxVolumes {
		w.volumes = slices.Delete(w.volumes, plantedVolumes, plantedVolumes+1)
	}
	w.volumes = append(w.volumes, v)
	w.weigh()
}

func (w *world) addNetwork(n *network) {
	if len(w.networks) >= plantedNetworks+maxNetworks {
		w.networks = slices.Delete(w.networks, plantedNetworks, plantedNetworks+1)
	}
	w.networks = append(w.networks, n)
	w.weigh()
}

// weigh counts what the source has made it keep. w.mu is held.
func (w *world) weigh() {
	var n int64
	for _, c := range w.containers {
		n += c.bytes
		for _, l := range c.logs {
			n += int64(len(l.text))
		}
	}
	for _, i := range w.images {
		n += i.bytes
	}
	for _, x := range w.execs {
		n += x.bytes
	}
	for _, x := range w.networks {
		n += x.bytes
	}
	for _, v := range w.volumes {
		n += v.bytes
	}
	w.bytes.Store(n)
}

func (w *world) findVolume(name string) *volume {
	for _, v := range w.volumes {
		if v.Name == name {
			return v
		}
	}
	return nil
}

// attach gives a container its addresses on its networks. w.mu is held.
func (w *world) attach(c *container) {
	for name, ep := range c.networks {
		n := w.findNetwork(name)
		if n == nil || n.Driver != "bridge" {
			if n != nil {
				ep.NetworkID = n.ID
			}
			continue
		}
		base := strings.TrimSuffix(n.IPAM.Config[0].Gateway, ".1")
		used := map[string]bool{}
		for _, x := range w.containers {
			if e := x.networks[name]; x != c && x.running && e != nil {
				used[e.IPAddress] = true
			}
		}
		last := 2
		for used[base+"."+strconv.Itoa(last)] && last < 250 {
			last++
		}
		ep.NetworkID, ep.Gateway, ep.IPPrefixLen = n.ID, n.IPAM.Config[0].Gateway, 16
		ep.IPAddress = base + "." + strconv.Itoa(last)
		var o [4]int
		_, _ = fmt.Sscanf(ep.IPAddress, "%d.%d.%d.%d", &o[0], &o[1], &o[2], &o[3])
		ep.MacAddress = fmt.Sprintf("02:42:%02x:%02x:%02x:%02x", o[0], o[1], o[2], o[3])
		ep.EndpointID = hex.EncodeToString(randomBytes(32))
	}
}

// detach takes the addresses back, as stopping does.
func detach(c *container) {
	for name, ep := range c.networks {
		c.networks[name] = &endpoint{IPAMConfig: ep.IPAMConfig, Links: ep.Links, Aliases: ep.Aliases, NetworkID: ep.NetworkID, DriverOpts: ep.DriverOpts}
	}
}

// image is one the daemon has.
type image struct {
	ref     ref
	id      string // hex
	digest  string // hex, "" for one built here
	created time.Time
	size    int64
	config  *config
	layers  []string
	planted bool
	bytes   int64  // of the request that made it
	shell   string // what /bin/sh is there: ash, bash or dash
}

func (w *world) findImage(name string) (*image, *apiError) {
	id := strings.TrimPrefix(name, "sha256:")
	for _, i := range w.images {
		if i.id == id {
			return i, nil
		}
	}
	r, err := parseRef(name)
	if err != nil {
		if !hexID.MatchString(id) {
			return nil, err.(*apiError)
		}
		return nil, errorf(404, "No such image: %s", name)
	}
	for _, i := range w.images {
		if i.ref.domain == r.domain && i.ref.path == r.path && (r.digest != "" && r.digest == "sha256:"+i.digest || r.digest == "" && i.ref.tag == r.tag) {
			return i, nil
		}
	}
	if len(id) >= 4 && hexID.MatchString(id) {
		for _, i := range w.images {
			if strings.HasPrefix(i.id, id) {
				return i, nil
			}
		}
	}
	return nil, errorf(404, "No such image: %s", r)
}

func (w *world) addImage(i *image) {
	w.images = slices.DeleteFunc(w.images, func(x *image) bool { return x.ref == i.ref && x.ref.path != "<none>" })
	own := 0
	w.images = slices.DeleteFunc(w.images, func(x *image) bool {
		if !x.planted {
			own++
		}
		return !x.planted && own >= maxImages
	})
	w.images = slices.Insert(w.images, 0, i)
	w.weigh()
}

// humanDuration is the engine's wording of an age.
func humanDuration(d time.Duration) string {
	if s := int(d.Seconds()); s < 1 {
		return "Less than a second"
	} else if s == 1 {
		return "1 second"
	} else if s < 60 {
		return fmt.Sprintf("%d seconds", s)
	}
	if m := int(d.Minutes()); m == 1 {
		return "About a minute"
	} else if m < 60 {
		return fmt.Sprintf("%d minutes", m)
	}
	h := int(d.Hours() + 0.5)
	switch {
	case h == 1:
		return "About an hour"
	case h < 48:
		return fmt.Sprintf("%d hours", h)
	case h < 24*7*2:
		return fmt.Sprintf("%d days", h/24)
	case h < 24*30*2:
		return fmt.Sprintf("%d weeks", h/24/7)
	case h < 24*365*2:
		return fmt.Sprintf("%d months", h/24/30)
	}
	return fmt.Sprintf("%d years", int(d.Hours())/24/365)
}
