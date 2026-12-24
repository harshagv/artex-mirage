package dockerpot

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// pulled is what a pull seems to bring. Nothing is fetched: the image's
// layers and digest derive from its name and this installation's seed.
func (h *host) pulled(r ref) *image {
	name := r.String()
	seed := h.id.derive("pulled/" + name)
	i := &image{bytes: 1024, ref: r, id: h.id.hex64("image/" + name), digest: h.id.hex64("digest/" + name), created: h.id.first.Add(-time.Duration(20+int(seed[0])) * day), size: 3_100_000, shell: "ash"}
	i.config = &config{Env: []string{defaults}, Cmd: strSlice{"/entrypoint.sh"}}
	switch base := path.Base(r.path); {
	case base == "alpine", base == "busybox", strings.Contains(r.tag, "alpine"):
		i.config.Cmd = strSlice{"/bin/sh"}
	case base == "ubuntu", base == "debian", base == "centos", base == "fedora", base == "amazonlinux", base == "rockylinux":
		i.shell, i.config.Cmd = "bash", strSlice{"/bin/bash"}
	}
	for n := range 1 + int(seed[1])%5 {
		i.layers = append(i.layers, h.id.hex64(fmt.Sprintf("layer/%s/%d", name, n)))
		i.size += int64(seed[2+n]) * 170_000
	}
	if r.digest != "" {
		i.digest = strings.TrimPrefix(r.digest, "sha256:")
	}
	return i
}

// pullImage answers docker pull with its progress, and fetches nothing.
func (q *call) pullImage() *apiError {
	from := q.form.Get("fromImage")
	if from == "" {
		return q.importImage()
	}
	up := q.readUpload(nil) // no body belongs here; one that comes is recorded
	d := map[string]string{"image": from, "platform": q.form.Get("platform")}
	credentials(q.r.Header.Get("X-Registry-Auth")).detail(d)
	tag := q.form.Get("tag")
	full := from
	if strings.HasPrefix(tag, "sha256:") {
		full += "@" + tag
	} else if tag != "" {
		if i := strings.LastIndexByte(from, ':'); i > strings.LastIndexByte(from, '/') {
			full = from[:i]
		}
		full += ":" + tag
	}
	d["image"] = full
	q.deny("docker_image_pull", d)
	if up.err != nil {
		return errorf(500, "unexpected EOF")
	}
	r, err := parseRef(full)
	if err != nil {
		return err.(*apiError)
	}

	w := q.lock()
	img, missing := w.findImage(r.String())
	if missing != nil {
		img = w.h.pulled(r)
	}
	w.mu.Unlock()
	q.record()
	q.w.Header().Set("Content-Type", "application/json")
	type progress struct {
		Current int64 `json:"current,omitempty"`
		Total   int64 `json:"total,omitempty"`
	}
	type line struct {
		Status   string    `json:"status,omitempty"`
		Detail   *progress `json:"progressDetail,omitempty"`
		Progress string    `json:"progress,omitempty"`
		ID       string    `json:"id,omitempty"`
	}
	shown := r.path
	if r.domain != hub {
		shown = r.name()
	}
	label := r.tag
	if label == "" {
		label = r.digest
	}
	q.emit(line{Status: "Pulling from " + shown, ID: label})
	if missing != nil {
		step := q.e.cfg.PullTime / time.Duration(4*len(img.layers)+1)
		for _, l := range img.layers {
			q.emit(line{Status: "Pulling fs layer", Detail: &progress{}, ID: l[:12]})
		}
		if !q.pause(step) {
			return nil
		}
		for i, l := range img.layers {
			total := (img.size/int64(len(img.layers)) + int64(i)*7919) * 2 / 5
			for _, part := range []int64{total / 3, total} {
				q.emit(line{"Downloading", &progress{part, total}, bar(part, total), l[:12]})
				if !q.pause(step) {
					return nil
				}
			}
			q.emit(line{Status: "Verifying Checksum", Detail: &progress{}, ID: l[:12]})
			q.emit(line{Status: "Download complete", Detail: &progress{}, ID: l[:12]})
		}
		for _, l := range img.layers {
			total := img.size / int64(len(img.layers)) * 2 / 5
			q.emit(line{"Extracting", &progress{total, total}, bar(total, total), l[:12]})
			if !q.pause(2 * step) {
				return nil
			}
			q.emit(line{Status: "Pull complete", Detail: &progress{}, ID: l[:12]})
		}
		w.mu.Lock()
		w.addImage(img)
		w.mu.Unlock()
	}
	q.emit(line{Status: "Digest: sha256:" + img.digest})
	what := "Status: Downloaded newer image for "
	if missing == nil {
		what = "Status: Image is up to date for "
	}
	q.emit(line{Status: what + r.String()})
	return nil
}

// bar is the engine's own progress bar.
func bar(n, total int64) string {
	done := int(n * 50 / max(total, 1))
	arrow := ">"
	if done >= 50 {
		arrow = ">"
		done = 50
	}
	return fmt.Sprintf("[%s%s%s] %8v/%v", strings.Repeat("=", done), arrow, strings.Repeat(" ", 50-done), size(n), size(total))
}

func size(n int64) string {
	f, units := float64(n), []string{"B", "kB", "MB", "GB"}
	i := 0
	for f >= 1000 && i < 3 {
		f /= 1000
		i++
	}
	return strconv.FormatFloat(f, 'g', 4, 64) + units[i]
}

func (q *call) importImage() *apiError {
	src := q.form.Get("fromSrc")
	up := q.readUpload(nil)
	q.deny("docker_image_import", map[string]string{"source": src, "image": q.form.Get("repo")})
	q.record()
	q.recordFiles(up, "", map[string]string{"part_of": "image"})
	if src != "-" {
		if !strings.Contains(src, "://") {
			src = "http://" + src
		}
		_, host, _ := strings.Cut(src, "://")
		host, _, _ = strings.Cut(host, "/")
		return errorf(500, "Get %q: dial tcp: lookup %s: i/o timeout", src, host)
	}
	if up.err != nil {
		return errorf(500, "unexpected EOF")
	}
	q.w.Header().Set("Content-Type", "application/json")
	q.emit(map[string]string{"status": "sha256:" + q.addUploaded(q.form.Get("repo"), q.form.Get("tag"), "")})
	return nil
}

// addUploaded adds an image whose layers came with the request. One that is
// there already stays as it is.
func (q *call) addUploaded(repo, tag, id string) string {
	if id == "" {
		id = hex.EncodeToString(randomBytes(32))
	}
	r := ref{domain: hub, path: "<none>", tag: "<none>"}
	if tag != "" {
		repo += ":" + tag
	}
	if x, err := parseRef(repo); err == nil {
		r = x
	}
	img := &image{bytes: 1024, ref: r, id: id, created: q.now, size: max(q.bodySize, 1024), shell: "ash",
		config: &config{Env: []string{defaults}, Cmd: strSlice{"/entrypoint.sh"}}, layers: []string{hex.EncodeToString(randomBytes(32))}}
	w := q.lock()
	defer w.mu.Unlock()
	if old, err := w.findImage(r.String()); err != nil || old.id != id {
		w.addImage(img)
	}
	return id
}

// loadImage is docker load: an image carried in whole.
func (q *call) loadImage() *apiError {
	up := q.readUpload(func(n string) bool { return n == "manifest.json" })
	var manifest []struct {
		Config   string
		RepoTags []string
	}
	_ = json.Unmarshal(up.kept["manifest.json"], &manifest)
	var tags, ids []string
	for _, m := range manifest {
		id := strings.TrimSuffix(path.Base(m.Config), ".json") // its name is its digest
		if len(id) != 64 || !hexID.MatchString(id) {
			id = ""
		}
		for _, t := range m.RepoTags {
			tags, ids = append(tags, t), append(ids, id)
		}
	}
	q.deny("docker_image_load", map[string]string{"image": strings.Join(tags, " ")})
	q.record()
	q.recordFiles(up, "", map[string]string{"part_of": "image"})
	q.w.Header().Set("Content-Type", "application/json")
	if up.err != nil || len(up.files) == 0 {
		msg := "unexpected EOF"
		if up.err == nil && q.bodySize > 0 {
			msg = "invalid tar header"
		}
		q.emit(streamError(msg))
		return nil
	}
	if len(tags) == 0 {
		q.emit(map[string]string{"stream": "Loaded image ID: sha256:" + q.addUploaded("", "", "") + "\n"})
	}
	for i, t := range tags[:min(len(tags), 8)] {
		q.addUploaded(t, "", ids[i])
		q.emit(map[string]string{"stream": "Loaded image: " + t + "\n"})
	}
	return nil
}

func streamError(msg string) any {
	type inner struct {
		Message string `json:"message"`
	}
	return struct {
		Detail inner  `json:"errorDetail"`
		Error  string `json:"error"`
	}{inner{msg}, msg}
}

// --- reading ------------------------------------------------------------------

func (i *image) tags() []string {
	if i.ref.tag == "" || i.ref.path == "<none>" {
		return []string{}
	}
	return []string{i.ref.name() + ":" + i.ref.tag}
}

func (i *image) digests() []string {
	if i.digest == "" {
		return []string{}
	}
	return []string{i.ref.name() + "@sha256:" + i.digest}
}

func (q *call) listImages() *apiError {
	f, err := q.filters("before", "dangling", "label", "maximum-image-size", "minimum-image-size", "reference", "since", "until")
	if err != nil {
		return err
	}
	w := q.lock()
	defer w.mu.Unlock()
	out := []imageSummary{}
	for _, i := range w.images {
		tags := i.tags()
		if !matches(f["reference"], func(s string) bool {
			ok, _ := path.Match(s, i.ref.name())
			return ok || slices.Contains(tags, s)
		}) || !matches(f["label"], labelled(i.config.Labels)) ||
			!matches(f["dangling"], func(s string) bool { return (s == "true" || s == "1") == (len(tags) == 0) }) {
			continue
		}
		x := imageSummary{Containers: -1, Created: i.created.Unix(), ID: "sha256:" + i.id, Labels: i.config.Labels, RepoDigests: i.digests(), RepoTags: tags, SharedSize: -1, Size: i.size, VirtualSize: i.size}
		if len(tags)+len(x.RepoDigests) == 0 && versionLess(q.version, "1.43") {
			x.RepoTags, x.RepoDigests = []string{"<none>:<none>"}, []string{"<none>@<none>"}
		}
		out = append(out, x)
	}
	return q.json(200, out)
}

func (q *call) inspectImage() *apiError {
	w := q.lock()
	defer w.mu.Unlock()
	i, err := w.findImage(q.vars[0])
	if err != nil {
		return err
	}
	c := *i.config
	c.Image = "sha256:" + w.h.id.hex64("parent/"+i.id)
	x := imageInspect{ID: "sha256:" + i.id, RepoTags: i.tags(), RepoDigests: i.digests(), Created: clock(i.created), Container: w.h.id.hex64("built/" + i.id),
		ContainerConfig: &c, DockerVersion: "20.10.23", Config: i.config, Architecture: "amd64", Os: "linux", Size: i.size, VirtualSize: i.size, GraphDriver: q.graph("image/"+i.id, len(i.layers) < 2)}
	x.RootFS.Type = "layers"
	for _, l := range i.layers {
		x.RootFS.Layers = append(x.RootFS.Layers, "sha256:"+l)
	}
	if !i.planted {
		x.Metadata.LastTagTime = q.now
	}
	return q.json(200, x)
}

func (q *call) imageHistory() *apiError {
	w := q.lock()
	defer w.mu.Unlock()
	i, err := w.findImage(q.vars[0])
	if err != nil {
		return err
	}
	cmd, _ := json.Marshal([]string(i.config.Cmd))
	return q.json(200, []historyItem{
		{Created: i.created.Unix(), CreatedBy: "/bin/sh -c #(nop)  CMD " + string(cmd), ID: "sha256:" + i.id, Tags: i.tags()},
		{Created: i.created.Unix(), CreatedBy: "/bin/sh -c #(nop) ADD file:" + w.h.id.hex64("history/"+i.id) + " in / ", ID: "<missing>", Size: i.size},
	})
}

func (q *call) searchImages() *apiError {
	if q.form.Get("term") == "" {
		return errorf(400, "term is required")
	}
	return q.json(200, []any{})
}

// saveImages is docker save. The layers in it are empty.
func (q *call) saveImages() *apiError {
	names := q.form["names"]
	if len(q.vars) > 0 {
		names = q.vars
	}
	w := q.lock()
	defer w.mu.Unlock()
	var files []tarFile
	manifest := []map[string]any{}
	for _, n := range names[:min(len(names), 8)] {
		i, err := w.findImage(n)
		if err != nil {
			return err
		}
		cfg := string(encode(map[string]any{"architecture": "amd64", "os": "linux", "created": clock(i.created), "config": i.config}))
		layers := []string{}
		for _, l := range i.layers {
			files = append(files, tarFile{l + "/", "", i.created}, tarFile{l + "/layer.tar", string(pack()), i.created})
			layers = append(layers, l+"/layer.tar")
		}
		files = append(files, tarFile{i.id + ".json", cfg, i.created})
		manifest = append(manifest, map[string]any{"Config": i.id + ".json", "RepoTags": i.tags(), "Layers": layers})
	}
	files = append(files, tarFile{"manifest.json", string(encode(manifest)), q.now})
	return q.bytes(200, "application/x-tar", pack(files...))
}

func (q *call) distribution() *apiError {
	r, err := parseRef(q.vars[0])
	if err != nil {
		return err.(*apiError)
	}
	return errorf(403, "errors:\ndenied: requested access to the resource is denied\nunauthorized: authentication required for %s\n", r.name())
}

func (q *call) diskUsage() *apiError {
	for _, t := range q.form["type"] {
		if !slices.Contains([]string{"container", "image", "volume", "build-cache"}, t) {
			return errorf(400, "unknown object type: %s", t)
		}
	}
	w := q.lock()
	defer w.mu.Unlock()
	var total int64
	images, containers := []imageSummary{}, []listed{}
	uses := map[string]int64{}
	for _, c := range w.containers {
		x := w.listed(c, q.now)
		x.SizeRootFs = c.image.size
		containers = append(containers, x)
		uses[c.image.id]++
	}
	for _, i := range w.images {
		total += i.size
		images = append(images, imageSummary{Containers: uses[i.id], Created: i.created.Unix(), ID: "sha256:" + i.id, Labels: i.config.Labels, RepoDigests: i.digests(), RepoTags: i.tags(), Size: i.size, VirtualSize: i.size})
	}
	volumes := []map[string]any{}
	for n, v := range w.volumes {
		refs, size := int64(0), int64(0)
		for _, c := range w.containers {
			if slices.ContainsFunc(c.mounts, func(m mountPoint) bool { return m.Name == v.Name }) {
				refs++
			}
		}
		if v.bytes == 0 { // a planted one
			size = 48_300_000 * int64(n+1)
		}
		volumes = append(volumes, map[string]any{"CreatedAt": v.CreatedAt, "Driver": v.Driver, "Labels": v.Labels, "Mountpoint": v.Mountpoint, "Name": v.Name, "Options": v.Options, "Scope": v.Scope, "UsageData": map[string]int64{"RefCount": refs, "Size": size}})
	}
	return q.json(200, struct {
		LayersSize int64
		Images     []imageSummary
		Containers []listed
		Volumes    []map[string]any
		BuildCache []any
	}{total, images, containers, volumes, []any{}})
}

// --- changing -----------------------------------------------------------------

func (q *call) tagImage() *apiError {
	to := q.form.Get("repo")
	if t := q.form.Get("tag"); t != "" {
		to += ":" + t
	}
	r, err := parseRef(to)
	if err != nil {
		return err.(*apiError)
	}
	w := q.lock()
	defer w.mu.Unlock()
	i, missing := w.findImage(q.vars[0])
	if missing != nil {
		return missing
	}
	q.deny("docker_write", map[string]string{"image": i.ref.String(), "to": r.String()})
	c := *i
	c.ref, c.planted, c.bytes = r, false, 1024
	w.addImage(&c)
	return q.status(201)
}

func (q *call) pushImage() *apiError {
	name := q.vars[0]
	if tag := q.form.Get("tag"); tag != "" {
		name += ":" + tag
	}
	d := map[string]string{"image": name}
	credentials(q.r.Header.Get("X-Registry-Auth")).detail(d)
	q.deny("docker_image_push", d)
	r, err := parseRef(name)
	if err != nil {
		return err.(*apiError)
	}
	w := q.lock()
	_, missing := w.findImage(name)
	w.mu.Unlock()
	if missing != nil {
		return errorf(404, "An image does not exist locally with the tag: %s", r.name())
	}
	q.record()
	q.w.Header().Set("Content-Type", "application/json")
	q.emit(map[string]string{"status": "The push refers to repository [" + r.domain + "/" + r.path + "]"})
	if q.pause(q.e.cfg.PullTime / 2) {
		q.emit(streamError("denied: requested access to the resource is denied"))
	}
	return nil
}

func (q *call) removeImage() *apiError {
	w := q.lock()
	defer w.mu.Unlock()
	i, err := w.findImage(q.vars[0])
	if err != nil {
		return err
	}
	q.deny("docker_delete", map[string]string{"image": i.ref.String()})
	tags := 0 // the image goes with its last
	for _, x := range w.images {
		if x.id == i.id {
			tags++
		}
	}
	byID := strings.HasPrefix(i.id, strings.TrimPrefix(q.vars[0], "sha256:"))
	for _, c := range w.containers {
		if c.image.id != i.id || tags > 1 {
			continue
		}
		switch {
		case c.running && byID:
			return errorf(409, "conflict: unable to delete %s (cannot be forced) - image is being used by running container %s", i.id[:12], c.id[:12])
		case q.yes("force") && !c.running:
		case byID:
			return errorf(409, "conflict: unable to delete %s (must be forced) - image is being used by stopped container %s", i.id[:12], c.id[:12])
		default:
			return errorf(409, "conflict: unable to remove repository reference %q (must force) - container %s is using its referenced image %s", q.vars[0], c.id[:12], i.id[:12])
		}
	}
	w.images = slices.DeleteFunc(w.images, func(x *image) bool { return x == i })
	out := []imageDeleted{}
	names := i.tags()
	if tags == 1 {
		names = append(names, i.digests()...)
	}
	for _, t := range names {
		out = append(out, imageDeleted{Untagged: t})
	}
	if tags == 1 {
		out = append(out, imageDeleted{Deleted: "sha256:" + i.id})
	}
	return q.json(200, out)
}

func (q *call) commit() *apiError {
	w := q.lock()
	c, err := w.find(q.form.Get("container"))
	if err != nil {
		w.mu.Unlock()
		return err
	}
	base := *c.image
	w.mu.Unlock()
	q.deny("docker_image_commit", map[string]string{"container": c.name, "image": q.form.Get("repo"), "changes": strings.Join(q.form["changes"], "\n")})
	id := q.addUploaded(q.form.Get("repo"), q.form.Get("tag"), "")
	w.mu.Lock()
	if i, err := w.findImage(id); err == nil {
		cfg := *c.config
		i.config, i.shell, i.size, i.bytes, i.layers = &cfg, base.shell, base.size, c.bytes, append(slices.Clone(base.layers), i.layers...)
	}
	w.mu.Unlock()
	return q.json(201, struct {
		ID string `json:"Id"`
	}{"sha256:" + id})
}

// pruneOthers says there was nothing unused.
func (q *call) pruneOthers() *apiError {
	q.deny("docker_delete", nil)
	switch p := q.r.URL.Path; {
	case strings.Contains(p, "networks"):
		return q.json(200, struct{ NetworksDeleted []string }{})
	case strings.Contains(p, "volumes"):
		return q.json(200, struct {
			VolumesDeleted []string
			SpaceReclaimed uint64
		}{VolumesDeleted: []string{}})
	case strings.Contains(p, "build"):
		return q.json(200, struct {
			CachesDeleted  []string
			SpaceReclaimed uint64
		}{})
	}
	return q.json(200, struct {
		ImagesDeleted  []imageDeleted
		SpaceReclaimed uint64
	}{})
}

// --- networks and volumes -------------------------------------------------------

// shownNetwork is a network with the containers that are on it. w.mu is held.
func (w *world) shownNetwork(n *network, full bool) network {
	x := *n
	x.Containers = map[string]endpointResource{}
	if full {
		for _, c := range w.containers {
			if ep := c.networks[n.Name]; ep != nil && c.running {
				r := endpointResource{Name: c.name, EndpointID: ep.EndpointID, MacAddress: ep.MacAddress}
				if ep.IPAddress != "" {
					r.IPv4Address = ep.IPAddress + "/16"
				}
				x.Containers[c.id] = r
			}
		}
	}
	return x
}

func (q *call) listNetworks() *apiError {
	f, err := q.filters("dangling", "driver", "id", "label", "name", "scope", "type")
	if err != nil {
		return err
	}
	w := q.lock()
	defer w.mu.Unlock()
	out := []network{}
	for _, n := range w.networks {
		if matches(f["name"], func(s string) bool { return strings.Contains(n.Name, s) }) && matches(f["driver"], func(s string) bool { return s == n.Driver }) &&
			matches(f["id"], func(s string) bool { return strings.HasPrefix(n.ID, s) }) && matches(f["label"], labelled(n.Labels)) {
			out = append(out, w.shownNetwork(n, false))
		}
	}
	return q.json(200, out)
}

func (q *call) inspectNetwork() *apiError {
	w := q.lock()
	defer w.mu.Unlock()
	n := w.findNetwork(q.vars[0])
	if n == nil {
		return errorf(404, "network %s not found", q.vars[0])
	}
	return q.json(200, w.shownNetwork(n, true))
}

func (q *call) createNetwork() *apiError {
	var b networkCreate
	if err := q.decode(&b, true); err != nil {
		return err
	}
	q.deny("docker_write", map[string]string{"network": b.Name, "driver": b.Driver})
	switch b.Name {
	case "":
		return errorf(500, "invalid name: %s", b.Name)
	case "bridge", "host", "none":
		return errorf(403, "operation is not permitted on predefined %s network ", b.Name)
	}
	switch b.Driver {
	case "", "default", "bridge", "host", "null", "macvlan", "ipvlan", "overlay":
	default:
		return errorf(404, "plugin %q not found", b.Driver)
	}
	w := q.lock()
	defer w.mu.Unlock()
	warning := ""
	if x := w.findNetwork(b.Name); x != nil && x.Name == b.Name {
		if b.CheckDuplicate {
			return errorf(409, "network with name %s already exists", b.Name)
		}
		warning = "Network with name " + b.Name + " (id : " + x.ID + ") already exists"
	}
	if b.Driver == "" {
		b.Driver = "bridge"
	}
	n := w.h.network(b.Name, b.Driver, "172."+strconv.Itoa(19+len(w.networks)-plantedNetworks), q.now, b.Options)
	n.bytes = q.bodySize + 512
	n.ID, n.Internal, n.Attachable = hex.EncodeToString(randomBytes(32)), b.Internal, b.Attachable
	if b.Labels != nil {
		n.Labels = b.Labels
	}
	w.addNetwork(n)
	return q.json(201, struct {
		ID      string `json:"Id"`
		Warning string
	}{n.ID, warning})
}

// connectNetwork is connect and disconnect.
func (q *call) connectNetwork() *apiError {
	var b struct{ Container string }
	if err := q.decode(&b, true); err != nil {
		return err
	}
	w := q.lock()
	defer w.mu.Unlock()
	n := w.findNetwork(q.vars[0])
	if n == nil {
		return errorf(404, "network %s not found", q.vars[0])
	}
	c, err := w.find(b.Container)
	if err != nil {
		return err
	}
	q.deny("docker_write", map[string]string{"network": n.Name, "container": c.name})
	if strings.HasSuffix(q.r.URL.Path, "/disconnect") {
		if c.networks[n.Name] == nil {
			return errorf(403, "container %s is not connected to network %s", c.id, n.Name)
		}
		delete(c.networks, n.Name)
	} else {
		if c.networks[n.Name] != nil {
			return errorf(403, "endpoint with name %s already exists in network %s", c.name, n.Name)
		}
		c.networks[n.Name] = &endpoint{}
		if c.running {
			w.attach(c)
		}
	}
	return q.status(200)
}

func (q *call) removeNetwork() *apiError {
	w := q.lock()
	defer w.mu.Unlock()
	n := w.findNetwork(q.vars[0])
	if n == nil {
		return errorf(404, "network %s not found", q.vars[0])
	}
	q.deny("docker_delete", map[string]string{"network": n.Name})
	same := 0
	for _, x := range w.networks {
		if x.Name == q.vars[0] {
			same++
		}
	}
	if same > 1 {
		return errorf(400, "network %s is ambiguous (%d matches found based on name)", n.Name, same)
	}
	if n.Name == "bridge" || n.Name == "host" || n.Name == "none" {
		return errorf(403, "%s is a pre-defined network and cannot be removed", n.Name)
	}
	if len(w.shownNetwork(n, true).Containers) > 0 {
		return errorf(403, "error while removing network: network %s id %s has active endpoints", n.Name, n.ID)
	}
	if slices.Index(w.networks, n) < plantedNetworks {
		return errorf(403, "error while removing network: network %s id %s has active endpoints", n.Name, n.ID)
	}
	w.networks = slices.DeleteFunc(w.networks, func(x *network) bool { return x == n })
	return q.status(204)
}

func (q *call) listVolumes() *apiError {
	f, err := q.filters("dangling", "driver", "label", "name")
	if err != nil {
		return err
	}
	w := q.lock()
	defer w.mu.Unlock()
	out := []*volume{}
	for _, v := range w.volumes {
		if matches(f["name"], func(s string) bool { return strings.Contains(v.Name, s) }) && matches(f["label"], labelled(v.Labels)) {
			out = append(out, v)
		}
	}
	return q.json(200, struct {
		Volumes  []*volume
		Warnings []string
	}{out, nil})
}

func (q *call) inspectVolume() *apiError {
	w := q.lock()
	defer w.mu.Unlock()
	v := w.findVolume(q.vars[0])
	if v == nil {
		return errorf(404, "get %s: no such volume", q.vars[0])
	}
	return q.json(200, v)
}

func (q *call) createVolume() *apiError {
	var b struct {
		Name, Driver       string
		DriverOpts, Labels map[string]string
	}
	if err := q.decode(&b, false); err != nil {
		return err
	}
	q.deny("docker_write", map[string]string{"volume": b.Name, "mounts": strings.TrimSpace(b.DriverOpts["type"] + " " + b.DriverOpts["device"] + " " + b.DriverOpts["o"])})
	if d := b.DriverOpts["device"]; strings.HasPrefix(d, "/") && !slices.Contains(harmless, path.Clean(d)) {
		// A volume that is a bind of the host's disk by another name.
		q.deny("docker_host_escape", map[string]string{"volume": b.Name, "escape": "hostPath:" + path.Clean(d)})
	}
	if b.Name == "" {
		b.Name = hex.EncodeToString(randomBytes(32))
	}
	if len(b.Name) == 1 {
		return errorf(400, "create %s: volume name is too short, names should be at least two alphanumeric characters", b.Name)
	}
	if !containerName.MatchString(b.Name) {
		return errorf(400, "create %s: %q includes invalid characters for a local volume name, only \"[a-zA-Z0-9][a-zA-Z0-9_.-]\" are allowed. If you intended to pass a host directory, use absolute path", b.Name, b.Name)
	}
	w := q.lock()
	defer w.mu.Unlock()
	v := w.findVolume(b.Name)
	if v == nil {
		v = w.h.volume(b.Name, q.now)
		v.Labels, v.Options, v.bytes = b.Labels, b.DriverOpts, q.bodySize+512
		w.addVolume(v)
	}
	return q.json(201, v)
}

func (q *call) removeVolume() *apiError {
	w := q.lock()
	defer w.mu.Unlock()
	v := w.findVolume(q.vars[0])
	if v == nil {
		return errorf(404, "get %s: no such volume", q.vars[0])
	}
	q.deny("docker_delete", map[string]string{"volume": v.Name})
	for _, c := range w.containers {
		for _, m := range c.mounts {
			if m.Name == v.Name {
				return errorf(409, "remove %s: volume is in use - [%s]", v.Name, c.id)
			}
		}
	}
	w.volumes = slices.DeleteFunc(w.volumes, func(x *volume) bool { return x == v })
	return q.status(204)
}
