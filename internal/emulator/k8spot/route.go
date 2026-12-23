package k8spot

import (
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
)

// route answers a request that RBAC let through.
func (q *call) route() *answer {
	if !q.info.IsResource {
		return q.nonResource()
	}
	k := findResource(q.info.Group, q.info.Version, q.info.Resource)
	if k == nil || q.info.Verb == "proxy" {
		return notFoundPage()
	}
	if k.namespaced != (q.info.Namespace != "") && !(k.plural == "namespaces") {
		// Every namespace at once can be read, and nothing else.
		if !k.namespaced {
			return notFoundPage()
		}
		if q.info.Verb != "list" && q.info.Verb != "watch" && !k.reviewOnly {
			return methodNotAllowed()
		}
	}
	if k.reviewOnly {
		if q.info.Verb != "create" || q.info.Name != "" {
			return methodNotAllowed()
		}
		return q.review(k)
	}
	if q.info.Subresource != "" {
		return q.subresource(k)
	}
	switch q.info.Verb {
	case "get":
		return q.get(k)
	case "list", "watch":
		return q.list(k)
	case "create":
		if q.info.Name != "" {
			return methodNotAllowed()
		}
		return q.create(k)
	case "update", "patch":
		if q.info.Name == "" {
			return methodNotAllowed()
		}
		return q.change(k)
	case "delete", "deletecollection":
		return q.remove(k)
	}
	return methodNotAllowed()
}

func (q *call) nonResource() *answer {
	if q.r.Method != http.MethodGet && q.r.Method != http.MethodHead {
		return methodNotAllowed()
	}
	path := q.info.Path
	switch path {
	case "/version", "/version/":
		return &answer{status: 200, raw: true, obj: fieldsOf("major", "1", "minor", "28", "gitVersion", Version,
			"gitCommit", gitCommit, "gitTreeState", "clean", "buildDate", buildDate,
			"goVersion", "go1.20.8", "compiler", "gc", "platform", "linux/amd64")}
	case "/", "/index.html":
		paths := []string{"/.well-known/openid-configuration", "/api", "/api/v1", "/apis", "/apis/", "/healthz", "/livez", "/metrics",
			"/openapi/v2", "/openapi/v3", "/openapi/v3/", "/openid/v1/jwks", "/readyz", "/version"}
		for _, g := range apiGroups {
			paths = append(paths, "/apis/"+g.name)
			for _, v := range g.versions {
				paths = append(paths, "/apis/"+g.name+"/"+v)
			}
		}
		sort.Strings(paths)
		return &answer{status: 200, raw: true, obj: fieldsOf("paths", words(paths...))}
	case "/healthz", "/livez", "/readyz":
		text := "ok"
		if _, verbose := q.query["verbose"]; verbose {
			text = "[+]ping ok\n[+]log ok\n[+]etcd ok\n[+]poststarthook/start-kube-apiserver-admission-initializer ok\n[+]poststarthook/rbac/bootstrap-roles ok\n[+]poststarthook/apiservice-registration-controller ok\n" + path[1:] + " check passed\n"
		}
		return &answer{status: 200, text: text, plain: true}
	case "/openapi/v3":
		return openapiIndex()
	}
	if gv, ok := strings.CutPrefix(path, "/openapi/v3/"); ok {
		return openapiFor(gv)
	}
	if o := discovery(path); o != nil {
		return &answer{status: 200, obj: o}
	}
	return notFoundPage()
}

// --- what is there ----------------------------------------------------------

// items is a resource as this source sees it, in etcd's order: the planted
// objects, with what the source changed over them.
func (q *call) items(k *kindDef, ns string) []*object {
	resource := k.qualified()
	at := map[[2]string]*object{}
	for _, o := range q.e.cluster.objects[resource] {
		m := o.at("metadata")
		at[[2]string{m.str("namespace"), m.str("name")}] = o
	}
	for _, x := range q.e.store.of(q.source, resource, q.now) {
		at[[2]string{x.key.ns, x.key.name}] = x.obj
	}
	gone := map[string]bool{}
	if k.namespaced {
		for _, x := range q.e.store.of(q.source, "namespaces", q.now) {
			gone[x.key.name] = x.obj == nil
		}
	}
	var keys [][2]string
	for id, o := range at {
		if o != nil && (ns == "" || id[0] == ns) && !gone[id[0]] {
			keys = append(keys, id)
		}
	}
	slices.SortFunc(keys, func(a, b [2]string) int { return slices.Compare(a[:], b[:]) })
	out := make([]*object, 0, len(keys))
	for _, id := range keys {
		out = append(out, q.live(k, at[id]))
	}
	return out
}

func (q *call) find(k *kindDef, ns, name string) *object {
	for _, o := range q.items(k, ns) {
		if m := o.at("metadata"); m.str("name") == name && m.str("namespace") == ns {
			return o
		}
	}
	return nil
}

// live brings an object up to now: a node's heartbeat, and how far a pod
// that will never start has got.
func (q *call) live(k *kindDef, o *object) *object {
	switch {
	case k.plural == "nodes":
		o = o.clone()
		beat := stamp(q.now.Truncate(5 * time.Minute))
		for _, c := range o.at("status").list("conditions") {
			if c, _ := c.(*object); c.str("lastHeartbeatTime") == "@now" {
				c.set("lastHeartbeatTime", beat)
			}
		}
	case k.plural == "pods" && o.at("status").str("phase") == "Pending":
		o = o.clone()
		q.pending(o)
	}
	return o
}

// pending is a created pod's status: scheduled to the one node, then stuck
// on an image that cannot be pulled, which is what a cluster without a way
// out shows for any image at all.
func (q *call) pending(o *object) {
	m, spec, status := o.at("metadata"), o.at("spec"), o.at("status")
	created, err := time.Parse(time.RFC3339, m.str("creationTimestamp"))
	if err != nil || spec == nil {
		return
	}
	age := q.now.Sub(created)
	if age < 2*time.Second {
		return
	}
	spec.set("nodeName", q.e.cluster.hostname)
	waiting := fieldsOf("reason", "ContainerCreating")
	at := stamp(created.Add(time.Second))
	cond := func(kind, on, reason, message string) *object {
		c := fieldsOf("type", kind, "status", on, "lastProbeTime", nil, "lastTransitionTime", at)
		if reason != "" {
			c.set("reason", reason)
			c.set("message", message)
		}
		return c
	}
	names, _ := containersOf(spec)
	unready := "containers with unready status: [" + strings.ReplaceAll(names, ",", " ") + "]"
	status.set("conditions", []any{cond("Initialized", "True", "", ""), cond("Ready", "False", "ContainersNotReady", unready),
		cond("ContainersReady", "False", "ContainersNotReady", unready), cond("PodScheduled", "True", "", "")})
	status.set("hostIP", nodeIP)
	if age > 5*time.Second {
		ip := nodeIP
		if !spec.flag("hostNetwork") {
			ip = fmt.Sprintf("10.244.0.%d", 30+int(q.e.cfg.Identity.derive("ip/" + m.str("uid"))[0])%200)
		}
		status.set("podIP", ip)
		status.set("podIPs", []any{fieldsOf("ip", ip)})
	}
	status.set("startTime", at)
	var states []any
	for _, c := range spec.list("containers") {
		c, _ := c.(*object)
		w := waiting
		if age > 34*time.Second {
			w = fieldsOf("reason", "ImagePullBackOff", "message", fmt.Sprintf("Back-off pulling image %q", c.str("image")))
		}
		states = append(states, fieldsOf("name", c.str("name"), "state", fieldsOf("waiting", w), "lastState", &object{},
			"ready", false, "restartCount", 0, "image", c.str("image"), "imageID", "", "started", false))
	}
	status.set("containerStatuses", states)
	qos := status.str("qosClass")
	status.del("qosClass")
	status.set("qosClass", qos)
}

// single puts back the kind and version that a list leaves out.
func single(k *kindDef, o *object) *object {
	out := &object{fields: append([]field{{"kind", k.kind}, {"apiVersion", k.apiVersion()}}, o.fields...)}
	return out
}

func (q *call) get(k *kindDef) *answer {
	o := q.find(k, q.scope(k), q.info.Name)
	if o == nil {
		return notFound(k, q.info.Name)
	}
	if q.wantsTable() {
		return &answer{status: 200, obj: table(k, []*object{o}, o.at("metadata").str("resourceVersion"), q.param("includeObject"), q.now)}
	}
	return &answer{status: 200, obj: single(k, o)}
}

// scope is the namespace an object of this kind is in. The path of one
// namespace names it as its own.
func (q *call) scope(k *kindDef) string {
	if !k.namespaced {
		return ""
	}
	return q.info.Namespace
}

func (q *call) list(k *kindDef) *answer {
	items, bad := q.selected(k)
	if bad != nil {
		return bad
	}
	revision := q.e.cluster.revision(q.now)
	if q.info.Verb == "watch" {
		a := &answer{status: 200, watch: []*object{}}
		if rv := q.param("resourceVersion"); rv == "" || rv == "0" {
			for _, o := range items {
				one := single(k, o)
				if q.wantsTable() {
					one = table(k, []*object{o}, o.at("metadata").str("resourceVersion"), q.param("includeObject"), q.now)
				}
				a.watch = append(a.watch, fieldsOf("type", "ADDED", "object", one))
			}
		}
		return a
	}
	if q.wantsTable() {
		return &answer{status: 200, obj: table(k, items, revision, q.param("includeObject"), q.now)}
	}
	list := make([]any, 0, len(items))
	for _, o := range items {
		list = append(list, o)
	}
	return &answer{status: 200, obj: fieldsOf("kind", k.kind+"List", "apiVersion", k.apiVersion(),
		"metadata", fieldsOf("resourceVersion", revision), "items", list)}
}

// wantsTable reports whether the client's first acceptable form is the table
// kubectl prints from.
func (q *call) wantsTable() bool {
	first, _, _ := strings.Cut(q.r.Header.Get("Accept"), ",")
	first = strings.ReplaceAll(first, " ", "")
	return strings.HasPrefix(first, "application/json") && strings.Contains(first, "as=Table") && strings.Contains(first, "g=meta.k8s.io")
}

// --- selectors --------------------------------------------------------------

// selected is the list the request asked for, after its selectors.
func (q *call) selected(k *kindDef) ([]*object, *answer) {
	items := q.items(k, q.scope(k))
	var keep []func(*object) bool
	for _, term := range splitTop(q.param("fieldSelector")) {
		field, want, not, ok := equality(term)
		if !ok {
			return nil, badRequest(fmt.Sprintf("invalid field selector: %q", term))
		}
		if !selectable(k, field) {
			return nil, badRequest(fmt.Sprintf("Unable to find %q that match label selector %q, field selector %q: field label not supported: %s",
				k.group+"/"+k.version+", Resource="+k.plural, q.param("labelSelector"), q.param("fieldSelector"), field))
		}
		path := strings.Split(field, ".")
		keep = append(keep, func(o *object) bool {
			got := o.at(path[:len(path)-1]...).str(path[len(path)-1])
			return (got == want) != not
		})
	}
	for _, term := range splitTop(q.param("labelSelector")) {
		f, ok := labelTerm(term)
		if !ok {
			return nil, badRequest(fmt.Sprintf("unable to parse requirement: found '%s'", term))
		}
		keep = append(keep, f)
	}
	return slices.DeleteFunc(items, func(o *object) bool {
		for _, f := range keep {
			if !f(o) {
				return true
			}
		}
		return false
	}), nil
}

func selectable(k *kindDef, field string) bool {
	switch field {
	case "metadata.name":
		return true
	case "metadata.namespace":
		return k.namespaced
	case "spec.nodeName", "spec.restartPolicy", "spec.schedulerName", "spec.serviceAccountName", "status.phase", "status.podIP":
		return k.plural == "pods" || field == "status.phase" && k.plural == "namespaces"
	case "type", "reason":
		return k.plural == "secrets" && field == "type" || k.plural == "events"
	}
	return k.plural == "events" && strings.HasPrefix(field, "involvedObject.")
}

// splitTop cuts at the commas that are not inside parentheses.
func splitTop(s string) []string {
	var out []string
	depth, from := 0, 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' && depth == 0 {
			if t := strings.TrimSpace(s[from:i]); t != "" {
				out = append(out, t)
			}
			from = i + 1
			continue
		}
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
		}
	}
	return out
}

func equality(term string) (key, value string, not, ok bool) {
	if k, v, found := strings.Cut(term, "!="); found {
		return strings.TrimSpace(k), strings.TrimSpace(v), true, true
	}
	k, v, found := strings.Cut(term, "=")
	return strings.TrimSpace(k), strings.TrimSpace(strings.TrimPrefix(v, "=")), false, found
}

func labelTerm(term string) (func(*object) bool, bool) {
	value := func(o *object, k string) (string, bool) {
		l := o.at("metadata", "labels")
		if l == nil || !l.has(k) {
			return "", false
		}
		return l.str(k), true
	}
	if k, v, not, ok := equality(term); ok {
		return func(o *object) bool { got, has := value(o, k); return (has && got == v) != not }, true
	}
	if head, set, ok := strings.Cut(term, "("); ok && strings.HasSuffix(set, ")") {
		f := strings.Fields(head)
		if len(f) != 2 || f[1] != "in" && f[1] != "notin" {
			return nil, false
		}
		var vals []string
		for _, v := range strings.Split(strings.TrimSuffix(set, ")"), ",") {
			vals = append(vals, strings.TrimSpace(v))
		}
		return func(o *object) bool {
			got, has := value(o, f[0])
			return (has && slices.Contains(vals, got)) == (f[1] == "in")
		}, true
	}
	if k, ok := strings.CutPrefix(term, "!"); ok {
		return func(o *object) bool { _, has := value(o, strings.TrimSpace(k)); return !has }, true
	}
	if strings.ContainsAny(term, " ()") {
		return nil, false
	}
	return func(o *object) bool { _, has := value(o, term); return has }, true
}
