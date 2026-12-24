package k8spot

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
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
		return q.unserved()
	}
	if q.r.Method == http.MethodHead || k.verbs != nil && !slices.Contains(k.verbs, q.info.Verb) {
		return methodNotAllowed()
	}
	if types := []string{jsonType, yamlType, protobufType}; q.info.Subresource == "" && !q.accepts(types...) {
		if q.info.Verb == "list" || q.info.Verb == "watch" {
			types = append(types, jsonType+";stream=watch", protobufType+";stream=watch")
		}
		return notAcceptable(types...)
	}
	if k.namespaced != (q.info.Namespace != "") && !(k.plural == "namespaces") {
		// Every namespace at once can be read, and nothing else.
		if !k.namespaced {
			return q.unserved()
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
	if a := q.badOptions(); a != nil {
		return a
	}
	if k.kind == "ComponentStatus" {
		q.warnings = append(q.warnings, "v1 ComponentStatus is deprecated in v1.19+")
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

// badOptions refuses what the query may not say.
func (q *call) badOptions() *answer {
	kind := map[string]string{"create": "CreateOptions", "update": "UpdateOptions", "patch": "PatchOptions", "delete": "DeleteOptions", "deletecollection": "DeleteOptions"}[q.info.Verb]
	if v := q.param("dryRun"); kind != "" && v != "" && v != "All" {
		return invalid(&kindDef{kind: kind, group: "meta.k8s.io"}, "", cause{"dryRun", "FieldValueNotSupported",
			fmt.Sprintf(`Unsupported value: []string{%q}: supported values: "All"`, clip(v, 256))})
	}
	if v := q.param("resourceVersion"); kind == "" && v != "" {
		if _, err := strconv.ParseUint(v, 10, 64); err != nil {
			return failure(500, "", fmt.Sprintf("resourceVersion: Invalid value: %q: %s", clip(v, 256), clip(err.Error(), 256)), nil)
		}
	}
	return nil
}

func (q *call) nonResource() *answer {
	if q.r.Method != http.MethodGet && q.r.Method != http.MethodHead {
		return methodNotAllowed()
	}
	path := q.info.Path
	if a := q.health(); a != nil {
		return a
	}
	if path == "/openapi/v2" {
		return q.openapiV2()
	}
	if q.r.Method == http.MethodHead && path != "/" {
		return methodNotAllowed()
	}
	switch path {
	case "/version", "/version/":
		if !q.accepts(jsonType) {
			return notAcceptable(jsonType)
		}
		return &answer{status: 200, raw: true, obj: fieldsOf("major", "1", "minor", "28", "gitVersion", Version,
			"gitCommit", gitCommit, "gitTreeState", "clean", "buildDate", buildDate,
			"goVersion", "go1.20.8", "compiler", "gc", "platform", "linux/amd64")}
	case "/", "/index.html":
		return &answer{status: 200, raw: true, obj: fieldsOf("paths", real.list("paths"))}
	case "/.well-known/openid-configuration":
		return &answer{status: 200, header: map[string]string{"Content-Type": jsonType, "Cache-Control": "public, max-age=3600"},
			text: `{"issuer":"https://kubernetes.default.svc.cluster.local","jwks_uri":"https://` + nodeIP + `:6443/openid/v1/jwks","response_types_supported":["id_token"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}`}
	case "/openid/v1/jwks":
		return &answer{status: 200, header: map[string]string{"Content-Type": "application/jwk-set+json", "Cache-Control": "public, max-age=3600"}, text: q.e.cfg.Identity.keySet()}
	case "/openapi/v3":
		return openapiIndex()
	}
	if gv, ok := strings.CutPrefix(path, "/openapi/v3/"); ok {
		return openapiFor(gv)
	}
	if o := discovery(path); o != nil {
		if !q.accepts(jsonType, yamlType, protobufType) {
			a := notAcceptable(jsonType, yamlType, protobufType)
			if strings.Trim(path, "/") == "apis" { // another server's words: the aggregator's
				a.obj.set("message", "only the following media types are accepted: "+jsonType+", "+yamlType+", "+protobufType)
				a.obj.del("details")
			}
			return a
		}
		return &answer{status: 200, obj: o}
	}
	return q.unserved()
}

const (
	jsonType = "application/json"
	yamlType = "application/yaml"
)

// accepts reports whether the client takes any of the types. One it asked
// for that only a real server can write is answered in JSON.
func (q *call) accepts(types ...string) bool {
	header := strings.Join(q.r.Header.Values("Accept"), ",")
	if strings.TrimSpace(header) == "" {
		return true
	}
	for _, clause := range strings.Split(header, ",") {
		media, _, _ := strings.Cut(clause, ";")
		media = strings.ToLower(strings.TrimSpace(media))
		if media == "*/*" || media == "application/*" || slices.Contains(types, media) {
			return true
		}
	}
	return false
}

func notAcceptable(types ...string) *answer {
	return failure(406, "NotAcceptable", "406: Not Acceptable\n\nAvailable representations: "+strings.Join(types, ", "), &object{})
}

// unserved is the answer for a path nothing is at. Under a group that is
// served it is the API's, and elsewhere it is a plain page.
func (q *call) unserved() *answer {
	path := q.info.Path
	in := strings.HasPrefix(path, "/api/")
	for _, g := range apiGroups {
		in = in || strings.HasPrefix(path, "/apis/"+g.name+"/")
	}
	if !in {
		return notFoundPage()
	}
	return failure(404, "NotFound", "the server could not find the requested resource", &object{})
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
	for _, x := range q.e.store.of(q.Source, resource, q.now) {
		at[[2]string{x.key.ns, x.key.name}] = x.obj
	}
	gone := map[string]bool{}
	if k.namespaced {
		for _, x := range q.e.store.of(q.Source, "namespaces", q.now) {
			gone[x.key.name] = x.obj == nil
		}
	}
	var keys [][2]string
	for id, o := range at {
		if o != nil && (ns == "" || id[0] == ns) && !gone[id[0]] {
			keys = append(keys, id)
		}
	}
	if k.plural != "componentstatuses" { // asked of each in turn, and in that order
		slices.SortFunc(keys, func(a, b [2]string) int { return strings.Compare(a[0]+"/"+a[1], b[0]+"/"+b[1]) })
	}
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
	meta := fieldsOf("resourceVersion", revision)
	if k.plural == "componentstatuses" {
		meta = &object{}
	} else if q.info.Verb == "list" {
		if items, bad = q.page(items, meta); bad != nil {
			return bad
		}
	}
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
		t := table(k, items, revision, q.param("includeObject"), q.now)
		t.set("metadata", meta)
		return &answer{status: 200, obj: t}
	}
	list := make([]any, 0, len(items))
	for _, o := range items {
		list = append(list, o)
	}
	return &answer{status: 200, obj: fieldsOf("kind", k.kind+"List", "apiVersion", k.apiVersion(),
		"metadata", meta, "items", list)}
}

// page cuts a list to the client's limit, from where its last page ended.
func (q *call) page(items []*object, meta *object) ([]*object, *answer) {
	limit := int64(0)
	if v := q.param("limit"); v != "" {
		var err error
		if limit, err = strconv.ParseInt(v, 10, 64); err != nil {
			return nil, badRequest(clip(err.Error(), 256))
		}
	}
	at := func(o *object) string {
		m := o.at("metadata")
		if q.info.Namespace != "" || m.str("namespace") == "" {
			return m.str("name")
		}
		return m.str("namespace") + "/" + m.str("name")
	}
	type token struct {
		V     string `json:"v"`
		RV    int64  `json:"rv"`
		Start string `json:"start"`
	}
	if v := q.param("continue"); v != "" {
		var t token
		b, err := base64.RawURLEncoding.DecodeString(v)
		if err == nil {
			err = json.Unmarshal(b, &t)
		}
		if err != nil {
			return nil, badRequest("invalid continue token: continue key is not valid: " + clip(err.Error(), 256))
		}
		items = slices.DeleteFunc(items, func(o *object) bool { return at(o)+"\x00" <= t.Start })
	}
	if limit <= 0 || int64(len(items)) <= limit {
		return items, nil
	}
	rest := len(items) - int(limit)
	items = items[:limit]
	rv, _ := strconv.ParseInt(meta.str("resourceVersion"), 10, 64)
	b, _ := json.Marshal(token{"meta.k8s.io/v1", rv, at(items[limit-1]) + "\x00"})
	meta.set("continue", base64.RawURLEncoding.EncodeToString(b))
	if q.param("labelSelector") == "" && q.param("fieldSelector") == "" {
		meta.set("remainingItemCount", rest)
	}
	return items, nil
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
	for _, term := range strings.Split(q.param("fieldSelector"), ",") {
		if term = strings.TrimSpace(term); term == "" {
			continue
		}
		field, want, not, ok := equality(term)
		if !ok {
			return nil, badRequest(fmt.Sprintf("invalid field selector: %q", term))
		}
		if !selectable(k, field) {
			field = clip(field, 256)
			if slices.Contains([]string{"Pod", "Node", "ReplicationController", "Event", "Namespace", "Secret", "Service"}, k.kind) && k.group == "" {
				return nil, badRequest("field label not supported: " + field)
			}
			return nil, badRequest(fmt.Sprintf(`%q is not a known field selector: only "metadata.name", "metadata.namespace"`, field))
		}
		path := strings.Split(field, ".")
		keep = append(keep, func(o *object) bool {
			got := o.at(path[:len(path)-1]...).str(path[len(path)-1])
			return (got == want) != not
		})
	}
	labels, err := labelSelector(q.param("labelSelector"))
	if err != nil {
		return nil, badRequest(err.Error())
	}
	keep = append(keep, labels...)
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

func equality(term string) (key, value string, not, ok bool) {
	if k, v, found := strings.Cut(term, "!="); found {
		return strings.TrimSpace(k), strings.TrimSpace(v), true, true
	}
	k, v, found := strings.Cut(term, "=")
	return strings.TrimSpace(k), strings.TrimSpace(strings.TrimPrefix(v, "=")), false, found
}
