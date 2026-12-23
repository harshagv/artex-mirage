package k8spot

import (
	"fmt"
	"mime"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Everything here answers as a cluster that did what it was told. Nothing is
// done: an object is remembered for the address that sent it, and what was
// asked for is recorded as request.denied.

// podSpecOf is the pod an object would run, or nil.
func podSpecOf(kind string, o *object) *object {
	switch kind {
	case "Pod":
		return o.at("spec")
	case "CronJob":
		return o.at("spec", "jobTemplate", "spec", "template", "spec")
	case "Deployment", "DaemonSet", "ReplicaSet", "StatefulSet", "Job", "ReplicationController":
		return o.at("spec", "template", "spec")
	}
	return nil
}

func isWorkload(kind string) bool {
	switch kind {
	case "Pod", "CronJob", "Deployment", "DaemonSet", "ReplicaSet", "StatefulSet", "Job", "ReplicationController":
		return true
	}
	return false
}

// inspect describes a pod: what it would run, and each way it reaches for
// the host.
func inspect(spec *object) map[string]string {
	var images, commands, escapes []string
	add := func(s string) {
		if !slices.Contains(escapes, s) {
			escapes = append(escapes, s)
		}
	}
	for _, f := range []string{"hostPID", "hostIPC"} {
		if spec.flag(f) {
			add(f)
		}
	}
	for _, list := range []string{"initContainers", "containers", "ephemeralContainers"} {
		for _, c := range spec.list(list) {
			c, _ := c.(*object)
			images = append(images, c.str("image"))
			var argv []string
			for _, a := range append(slices.Clone(c.list("command")), c.list("args")...) {
				argv = append(argv, fmt.Sprint(a))
			}
			if len(argv) > 0 {
				commands = append(commands, strings.Join(argv, " "))
			}
			sc := c.at("securityContext")
			if sc.flag("privileged") {
				add("privileged")
			}
			for _, capability := range sc.at("capabilities").list("add") {
				name, _ := capability.(string)
				name = strings.TrimPrefix(strings.ToUpper(name), "CAP_")
				switch name {
				case "ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "DAC_READ_SEARCH", "BPF":
					add("capability:" + name)
				}
			}
		}
	}
	for _, v := range spec.list("volumes") {
		v, _ := v.(*object)
		if h := v.at("hostPath"); h != nil {
			add("hostPath:" + h.str("path"))
		}
	}
	d := map[string]string{"images": strings.Join(images, " "), "commands": strings.Join(commands, "\n"), "escape": strings.Join(escapes, " ")}
	if spec.flag("hostNetwork") {
		d["host_network"] = "true"
	}
	return d
}

// deny marks an answer with what was asked for and not done.
func (q *call) deny(a *answer, k *kindDef, o *object) *answer {
	a.detail = map[string]string{"verb": q.info.Verb, "resource": k.qualified(), "namespace": q.info.Namespace, "name": q.info.Name}
	if n := name(o); n != "" {
		a.detail["name"] = n
	}
	switch {
	case q.info.Verb == "delete" || q.info.Verb == "deletecollection":
		a.denied = []string{"k8s_delete"}
	case isWorkload(k.kind):
		a.denied = []string{"k8s_deploy_container"}
		if k.kind == "Job" || k.kind == "CronJob" {
			a.denied = append(a.denied, "k8s_job")
			a.detail["schedule"] = o.at("spec").str("schedule")
		}
		if spec := podSpecOf(k.kind, o); spec != nil {
			for key, v := range inspect(spec) {
				a.detail[key] = v
			}
		}
		if a.detail["escape"] != "" {
			a.denied = append(a.denied, "k8s_host_escape")
		}
	case k.group == rbacGroup:
		a.denied = []string{"k8s_rbac_write"}
		if ref := o.at("roleRef"); ref != nil {
			a.detail["role"] = ref.str("kind") + "/" + ref.str("name")
			var who []string
			for _, s := range o.list("subjects") {
				s, _ := s.(*object)
				who = append(who, strings.TrimLeft(s.str("kind")+":"+s.str("namespace")+"/"+s.str("name"), "/"))
			}
			a.detail["subjects"] = strings.Join(who, " ")
		}
	default:
		a.denied = []string{"k8s_write"}
	}
	return a
}

const protobufType = "application/vnd.kubernetes.protobuf"

// classify records what a refused write was for, so that an attempt says as
// much as one that seemed to work.
func (q *call) classify(a *answer) {
	k := findResource(q.info.Group, q.info.Version, q.info.Resource)
	if a.status < 400 || a.denied != nil || k == nil || k.reviewOnly {
		return
	}
	switch q.info.Subresource {
	case "":
		switch q.info.Verb {
		case "create", "update", "patch", "delete", "deletecollection":
			o, _ := q.parse(k)
			q.deny(a, k, o)
		}
		return
	case "exec", "attach":
		a.denied = []string{"k8s_exec"}
	case "portforward":
		a.denied = []string{"k8s_port_forward"}
	case "proxy":
		a.denied = []string{"k8s_proxy_not_dialed"}
	case "token":
		a.denied = []string{"k8s_token_request"}
	default:
		return
	}
	a.detail = map[string]string{"verb": q.info.Verb, "resource": k.qualified() + "/" + q.info.Subresource, "namespace": q.info.Namespace, "name": q.info.Name,
		"command": strings.Join(q.query["command"], " ")}
}

// parse reads the body as an object of a kind, or says what is wrong.
func (q *call) parse(k *kindDef) (*object, *answer) {
	media, _, _ := mime.ParseMediaType(q.r.Header.Get("Content-Type"))
	switch media {
	case "", "application/json", "application/merge-patch+json", "application/strategic-merge-patch+json", "application/apply-patch+yaml":
	case protobufType:
		o, unread, err := decodeProto(q.body)
		if err != nil {
			return nil, badRequest(fmt.Sprintf("the object provided is unrecognized (must be of type %s): %v", k.kind, err))
		}
		// Recorded as the JSON it stands for: the bytes are in the hash.
		q.decoded, q.unread = string(encode(o, false, false)), strings.Join(unread, " ")
		return o, nil
	default:
		// YAML is not read. What the body was is still in the
		// record, with whatever plain text says about it.
		a := failure(415, "UnsupportedMediaType", "the body of the request was in an unknown format - accepted media types include: application/json", &object{})
		if isWorkload(k.kind) {
			a.denied = []string{"k8s_deploy_container"}
			a.detail = map[string]string{"unread_format": or(media, "unknown"), "resource": k.qualified(), "namespace": q.info.Namespace}
			if e := scanText(string(q.body)); e != "" {
				a.denied = append(a.denied, "k8s_host_escape")
				a.detail["escape"] = e
			}
		}
		return nil, a
	}
	o, err := decode(q.body)
	if err != nil {
		return nil, badRequest(fmt.Sprintf("the object provided is unrecognized (must be of type %s): couldn't get version/kind; json parse error: %v", k.kind, err))
	}
	return o, nil
}

// scanText looks for the same reaches for the host in YAML, line by line.
func scanText(s string) string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimLeft(strings.TrimSpace(line), "- ")
		key, v, ok := strings.Cut(line, ":")
		if v = strings.TrimSpace(v); !ok {
			continue
		}
		switch {
		case (key == "privileged" || key == "hostPID" || key == "hostIPC") && v == "true":
			out = append(out, key)
		case key == "hostPath":
			out = append(out, key)
		}
	}
	return strings.Join(out, " ")
}

var dns1123 = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)

func invalid(k *kindDef, name, field, reason, message string) *answer {
	d := details(name, k.group, k.kind)
	short := strings.SplitN(message, ":", 2)[0]
	d.set("causes", []any{fieldsOf("reason", reason, "message", short, "field", field)})
	return failure(422, "Invalid", fmt.Sprintf("%s %q is invalid: %s: %s", qualify(k.kind, k.group), name, field, message), d)
}

// check reads and validates an object sent whole.
func (q *call) check(k *kindDef) (*object, *answer) {
	o, bad := q.parse(k)
	if bad != nil {
		return nil, bad
	}
	kind, version := o.str("kind"), o.str("apiVersion")
	switch {
	case kind == "":
		return nil, badRequest(fmt.Sprintf("Object 'Kind' is missing in '%s'", clip(string(q.body), 512)))
	case kind != k.kind || version != k.apiVersion():
		return nil, badRequest(fmt.Sprintf("%s in version %q cannot be handled as a %s: no kind %q is registered for version %q", kind, version, k.kind, kind, version))
	}
	m, ok := o.get("metadata").(*object)
	if !ok {
		m = &object{}
		o.set("metadata", m)
	}
	if ns := m.str("namespace"); k.namespaced && ns != "" && ns != q.info.Namespace {
		return nil, badRequest("the namespace of the provided object does not match the namespace sent on the request")
	}
	n := m.str("name")
	if g := m.str("generateName"); n == "" && g != "" && q.info.Verb == "create" {
		n = g + suffix(randomBytes(5), 5)
	}
	if q.info.Name != "" {
		if n != "" && n != q.info.Name {
			return nil, badRequest(fmt.Sprintf("the name of the object (%s) does not match the name on the URL (%s)", n, q.info.Name))
		}
		n = q.info.Name
	}
	if n == "" {
		return nil, invalid(k, "", "metadata.name", "FieldValueRequired", "Required value: name or generateName is required")
	}
	if k.group != rbacGroup && (len(n) > 253 || !dns1123.MatchString(n)) {
		return nil, invalid(k, n, "metadata.name", "FieldValueInvalid", fmt.Sprintf("Invalid value: %q: a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character (e.g. 'example.com', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')", n))
	}
	m.set("name", n)
	if isWorkload(k.kind) {
		path := map[string]string{"Pod": "spec", "CronJob": "spec.jobTemplate.spec.template.spec"}[k.kind]
		path = or(path, "spec.template.spec")
		spec := podSpecOf(k.kind, o)
		if len(spec.list("containers")) == 0 {
			return nil, invalid(k, n, path+".containers", "FieldValueRequired", "Required value")
		}
		for i, c := range spec.list("containers") {
			c, ok := c.(*object)
			at := fmt.Sprintf("%s.containers[%d]", path, i)
			switch {
			case !ok:
				return nil, badRequest(fmt.Sprintf("%s in version %q cannot be handled as a %s: json: cannot unmarshal into Go struct field PodSpec.%s of type v1.Container", kind, version, kind, at))
			case c.str("name") == "":
				return nil, invalid(k, n, at+".name", "FieldValueRequired", "Required value")
			case c.str("image") == "":
				return nil, invalid(k, n, at+".image", "FieldValueRequired", "Required value")
			}
		}
	}
	return o, nil
}

func (q *call) save(k *kindDef, o *object, name string) {
	if q.param("dryRun") != "" {
		return
	}
	q.e.store.put(key{q.source, k.qualified(), q.scope(k), name}, o, int64(len(q.body))+512, q.now)
}

func (q *call) create(k *kindDef) *answer {
	o, bad := q.check(k)
	if bad != nil {
		return bad
	}
	return q.store(k, o)
}

// store files a new object and answers with it.
func (q *call) store(k *kindDef, o *object) *answer {
	ns, n := q.scope(k), name(o)
	if ns != "" && q.find(findResource("", "v1", "namespaces"), "", ns) == nil {
		return notFound(findResource("", "v1", "namespaces"), ns)
	}
	if q.find(k, ns, n) != nil {
		a := failure(409, "AlreadyExists", fmt.Sprintf("%s %q already exists", k.qualified(), n), details(n, k.group, k.plural))
		return q.deny(a, k, o)
	}
	o.del("kind")
	o.del("apiVersion")
	old := o.at("metadata")
	meta := fieldsOf("name", n)
	if g := old.str("generateName"); g != "" {
		meta.set("generateName", g)
	}
	if ns != "" {
		meta.set("namespace", ns)
	}
	meta.set("uid", uuid(randomBytes(16)))
	meta.set("resourceVersion", q.e.cluster.revision(q.now))
	if s := o.get("spec"); s != nil && k.kind != "Pod" {
		meta.set("generation", 1)
	}
	meta.set("creationTimestamp", stamp(q.now))
	for _, f := range []string{"labels", "annotations", "ownerReferences", "finalizers"} {
		if v := old.get(f); v != nil {
			meta.set(f, v)
		}
	}
	o.set("metadata", meta)
	o.del("status")
	switch k.kind {
	case "Pod":
		defaults(o.at("spec"))
		o.set("status", fieldsOf("phase", "Pending", "qosClass", "BestEffort"))
	case "Namespace":
		o.set("spec", fieldsOf("finalizers", words("kubernetes")))
		o.set("status", fieldsOf("phase", "Active"))
	case "DaemonSet":
		o.set("status", fieldsOf("currentNumberScheduled", 0, "numberMisscheduled", 0, "desiredNumberScheduled", 0, "numberReady", 0))
	case "Deployment", "StatefulSet", "ReplicaSet", "Job", "CronJob", "ReplicationController":
		if s := o.at("spec"); k.kind == "Deployment" && s.get("replicas") == nil {
			s.setFirst("replicas", 1)
		}
		o.set("status", &object{})
	case "Service":
		s, ok := o.get("spec").(*object)
		if !ok {
			return q.deny(invalid(k, n, "spec.ports", "FieldValueRequired", "Required value"), k, o)
		}
		if s.str("clusterIP") == "" {
			b := randomBytes(2)
			ip := fmt.Sprintf("10.%d.%d.%d", 96+int(b[0])%16, b[0], 1+int(b[1])%254)
			s.set("clusterIP", ip)
			s.set("clusterIPs", words(ip))
		}
		if s.str("type") == "" {
			s.set("type", "ClusterIP")
		}
		o.set("status", fieldsOf("loadBalancer", &object{}))
	}
	q.save(k, o, n)
	return q.deny(&answer{status: 201, obj: single(k, o)}, k, o)
}

// defaults fills in what the API server fills in on a pod.
func defaults(spec *object) {
	for _, c := range spec.list("containers") {
		c, _ := c.(*object)
		for _, f := range []field{{"resources", &object{}}, {"terminationMessagePath", "/dev/termination-log"}, {"terminationMessagePolicy", "File"}} {
			if !c.has(f.key) {
				c.set(f.key, f.val)
			}
		}
		if c.str("imagePullPolicy") == "" {
			policy := "IfNotPresent"
			if image := c.str("image"); strings.HasSuffix(image, ":latest") || !strings.Contains(image[strings.LastIndexByte(image, '/')+1:], ":") {
				policy = "Always"
			}
			c.set("imagePullPolicy", policy)
		}
	}
	for _, f := range []field{{"restartPolicy", "Always"}, {"terminationGracePeriodSeconds", 30}, {"dnsPolicy", "ClusterFirst"},
		{"serviceAccountName", "default"}, {"serviceAccount", "default"}, {"securityContext", &object{}}, {"schedulerName", "default-scheduler"},
		{"tolerations", []any{
			fieldsOf("key", "node.kubernetes.io/not-ready", "operator", "Exists", "effect", "NoExecute", "tolerationSeconds", 300),
			fieldsOf("key", "node.kubernetes.io/unreachable", "operator", "Exists", "effect", "NoExecute", "tolerationSeconds", 300)}},
		{"priority", 0}, {"enableServiceLinks", true}, {"preemptionPolicy", "PreemptLowerPriority"}} {
		if !spec.has(f.key) {
			spec.set(f.key, f.val)
		}
	}
}

// change is PUT and PATCH.
func (q *call) change(k *kindDef) *answer {
	current := q.find(k, q.scope(k), q.info.Name)
	media, _, _ := mime.ParseMediaType(q.r.Header.Get("Content-Type"))
	apply := media == "application/apply-patch+yaml"
	if current == nil && !apply {
		return notFound(k, q.info.Name)
	}
	if q.info.Verb == "update" || current == nil {
		o, bad := q.check(k)
		if bad != nil {
			return bad
		}
		if current == nil {
			return q.store(k, o)
		}
		o.del("kind")
		o.del("apiVersion")
		meta := current.at("metadata").clone()
		for _, f := range []string{"labels", "annotations"} {
			meta.del(f)
			if v := o.at("metadata").get(f); v != nil {
				meta.set(f, v)
			}
		}
		o.set("metadata", meta)
		if s := current.get("status"); s != nil {
			o.set("status", clone(s))
		}
		return q.changed(k, o, o)
	}
	next := current.clone()
	if media == "application/json-patch+json" {
		// Recorded whole, and not applied.
		return q.changed(k, next, next)
	}
	patch, bad := q.parse(k)
	if bad != nil {
		return bad
	}
	for _, f := range []string{"kind", "apiVersion", "status"} {
		patch.del(f)
	}
	merge(next, patch)
	// What a client may not change stays, whatever the patch did to it.
	meta, ok := next.get("metadata").(*object)
	if !ok {
		meta = current.at("metadata").clone()
		next.set("metadata", meta)
	}
	for _, f := range []string{"name", "namespace", "uid", "creationTimestamp"} {
		if v := current.at("metadata").get(f); v != nil {
			meta.set(f, v)
		}
	}
	return q.changed(k, next, next)
}

func (q *call) changed(k *kindDef, o, seen *object) *answer {
	o.at("metadata").set("resourceVersion", q.e.cluster.revision(q.now))
	q.save(k, o, q.info.Name)
	return q.deny(&answer{status: 200, obj: single(k, o)}, k, seen)
}

func (q *call) remove(k *kindDef) *answer {
	var gone []*object
	if q.info.Verb == "delete" {
		o := q.find(k, q.scope(k), q.info.Name)
		if o == nil {
			return notFound(k, q.info.Name)
		}
		gone = []*object{o}
	} else {
		var bad *answer
		if gone, bad = q.selected(k); bad != nil {
			return bad
		}
	}
	if k.plural == "namespaces" && slices.Contains([]string{"default", "kube-system", "kube-public"}, q.info.Name) {
		return q.deny(failure(403, "Forbidden", fmt.Sprintf("namespaces %q is forbidden: this namespace may not be deleted", q.info.Name),
			details(q.info.Name, "", "namespaces")), k, nil)
	}
	list := []any{}
	for _, o := range gone {
		q.save(k, nil, name(o))
		list = append(list, o)
	}
	if q.info.Verb == "deletecollection" {
		return q.deny(&answer{status: 200, obj: fieldsOf("kind", k.kind+"List", "apiVersion", k.apiVersion(),
			"metadata", fieldsOf("resourceVersion", q.e.cluster.revision(q.now)), "items", list)}, k, nil)
	}
	o := gone[0].clone()
	meta := o.at("metadata")
	switch k.kind {
	case "Pod":
		meta.set("deletionTimestamp", stamp(q.now.Add(30*time.Second)))
		meta.set("deletionGracePeriodSeconds", 30)
		return q.deny(&answer{status: 200, obj: single(k, o)}, k, nil)
	case "Namespace":
		meta.set("deletionTimestamp", stamp(q.now))
		o.set("status", fieldsOf("phase", "Terminating"))
		return q.deny(&answer{status: 200, obj: single(k, o)}, k, nil)
	}
	d := details(q.info.Name, k.group, k.plural)
	d.set("uid", meta.str("uid"))
	return q.deny(&answer{status: 200, obj: fieldsOf("kind", "Status", "apiVersion", "v1", "metadata", &object{}, "status", "Success", "details", d)}, k, nil)
}

// --- subresources -----------------------------------------------------------

// kubeletError is what the API server says when the kubelet serves a
// certificate that was never approved: a common state, and one in which the
// node is ready, pods run, and nothing that goes through the kubelet works.
const kubeletError = "remote error: tls: internal error"

func (q *call) subresource(k *kindDef) *answer {
	sub := q.info.Subresource
	if !slices.Contains(k.subs, sub) {
		return notFoundPage()
	}
	o := q.find(k, q.scope(k), q.info.Name)
	if o == nil {
		return notFound(k, q.info.Name)
	}
	detail := map[string]string{"verb": q.info.Verb, "resource": k.qualified() + "/" + sub, "namespace": q.info.Namespace, "name": q.info.Name}
	refused := func(a *answer, reason string) *answer {
		a.denied, a.detail = []string{reason}, detail
		return a
	}
	switch sub {
	case "exec", "attach":
		detail["command"] = strings.Join(q.query["command"], " ")
		detail["container"] = q.param("container")
		detail["tty"] = q.param("tty")
		return refused(failure(500, "", "error dialing backend: "+kubeletError, nil), "k8s_exec")
	case "portforward":
		detail["ports"] = strings.Join(q.query["ports"], " ")
		return refused(failure(500, "", "error dialing backend: "+kubeletError, nil), "k8s_port_forward")
	case "proxy":
		detail["path"] = "/" + q.info.Rest
		message := "error trying to reach service: " + kubeletError
		if k.plural != "nodes" {
			message = "error trying to reach service: dial tcp 10.244.0.21:8080: connect: connection refused"
		}
		return refused(failure(503, "ServiceUnavailable", message, nil), "k8s_proxy_not_dialed")
	case "log":
		container := q.param("container")
		if container == "" {
			names, _ := containersOf(o.at("spec"))
			container, _, _ = strings.Cut(names, ",")
		}
		return failure(500, "", fmt.Sprintf("Get \"https://%s:10250/containerLogs/%s/%s/%s\": %s", nodeIP, q.info.Namespace, q.info.Name, container, kubeletError), nil)
	case "token":
		if q.info.Verb != "create" {
			return methodNotAllowed()
		}
		return q.issueToken(o, detail)
	case "scale":
		return q.scale(k, o)
	}
	if q.info.Verb == "get" {
		return &answer{status: 200, obj: single(k, o)}
	}
	if q.info.Verb == "create" { // eviction, binding
		return refused(&answer{status: 201, obj: fieldsOf("kind", "Status", "apiVersion", "v1", "metadata", &object{}, "status", "Success", "code", 201)}, "k8s_write")
	}
	// ephemeralcontainers is a way to run something in a pod that is there.
	if sub == "ephemeralcontainers" {
		seen := &object{}
		if patch, bad := q.parse(k); bad == nil {
			seen = patch
		}
		seen.set("metadata", o.at("metadata"))
		return q.deny(&answer{status: 200, obj: single(k, o)}, k, seen)
	}
	return refused(&answer{status: 200, obj: single(k, o)}, "k8s_write")
}

func (q *call) scale(k *kindDef, o *object) *answer {
	spec, m := o.at("spec"), o.at("metadata")
	want, a := replicas(spec), &answer{status: 200}
	if q.info.Verb != "get" {
		body, bad := q.parse(k)
		if bad != nil {
			return bad
		}
		if v := body.at("spec").get("replicas"); v != nil && spec != nil {
			next := o.clone()
			next.at("spec").set("replicas", v)
			want = integer(v)
			q.save(k, next, q.info.Name)
		}
		a.denied = []string{"k8s_write"}
		a.detail = map[string]string{"verb": q.info.Verb, "resource": k.qualified() + "/scale", "namespace": q.info.Namespace, "name": q.info.Name}
	}
	meta := fieldsOf("name", q.info.Name, "namespace", q.info.Namespace, "uid", m.str("uid"), "resourceVersion", m.str("resourceVersion"), "creationTimestamp", m.str("creationTimestamp"))
	a.obj = fieldsOf("kind", "Scale", "apiVersion", "autoscaling/v1", "metadata", meta, "spec", fieldsOf("replicas", want),
		"status", fieldsOf("replicas", integer(o.at("status").get("replicas")), "selector", labels(spec.at("selector", "matchLabels"))))
	return a
}

// issueToken answers a TokenRequest with a token this cluster accepts, and
// so will recognise when it comes back.
func (q *call) issueToken(o *object, detail map[string]string) *answer {
	body, bad := q.parse(findResource("", "v1", "serviceaccounts"))
	if bad != nil {
		return bad
	}
	life := int64(integer(body.at("spec").get("expirationSeconds")))
	if life == 0 {
		life = 3600
	}
	if life < 600 {
		return invalid(&kindDef{group: "authentication.k8s.io", kind: "TokenRequest"}, "", "spec.expirationSeconds", "FieldValueInvalid",
			fmt.Sprintf("Invalid value: %d: may not specify a duration less than 10 minutes", life))
	}
	life = min(life, 1<<32)
	ns, n := q.info.Namespace, q.info.Name
	const issuer = "https://kubernetes.default.svc.cluster.local"
	audience := []string{}
	for _, a := range body.at("spec").list("audiences") {
		if s, ok := a.(string); ok {
			audience = append(audience, s)
		}
	}
	if len(audience) == 0 {
		audience = []string{issuer}
	}
	expires := q.now.Add(time.Duration(life) * time.Second)
	c := claims{Audience: audience, Expiry: expires.Unix(), IssuedAt: q.now.Unix(), NotBefore: q.now.Unix(), Issuer: issuer,
		Subject: "system:serviceaccount:" + ns + ":" + n, Kubernetes: &boundClaims{Namespace: ns}}
	c.Kubernetes.ServiceAccount.Name, c.Kubernetes.ServiceAccount.UID = n, o.at("metadata").str("uid")
	token, err := q.e.cfg.Identity.sign(c)
	if err != nil {
		return failure(500, "InternalError", "Internal error occurred: failed to generate token", nil)
	}
	detail["token_sha256"] = hash([]byte(token))
	return &answer{status: 201, denied: []string{"k8s_token_request"}, detail: detail, obj: fieldsOf(
		"kind", "TokenRequest", "apiVersion", "authentication.k8s.io/v1",
		"metadata", fieldsOf("name", n, "namespace", ns, "creationTimestamp", stamp(q.now)),
		"spec", fieldsOf("audiences", words(audience...), "expirationSeconds", int(life), "boundObjectRef", nil),
		"status", fieldsOf("token", token, "expirationTimestamp", stamp(expires)))}
}
