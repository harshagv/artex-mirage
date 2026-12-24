package k8spot

import (
	"encoding/hex"
	"encoding/json"
	"errors"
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
		// YAML is not read, and is not claimed to be. What the body was is
		// still in the record, with whatever plain text says about it.
		accepted := "application/json"
		if media != "application/yaml" {
			accepted += ", application/yaml, " + protobufType
		}
		a := failure(415, "UnsupportedMediaType", "the body of the request was in an unknown format - accepted media types include: "+accepted, nil)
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
	if q.info.Verb == "patch" && media != "application/apply-patch+yaml" {
		var m map[string]any
		err := json.Unmarshal(q.body, &m)
		o, err2 := decode(q.body)
		if err = errors.Join(err, err2); err != nil {
			first, _, _ := strings.Cut(err.Error(), "\n")
			return nil, badRequest("error decoding patch: " + first)
		}
		return o, nil
	}
	// Asked of the same struct the server asks it of, for the same words.
	var head struct {
		APIVersion string `json:"apiVersion,omitempty"`
		Kind       string `json:"kind,omitempty"`
	}
	err := json.Unmarshal(q.body, &head)
	o, err2 := decode(q.body)
	if err == nil {
		err = err2
	}
	if err != nil {
		return nil, badRequest(fmt.Sprintf("the object provided is unrecognized (must be of type %s): couldn't get version/kind; json parse error: %v (%s)", k.kind, err, summary(q.body)))
	}
	return o, nil
}

// summary is a body as the server quotes one it could not read.
func summary(b []byte) string {
	const most = 30
	more := ""
	if len(b) == 0 {
		return "<empty>"
	}
	if len(b) > most {
		b, more = b[:most], " ..."
	}
	if b[0] == '{' {
		return string(b) + more
	}
	return hex.EncodeToString(b) + more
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

func invalid(k *kindDef, name string, causes ...cause) *answer {
	d := details(name, k.group, k.kind)
	var list []any
	var said []string
	for _, c := range causes {
		list = append(list, fieldsOf("reason", c.reason, "message", c.message, "field", c.field))
		said = append(said, c.field+": "+c.message)
	}
	d.set("causes", list)
	text := strings.Join(said, ", ")
	if len(said) > 1 {
		text = "[" + text + "]"
	}
	return failure(422, "Invalid", fmt.Sprintf("%s %q is invalid: %s", qualify(k.kind, k.group), name, text), d)
}

// check reads an object sent whole: whether it is what the path says, and in
// a form the server can hold.
func (q *call) check(k *kindDef) (*object, *answer) {
	o, bad := q.parse(k)
	if bad != nil {
		return nil, bad
	}
	kind, version := or(o.str("kind"), k.kind), or(o.str("apiVersion"), k.apiVersion())
	short := version[strings.LastIndexByte(version, '/')+1:]
	unfit := func(why string) (*object, *answer) {
		return nil, q.deny(badRequest(fmt.Sprintf("%s in version %q cannot be handled as a %s: %s", kind, short, k.kind, why)), k, o)
	}
	if other := kindFor(version, kind); other == nil {
		return unfit(fmt.Sprintf("no kind %q is registered for version %q in scheme \"pkg/api/legacyscheme/scheme.go:30\"", kind, version))
	} else if other != k {
		internal := "core"
		if k.group != "" {
			internal, _, _ = strings.Cut(k.group, ".")
		}
		return unfit(fmt.Sprintf("converting (%s.%s) to (%s.%s): unknown conversion", short, kind, internal, k.kind))
	}
	if why := undecodable(k, o); why != "" {
		return unfit(why)
	}
	if bad := q.unknownFields(k, o); bad != nil {
		return nil, q.deny(bad, k, o)
	}
	m := child(o, "metadata")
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
	if n != "" {
		m.set("name", n)
	}
	return o, nil
}

// unknownFields takes out what the kind has no place for, and says so as the
// client asked: with a warning, unless it asked for less or for a refusal.
func (q *call) unknownFields(k *kindDef, o *object) *answer {
	names := unknown(k, o)
	if len(names) == 0 {
		return nil
	}
	switch q.param("fieldValidation") {
	case "Ignore":
	case "Strict":
		return badRequest(fmt.Sprintf("%s in version %q cannot be handled as a %s: strict decoding error: %s", k.kind, k.version, k.kind, strings.Join(names, ", ")))
	default:
		q.warnings = append(q.warnings, names[:min(len(names), 16)]...)
	}
	return nil
}

// admit is what stands between a readable object and the store: its
// namespace, and for a pod the account it would run as.
func (q *call) admit(k *kindDef, o *object) *answer {
	ns := q.scope(k)
	if ns == "" {
		return nil
	}
	namespaces := findResource("", "v1", "namespaces")
	if q.find(namespaces, "", ns) == nil {
		return notFound(namespaces, ns)
	}
	if k.kind != "Pod" {
		return nil
	}
	account := or(or(o.at("spec").str("serviceAccountName"), o.at("spec").str("serviceAccount")), "default")
	if q.find(findResource("", "v1", "serviceaccounts"), ns, account) == nil {
		n := or(name(o), "Unknown")
		return failure(403, "Forbidden", fmt.Sprintf("pods %q is forbidden: error looking up service account %s/%s: serviceaccount %q not found", n, ns, account, account), details(n, "", "pods"))
	}
	return nil
}

func (q *call) save(k *kindDef, o *object, name string) {
	if q.param("dryRun") != "" {
		return
	}
	q.e.store.put(key{q.Source, k.qualified(), q.scope(k), name}, o, int64(len(encode(o, false, false)))+512, q.now)
}

func (q *call) create(k *kindDef) *answer {
	o, bad := q.check(k)
	if bad != nil {
		return bad
	}
	if k.kind == "Binding" { // where a pod is to run: said to be done, and not kept
		return q.deny(&answer{status: 201, obj: fieldsOf("kind", "Status", "apiVersion", "v1", "metadata", &object{}, "status", "Success", "code", 201)}, k, o)
	}
	return q.store(k, o)
}

// store files a new object and answers with it.
func (q *call) store(k *kindDef, o *object) *answer {
	if bad := q.admit(k, o); bad != nil {
		return q.deny(bad, k, o)
	}
	ns, n := q.scope(k), name(o)
	o.del("kind")
	o.del("apiVersion")
	o.del("status")
	complete(k.kind, o)
	if k.kind == "Pod" {
		podDefaults(o.at("spec"), suffix(randomBytes(5), 5))
	}
	if wrong := validate(k, o, nil); wrong != nil {
		return q.deny(invalid(k, n, wrong...), k, o)
	}
	if q.find(k, ns, n) != nil {
		a := failure(409, "AlreadyExists", fmt.Sprintf("%s %q already exists", k.qualified(), n), details(n, k.group, k.plural))
		return q.deny(a, k, o)
	}
	old := o.at("metadata")
	meta := fieldsOf("name", n)
	if g := old.str("generateName"); g != "" {
		meta.set("generateName", g)
	}
	if ns != "" {
		meta.set("namespace", ns)
	}
	uid := uuid(randomBytes(16))
	meta.set("uid", uid)
	if q.param("dryRun") == "" { // what is not stored has no revision
		meta.set("resourceVersion", q.e.cluster.revision(q.now))
	}
	if generations[k.kind] {
		meta.set("generation", 1)
	}
	meta.set("creationTimestamp", stamp(q.now))
	for _, f := range []string{"labels", "annotations", "ownerReferences", "finalizers"} {
		if v := old.get(f); v != nil {
			meta.set(f, v)
		}
	}
	o.set("metadata", meta)
	switch k.kind {
	case "Pod":
		o.set("status", fieldsOf("phase", "Pending", "qosClass", "BestEffort"))
	case "Namespace":
		o.set("spec", fieldsOf("finalizers", words("kubernetes")))
		o.set("status", fieldsOf("phase", "Active"))
		if q.param("dryRun") == "" {
			q.furnish(n)
		}
	case "DaemonSet":
		child(meta, "annotations").set("deprecated.daemonset.template.generation", "1")
		o.set("status", fieldsOf("currentNumberScheduled", 0, "numberMisscheduled", 0, "desiredNumberScheduled", 0, "numberReady", 0))
	case "StatefulSet":
		o.set("status", fieldsOf("replicas", 0, "availableReplicas", 0))
	case "ReplicaSet", "ReplicationController":
		o.set("status", fieldsOf("replicas", 0))
	case "Job":
		q.jobLabels(o, uid)
		o.set("status", &object{})
	case "Deployment", "CronJob":
		o.set("status", &object{})
	case "Service":
		s := o.at("spec")
		if s.str("clusterIP") == "" && s.str("type") != "ExternalName" {
			b := randomBytes(3)
			ip := fmt.Sprintf("10.%d.%d.%d", 96+int(b[0])%16, b[1], 1+int(b[2])%254)
			s.set("clusterIP", ip)
			s.set("clusterIPs", words(ip))
		}
		if t := s.str("type"); t == "NodePort" || t == "LoadBalancer" {
			for _, p := range objects(s.list("ports")) {
				b := randomBytes(2)
				fill(p, "nodePort", 30000+(int(b[0])<<8|int(b[1]))%2768)
			}
		}
		arrange(s, serviceFields)
		o.set("status", fieldsOf("loadBalancer", &object{}))
	}
	if top := topFields(k); top != nil {
		arrange(o, top)
	}
	sortMaps(o)
	q.save(k, q.scheduled(k, o), n)
	return q.deny(&answer{status: 201, obj: single(k, o)}, k, o)
}

// scheduled is a new pod as the scheduler leaves it a moment later: on the
// one node there is, unless it asks for another. The answer to its creation
// is sent before that, and does not have it.
func (q *call) scheduled(k *kindDef, o *object) *object {
	spec := o.at("spec")
	if k.kind != "Pod" || spec.get("nodeName") != nil || spec.get("nodeSelector") != nil || spec.get("affinity") != nil || spec.str("schedulerName") != "default-scheduler" {
		return o
	}
	o = o.clone()
	o.at("spec").set("nodeName", q.e.cluster.hostname)
	arrange(o.at("spec"), podFields)
	o.at("metadata").set("resourceVersion", q.e.cluster.revision(q.now))
	o.set("status", fieldsOf("phase", "Pending", "conditions", []any{fieldsOf("type", "PodScheduled", "status", "True",
		"lastProbeTime", nil, "lastTransitionTime", stamp(q.now))}, "qosClass", o.at("status").str("qosClass")))
	return o
}

// jobLabels ties a job to the pods it would make.
func (q *call) jobLabels(o *object, uid string) {
	spec, n := o.at("spec"), name(o)
	if spec.get("selector") != nil {
		return // theirs, with manualSelector
	}
	for _, m := range []*object{o.at("metadata"), spec.at("template", "metadata")} {
		l := child(m, "labels")
		for _, f := range []field{{"batch.kubernetes.io/controller-uid", uid}, {"batch.kubernetes.io/job-name", n}, {"controller-uid", uid}, {"job-name", n}} {
			l.set(f.key, f.val)
		}
	}
	spec.set("selector", fieldsOf("matchLabels", fieldsOf("batch.kubernetes.io/controller-uid", uid)))
	arrange(spec, jobFields)
}

// furnish puts in a new namespace what the controller manager would have by
// the time anyone looks.
func (q *call) furnish(ns string) {
	meta := func(n string) *object {
		return fieldsOf("name", n, "namespace", ns, "uid", uuid(randomBytes(16)), "resourceVersion", q.e.cluster.revision(q.now), "creationTimestamp", stamp(q.now))
	}
	put := func(resource, n string, o *object) {
		q.e.store.put(key{q.Source, resource, ns, n}, o, int64(len(encode(o, false, false)))+512, q.now)
	}
	put("serviceaccounts", "default", fieldsOf("metadata", meta("default")))
	m := meta("kube-root-ca.crt")
	m.set("annotations", fieldsOf("kubernetes.io/description", rootCAText))
	put("configmaps", "kube-root-ca.crt", fieldsOf("metadata", m, "data", fieldsOf("ca.crt", string(q.e.cfg.Identity.caPEM))))
}

// change is PUT and PATCH.
func (q *call) change(k *kindDef) *answer {
	current := q.find(k, q.scope(k), q.info.Name)
	media, _, _ := mime.ParseMediaType(q.r.Header.Get("Content-Type"))
	apply := media == "application/apply-patch+yaml"
	if q.info.Verb == "patch" && !apply && !slices.Contains([]string{"application/json-patch+json", "application/merge-patch+json", "application/strategic-merge-patch+json"}, media) {
		return failure(415, "UnsupportedMediaType", "415: Unsupported Media Type", &object{})
	}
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
		return q.changed(k, current, o)
	}
	next := single(k, current.clone())
	if media == "application/json-patch+json" {
		v, err := decodeAny(q.body)
		ops, ok := v.([]any)
		if err == nil && !ok {
			err = fmt.Errorf("json: cannot unmarshal %s into Go value of type []handlers.jsonPatchOp", or(map[bool]string{true: "object"}[isObject(v)], jsonKind(v)))
		}
		if err != nil {
			return q.deny(badRequest("error decoding patch: "+err.Error()), k, nil)
		}
		if err := jsonPatch(next, ops); err != nil {
			return q.deny(failure(422, "Invalid", err.Error(), &object{}), k, next)
		}
	} else {
		patch, bad := q.parse(k)
		if bad != nil {
			return bad
		}
		if media == "application/strategic-merge-patch+json" {
			strategic(next, patch)
		} else {
			merge(next, patch)
		}
	}
	if why := undecodable(k, next); why != "" {
		return q.deny(badRequest(why), k, next)
	}
	if bad := q.unknownFields(k, next); bad != nil {
		return q.deny(bad, k, next)
	}
	return q.changed(k, current, next)
}

func isObject(v any) bool { _, ok := v.(*object); return ok }

// changed puts an object in the place of the one there, keeping what a client
// may not change whatever it sent.
func (q *call) changed(k *kindDef, current, o *object) *answer {
	o.del("kind")
	o.del("apiVersion")
	o.del("status")
	if s := current.get("status"); s != nil {
		o.set("status", clone(s))
	}
	was, sent := current.at("metadata"), child(o, "metadata")
	meta := &object{}
	for _, f := range was.fields {
		switch f.key {
		case "labels", "annotations", "ownerReferences", "finalizers":
		default:
			meta.set(f.key, f.val)
		}
	}
	for _, f := range []string{"labels", "annotations", "ownerReferences", "finalizers"} {
		if v := sent.get(f); v != nil {
			meta.set(f, v)
		}
	}
	o.set("metadata", meta)
	complete(k.kind, o)
	if wrong := validate(k, o, current); wrong != nil {
		return q.deny(invalid(k, q.info.Name, wrong...), k, o)
	}
	if top := topFields(k); top != nil {
		arrange(o, top)
	}
	if generations[k.kind] && !same(current.get("spec"), o.get("spec")) {
		meta.set("generation", integer(was.get("generation"))+1)
	}
	sortMaps(o)
	if !same(current, o) { // what changes nothing makes no revision
		meta.set("resourceVersion", q.e.cluster.revision(q.now))
	}
	q.save(k, o, q.info.Name)
	return q.deny(&answer{status: 200, obj: single(k, o)}, k, o)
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
	policy, bad := q.propagation()
	if bad != nil {
		return bad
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
		grace := 30
		if o.at("spec").str("nodeName") == "" {
			grace = 0 // nothing runs it, so nothing has to stop it
		}
		end(o, stamp(q.now.Add(time.Duration(grace)*time.Second)), grace)
		return q.deny(&answer{status: 200, obj: single(k, o)}, k, nil)
	case "Namespace":
		end(o, stamp(q.now), -1)
		o.set("status", fieldsOf("phase", "Terminating"))
		return q.deny(&answer{status: 200, obj: single(k, o)}, k, nil)
	case "Service", "ServiceAccount", "PersistentVolumeClaim", "PersistentVolume", "PodTemplate", "ResourceQuota":
		meta.set("resourceVersion", q.e.cluster.revision(q.now))
		return q.deny(&answer{status: 200, obj: single(k, o)}, k, nil)
	}
	if policy == "" && k.kind == "Job" {
		q.warnings = append(q.warnings, "child pods are preserved by default when jobs are deleted; set propagationPolicy=Background to remove them or set propagationPolicy=Orphan to suppress this warning")
		policy = "Orphan"
	}
	if last := map[string]string{"Orphan": "orphan", "Foreground": "foregroundDeletion"}[policy]; last != "" {
		// Something has to happen to what it owns before it can go.
		if generations[k.kind] {
			meta.set("generation", integer(meta.get("generation"))+1)
		}
		meta.set("resourceVersion", q.e.cluster.revision(q.now))
		end(o, stamp(q.now), 0)
		o.at("metadata").set("finalizers", words(last))
		return q.deny(&answer{status: 200, obj: single(k, o)}, k, nil)
	}
	d := details(q.info.Name, k.group, k.plural)
	d.set("uid", meta.str("uid"))
	return q.deny(&answer{status: 200, obj: fieldsOf("kind", "Status", "apiVersion", "v1", "metadata", &object{}, "status", "Success", "details", d)}, k, nil)
}

// propagation is what a deletion asks to be done with what the object owns.
func (q *call) propagation() (string, *answer) {
	policy := q.param("propagationPolicy")
	if policy == "" && len(q.body) > 0 {
		if o, err := decode(q.body); err == nil {
			policy = o.str("propagationPolicy")
		}
	}
	if !slices.Contains([]string{"", "Orphan", "Foreground", "Background"}, policy) {
		return "", invalid(&kindDef{kind: "DeleteOptions", group: "meta.k8s.io"}, "", cause{"propagationPolicy", "FieldValueNotSupported",
			fmt.Sprintf(`Unsupported value: %q: supported values: "Foreground", "Background", "Orphan", "nil"`, clip(policy, 256))})
	}
	return policy, nil
}

// end marks an object as going. grace is in seconds, or negative for none.
func end(o *object, at string, grace int) {
	meta := &object{}
	for _, f := range o.at("metadata").fields {
		meta.fields = append(meta.fields, f)
		if f.key == "creationTimestamp" {
			meta.set("deletionTimestamp", at)
			if grace >= 0 {
				meta.set("deletionGracePeriodSeconds", grace)
			}
		}
	}
	o.set("metadata", meta)
}

// --- subresources -----------------------------------------------------------

// kubeletError is what the API server says when the kubelet serves a
// certificate that was never approved: a common state, and one in which the
// node is ready, pods run, and nothing that goes through the kubelet works.
const kubeletError = "remote error: tls: internal error"

func (q *call) subresource(k *kindDef) *answer {
	sub := q.info.Subresource
	if !slices.Contains(k.subs, sub) {
		return q.unserved()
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
	// A pod nothing runs has no kubelet to ask.
	if k.kind == "Pod" && o.at("spec").str("nodeName") == "" {
		reason := map[string]string{"exec": "k8s_exec", "attach": "k8s_exec", "portforward": "k8s_port_forward"}[sub]
		switch {
		case sub == "log":
			return &answer{status: 204}
		case reason != "":
			detail["command"] = strings.Join(q.query["command"], " ")
			detail["ports"] = strings.Join(q.query["ports"], " ")
			return refused(badRequest("pod "+q.info.Name+" does not have a host assigned"), reason)
		}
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
		return invalid(&kindDef{group: "authentication.k8s.io", kind: "TokenRequest"}, "", cause{"spec.expirationSeconds", "FieldValueInvalid",
			fmt.Sprintf("Invalid value: %d: may not specify a duration less than 10 minutes", life)})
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
