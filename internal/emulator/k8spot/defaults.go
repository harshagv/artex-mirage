package k8spot

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// What the API server adds to an object, takes out of it and says is wrong
// with it, as v1.28.2 was seen to.

// podFields and containerFields are the fields of a pod and of a container in
// the order the API writes them, which is also every field they have.
var (
	podFields = strings.Fields(`volumes initContainers containers ephemeralContainers restartPolicy terminationGracePeriodSeconds
activeDeadlineSeconds dnsPolicy nodeSelector serviceAccountName serviceAccount automountServiceAccountToken nodeName hostNetwork hostPID
hostIPC shareProcessNamespace securityContext imagePullSecrets hostname subdomain affinity schedulerName tolerations hostAliases
priorityClassName priority dnsConfig readinessGates runtimeClassName enableServiceLinks preemptionPolicy overhead
topologySpreadConstraints setHostnameAsFQDN os hostUsers schedulingGates resourceClaims`)
	containerFields = strings.Fields(`name image command args workingDir ports envFrom env resources resizePolicy restartPolicy volumeMounts
volumeDevices livenessProbe readinessProbe startupProbe lifecycle terminationMessagePath terminationMessagePolicy imagePullPolicy
securityContext stdin stdinOnce tty targetContainerName`)
	serviceFields = strings.Fields(`ports selector clusterIP clusterIPs type externalIPs sessionAffinity loadBalancerIP
loadBalancerSourceRanges externalName externalTrafficPolicy healthCheckNodePort publishNotReadyAddresses sessionAffinityConfig
ipFamilies ipFamilyPolicy allocateLoadBalancerNodePorts loadBalancerClass internalTrafficPolicy`)
	workloadFields = strings.Fields(`replicas minReadySeconds schedule timeZone
startingDeadlineSeconds concurrencyPolicy suspend jobTemplate selector manualSelector template volumeClaimTemplates serviceName
podManagementPolicy strategy updateStrategy revisionHistoryLimit paused progressDeadlineSeconds successfulJobsHistoryLimit
failedJobsHistoryLimit persistentVolumeClaimRetentionPolicy ordinals`)
	jobFields = strings.Fields(`parallelism completions activeDeadlineSeconds podFailurePolicy backoffLimit selector manualSelector
template ttlSecondsAfterFinished completionMode suspend`)
)

// topFields are those of a kind itself, or nil for one whose fields this
// server does not know.
func topFields(k *kindDef) []string {
	name := k.kind
	if k.group != "" {
		first, _, _ := strings.Cut(k.group, ".")
		name = first + "." + name
	}
	fields, ok := schema[name]
	if !ok {
		return nil
	}
	out := []string{"kind", "apiVersion"}
	for _, f := range fields {
		out = append(out, f.name)
	}
	return append(out, "status")
}

// arrange puts an object's fields in the given order, and others after them.
func arrange(o *object, order []string) {
	if o == nil {
		return
	}
	at := func(f field) int {
		if i := slices.Index(order, f.key); i >= 0 {
			return i
		}
		return len(order)
	}
	slices.SortStableFunc(o.fields, func(a, b field) int { return at(a) - at(b) })
}

// fill sets what is missing.
func fill(o *object, kv ...any) {
	for _, f := range fieldsOf(kv...).fields {
		if o.get(f.key) == nil {
			o.set(f.key, f.val)
		}
	}
}

// mapFields are the fields that hold names of the client's choosing, which the
// server writes in the order of the alphabet.
var mapFields = map[string]bool{"labels": true, "annotations": true, "matchLabels": true, "nodeSelector": true, "data": true, "binaryData": true,
	"limits": true, "requests": true}

// sortMaps puts them in it, all the way down.
func sortMaps(v any) {
	switch v := v.(type) {
	case []any:
		for _, x := range v {
			sortMaps(x)
		}
	case *object:
		for _, f := range v.fields {
			if o, ok := f.val.(*object); ok && (mapFields[f.key] || f.key == "selector" && !o.hasAny("matchLabels", "matchExpressions")) {
				slices.SortStableFunc(o.fields, func(a, b field) int { return strings.Compare(a.key, b.key) })
				continue
			}
			sortMaps(f.val)
		}
	}
}

func (o *object) hasAny(keys ...string) bool {
	return o != nil && slices.ContainsFunc(keys, o.has)
}

// child is the object at a key, put there if it is missing.
func child(o *object, key string) *object {
	c, ok := o.get(key).(*object)
	if !ok {
		c = &object{}
		o.set(key, c)
	}
	return c
}

func objects(list []any) (out []*object) {
	for _, v := range list {
		if o, ok := v.(*object); ok {
			out = append(out, o)
		}
	}
	return out
}

// unknown removes the fields a kind does not have, and names them. Those of a
// pod and its containers are looked at wherever the kind keeps its pod.
func unknown(k *kindDef, o *object) (out []string) {
	drop := func(o *object, known []string, at string) {
		if o == nil || known == nil {
			return
		}
		o.fields = slices.DeleteFunc(o.fields, func(f field) bool {
			bad := !slices.Contains(known, f.key)
			if bad {
				out = append(out, fmt.Sprintf("unknown field %q", clip(at+f.key, 256)))
			}
			return bad
		})
	}
	drop(o, topFields(k), "")
	if spec := podSpecOf(k.kind, o); spec != nil {
		at := podPath(k.kind) + "."
		drop(spec, podFields, at)
		for _, list := range []string{"initContainers", "containers"} {
			for i, c := range spec.list(list) {
				c, _ := c.(*object)
				drop(c, containerFields, fmt.Sprintf("%s%s[%d].", at, list, i))
			}
		}
	}
	return out
}

func podPath(kind string) string {
	switch kind {
	case "Pod":
		return "spec"
	case "CronJob":
		return "spec.jobTemplate.spec.template.spec"
	}
	return "spec.template.spec"
}

// generations are the kinds whose metadata counts changes to their spec.
var generations = map[string]bool{"Deployment": true, "DaemonSet": true, "ReplicaSet": true, "StatefulSet": true, "ReplicationController": true,
	"Job": true, "CronJob": true, "Ingress": true, "NetworkPolicy": true, "PodDisruptionBudget": true, "CustomResourceDefinition": true,
	"MutatingWebhookConfiguration": true, "ValidatingWebhookConfiguration": true, "PriorityClass": true, "FlowSchema": true, "PriorityLevelConfiguration": true}

// complete adds what an object of a kind gets without asking. A pod gets
// more, from podDefaults.
func complete(kind string, o *object) {
	template := func(parent *object) {
		t := child(parent, "template")
		m := child(t, "metadata")
		m.del("creationTimestamp")
		m.setFirst("creationTimestamp", nil)
		arrange(t, []string{"metadata", "spec"})
		specDefaults(child(t, "spec"))
	}
	switch kind {
	case "Pod":
		specDefaults(child(o, "spec"))
		return
	case "Deployment", "DaemonSet", "ReplicaSet", "StatefulSet", "Job", "CronJob", "ReplicationController":
		spec := child(o, "spec")
		if kind != "CronJob" {
			template(spec)
		}
		rolling := func(kv ...any) *object { return fieldsOf("type", "RollingUpdate", "rollingUpdate", fieldsOf(kv...)) }
		switch kind {
		case "Deployment":
			fill(spec, "replicas", 1, "strategy", rolling("maxUnavailable", "25%", "maxSurge", "25%"), "revisionHistoryLimit", 10, "progressDeadlineSeconds", 600)
		case "DaemonSet":
			fill(spec, "updateStrategy", rolling("maxUnavailable", 1, "maxSurge", 0), "revisionHistoryLimit", 10)
		case "StatefulSet":
			fill(spec, "replicas", 1, "podManagementPolicy", "OrderedReady", "updateStrategy", rolling("partition", 0), "revisionHistoryLimit", 10,
				"persistentVolumeClaimRetentionPolicy", fieldsOf("whenDeleted", "Retain", "whenScaled", "Retain"))
		case "ReplicaSet", "ReplicationController":
			fill(spec, "replicas", 1)
		case "Job":
			fill(spec, "parallelism", 1, "completions", 1, "backoffLimit", 6, "completionMode", "NonIndexed", "suspend", false)
			arrange(spec, jobFields)
			return
		case "CronJob":
			fill(spec, "concurrencyPolicy", "Allow", "suspend", false, "successfulJobsHistoryLimit", 3, "failedJobsHistoryLimit", 1)
			job := child(spec, "jobTemplate")
			m := child(job, "metadata")
			m.del("creationTimestamp")
			m.setFirst("creationTimestamp", nil)
			template(child(job, "spec"))
			arrange(job.at("spec"), jobFields)
			arrange(job, []string{"metadata", "spec"})
		}
		arrange(spec, workloadFields)
	case "Service":
		spec, ok := o.get("spec").(*object)
		if !ok {
			return
		}
		for _, p := range objects(spec.list("ports")) {
			fill(p, "protocol", "TCP", "targetPort", p.get("port"))
			arrange(p, []string{"name", "protocol", "appProtocol", "port", "targetPort", "nodePort"})
		}
		fill(spec, "type", "ClusterIP", "sessionAffinity", "None")
		if t := spec.str("type"); t != "ExternalName" {
			fill(spec, "ipFamilies", words("IPv4"), "ipFamilyPolicy", "SingleStack", "internalTrafficPolicy", "Cluster")
			if t != "ClusterIP" {
				fill(spec, "externalTrafficPolicy", "Cluster")
			}
		}
		arrange(spec, serviceFields)
	case "Secret":
		if s, ok := o.get("stringData").(*object); ok {
			data := child(o, "data")
			for _, f := range s.fields {
				if v, ok := f.val.(string); ok {
					data.set(f.key, b64(v))
				}
			}
			o.del("stringData")
		}
		fill(o, "type", "Opaque")
	case "Namespace":
		m := child(o, "metadata")
		child(m, "labels").set("kubernetes.io/metadata.name", m.str("name"))
	case "RoleBinding", "ClusterRoleBinding":
		for _, s := range objects(o.list("subjects")) {
			if kind := s.str("kind"); kind == "User" || kind == "Group" {
				fill(s, "apiGroup", rbacGroup)
			}
			arrange(s, []string{"kind", "apiGroup", "name", "namespace"})
		}
		arrange(o.at("roleRef"), []string{"apiGroup", "kind", "name"})
	}
}

// specDefaults are those of a pod's specification, a template's too.
func specDefaults(spec *object) {
	host := spec.flag("hostNetwork")
	for _, list := range []string{"initContainers", "containers"} {
		for _, c := range objects(spec.list(list)) {
			policy := "IfNotPresent"
			if image := c.str("image"); strings.HasSuffix(image, ":latest") || !strings.Contains(image[strings.LastIndexByte(image, '/')+1:], ":") {
				policy = "Always"
			}
			for _, p := range objects(c.list("ports")) {
				fill(p, "protocol", "TCP")
				if host {
					fill(p, "hostPort", p.get("containerPort"))
				}
				arrange(p, []string{"name", "hostPort", "containerPort", "protocol", "hostIP"})
			}
			fill(c, "resources", &object{}, "terminationMessagePath", "/dev/termination-log", "terminationMessagePolicy", "File", "imagePullPolicy", policy)
			arrange(c, containerFields)
		}
	}
	for _, v := range objects(spec.list("volumes")) {
		if h, ok := v.get("hostPath").(*object); ok {
			fill(h, "type", "")
		}
		for _, source := range []string{"secret", "configMap", "projected", "downwardAPI"} {
			if s, ok := v.get(source).(*object); ok {
				fill(s, "defaultMode", 420)
			}
		}
	}
	fill(spec, "restartPolicy", "Always", "terminationGracePeriodSeconds", 30, "dnsPolicy", "ClusterFirst", "securityContext", &object{}, "schedulerName", "default-scheduler")
	if a := or(spec.str("serviceAccountName"), spec.str("serviceAccount")); a != "" {
		fill(spec, "serviceAccountName", a, "serviceAccount", a)
	}
	arrange(spec, podFields)
}

const tokenMount = "/var/run/secrets/kubernetes.io/serviceaccount"

// podDefaults are what admission adds to a pod: its account and the token it
// is given, how long it stays on a lost node, and its priority.
func podDefaults(spec *object, id string) {
	fill(spec, "serviceAccountName", "default")
	specDefaults(spec)
	if mount, set := spec.get("automountServiceAccountToken").(bool); mount || !set {
		volume := "kube-api-access-" + id
		used := false
		for _, list := range []string{"initContainers", "containers"} {
			for _, c := range objects(spec.list(list)) {
				mounts := c.list("volumeMounts")
				if slices.ContainsFunc(objects(mounts), func(m *object) bool { return m.str("mountPath") == tokenMount }) {
					continue
				}
				c.set("volumeMounts", append(slices.Clip(mounts), fieldsOf("name", volume, "readOnly", true, "mountPath", tokenMount)))
				arrange(c, containerFields)
				used = true
			}
		}
		if used {
			item := fieldsOf("path", "namespace", "fieldRef", fieldsOf("apiVersion", "v1", "fieldPath", "metadata.namespace"))
			spec.set("volumes", append(slices.Clip(spec.list("volumes")), fieldsOf("name", volume, "projected", fieldsOf("sources", []any{
				fieldsOf("serviceAccountToken", fieldsOf("expirationSeconds", 3607, "path", "token")),
				fieldsOf("configMap", fieldsOf("name", "kube-root-ca.crt", "items", []any{fieldsOf("key", "ca.crt", "path", "ca.crt")})),
				fieldsOf("downwardAPI", fieldsOf("items", []any{item}))}, "defaultMode", 420))))
		}
	}
	for _, key := range []string{"node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable"} {
		have := slices.ContainsFunc(objects(spec.list("tolerations")), func(t *object) bool {
			return (t.str("key") == key || t.str("key") == "" && t.str("operator") == "Exists") && (t.str("effect") == "" || t.str("effect") == "NoExecute")
		})
		if !have {
			spec.set("tolerations", append(slices.Clip(spec.list("tolerations")), fieldsOf("key", key, "operator", "Exists", "effect", "NoExecute", "tolerationSeconds", 300)))
		}
	}
	priority := map[string]int{"system-node-critical": 2000001000, "system-cluster-critical": 2000000000}[spec.str("priorityClassName")]
	fill(spec, "priority", priority, "enableServiceLinks", true, "preemptionPolicy", "PreemptLowerPriority")
	arrange(spec, podFields)
}

// cause is one thing wrong with an object.
type cause struct{ field, reason, message string }

func required(field string, more ...string) cause {
	return cause{field, "FieldValueRequired", strings.Join(append([]string{"Required value"}, more...), ": ")}
}

const badName = "a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character (e.g. 'example.com', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')"

// validate says what is wrong with a completed object. before is what it
// replaces, or nil.
func validate(k *kindDef, o, before *object) (out []cause) {
	n := name(o)
	switch {
	case n == "":
		out = append(out, required("metadata.name", "name or generateName is required"))
	case k.group != rbacGroup && (len(n) > 253 || !dns1123.MatchString(n)):
		out = append(out, cause{"metadata.name", "FieldValueInvalid", fmt.Sprintf("Invalid value: %q: %s", clip(n, 256), badName)})
	}
	spec := o.at("spec")
	if k.kind == "Service" && len(spec.list("ports")) == 0 && spec.str("type") != "ExternalName" && spec.str("clusterIP") != "None" {
		out = append(out, required("spec.ports"))
	}
	if k.kind == "Secret" {
		for _, key := range map[string][]string{"kubernetes.io/tls": {"tls.crt", "tls.key"}, "kubernetes.io/dockerconfigjson": {".dockerconfigjson"}}[o.str("type")] {
			if d := o.at("data"); d == nil || !d.has(key) {
				out = append(out, required("data["+key+"]"))
			}
		}
	}
	if !isWorkload(k.kind) {
		return out
	}
	switch k.kind {
	case "Deployment", "DaemonSet", "ReplicaSet", "StatefulSet":
		selector := spec.get("selector")
		if selector == nil {
			out = append(out, required("spec.selector"))
		}
		want, have := spec.at("selector", "matchLabels"), spec.at("template", "metadata", "labels")
		match := selector != nil
		if want != nil {
			for _, f := range want.fields {
				match = match && have.get(f.key) == f.val
			}
		}
		if !match {
			out = append(out, cause{"spec.template.metadata.labels", "FieldValueInvalid", "Invalid value: " + goMap(have) + ": `selector` does not match template `labels`"})
		}
	case "CronJob":
		if spec.str("schedule") == "" {
			out = append(out, required("spec.schedule"))
		}
	}
	at, pod := podPath(k.kind), podSpecOf(k.kind, o)
	if len(pod.list("containers")) == 0 {
		out = append(out, required(at+".containers"))
	}
	for _, list := range []string{"containers", "initContainers"} {
		for i, c := range objects(pod.list(list)) {
			for _, f := range []string{"name", "image"} {
				if c.str(f) == "" {
					out = append(out, required(fmt.Sprintf("%s.%s[%d].%s", at, list, i, f)))
				}
			}
		}
	}
	if (k.kind == "Job" || k.kind == "CronJob") && pod.str("restartPolicy") == "Always" {
		out = append(out, required(at+".restartPolicy", `valid values: "OnFailure", "Never"`))
	}
	if old := before.at("spec").get("selector"); old != nil && generations[k.kind] && spec.get("selector") == nil {
		out = append(out, cause{"spec.selector", "FieldValueInvalid", `Invalid value: "null": field is immutable`})
	}
	return out
}

// goMap is a map of strings as Go prints it, which is what the server says.
func goMap(o *object) string {
	if o == nil {
		return "map[string]string(nil)"
	}
	var pairs []string
	for _, f := range o.fields {
		pairs = append(pairs, fmt.Sprintf("%q:%q", f.key, fmt.Sprint(f.val)))
	}
	slices.Sort(pairs)
	return "map[string]string{" + strings.Join(pairs, ", ") + "}"
}

// undecodable is what the server's decoder would stop at, or "".
func undecodable(k *kindDef, o *object) string {
	if k.kind == "Secret" {
		for _, f := range o.at("data").keys() {
			s, ok := o.at("data").get(f).(string)
			if !ok && o.at("data").get(f) != nil {
				return "json: cannot unmarshal into Go struct field Secret.data of type []uint8"
			}
			if _, err := base64.StdEncoding.DecodeString(s); err != nil {
				return err.Error()
			}
		}
	}
	spec := podSpecOf(k.kind, o)
	for _, list := range []string{"initContainers", "containers"} {
		for _, c := range spec.list(list) {
			if _, ok := c.(*object); !ok {
				return fmt.Sprintf("json: cannot unmarshal %s into Go struct field PodSpec.%s.%s of type v1.Container", jsonKind(c), podPath(k.kind), list)
			}
		}
	}
	return ""
}

func jsonKind(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case json.Number, int:
		return "number"
	case bool:
		return "bool"
	case []any:
		return "array"
	}
	return "null"
}
