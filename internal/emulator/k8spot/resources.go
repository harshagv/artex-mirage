package k8spot

import "strings"

// kindDef is one resource the API serves.
type kindDef struct {
	group, version string
	plural, kind   string
	singular       string
	namespaced     bool
	short          []string
	all            bool // in the category "all"
	subs           []string
	reviewOnly     bool     // create only: the *Review kinds
	verbs          []string // the only ones served, where not all are
}

func (k *kindDef) apiVersion() string {
	if k.group == "" {
		return k.version
	}
	return k.group + "/" + k.version
}

// qualified is how the API names the resource in a message: deployments.apps.
func (k *kindDef) qualified() string { return qualify(k.plural, k.group) }

func qualify(resource, group string) string {
	if group == "" {
		return resource
	}
	return resource + "." + group
}

// apiGroups are the named groups of a kubeadm 1.28 cluster, in the order
// /apis lists them, each with its versions, the preferred one first.
var apiGroups = []struct {
	name     string
	versions []string
}{
	{"apiregistration.k8s.io", []string{"v1"}},
	{"apps", []string{"v1"}},
	{"events.k8s.io", []string{"v1"}},
	{"authentication.k8s.io", []string{"v1"}},
	{"authorization.k8s.io", []string{"v1"}},
	{"autoscaling", []string{"v2", "v1"}},
	{"batch", []string{"v1"}},
	{"certificates.k8s.io", []string{"v1"}},
	{"networking.k8s.io", []string{"v1"}},
	{"policy", []string{"v1"}},
	{"rbac.authorization.k8s.io", []string{"v1"}},
	{"storage.k8s.io", []string{"v1"}},
	{"admissionregistration.k8s.io", []string{"v1"}},
	{"apiextensions.k8s.io", []string{"v1"}},
	{"scheduling.k8s.io", []string{"v1"}},
	{"coordination.k8s.io", []string{"v1"}},
	{"node.k8s.io", []string{"v1"}},
	{"discovery.k8s.io", []string{"v1"}},
	{"flowcontrol.apiserver.k8s.io", []string{"v1beta3", "v1beta2"}},
}

// resourceTable is every resource served: group/version, then one line each
// of plural, kind, scope (n or c), short names, subresources, and "all",
// "review" or the only verbs served.
const resourceTable = `
v1
bindings Binding n - - create
componentstatuses ComponentStatus c cs - get,list
configmaps ConfigMap n cm - -
endpoints Endpoints n ep - -
events Event n ev - -
limitranges LimitRange n limits - -
namespaces Namespace c ns finalize,status -
nodes Node c no proxy,status -
persistentvolumeclaims PersistentVolumeClaim n pvc status -
persistentvolumes PersistentVolume c pv status -
pods Pod n po attach,binding,ephemeralcontainers,eviction,exec,log,portforward,proxy,status all
podtemplates PodTemplate n - - -
replicationcontrollers ReplicationController n rc scale,status all
resourcequotas ResourceQuota n quota status -
secrets Secret n - - -
serviceaccounts ServiceAccount n sa token -
services Service n svc proxy,status all
apiregistration.k8s.io/v1
apiservices APIService c - status -
apps/v1
controllerrevisions ControllerRevision n - - -
daemonsets DaemonSet n ds status all
deployments Deployment n deploy scale,status all
replicasets ReplicaSet n rs scale,status all
statefulsets StatefulSet n sts scale,status all
events.k8s.io/v1
events Event n ev - -
authentication.k8s.io/v1
selfsubjectreviews SelfSubjectReview c - - review
tokenreviews TokenReview c - - review
authorization.k8s.io/v1
localsubjectaccessreviews LocalSubjectAccessReview n - - review
selfsubjectaccessreviews SelfSubjectAccessReview c - - review
selfsubjectrulesreviews SelfSubjectRulesReview c - - review
subjectaccessreviews SubjectAccessReview c - - review
autoscaling/v2
horizontalpodautoscalers HorizontalPodAutoscaler n hpa status all
autoscaling/v1
horizontalpodautoscalers HorizontalPodAutoscaler n hpa status all
batch/v1
cronjobs CronJob n cj status all
jobs Job n - status all
certificates.k8s.io/v1
certificatesigningrequests CertificateSigningRequest c csr approval,status -
networking.k8s.io/v1
ingressclasses IngressClass c - - -
ingresses Ingress n ing status -
networkpolicies NetworkPolicy n netpol - -
policy/v1
poddisruptionbudgets PodDisruptionBudget n pdb status -
rbac.authorization.k8s.io/v1
clusterrolebindings ClusterRoleBinding c - - -
clusterroles ClusterRole c - - -
rolebindings RoleBinding n - - -
roles Role n - - -
storage.k8s.io/v1
csidrivers CSIDriver c - - -
csinodes CSINode c - - -
storageclasses StorageClass c sc - -
volumeattachments VolumeAttachment c - status -
admissionregistration.k8s.io/v1
mutatingwebhookconfigurations MutatingWebhookConfiguration c - - -
validatingwebhookconfigurations ValidatingWebhookConfiguration c - - -
apiextensions.k8s.io/v1
customresourcedefinitions CustomResourceDefinition c crd,crds status -
scheduling.k8s.io/v1
priorityclasses PriorityClass c pc - -
coordination.k8s.io/v1
leases Lease n - - -
node.k8s.io/v1
runtimeclasses RuntimeClass c - - -
discovery.k8s.io/v1
endpointslices EndpointSlice n - - -
flowcontrol.apiserver.k8s.io/v1beta3
flowschemas FlowSchema c - status -
prioritylevelconfigurations PriorityLevelConfiguration c - status -
flowcontrol.apiserver.k8s.io/v1beta2
flowschemas FlowSchema c - status -
prioritylevelconfigurations PriorityLevelConfiguration c - status -
`

var resources = parseResources(resourceTable)

func parseResources(table string) []*kindDef {
	list := func(s string) []string {
		if s == "-" {
			return nil
		}
		return strings.Split(s, ",")
	}
	var out []*kindDef
	var group, version string
	for _, line := range strings.Split(strings.TrimSpace(table), "\n") {
		f := strings.Fields(line)
		if len(f) == 1 {
			var ok bool
			if group, version, ok = strings.Cut(f[0], "/"); !ok {
				group, version = "", f[0]
			}
			continue
		}
		var verbs []string
		if f[5] != "all" && f[5] != "review" {
			verbs = list(f[5])
		}
		out = append(out, &kindDef{
			verbs: verbs,
			group: group, version: version, plural: f[0], kind: f[1], singular: strings.ToLower(f[1]),
			namespaced: f[2] == "n", short: list(f[3]), subs: list(f[4]),
			all: f[5] == "all", reviewOnly: f[5] == "review",
		})
	}
	return out
}

func findResource(group, version, plural string) *kindDef {
	for _, k := range resources {
		if k.group == group && k.version == version && k.plural == plural {
			return k
		}
	}
	return nil
}

// kindFor is the resource served for a kind in a group and version.
func kindFor(apiVersion, kind string) *kindDef {
	for _, k := range resources {
		if k.kind == kind && k.apiVersion() == apiVersion {
			return k
		}
	}
	return nil
}

func words(ss ...string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// fieldsOf builds an object from key, value pairs.
func fieldsOf(kv ...any) *object {
	o := &object{}
	for i := 0; i+1 < len(kv); i += 2 {
		o.fields = append(o.fields, field{kv[i].(string), kv[i+1]})
	}
	return o
}

// discovery answers /api, /apis and what is under them, or nil.
func discovery(path string) *object {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case parts[0] == "api" && len(parts) == 1:
		return fieldsOf("kind", "APIVersions", "versions", words("v1"),
			"serverAddressByClientCIDRs", []any{fieldsOf("clientCIDR", "0.0.0.0/0", "serverAddress", nodeIP+":6443")})
	case parts[0] == "api" && len(parts) == 2 && parts[1] == "v1":
		return resourceList("", "v1")
	case parts[0] == "apis" && len(parts) == 1:
		var groups []any
		for _, g := range apiGroups {
			groups = append(groups, groupObject(g.name, g.versions))
		}
		return fieldsOf("kind", "APIGroupList", "apiVersion", "v1", "groups", groups)
	case parts[0] == "apis" && len(parts) <= 3:
		for _, g := range apiGroups {
			if g.name != parts[1] {
				continue
			}
			if len(parts) == 2 {
				o := groupObject(g.name, g.versions)
				o.setFirst("apiVersion", "v1")
				o.setFirst("kind", "APIGroup")
				return o
			}
			for _, v := range g.versions {
				if v == parts[2] {
					return resourceList(g.name, v)
				}
			}
		}
	}
	return nil
}

func groupObject(name string, versions []string) *object {
	var vs []any
	for _, v := range versions {
		vs = append(vs, fieldsOf("groupVersion", name+"/"+v, "version", v))
	}
	return fieldsOf("name", name, "versions", vs, "preferredVersion", clone(vs[0]))
}

func resourceList(group, version string) *object {
	o := fieldsOf("kind", "APIResourceList")
	gv := version
	if group != "" {
		o.set("apiVersion", "v1")
		gv = group + "/" + version
	}
	o.set("groupVersion", gv)
	list := []any{}
	for _, k := range resources {
		if k.group != group || k.version != version {
			continue
		}
		verbs := words("create", "delete", "deletecollection", "get", "list", "patch", "update", "watch")
		if k.reviewOnly {
			verbs = words("create")
		}
		if k.verbs != nil {
			verbs = words(k.verbs...)
		}
		if k.plural == "namespaces" {
			verbs = words("create", "delete", "get", "list", "patch", "update", "watch")
		}
		r := fieldsOf("name", k.plural, "singularName", k.singular, "namespaced", k.namespaced, "kind", k.kind, "verbs", verbs)
		if k.short != nil {
			r.set("shortNames", words(k.short...))
		}
		if k.all {
			r.set("categories", words("all"))
		}
		if h := real.at("hashes").str(gv + "/" + k.plural); h != "" {
			r.set("storageVersionHash", h)
		}
		list = append(list, r)
		for _, s := range k.subs {
			list = append(list, subresource(k, s))
		}
	}
	o.set("resources", list)
	return o
}

func subresource(k *kindDef, sub string) *object {
	kind, group, version := k.kind, "", ""
	verbs := words("get", "patch", "update")
	switch sub {
	case "attach", "exec", "portforward":
		kind = map[string]string{"attach": "PodAttachOptions", "exec": "PodExecOptions", "portforward": "PodPortForwardOptions"}[sub]
		verbs = words("create", "get")
	case "proxy":
		kind, verbs = k.kind+"ProxyOptions", words("create", "delete", "get", "patch", "update")
	case "binding":
		kind, verbs = "Binding", words("create")
	case "log":
		verbs = words("get")
	case "eviction":
		kind, group, version, verbs = "Eviction", "policy", "v1", words("create")
	case "token":
		kind, group, version, verbs = "TokenRequest", "authentication.k8s.io", "v1", words("create")
	case "finalize":
		verbs = words("update")
	case "scale":
		kind, group, version = "Scale", "autoscaling", "v1"
	}
	o := fieldsOf("name", k.plural+"/"+sub, "singularName", "", "namespaced", k.namespaced)
	if group != "" {
		o.set("group", group)
		o.set("version", version)
	}
	o.set("kind", kind)
	o.set("verbs", verbs)
	return o
}
