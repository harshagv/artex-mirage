package k8spot

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// column is one column of the table the API server makes for kubectl.
type column struct {
	name   string
	number bool
	wide   bool // shown with -o wide
}

func columns(spec string) []column {
	var out []column
	for _, n := range strings.Split(spec, ",") {
		n, wide := strings.CutPrefix(n, "+")
		n, number := strings.CutPrefix(n, "#")
		out = append(out, column{n, number, wide})
	}
	return out
}

// printers are the kinds whose table is more than a name and an age. The
// columns are Kubernetes 1.28's.
var printers = map[string]struct {
	cols []column
	row  func(o *object, now time.Time) []any
}{
	"pods":       {columns("Name,Ready,Status,Restarts,Age,+IP,+Node,+Nominated Node,+Readiness Gates"), podRow},
	"namespaces": {columns("Name,Status,Age"), func(o *object, now time.Time) []any { return []any{name(o), o.at("status").str("phase"), age(o, now)} }},
	"nodes":      {columns("Name,Status,Roles,Age,Version,+Internal-IP,+External-IP,+OS-Image,+Kernel-Version,+Container-Runtime"), nodeRow},
	"secrets": {columns("Name,Type,Data,Age"), func(o *object, now time.Time) []any {
		return []any{name(o), o.str("type"), size(o.at("data")), age(o, now)}
	}},
	"configmaps":                       {columns("Name,Data,Age"), func(o *object, now time.Time) []any { return []any{name(o), size(o.at("data")), age(o, now)} }},
	"serviceaccounts":                  {columns("Name,Secrets,Age"), func(o *object, now time.Time) []any { return []any{name(o), len(o.list("secrets")), age(o, now)} }},
	"services":                         {columns("Name,Type,Cluster-IP,External-IP,Port(s),Age,+Selector"), serviceRow},
	"deployments.apps":                 {columns("Name,Ready,Up-to-date,Available,Age,+Containers,+Images,+Selector"), deploymentRow},
	"replicasets.apps":                 {columns("Name,#Desired,#Current,#Ready,Age,+Containers,+Images,+Selector"), replicaSetRow},
	"daemonsets.apps":                  {columns("Name,#Desired,#Current,#Ready,#Up-to-date,#Available,Node Selector,Age,+Containers,+Images,+Selector"), daemonSetRow},
	"jobs.batch":                       {columns("Name,Completions,Duration,Age,+Containers,+Images,+Selector"), jobRow},
	"cronjobs.batch":                   {columns("Name,Schedule,Suspend,#Active,Last Schedule,Age,+Containers,+Images,+Selector"), cronJobRow},
	"rolebindings." + rbacGroup:        {columns("Name,Role,Age,+Users,+Groups,+ServiceAccounts"), bindingRow},
	"clusterrolebindings." + rbacGroup: {columns("Name,Role,Age,+Users,+Groups,+ServiceAccounts"), bindingRow},
}

const rbacGroup = "rbac.authorization.k8s.io"

// table is a list as kubectl asks for it. include is the includeObject
// parameter: Metadata (the default), Object or None.
func table(k *kindDef, items []*object, revision, include string, now time.Time) *object {
	p, ok := printers[k.qualified()]
	if !ok {
		p.cols = columns("Name,Created At")
		p.row = func(o *object, _ time.Time) []any { return []any{name(o), o.at("metadata").str("creationTimestamp")} }
	}
	var cols []any
	for i, c := range p.cols {
		typ, format, priority := "string", "", 0
		if c.number {
			typ = "integer"
		}
		if i == 0 && c.name == "Name" {
			format = "name"
		}
		if c.wide {
			priority = 1
		}
		cols = append(cols, fieldsOf("name", c.name, "type", typ, "format", format, "description", "", "priority", priority))
	}
	rows := []any{}
	for _, o := range items {
		row := fieldsOf("cells", p.row(o, now))
		switch include {
		case "None":
		case "Object":
			row.set("object", single(k, o))
		default:
			row.set("object", fieldsOf("kind", "PartialObjectMetadata", "apiVersion", "meta.k8s.io/v1", "metadata", o.at("metadata")))
		}
		rows = append(rows, row)
	}
	return fieldsOf("kind", "Table", "apiVersion", "meta.k8s.io/v1", "metadata", fieldsOf("resourceVersion", revision),
		"columnDefinitions", cols, "rows", rows)
}

func name(o *object) string { return o.at("metadata").str("name") }

func size(o *object) int { return len(o.keys()) }

func age(o *object, now time.Time) string {
	return since(o.at("metadata").str("creationTimestamp"), now)
}

func since(stamp string, now time.Time) string {
	t, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return "<unknown>"
	}
	return humanDuration(now.Sub(t))
}

// humanDuration is Kubernetes' duration.HumanDuration: the units kubectl
// shows an age in.
func humanDuration(d time.Duration) string {
	pair := func(a int, au string, b int, bu string) string {
		if b == 0 {
			return fmt.Sprintf("%d%s", a, au)
		}
		return fmt.Sprintf("%d%s%d%s", a, au, b, bu)
	}
	s := int(d.Seconds())
	m, h := s/60, s/3600
	switch {
	case s < -1:
		return "<invalid>"
	case s < 0:
		return "0s"
	case s < 60*2:
		return fmt.Sprintf("%ds", s)
	case m < 10:
		return pair(m, "m", s%60, "s")
	case m < 60*3:
		return fmt.Sprintf("%dm", m)
	case h < 8:
		return pair(h, "h", m%60, "m")
	case h < 48:
		return fmt.Sprintf("%dh", h)
	case h < 24*8:
		return pair(h/24, "d", h%24, "h")
	case h < 24*365*2:
		return fmt.Sprintf("%dd", h/24)
	case h < 24*365*8:
		return pair(h/24/365, "y", h/24%365, "d")
	}
	return fmt.Sprintf("%dy", h/24/365)
}

func integer(v any) int {
	switch v := v.(type) {
	case json.Number:
		n, _ := strconv.Atoi(v.String())
		return n
	case int:
		return v
	}
	return 0
}

func or(s, none string) string {
	if s == "" {
		return none
	}
	return s
}

// labels is a selector as kubectl prints it.
func labels(o *object) string {
	if o == nil {
		return "<none>"
	}
	var out []string
	for _, f := range o.fields {
		out = append(out, fmt.Sprintf("%s=%v", f.key, f.val))
	}
	return or(strings.Join(out, ","), "<none>")
}

func containersOf(spec *object) (names, images string) {
	var ns, is []string
	for _, c := range spec.list("containers") {
		if c, ok := c.(*object); ok {
			ns, is = append(ns, c.str("name")), append(is, c.str("image"))
		}
	}
	return strings.Join(ns, ","), strings.Join(is, ",")
}

func podRow(o *object, now time.Time) []any {
	status, spec := o.at("status"), o.at("spec")
	reason, ready, restarts := or(status.str("reason"), status.str("phase")), 0, 0
	for _, c := range status.list("containerStatuses") {
		c, _ := c.(*object)
		if c.flag("ready") {
			ready++
		}
		restarts += integer(c.get("restartCount"))
		if why := c.at("state", "waiting").str("reason"); why != "" {
			reason = why
		}
	}
	return []any{name(o), fmt.Sprintf("%d/%d", ready, len(spec.list("containers"))), reason, strconv.Itoa(restarts), age(o, now),
		or(status.str("podIP"), "<none>"), or(spec.str("nodeName"), "<none>"), "<none>", "<none>"}
}

func nodeRow(o *object, now time.Time) []any {
	info := o.at("status", "nodeInfo")
	return []any{name(o), "Ready", "control-plane", age(o, now), info.str("kubeletVersion"), nodeIP, "<none>",
		info.str("osImage"), info.str("kernelVersion"), info.str("containerRuntimeVersion")}
}

func serviceRow(o *object, now time.Time) []any {
	spec := o.at("spec")
	var ports []string
	for _, p := range spec.list("ports") {
		p, _ := p.(*object)
		text := strconv.Itoa(integer(p.get("port")))
		if n := integer(p.get("nodePort")); n > 0 {
			text += ":" + strconv.Itoa(n)
		}
		ports = append(ports, text+"/"+or(p.str("protocol"), "TCP"))
	}
	external := "<none>"
	if spec.str("type") == "LoadBalancer" {
		external = "<pending>"
	}
	return []any{name(o), or(spec.str("type"), "ClusterIP"), or(spec.str("clusterIP"), "<none>"), external,
		or(strings.Join(ports, ","), "<none>"), age(o, now), labels(spec.at("selector"))}
}

func deploymentRow(o *object, now time.Time) []any {
	spec, status := o.at("spec"), o.at("status")
	names, images := containersOf(spec.at("template", "spec"))
	return []any{name(o), fmt.Sprintf("%d/%d", integer(status.get("readyReplicas")), replicas(spec)),
		strconv.Itoa(integer(status.get("updatedReplicas"))), strconv.Itoa(integer(status.get("availableReplicas"))),
		age(o, now), names, images, labels(spec.at("selector", "matchLabels"))}
}

func replicas(spec *object) int {
	if spec.get("replicas") == nil {
		return 1
	}
	return integer(spec.get("replicas"))
}

func replicaSetRow(o *object, now time.Time) []any {
	spec, status := o.at("spec"), o.at("status")
	names, images := containersOf(spec.at("template", "spec"))
	return []any{name(o), replicas(spec), integer(status.get("replicas")), integer(status.get("readyReplicas")),
		age(o, now), names, images, labels(spec.at("selector", "matchLabels"))}
}

func daemonSetRow(o *object, now time.Time) []any {
	spec, status := o.at("spec"), o.at("status")
	names, images := containersOf(spec.at("template", "spec"))
	n := func(k string) int { return integer(status.get(k)) }
	return []any{name(o), n("desiredNumberScheduled"), n("currentNumberScheduled"), n("numberReady"), n("updatedNumberScheduled"),
		n("numberAvailable"), labels(spec.at("template", "spec", "nodeSelector")), age(o, now), names, images, labels(spec.at("selector", "matchLabels"))}
}

func jobRow(o *object, now time.Time) []any {
	names, images := containersOf(o.at("spec", "template", "spec"))
	return []any{name(o), "0/1", age(o, now), age(o, now), names, images, labels(o.at("spec", "selector", "matchLabels"))}
}

func cronJobRow(o *object, now time.Time) []any {
	spec := o.at("spec")
	names, images := containersOf(spec.at("jobTemplate", "spec", "template", "spec"))
	suspend := "False"
	if spec.flag("suspend") {
		suspend = "True"
	}
	return []any{name(o), spec.str("schedule"), suspend, 0, "<none>", age(o, now), names, images, "<none>"}
}

func bindingRow(o *object, now time.Time) []any {
	by := map[string][]string{}
	for _, s := range o.list("subjects") {
		s, _ := s.(*object)
		n := s.str("name")
		if s.str("kind") == "ServiceAccount" {
			n = s.str("namespace") + "/" + n
		}
		by[s.str("kind")] = append(by[s.str("kind")], n)
	}
	ref := o.at("roleRef")
	return []any{name(o), ref.str("kind") + "/" + ref.str("name"), age(o, now),
		strings.Join(by["User"], ", "), strings.Join(by["Group"], ", "), strings.Join(by["ServiceAccount"], ", ")}
}
