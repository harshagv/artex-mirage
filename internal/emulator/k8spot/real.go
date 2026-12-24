package k8spot

import (
	_ "embed"
	"slices"
	"strings"
	"time"
)

// real/objects.json is what a kube-apiserver v1.28.2 started on an empty etcd says of
// itself: its paths and health checks, the columns it prints, and the objects
// it creates before anyone asks for one. It was asked, not written, on
// 2026-12-23. What differs between installations (uids, revisions, times and
// managedFields) was left out, and is filled in from this one's identity. The
// text is the Kubernetes authors', under the Apache License 2.0.
//
//go:embed real/objects.json
var realJSON []byte

var real = func() *object {
	o, err := decode(realJSON)
	if err != nil {
		panic("k8spot: real/objects.json: " + err.Error()) // embedded, and read by every test
	}
	return o
}()

func realWords(keys ...string) (out []string) {
	last := len(keys) - 1
	for _, v := range real.at(keys[:last]...).list(keys[last]) {
		s, _ := v.(string)
		out = append(out, s)
	}
	return out
}

// bootstrap adds the objects every API server creates.
func (b *builder) bootstrap() {
	for _, f := range real.at("objects").fields {
		list, _ := f.val.([]any)
		for _, v := range list {
			o := v.(*object).clone()
			m := o.at("metadata")
			for _, c := range o.at("status").list("conditions") {
				if c, _ := c.(*object); c.has("lastTransitionTime") {
					c.set("lastTransitionTime", stamp(b.c.id.installed))
				}
			}
			o.set("metadata", b.meta(f.key, m.str("namespace"), m.str("name"), 0, m))
			b.c.objects[f.key] = append(b.c.objects[f.key], o)
		}
	}
	b.aggregate()
	b.controllers()
}

// aggregate fills in the roles that are made of others, which is the
// controller manager's work. Each is part of the next.
func (b *builder) aggregate() {
	roles := b.c.objects["clusterroles."+rbacGroup]
	for _, n := range []string{"view", "edit", "admin"} {
		var rules []any
		seen := map[string]bool{}
		for _, r := range roles {
			if r.at("metadata", "labels").str("rbac.authorization.k8s.io/aggregate-to-"+n) != "true" {
				continue
			}
			for _, rule := range r.list("rules") {
				if text := string(encode(rule.(*object), false, false)); !seen[text] {
					seen[text] = true
					rules = append(rules, clone(rule))
				}
			}
		}
		for _, r := range roles {
			if name(r) == n {
				r.set("rules", rules)
			}
		}
	}
}

// controllers adds the accounts the controller manager's loops run as: the
// ones the API server's own bindings are for.
func (b *builder) controllers() {
	names := []string{"coredns", "kube-proxy", "token-cleaner"}
	for _, bindings := range []string{"clusterrolebindings.", "rolebindings."} {
		for _, o := range b.c.objects[bindings+rbacGroup] {
			for _, s := range o.list("subjects") {
				// Routes are a cloud's: without one, that loop never starts.
				if s := s.(*object); s.str("namespace") == "kube-system" && s.str("name") != "route-controller" {
					names = append(names, s.str("name"))
				}
			}
		}
	}
	slices.Sort(names)
	for _, n := range slices.Compact(names) {
		b.add("serviceaccounts", "kube-system", n, 6*time.Second, "", "")
	}
}

// health answers /healthz, /livez and /readyz, and each check under them.
// Everything is always well.
func (q *call) health() *answer {
	kind, one, single := strings.Cut(strings.TrimPrefix(q.info.Path, "/"), "/")
	checks := realWords("checks", kind)
	if checks == nil || single && !slices.Contains(checks, one) {
		return nil
	}
	if single {
		return &answer{status: 200, text: "ok", sniffed: true}
	}
	if _, verbose := q.query["verbose"]; !verbose {
		return &answer{status: 200, text: "ok", plain: true}
	}
	var b strings.Builder
	var unknown []string
	for _, x := range q.query["exclude"] {
		if !slices.Contains(checks, x) {
			unknown = append(unknown, `"`+clip(x, 64)+`"`)
		}
	}
	for _, c := range checks {
		if slices.Contains(q.query["exclude"], c) {
			c += " excluded:"
		}
		b.WriteString("[+]" + c + " ok\n")
	}
	if unknown != nil {
		b.WriteString("warn: some health checks cannot be excluded: no matches for " + strings.Join(unknown, ", ") + "\n")
	}
	b.WriteString(kind + " check passed\n")
	return &answer{status: 200, text: b.String(), plain: true}
}
