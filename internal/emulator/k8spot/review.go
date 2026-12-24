package k8spot

import "github.com/harshagv/artex-mirage/internal/kubeapi"

// review answers the kinds that ask what a user may do. An attacker's first
// question is often this one: kubectl auth can-i --list.
func (q *call) review(k *kindDef) *answer {
	o, bad := q.parse(k)
	if bad != nil {
		return bad
	}
	spec, _ := o.get("spec").(*object)
	if spec == nil {
		spec = &object{}
	}
	out := fieldsOf("kind", k.kind, "apiVersion", k.apiVersion(), "metadata", fieldsOf("creationTimestamp", nil))
	info := func(user string, groups []string) *object {
		return fieldsOf("username", user, "groups", words(groups...))
	}
	switch k.kind {
	case "SelfSubjectReview":
		out.set("metadata", fieldsOf("creationTimestamp", stamp(q.now)))
		out.set("status", fieldsOf("userInfo", info(q.user, q.groups)))
	case "TokenReview":
		out.set("spec", spec)
		c, ok := q.e.cfg.Identity.verify(spec.str("token"), q.now)
		status := fieldsOf("error", "[invalid bearer token, service account token has been invalidated]")
		if ok && q.accountExists(c.Subject) {
			ns, _, _ := account(c.Subject)
			status = fieldsOf("authenticated", true, "user", info(c.Subject, []string{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"}))
		}
		out.set("status", status)
	case "SelfSubjectRulesReview":
		out.set("spec", &object{})
		rules, _ := q.rulesFor(q.user, q.groups, or(spec.str("namespace"), "default"), func(*object) bool { return true })
		res, non := []any{}, []any{}
		for _, r := range rules {
			if r.list("resources") != nil {
				x := fieldsOf("verbs", r.get("verbs"), "apiGroups", r.get("apiGroups"), "resources", r.get("resources"))
				if n := r.list("resourceNames"); n != nil {
					x.set("resourceNames", n)
				}
				res = append(res, x)
			}
			if u := r.list("nonResourceURLs"); u != nil {
				non = append(non, fieldsOf("verbs", r.get("verbs"), "nonResourceURLs", u))
			}
		}
		out.set("status", fieldsOf("resourceRules", res, "nonResourceRules", non, "incomplete", false))
	default: // the three access reviews
		out.set("spec", spec)
		user, groups := q.user, q.groups
		if k.kind != "SelfSubjectAccessReview" {
			user, groups = spec.str("user"), nil
			for _, g := range spec.list("groups") {
				if s, ok := g.(string); ok {
					groups = append(groups, s)
				}
			}
		}
		var r kubeapi.Request
		if a := spec.at("resourceAttributes"); a != nil {
			r = kubeapi.Request{IsResource: true, Verb: a.str("verb"), Group: a.str("group"), Version: a.str("version"),
				Namespace: a.str("namespace"), Resource: a.str("resource"), Subresource: a.str("subresource"), Name: a.str("name")}
		} else if a := spec.at("nonResourceAttributes"); a != nil {
			r = kubeapi.Request{Verb: a.str("verb"), Path: a.str("path")}
		} else {
			return invalid(k, "", cause{"spec.resourceAttributes", "FieldValueInvalid", "Invalid value: \"null\": exactly one of nonResourceAttributes or resourceAttributes must be specified"})
		}
		status := fieldsOf("allowed", false)
		if why, ok := q.rbac(user, groups, r); ok {
			status = fieldsOf("allowed", true)
			if why != "" {
				status.set("reason", why)
			}
		}
		out.set("status", status)
	}
	return &answer{status: 201, obj: out}
}
