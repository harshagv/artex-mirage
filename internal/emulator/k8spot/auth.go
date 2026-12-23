package k8spot

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/kubeapi"
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read does not fail
	return b
}

func hash(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// authenticate decides who is asking, in the API server's order: a client
// certificate, a bearer token, and then nobody. A credential that is offered
// and wrong is 401, even where anonymous would have been let in.
//
// Each credential is recorded once for a connection: a client sends its
// token with every request.
func (q *call) authenticate() *answer {
	failed := false
	if len(q.Peer) > 0 {
		// The CA signed no client certificate, so none is ever right.
		c := q.Peer[0]
		failed = true
		q.recordAttempt(hash(c.Raw), map[string]string{
			"method": "certificate", "accepted": "false", "user": c.Subject.CommonName,
			"organization": strings.Join(c.Subject.Organization, ","), "issuer": c.Issuer.CommonName, "certificate_sha256": hash(c.Raw),
		})
	}
	scheme, cred, _ := strings.Cut(strings.TrimSpace(q.r.Header.Get("Authorization")), " ")
	cred = strings.TrimSpace(cred)
	if scheme == "" {
		for _, p := range strings.Split(q.r.Header.Get("Sec-Websocket-Protocol"), ",") {
			if t, ok := strings.CutPrefix(strings.TrimSpace(p), "base64url.bearer.authorization.k8s.io."); ok {
				if b, err := base64.RawURLEncoding.DecodeString(t); err == nil {
					scheme, cred = "bearer", string(b)
				}
			}
		}
	}
	switch {
	case strings.EqualFold(scheme, "Basic"):
		// The API server dropped basic auth in 1.19 and ignores it.
		d := map[string]string{"method": "password", "scheme": "http-basic", "accepted": "false"}
		if raw, err := base64.StdEncoding.DecodeString(cred); err == nil {
			d["user"], d["password"], _ = strings.Cut(string(raw), ":")
		} else {
			d["malformed"], d["credentials_raw"] = "true", cred
		}
		q.recordAttempt("basic/"+cred, d)
	case strings.EqualFold(scheme, "Bearer") && cred != "":
		who, ours := q.e.cfg.Identity.verify(cred, q.now)
		ok := ours && !failed && q.accountExists(who.Subject)
		d := map[string]string{
			"method": "token", "accepted": fmt.Sprint(ok), "user": who.Subject,
			"token_sha256": hash([]byte(cred)), "issued_here": fmt.Sprint(ours),
		}
		if !ours {
			// Someone's token, kept as an offered password is.
			d["token"] = cred
			d["issuer"] = who.Issuer
		}
		q.recordAttempt("token/"+cred, d)
		if ok {
			q.setUser(who.Subject)
		}
		failed = failed || !ok
	}
	if failed {
		q.authFailed = true
		return failure(401, "Unauthorized", "Unauthorized", nil)
	}
	if q.user == "" {
		q.setUser(anonymousUser)
	}
	return nil
}

func (q *call) recordAttempt(id string, d map[string]string) {
	id = hash([]byte(id))
	q.mu.Lock()
	seen := q.creds[id]
	q.creds[id] = true // at most one for each request, and those are bounded
	q.mu.Unlock()
	if seen {
		return
	}
	for k, v := range d {
		if d[k] = clip(v, 2*recordValue); v == "" {
			delete(d, k)
		}
	}
	q.S.Record(event.KindAuthAttempt, d)
}

func (q *call) setUser(name string) {
	q.user = name
	if name == anonymousUser {
		q.groups = []string{"system:unauthenticated"}
		return
	}
	q.groups = nil
	if ns, _, ok := account(name); ok {
		q.groups = []string{"system:serviceaccounts", "system:serviceaccounts:" + ns}
	}
	q.groups = append(q.groups, "system:authenticated")
}

// account splits a service account's user name.
func account(user string) (ns, name string, ok bool) {
	rest, ok := strings.CutPrefix(user, "system:serviceaccount:")
	if !ok {
		return "", "", false
	}
	return strings.Cut(rest, ":")
}

func (q *call) accountExists(user string) bool {
	ns, n, ok := account(user)
	return ok && q.find(findResource("", "v1", "serviceaccounts"), ns, n) != nil
}

// impersonate applies the Impersonate-* headers, which need their own
// permission.
func (q *call) impersonate() *answer {
	target := q.r.Header.Get("Impersonate-User")
	if target == "" {
		return nil
	}
	check := func(resource, ns, name string) *answer {
		return q.allow(kubeapi.Request{IsResource: true, Verb: "impersonate", Version: "v1", Resource: resource, Namespace: ns, Name: name})
	}
	resource, ns, name := "users", "", target
	if n, a, ok := account(target); ok {
		resource, ns, name = "serviceaccounts", n, a
	}
	groups := q.r.Header.Values("Impersonate-Group")
	a := check(resource, ns, name)
	for _, g := range groups {
		if a == nil {
			a = check("groups", "", g)
		}
	}
	if a != nil {
		return a
	}
	q.impersonator = q.user
	q.setUser(target)
	if len(groups) > 0 {
		q.groups = append(slices.Clone(groups), "system:authenticated")
	}
	return nil
}

func (q *call) authorize() *answer { return q.allow(q.info) }

// allow is nil if RBAC lets the user make the request, and the refusal if
// not.
func (q *call) allow(r kubeapi.Request) *answer {
	if _, ok := q.rbac(q.user, q.groups, r); ok {
		return nil
	}
	msg := fmt.Sprintf("User %q cannot %s path %q", q.user, r.Verb, r.Path)
	d, prefix := &object{}, "forbidden: "
	if r.IsResource {
		res := r.Resource
		if r.Subresource != "" {
			res += "/" + r.Subresource
		}
		where := "at the cluster scope"
		if r.Namespace != "" {
			where = fmt.Sprintf("in the namespace %q", r.Namespace)
		}
		msg = fmt.Sprintf("User %q cannot %s resource %q in API group %q %s", q.user, r.Verb, res, r.Group, where)
		prefix = qualify(r.Resource, r.Group) + " is forbidden: "
		if r.Name != "" {
			prefix = fmt.Sprintf("%s %q is forbidden: ", qualify(r.Resource, r.Group), r.Name)
		}
		d = details(r.Name, r.Group, r.Resource)
	}
	msg = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(msg)
	a := failure(403, "Forbidden", prefix+msg, d)
	a.header = map[string]string{"X-Content-Type-Options": "nosniff"}
	return a
}

// rbac looks for a binding, among those this source sees, that grants the
// request. So an attacker who binds an account to cluster-admin and uses its
// token gets what they would have got.
func (q *call) rbac(user string, groups []string, r kubeapi.Request) (why string, ok bool) {
	var rules []*object
	rules, why = q.rulesFor(user, groups, r.Namespace, func(rule *object) bool { return grants(rule, r) })
	return why, len(rules) > 0
}

// rulesFor returns the rules bound to a user that match, and how the first
// one was bound.
func (q *call) rulesFor(user string, groups []string, ns string, match func(*object) bool) (out []*object, why string) {
	if slices.Contains(groups, "system:masters") {
		all := fieldsOf("verbs", words("*"), "apiGroups", words("*"), "resources", words("*"), "nonResourceURLs", words("*"))
		if match(all) {
			return []*object{all}, ""
		}
	}
	scan := func(bindings, ns string) {
		k := findResource(rbacGroup, "v1", bindings)
		for _, b := range q.items(k, ns) {
			subject := bound(b, user, groups)
			if subject == "" {
				continue
			}
			ref := b.at("roleRef")
			role, roleNS := findResource(rbacGroup, "v1", "clusterroles"), ""
			if ref.str("kind") == "Role" {
				role, roleNS = findResource(rbacGroup, "v1", "roles"), b.at("metadata").str("namespace")
			}
			for _, rule := range q.find(role, roleNS, ref.str("name")).list("rules") {
				if rule, _ := rule.(*object); rule != nil && match(rule) {
					if out = append(out, rule); why == "" {
						n := name(b)
						if ns != "" {
							n += "/" + ns
						}
						why = fmt.Sprintf("RBAC: allowed by %s %q of %s %q to %s", k.kind, n, ref.str("kind"), ref.str("name"), subject)
					}
				}
			}
		}
	}
	scan("clusterrolebindings", "")
	if ns != "" {
		scan("rolebindings", ns)
	}
	return out, why
}

// bound names the subject of a binding that the user is, or "".
func bound(b *object, user string, groups []string) string {
	for _, s := range b.list("subjects") {
		s, _ := s.(*object)
		n := s.str("name")
		switch s.str("kind") {
		case "User":
			if n == user {
				return fmt.Sprintf("User %q", n)
			}
		case "Group":
			if slices.Contains(groups, n) {
				return fmt.Sprintf("Group %q", n)
			}
		case "ServiceAccount":
			if ns := s.str("namespace"); user == "system:serviceaccount:"+ns+":"+n {
				return fmt.Sprintf("ServiceAccount %q", n+"/"+ns)
			}
		}
	}
	return ""
}

func anyOf(rule *object, key string, want ...string) bool {
	for _, v := range rule.list(key) {
		if s, _ := v.(string); s == "*" || slices.Contains(want, s) {
			return true
		}
	}
	return false
}

func grants(rule *object, r kubeapi.Request) bool {
	if !anyOf(rule, "verbs", r.Verb) {
		return false
	}
	if !r.IsResource {
		for _, u := range rule.list("nonResourceURLs") {
			u, _ := u.(string)
			prefix, wild := strings.CutSuffix(u, "*")
			if u == r.Path || wild && strings.HasPrefix(r.Path, prefix) {
				return true
			}
		}
		return false
	}
	res := []string{r.Resource}
	if r.Subresource != "" {
		res = []string{r.Resource + "/" + r.Subresource, "*/" + r.Subresource}
	}
	return anyOf(rule, "apiGroups", r.Group) && anyOf(rule, "resources", res...) &&
		(len(rule.list("resourceNames")) == 0 || r.Name != "" && slices.Contains(rule.list("resourceNames"), any(r.Name)))
}
