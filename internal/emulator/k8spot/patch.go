package k8spot

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// mergeKeys name the lists a strategic merge patch merges by an entry's key.
// Any other list it replaces.
var mergeKeys = map[string]string{"containers": "name", "initContainers": "name", "ephemeralContainers": "name", "volumes": "name", "env": "name",
	"imagePullSecrets": "name", "secrets": "name", "volumeMounts": "mountPath", "hostAliases": "ip", "ownerReferences": "uid", "conditions": "type"}

// strategic applies a strategic merge patch, which is what kubectl sends for
// "patch", "edit", "set image" and "apply".
func strategic(into, patch *object) {
	if patch.str("$patch") == "replace" {
		into.fields = nil
	}
	for _, f := range patch.fields {
		if strings.HasPrefix(f.key, "$") {
			continue // how the lists were ordered, and what to do, not what to hold
		}
		if f.val == nil {
			into.del(f.key)
			continue
		}
		switch v := f.val.(type) {
		case *object:
			if v.str("$patch") == "delete" {
				into.del(f.key)
				continue
			}
			cur, ok := into.get(f.key).(*object)
			if !ok {
				cur = &object{}
				into.set(f.key, cur)
			}
			strategic(cur, v)
		case []any:
			key := mergeKeys[f.key]
			if f.key == "ports" {
				key = "containerPort"
				if into.has("clusterIP") { // a service's
					key = "port"
				}
			}
			into.set(f.key, mergeList(into.list(f.key), v, key))
		default:
			into.set(f.key, v)
		}
	}
}

// mergeList puts what is new first, as the server does.
func mergeList(cur, patch []any, key string) []any {
	replace := key == "" || slices.ContainsFunc(objects(patch), func(o *object) bool { return o.str("$patch") == "replace" })
	out, fresh := slices.Clone(cur), []any{}
	if replace {
		out = nil
	}
	for _, v := range patch {
		p, ok := v.(*object)
		if !ok {
			fresh = append(fresh, v)
			continue
		}
		op := p.str("$patch")
		if op == "replace" {
			continue
		}
		i := -1
		if !replace && p.get(key) != nil {
			i = slices.IndexFunc(out, func(x any) bool { o, _ := x.(*object); return o.get(key) == p.get(key) })
		}
		switch {
		case op == "delete" && i >= 0:
			out = slices.Delete(out, i, i+1)
		case op == "delete":
		case i >= 0:
			next := out[i].(*object).clone()
			strategic(next, p)
			out[i] = next
		default:
			next := &object{}
			strategic(next, p)
			fresh = append(fresh, next)
		}
	}
	return append(fresh, out...)
}

// maxCopied bounds what the copies in one JSON patch may add up to: each can
// double what the last one made.
const maxCopied = 1 << 20

var errPatch = errors.New("the server rejected our request due to an error in our request")

// jsonPatch applies a JSON patch (RFC 6902) as the server's library does.
func jsonPatch(doc *object, ops []any) error {
	copied := 0
	for _, x := range ops {
		op, ok := x.(*object)
		if !ok {
			return errPatch
		}
		path, ok := pointer(op.get("path"))
		if !ok || len(path) == 0 {
			return errPatch
		}
		val := clone(op.get("value"))
		switch kind := op.str("op"); kind {
		case "remove":
			if _, ok := edit(doc, path, "remove", nil); !ok {
				return errPatch
			}
			continue
		case "test":
			got, ok := edit(doc, path, "get", nil)
			if !ok && val != nil || !same(got, val) {
				return errPatch
			}
			continue
		case "move", "copy":
			from, ok := pointer(op.get("from"))
			if !ok || len(from) == 0 {
				return errPatch
			}
			got, ok := edit(doc, from, map[string]string{"move": "remove", "copy": "get"}[kind], nil)
			if !ok {
				return errPatch
			}
			b, _ := json.Marshal(got)
			if copied += len(b); copied > maxCopied {
				return errPatch
			}
			val = clone(got)
		case "add", "replace":
		default:
			return errPatch
		}
		if len(path)+depth(val) > maxDepth {
			return errPatch
		}
		verb := "add"
		if op.str("op") == "replace" {
			verb = "replace"
		}
		if _, ok := edit(doc, path, verb, val); !ok {
			return errPatch
		}
	}
	return nil
}

func same(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func depth(v any) int {
	d := 0
	switch v := v.(type) {
	case *object:
		for _, f := range v.fields {
			d = max(d, depth(f.val))
		}
	case []any:
		for _, x := range v {
			d = max(d, depth(x))
		}
	default:
		return 0
	}
	return d + 1
}

func pointer(v any) ([]string, bool) {
	s, ok := v.(string)
	if !ok || s != "" && s[0] != '/' {
		return nil, false
	}
	parts := strings.Split(s, "/")[1:]
	for i := range parts {
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(parts[i], "~1", "/"), "~0", "~")
	}
	return parts, true
}

// edit walks to a path and gets, adds, replaces or removes what is there.
func edit(doc *object, path []string, verb string, val any) (any, bool) {
	last := path[len(path)-1]
	var at any = doc
	put := func([]any) {} // writes the list being walked back to its parent
	index := func(list []any, s string) (int, bool) {
		i, err := strconv.Atoi(s)
		return i, err == nil && i >= 0 && i < len(list)
	}
	for _, p := range path[:len(path)-1] {
		switch v := at.(type) {
		case *object:
			at = v.get(p)
			put = func(l []any) { v.set(p, l) }
		case []any:
			i, ok := index(v, p)
			if !ok {
				return nil, false
			}
			at = v[i]
			put = func(l []any) { v[i] = l }
		default:
			return nil, false
		}
	}
	switch v := at.(type) {
	case *object:
		if v == nil {
			return nil, false
		}
		old := v.get(last)
		switch verb {
		case "add", "replace": // replacing what is not there adds it
			v.set(last, val)
			return old, true
		case "remove":
			if !v.has(last) {
				return nil, false
			}
			v.del(last)
			return old, true
		}
		return old, v.has(last)
	case []any:
		if verb == "add" {
			i, err := strconv.Atoi(last)
			if last == "-" {
				i, err = len(v), nil
			}
			if err != nil || i < 0 || i > len(v) {
				return nil, false
			}
			put(slices.Insert(slices.Clone(v), i, val))
			return nil, true
		}
		i, ok := index(v, last)
		if !ok {
			return nil, false
		}
		old := v[i]
		switch verb {
		case "replace":
			v[i] = val
		case "remove":
			put(slices.Delete(slices.Clone(v), i, i+1))
		}
		return old, true
	}
	return nil, false
}
