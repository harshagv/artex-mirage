// Package kubeapi reads a Kubernetes API request the way the API server
// does: which verb, on which resource, in which namespace.
//
// The emulator answers from it and the ATT&CK mapping classifies from it, so
// the two cannot read one request differently. It is a pure function of the
// method and the target. It opens nothing and dials nothing.
package kubeapi

import (
	"net/url"
	"strconv"
	"strings"
)

// Request is what a method and a path ask for. The fields are those of the
// API server's own RequestInfo.
type Request struct {
	// Resource is false for a path outside the resource API: /version,
	// /healthz, and discovery such as /api/v1.
	IsResource bool
	// Verb is get, list, watch, create, update, patch, delete or
	// deletecollection for a resource, and the lower-case method otherwise.
	Verb string
	// Path is the decoded path.
	Path string

	Group       string
	Version     string
	Namespace   string
	Resource    string
	Name        string
	Subresource string
	// Rest is what follows the subresource, such as the path given to a proxy.
	Rest string
}

// ParseLine parses "METHOD target", which is how a request is recorded. ok
// is false for anything else.
func ParseLine(line string) (r Request, ok bool) {
	method, target, found := strings.Cut(line, " ")
	if !found || method == "" || !strings.HasPrefix(target, "/") {
		return Request{}, false
	}
	target, _, _ = strings.Cut(target, " ") // an HTTP version, if there is one
	u, err := url.ParseRequestURI(target)
	if err != nil {
		return Request{}, false
	}
	return Parse(method, u.Path, u.Query()), true
}

// Parse follows the API server's RequestInfoFactory: the same order, and the
// same answer for the odd shapes.
func Parse(method, path string, query url.Values) Request {
	r := Request{Path: path, Verb: strings.ToLower(method)}
	parts := split(path)
	if len(parts) < 3 {
		return r
	}
	switch parts[0] {
	case "api":
		parts = parts[1:]
	case "apis":
		if len(parts) < 4 {
			return r
		}
		r.Group = parts[1]
		parts = parts[2:]
	default:
		return r
	}
	r.IsResource = true
	r.Version, parts = parts[0], parts[1:]

	special := parts[0] == "proxy" || parts[0] == "watch"
	switch {
	case special && len(parts) < 2:
		return Request{Path: path, Verb: strings.ToLower(method)}
	case special:
		r.Verb, parts = parts[0], parts[1:]
	default:
		switch method {
		case "POST":
			r.Verb = "create"
		case "GET", "HEAD":
			r.Verb = "get"
		case "PUT":
			r.Verb = "update"
		case "PATCH":
			r.Verb = "patch"
		case "DELETE":
			r.Verb = "delete"
		default:
			r.Verb = ""
		}
	}
	if parts[0] == "namespaces" && len(parts) > 1 {
		r.Namespace = parts[1]
		// status and finalize are the namespace's own; anything else after
		// the name is a resource inside it.
		if len(parts) > 2 && parts[2] != "status" && parts[2] != "finalize" {
			parts = parts[2:]
		}
	}
	r.Resource = parts[0]
	if len(parts) > 1 {
		r.Name = parts[1]
	}
	if len(parts) > 2 && r.Verb != "proxy" {
		r.Subresource = parts[2]
		r.Rest = strings.Join(parts[3:], "/")
	}

	if r.Name == "" && r.Verb == "get" {
		r.Verb = "list"
		if w := query.Get("watch"); w != "" {
			if on, err := strconv.ParseBool(w); err != nil || on {
				r.Verb = "watch"
			}
		}
		if name, ok := strings.CutPrefix(query.Get("fieldSelector"), "metadata.name="); ok && !strings.Contains(name, ",") {
			r.Name = name
		}
	}
	if r.Name == "" && r.Verb == "delete" {
		r.Verb = "deletecollection"
	}
	return r
}

// split is the API server's: the outer slashes go, and the rest is cut at
// each slash.
func split(path string) []string {
	path = strings.Trim(path, "/")
	if path == "" {
		return nil
	}
	return strings.Split(path, "/")
}
