package kubeapi

import (
	"strings"
	"testing"
)

// The cases are those of the API server's own requestinfo tests, with the
// shapes an attacker sends.
func TestParseLine(t *testing.T) {
	for line, want := range map[string]Request{
		"GET /version":                                        {Verb: "get", Path: "/version"},
		"GET /":                                               {Verb: "get", Path: "/"},
		"POST /api/v1":                                        {Verb: "post", Path: "/api/v1"},
		"GET /apis/apps/v1":                                   {Verb: "get", Path: "/apis/apps/v1"},
		"GET /healthz/a/b/c":                                  {Verb: "get", Path: "/healthz/a/b/c"},
		"GET /api/v1/pods":                                    {IsResource: true, Verb: "list", Version: "v1", Resource: "pods"},
		"GET /api/v1/pods?watch=1":                            {IsResource: true, Verb: "watch", Version: "v1", Resource: "pods"},
		"GET /api/v1/pods?watch=false":                        {IsResource: true, Verb: "list", Version: "v1", Resource: "pods"},
		"HEAD /api/v1/nodes/n":                                {IsResource: true, Verb: "get", Version: "v1", Resource: "nodes", Name: "n"},
		"GET /api/v1/namespaces":                              {IsResource: true, Verb: "list", Version: "v1", Resource: "namespaces"},
		"GET /api/v1/namespaces/a":                            {IsResource: true, Verb: "get", Version: "v1", Namespace: "a", Resource: "namespaces", Name: "a"},
		"PUT /api/v1/namespaces/a/finalize":                   {IsResource: true, Verb: "update", Version: "v1", Namespace: "a", Resource: "namespaces", Name: "a", Subresource: "finalize"},
		"GET /api/v1/namespaces/a/secrets":                    {IsResource: true, Verb: "list", Version: "v1", Namespace: "a", Resource: "secrets"},
		"DELETE /api/v1/namespaces/a/pods":                    {IsResource: true, Verb: "deletecollection", Version: "v1", Namespace: "a", Resource: "pods"},
		"DELETE /api/v1/namespaces/a/pods/b":                  {IsResource: true, Verb: "delete", Version: "v1", Namespace: "a", Resource: "pods", Name: "b"},
		"POST /api/v1/namespaces/a/pods/b/exec?command=id":    {IsResource: true, Verb: "create", Version: "v1", Namespace: "a", Resource: "pods", Name: "b", Subresource: "exec"},
		"GET /api/v1/nodes/n/proxy/run/x HTTP/1.1":            {IsResource: true, Verb: "get", Version: "v1", Resource: "nodes", Name: "n", Subresource: "proxy", Rest: "run/x"},
		"PATCH /apis/apps/v1/namespaces/a/deployments/d":      {IsResource: true, Verb: "patch", Group: "apps", Version: "v1", Namespace: "a", Resource: "deployments", Name: "d"},
		"GET /api/v1/watch/namespaces/a/pods":                 {IsResource: true, Verb: "watch", Version: "v1", Namespace: "a", Resource: "pods"},
		"GET /api/v1/secrets?fieldSelector=metadata.name%3Dx": {IsResource: true, Verb: "list", Version: "v1", Resource: "secrets", Name: "x"},
	} {
		got, ok := ParseLine(line)
		if want.Path == "" {
			got.Path = ""
		}
		if !ok || got != want {
			t.Errorf("%s\n got %+v\nwant %+v", line, got, want)
		}
	}
	for _, line := range []string{"", "GET", "GET pods", " /api", "GET /%zz"} {
		if r, ok := ParseLine(line); ok {
			t.Errorf("%q parsed as %+v", line, r)
		}
	}
}

func FuzzParseLine(f *testing.F) {
	f.Add("GET /api/v1/namespaces/a/pods/b/exec?command=id")
	f.Add("GET /apis///watch/x")
	f.Fuzz(func(t *testing.T, line string) {
		r, ok := ParseLine(line)
		if ok && r.IsResource && strings.Contains(r.Resource+r.Namespace+r.Subresource, "/") {
			t.Fatalf("%q: a slash in %+v", line, r)
		}
		if !r.IsResource && r.Resource != "" {
			t.Fatalf("%q: %+v", line, r)
		}
	})
}
