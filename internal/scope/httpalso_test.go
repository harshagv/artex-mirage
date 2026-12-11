package scope

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPAlsoValidation(t *testing.T) {
	bad := map[string]string{
		`"http_also":[{"methods":["POST"],"path_prefixes":["/api/companies"]}]`:                                                                                        "http_also but no http rule",
		`"http":{"methods":["GET"],"path_prefixes":["/api/"]},"http_also":[{"methods":[],"path_prefixes":["/api/companies"]}]`:                                         "http_also 1: an http rule needs methods",
		`"http":{"methods":["GET"],"path_prefixes":["/api/"]},"http_also":[{"methods":["POST"],"path_prefixes":["/x"]},{"methods":["CONNECT"],"path_prefixes":["/"]}]`: "http_also 2: http method CONNECT",
		`"http":{"methods":["GET"],"path_prefixes":["/api/"]},"http_also":[{"methods":["POST"],"path_prefixes":["/api/../admin"]}]`:                                    "http_also 1: http path prefix",
		`"http":{"methods":["GET"],"path_prefixes":["/api/"]},"http_also":[{"methods":["post"],"path_prefixes":["/api/companies"]}]`:                                   "http_also 1: http method \"post\"",
	}
	for frag, want := range bad {
		_, err := Parse([]byte(`{"version":1,"targets":[{"name":"api","address":"127.0.0.1:8080","authorized_by":"t",` + frag + `}]}`))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", frag, err, want)
		}
	}
}

// http_also adds to the target's rule and nothing else: each extra rule
// allows only its own methods on its own paths, never one rule's method on
// another rule's path.
func TestHTTPAlsoAllowsEachRuleOnItsOwn(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path)
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	d := httpScope(t, addr, `,"http_only":true,"http":{"methods":["GET"],"path_prefixes":["/api/"]},
		"http_also":[{"methods":["POST"],"path_prefixes":["/api/companies"]},{"methods":["DELETE"],"path_prefixes":["/api/companies/"]}]`)
	c, err := d.HTTPClient("api")
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string) error {
		req, _ := http.NewRequest(method, srv.URL+path, nil)
		resp, err := c.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	for _, ok := range [][2]string{{"GET", "/api/companies"}, {"POST", "/api/companies"}, {"DELETE", "/api/companies/7"}} {
		if err := do(ok[0], ok[1]); err != nil {
			t.Errorf("%s %s: %v", ok[0], ok[1], err)
		}
	}
	for _, no := range [][2]string{
		{"POST", "/api/tasks"},               // POST only on its path
		{"POST", "/api/companiesx"},          // nor on a longer name
		{"POST", "/api/companies/7/../../x"}, // nor climbing out of it
		{"DELETE", "/api/companies"},         // DELETE only under it
		{"DELETE", "/api/tasks/7"},
		{"PUT", "/api/companies/7"}, // no rule has PUT
		{"GET", "/admin"},
	} {
		err := do(no[0], no[1])
		if err == nil || !errors.Is(err, ErrOutOfScope) {
			t.Errorf("%s %s: %v, want it refused", no[0], no[1], err)
			continue
		}
		if !strings.Contains(err.Error(), "nor in any of its 2 http_also rules") {
			t.Errorf("%s %s: %v, want the refusal to say the extra rules were tried", no[0], no[1], err)
		}
	}
	if strings.Join(got, ",") != "GET /api/companies,POST /api/companies,DELETE /api/companies/7" {
		t.Errorf("the server saw %v; nothing refused may reach it", got)
	}
}

func TestExactPathValidation(t *testing.T) {
	for _, p := range []string{"api", "/", "/api/", "/api//x", "/api/../x", "/api/./x", "/api/{name}", "/api/x{id}", "/api/{id}x", "/api/{id", "/api/x?y", "/api/%7Bid%7D", `/api\x`} {
		_, err := Parse([]byte(`{"version":1,"targets":[{"name":"api","address":"127.0.0.1:8080","authorized_by":"t","http":{"methods":["GET"],"paths":["` + strings.ReplaceAll(p, `\`, `\\`) + `"]}}]}`))
		if err == nil || !strings.Contains(err.Error(), "only pattern is a whole {id} segment") {
			t.Errorf("path %q: %v", p, err)
		}
	}
	for _, p := range []string{"/api/companies", "/api/companies/{id}", "/api/{id}/scope/{id}"} {
		if _, err := Parse([]byte(`{"version":1,"targets":[{"name":"api","address":"127.0.0.1:8080","authorized_by":"t","http":{"methods":["GET"],"paths":["` + p + `"]}}]}`)); err != nil {
			t.Errorf("path %q: %v", p, err)
		}
	}
}

func TestExactPathsAllowNothingUnderThem(t *testing.T) {
	r := HTTPRule{Methods: []string{"POST", "DELETE"}, Paths: []string{"/api/companies", "/api/companies/{id}"}}
	if err := r.validate(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/api/companies", "/api/companies/1", "/api/companies/12", "/api/companies/1234567890123456789"} {
		if err := r.allows("POST", p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, p := range []string{
		"/api/companies/",                     // not the path, and no id
		"/api/companies/0",                    // no id is 0
		"/api/companies/012",                  // nor has a leading zero
		"/api/companies/-1",                   // nor a sign
		"/api/companies/12345678901234567890", // 20 digits
		"/api/companies/1a",
		"/api/companies/12/",
		"/api/companies/12/scope",
		"/api/companies/x/../12/scope",
		"/api/companies/%31",       // an encoded digit: the path as sent is not an id
		"/api/companies/1%2fscope", // nor is an encoded slash
		"/api/companiesx",
		"/api/companies/{id}",
		"/api",
	} {
		if err := r.allows("POST", p); err == nil || !errors.Is(err, ErrOutOfScope) {
			t.Errorf("%s: %v, want it refused", p, err)
		}
	}
	if err := r.allows("GET", "/api/companies"); err == nil {
		t.Error("a method the rule does not list")
	}
}
