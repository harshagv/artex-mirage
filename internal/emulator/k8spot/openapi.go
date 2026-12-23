package k8spot

import "strings"

// The schema kubectl asks for before "create -f" and "apply". Only what it
// checks is here: that the server validates fields itself, which every
// server since 1.27 does, so kubectl leaves the checking to it.

func openapiIndex() *answer {
	paths := &object{}
	add := func(gv string) {
		paths.set(gv, fieldsOf("serverRelativeURL", "/openapi/v3/"+gv+"?hash="+strings.ToUpper(hash([]byte(Version+gv)))))
	}
	add("api/v1")
	for _, g := range apiGroups {
		for _, v := range g.versions {
			add("apis/" + g.name + "/" + v)
		}
	}
	return &answer{status: 200, obj: fieldsOf("paths", paths)}
}

func openapiFor(gv string) *answer {
	group, version, _ := strings.Cut(strings.TrimPrefix(gv, "apis/"), "/")
	if gv == "api/v1" {
		group, version = "", "v1"
	}
	paths := &object{}
	param := func(name, description string) *object {
		return fieldsOf("name", name, "in", "query", "description", description, "schema", fieldsOf("type", "string", "uniqueItems", true))
	}
	for _, k := range resources {
		if k.group != group || k.version != version || k.reviewOnly {
			continue
		}
		path := "/" + gv
		if k.namespaced {
			path += "/namespaces/{namespace}"
		}
		gvk := fieldsOf("group", k.group, "kind", k.kind, "version", k.version)
		paths.set(path+"/"+k.plural+"/{name}", fieldsOf("patch", fieldsOf(
			"operationId", "patch"+k.kind,
			"parameters", []any{param("dryRun", "All: process without persisting."), param("fieldValidation", "Ignore, Warn or Strict.")},
			"responses", fieldsOf("200", fieldsOf("description", "OK")),
			"x-kubernetes-action", "patch", "x-kubernetes-group-version-kind", gvk)))
	}
	if len(paths.fields) == 0 {
		return notFoundPage()
	}
	return &answer{status: 200, obj: fieldsOf("openapi", "3.0.0", "info", fieldsOf("title", "Kubernetes", "version", Version), "paths", paths)}
}
