package k8spot

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"io"
	"strconv"
	"strings"
	"sync"
)

// The whole API as kube-apiserver v1.28.2 describes it at /openapi/v2, in
// both of its forms. It was asked on 2026-12-24, and names no installation.
// The text is the Kubernetes authors', under the Apache License 2.0.
var (
	//go:embed real/openapi-v2.json.gz
	openapiJSON []byte
	//go:embed real/openapi-v2.pb.gz
	openapiProto []byte

	openapiText   = sync.OnceValue(func() string { return gunzip(openapiJSON) })
	openapiBinary = sync.OnceValue(func() string { return gunzip(openapiProto) })
)

const openapiTag = `"EBAAB3FCFBC292671E8C05D045DA84C6E762CB2E7EEBF2DDA85B479954E8DB4295C06D18E5B8D462CE2B50DC082D00CCFA3E6AA60820DB21816153931B703FF0"`

func gunzip(b []byte) string {
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err == nil {
		b, err = io.ReadAll(z)
	}
	if err != nil {
		panic("k8spot: real/openapi-v2: " + err.Error()) // embedded, and read by a test
	}
	return string(b)
}

func (q *call) openapiV2() *answer {
	const proto = "application/com.github.proto-openapi.spec.v2@v1.0+protobuf"
	a := &answer{status: 200, header: map[string]string{"Vary": "Accept-Encoding\x00Accept"}}
	text, packed := openapiText, openapiJSON
	switch {
	case q.accepts(jsonType):
		a.header["Content-Type"] = jsonType
	case q.accepts(proto):
		text, packed = openapiBinary, openapiProto
		a.header["Content-Type"] = strings.Replace(proto, "@", ".", 1)
	default:
		return &answer{status: 406, header: a.header, sniffed: true}
	}
	a.header["Etag"] = openapiTag
	if q.r.Header.Get("If-None-Match") == openapiTag {
		delete(a.header, "Content-Type")
		a.status = 304
		return a
	}
	a.header["Accept-Ranges"] = "bytes"
	a.header["Last-Modified"] = q.e.cluster.id.installed.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")
	if q.gzips() {
		a.header["Content-Encoding"] = "gzip"
		a.text = string(packed)
		return a
	}
	a.text = text()
	a.header["Content-Length"] = strconv.Itoa(len(a.text))
	return a
}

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
