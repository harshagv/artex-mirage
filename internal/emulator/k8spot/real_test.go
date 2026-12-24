package k8spot

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/event"
)

// What these tests want is what a kube-apiserver v1.28.2 was seen to answer
// to the same requests on 2026-12-23 and 24, in docs/P12-CLOUD.md.

const jsonPatchType, mergePatchType, strategicType = "application/json-patch+json", "application/merge-patch+json", "application/strategic-merge-patch+json"

func body(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAnObjectIsCompletedAsTheServerCompletesIt(t *testing.T) {
	c := start(t, Config{})
	const apps, batch, core = "/apis/apps/v1/namespaces/prod/", "/apis/batch/v1/namespaces/prod/", "/api/v1/namespaces/prod/"
	const tpl = `"template":{"metadata":{"labels":{"a":"b"}},"spec":{"containers":[{"image":"alpine","name":"c"}]}}`
	const sel = `"selector":{"matchLabels":{"a":"b"}},`
	const pod = `{"metadata":{"creationTimestamp":null,"labels":{"a":"b"}},"spec":{"containers":[{"name":"c","image":"alpine","resources":{},"terminationMessagePath":"/dev/termination-log","terminationMessagePolicy":"File","imagePullPolicy":"Always"}],"restartPolicy":"Always","terminationGracePeriodSeconds":30,"dnsPolicy":"ClusterFirst","securityContext":{},"schedulerName":"default-scheduler"}}`
	const selected = `"selector":{"matchLabels":{"a":"b"}},"template":` + pod
	for _, tc := range []struct{ path, sent, spec, status string }{
		{apps + "deployments", tpl + `,` + strings.TrimSuffix(sel, ","), `{"replicas":1,` + selected + `,"strategy":{"type":"RollingUpdate","rollingUpdate":{"maxUnavailable":"25%","maxSurge":"25%"}},"revisionHistoryLimit":10,"progressDeadlineSeconds":600}`, `{}`},
		{apps + "daemonsets", sel + tpl, `{` + selected + `,"updateStrategy":{"type":"RollingUpdate","rollingUpdate":{"maxUnavailable":1,"maxSurge":0}},"revisionHistoryLimit":10}`, `{"currentNumberScheduled":0,"numberMisscheduled":0,"desiredNumberScheduled":0,"numberReady":0}`},
		{apps + "replicasets", sel + tpl, `{"replicas":1,` + selected + `}`, `{"replicas":0}`},
		{apps + "statefulsets", `"serviceName":"z",` + sel + tpl, `{"replicas":1,` + selected + `,"serviceName":"z","podManagementPolicy":"OrderedReady","updateStrategy":{"type":"RollingUpdate","rollingUpdate":{"partition":0}},"revisionHistoryLimit":10,"persistentVolumeClaimRetentionPolicy":{"whenDeleted":"Retain","whenScaled":"Retain"}}`, `{"replicas":0,"availableReplicas":0}`},
	} {
		r := c.want(201, c.do("POST", tc.path, `{"metadata":{"name":"z"},"spec":{`+tc.sent+`}}`))
		if got := body(t, r.obj.at("spec")); got != tc.spec {
			t.Errorf("%s spec:\n got %s\nwant %s", tc.path, got, tc.spec)
		}
		if got := body(t, r.obj.at("status")); got != tc.status {
			t.Errorf("%s status: got %s want %s", tc.path, got, tc.status)
		}
		if r.obj.str("kind") == "" || integer(r.obj.at("metadata").get("generation")) != 1 {
			t.Errorf("%s: %s", tc.path, r.body)
		}
	}
	job := c.want(201, c.do("POST", batch+"jobs", `{"metadata":{"name":"z"},"spec":{"template":{"spec":{"restartPolicy":"Never","containers":[{"name":"c","image":"a:1"}]}}}}`)).obj
	uid := job.at("metadata").str("uid")
	if got := strings.Join(job.at("spec").keys(), " "); got != "parallelism completions backoffLimit selector template completionMode suspend" {
		t.Errorf("job: %s", got)
	}
	want := `{"batch.kubernetes.io/controller-uid":"` + uid + `","batch.kubernetes.io/job-name":"z","controller-uid":"` + uid + `","job-name":"z"}`
	if a, b := body(t, job.at("metadata", "labels")), body(t, job.at("spec", "template", "metadata", "labels")); a != want || b != want {
		t.Errorf("job labels: %s, %s", a, b)
	}

	svc := c.want(201, c.do("POST", core+"services", `{"metadata":{"name":"z"},"spec":{"type":"NodePort","ports":[{"port":81}]}}`)).obj.at("spec")
	if got := strings.Join(svc.keys(), " "); got != "ports clusterIP clusterIPs type sessionAffinity externalTrafficPolicy ipFamilies ipFamilyPolicy internalTrafficPolicy" {
		t.Errorf("service: %s", got)
	}
	port := objects(svc.list("ports"))[0]
	if n := integer(port.get("nodePort")); n < 30000 || n > 32767 || port.str("protocol") != "TCP" || integer(port.get("targetPort")) != 81 {
		t.Errorf("port: %s", body(t, port))
	}

	sec := c.want(201, c.do("POST", core+"secrets", `{"metadata":{"name":"z"},"stringData":{"b":"y","a":"x"}}`)).obj
	if body(t, sec.at("data")) != `{"a":"eA==","b":"eQ=="}` || sec.has("stringData") || sec.str("type") != "Opaque" {
		t.Errorf("secret: %s", body(t, sec))
	}

	p := c.want(201, c.do("POST", core+"pods", `{"metadata":{"name":"z"},"spec":{"containers":[{"name":"c","image":"a:1"}]}}`)).obj.at("spec")
	if got := strings.Join(p.keys(), " "); got != "volumes containers restartPolicy terminationGracePeriodSeconds dnsPolicy serviceAccountName serviceAccount securityContext schedulerName tolerations priority enableServiceLinks preemptionPolicy" {
		t.Errorf("pod: %s", got)
	}
	mount := objects(objects(p.list("containers"))[0].list("volumeMounts"))[0]
	if v := objects(p.list("volumes"))[0]; !strings.HasPrefix(v.str("name"), "kube-api-access-") || mount.str("name") != v.str("name") || mount.str("mountPath") != tokenMount {
		t.Errorf("token: %s", body(t, p))
	}
	none := c.want(201, c.do("POST", core+"pods", `{"metadata":{"name":"y"},"spec":{"automountServiceAccountToken":false,"containers":[{"name":"c","image":"a:1"}]}}`)).obj.at("spec")
	if none.has("volumes") {
		t.Errorf("a token nobody wanted: %s", body(t, none))
	}

	// A namespace comes with an account and the cluster's CA.
	c.want(201, c.do("POST", "/api/v1/namespaces", `{"metadata":{"name":"new"}}`))
	c.want(200, c.do("GET", "/api/v1/namespaces/new/serviceaccounts/default", ""))
	c.want(200, c.do("GET", "/api/v1/namespaces/new/configmaps/kube-root-ca.crt", ""))
	c.want(201, c.do("POST", "/api/v1/namespaces/new/pods", `{"metadata":{"name":"y"},"spec":{"containers":[{"name":"c","image":"a:1"}]}}`))
}

func TestPatchesAreApplied(t *testing.T) {
	c := start(t, Config{})
	const path = "/apis/apps/v1/namespaces/prod/deployments/z"
	c.want(201, c.do("POST", strings.TrimSuffix(path, "/z"), `{"metadata":{"name":"z"},"spec":{"selector":{"matchLabels":{"a":"b"}},"template":{"metadata":{"labels":{"a":"b"}},"spec":{"containers":[{"name":"c","image":"alpine","env":[{"name":"E","value":"1"}]}]}}}}`))
	n := len(c.sink.reasons())
	for i, tc := range []struct {
		media, patch string
		status       int
		want         string // in the answer
	}{
		// What is new goes in front of what was there.
		{strategicType, `{"spec":{"template":{"spec":{"containers":[{"name":"n","image":"m"}],"hostPID":true}}}}`, 200, `"containers":[{"name":"n","image":"m"`},
		{strategicType, `{"spec":{"template":{"spec":{"$setElementOrder/containers":[{"name":"c"}],"containers":[{"name":"c","image":"new","env":[{"name":"F","value":"2"}]}]}}}}`, 200, `{"name":"c","image":"new","env":[{"name":"F","value":"2"},{"name":"E","value":"1"}]`},
		{strategicType, `{"spec":{"template":{"spec":{"containers":[{"name":"n","$patch":"delete"}]}}}}`, 200, `"containers":[{"name":"c","image":"new"`},
		{jsonPatchType, `[{"op":"remove","path":"/spec"}]`, 422, "spec.selector: Required value"},
		{jsonPatchType, `[{"op":"remove","path":"/zz"}]`, 422, errPatch.Error()},
		{jsonPatchType, `[{"op":"test","path":"/metadata/name","value":"y"}]`, 422, errPatch.Error()},
		{jsonPatchType, `[{"op":"zz","path":"/metadata/name"}]`, 422, errPatch.Error()},
		{jsonPatchType, `[{"op":"add","path":"/spec/template/spec/containers/-","value":{"name":"q","image":"w"}},{"op":"add","path":"/metadata/labels","value":{"x":"y"}}]`, 200, `{"name":"q","image":"w"`},
		{jsonPatchType, `[{"op":"replace","path":"/metadata/labels/none","value":"v"}]`, 200, `"labels":{"none":"v","x":"y"}`},
		{jsonPatchType, `[{"op":"replace","path":"/metadata/none/none","value":"v"}]`, 422, errPatch.Error()},
		{jsonPatchType, `{}`, 400, "error decoding patch: json: cannot unmarshal object into Go value of type []handlers.jsonPatchOp"},
		{mergePatchType, `{`, 400, "error decoding patch: unexpected end of JSON input"},
		{mergePatchType, `{"spec":{"selector":null}}`, 422, `spec.selector: Invalid value: \"null\": field is immutable`},
		{mergePatchType, `{"spec":{"replicas":5}}`, 200, `"replicas":5`},
		{"application/json", `{}`, 415, "415: Unsupported Media Type"},
	} {
		if r := c.do("PATCH", path, tc.patch, "Content-Type", tc.media); r.status != tc.status || !strings.Contains(string(r.body), tc.want) {
			t.Errorf("%d: %s: %d %s", i, tc.patch, r.status, r.body)
		}
	}
	if g := integer(c.do("GET", path, "").obj.at("metadata").get("generation")); g != 6 { // five changes of the spec, and one of the labels
		t.Errorf("generation %d", g)
	}
	// Every attempt is in the record, the refused ones too.
	if got := c.sink.reasons()[n:]; len(got) < 14 {
		t.Errorf("%d recorded: %v", len(got), got)
	}
	// What copies can add up to is bounded.
	ops := []string{`{"op":"add","path":"/metadata/annotations","value":{"a":"` + strings.Repeat("x", 1000) + `"}}`}
	for i := range 40 {
		ops = append(ops, `{"op":"copy","from":"/metadata","path":"/metadata/annotations/a`+strings.Repeat("a", i+1)+`"}`)
	}
	c.want(422, c.do("PATCH", path, "["+strings.Join(ops, ",")+"]", "Content-Type", jsonPatchType))
}

func TestRefusalsAreInTheServersWords(t *testing.T) {
	c := start(t, Config{})
	const pods, deps = "/api/v1/namespaces/prod/pods", "/apis/apps/v1/namespaces/prod/deployments"
	const spec = `"spec":{"containers":[{"name":"c","image":"x"}]}`
	for _, tc := range []struct {
		method, path, body string
		status             int
		message            string
	}{
		{"POST", pods, `{"kind":"Secret","metadata":{"name":"x"}}`, 400, `Secret in version "v1" cannot be handled as a Pod: converting (v1.Secret) to (core.Pod): unknown conversion`},
		{"POST", pods, `{"kind":"Zed","apiVersion":"v1"}`, 400, `Zed in version "v1" cannot be handled as a Pod: no kind "Zed" is registered for version "v1" in scheme "pkg/api/legacyscheme/scheme.go:30"`},
		{"POST", pods, `{`, 400, `the object provided is unrecognized (must be of type Pod): couldn't get version/kind; json parse error: unexpected end of JSON input ({)`},
		{"POST", pods, `hello`, 400, `the object provided is unrecognized (must be of type Pod): couldn't get version/kind; json parse error: invalid character 'h' looking for beginning of value (68656c6c6f)`},
		{"POST", pods, ``, 400, `the object provided is unrecognized (must be of type Pod): couldn't get version/kind; json parse error: unexpected end of JSON input (<empty>)`},
		{"POST", pods, `{"metadata":{"name":"x"},"spec":{"serviceAccountName":"nope","containers":[{"name":"c","image":"x"}]}}`, 403, `pods "x" is forbidden: error looking up service account prod/nope: serviceaccount "nope" not found`},
		{"POST", pods + "?fieldValidation=Strict", `{"a":1,"metadata":{"name":"x"},"spec":{"b":1,"containers":[{"name":"c","image":"x","q":1}]}}`, 400, `Pod in version "v1" cannot be handled as a Pod: strict decoding error: unknown field "a", unknown field "spec.b", unknown field "spec.containers[0].q"`},
		{"POST", pods + "?dryRun=x", `{"metadata":{"name":"x"},` + spec + `}`, 422, `CreateOptions.meta.k8s.io "" is invalid: dryRun: Unsupported value: []string{"x"}: supported values: "All"`},
		{"POST", deps, `{"metadata":{"name":"x"},"spec":{"template":{` + spec + `}}}`, 422, "Deployment.apps \"x\" is invalid: [spec.selector: Required value, spec.template.metadata.labels: Invalid value: map[string]string(nil): `selector` does not match template `labels`]"},
		{"POST", "/apis/batch/v1/namespaces/prod/jobs", `{"metadata":{"name":"x"},"spec":{"template":{` + spec + `}}}`, 422, `Job.batch "x" is invalid: spec.template.spec.restartPolicy: Required value: valid values: "OnFailure", "Never"`},
		{"POST", "/api/v1/namespaces/prod/secrets", `{"metadata":{"name":"x"},"data":{"a":"YQ"}}`, 400, `Secret in version "v1" cannot be handled as a Secret: illegal base64 data at input byte 0`},
		{"POST", "/api/v1/namespaces/prod/secrets", `{"metadata":{"name":"x"},"type":"kubernetes.io/tls"}`, 422, `Secret "x" is invalid: [data[tls.crt]: Required value, data[tls.key]: Required value]`},
		{"POST", "/api/v1/namespaces/prod/services", `{"metadata":{"name":"x"},"spec":{}}`, 422, `Service "x" is invalid: spec.ports: Required value`},
		{"DELETE", "/apis/apps/v1/namespaces/prod/deployments/billing-api?propagationPolicy=zz", ``, 422, `DeleteOptions.meta.k8s.io "" is invalid: propagationPolicy: Unsupported value: "zz": supported values: "Foreground", "Background", "Orphan", "nil"`},
		{"GET", pods + "?limit=x", ``, 400, `strconv.ParseInt: parsing "x": invalid syntax`},
		{"GET", pods + "?resourceVersion=x", ``, 500, `resourceVersion: Invalid value: "x": strconv.ParseUint: parsing "x": invalid syntax`},
		{"GET", pods + "?continue=x", ``, 400, `invalid continue token: continue key is not valid: illegal base64 data at input byte 0`},
		{"GET", pods + "?fieldSelector=zz%3D1", ``, 400, `field label not supported: zz`},
		{"GET", deps + "?fieldSelector=zz%3D1", ``, 400, `"zz" is not a known field selector: only "metadata.name", "metadata.namespace"`},
		{"GET", "/api/v1/nothings", ``, 404, "the server could not find the requested resource"},
		{"GET", "/apis/apps/v9/deployments", ``, 404, "the server could not find the requested resource"},
	} {
		r := c.do(tc.method, tc.path, tc.body)
		if r.status != tc.status || r.obj.str("message") != tc.message {
			t.Errorf("%s %s %s:\n got %d %s\nwant %d %s", tc.method, tc.path, tc.body, r.status, r.obj.str("message"), tc.status, tc.message)
		}
	}
	for sel, want := range map[string]string{
		"==": "found '==', expected: !, identifier, or 'end of string'", "a===": "unable to parse requirement: found '=', expected: identifier",
		"a in b": "unable to parse requirement: found 'b' expected: '('", "a in (b": "unable to parse requirement: found '', expected: ',' or ')'",
		"a=b=c": "found '=', expected: ',' or 'end of string'", "!": "unable to parse requirement: found '', expected: identifier",
		"a b c": "unable to parse requirement: found 'b', expected: in, notin, =, ==, !=, gt, lt", "a=b,": "found '', expected: identifier after ','",
		"a=-b": `unable to parse requirement: values[0][a]: Invalid value: "-b": ` + badLabelValue, "-a=b": `unable to parse requirement: <nil>: Invalid value: "-a": ` + badLabelKey,
		"a>x": `unable to parse requirement: values[0]: Invalid value: "x": for 'Gt', 'Lt' operators, the value must be an integer`,
		"a=(": "unable to parse requirement: found '(', expected: identifier", "a notin (b,c)": "", "a in ()": "", "a>1": "",
	} {
		if _, err := labelSelector(sel); want == "" && err != nil || want != "" && (err == nil || err.Error() != want) {
			t.Errorf("%q: %v, want %s", sel, err, want)
		}
	}
	// A field it does not know is dropped, with a warning.
	r := c.want(201, c.do("POST", pods, `{"metadata":{"name":"x"},"spec":{"yyy":2,"nodeSelector":{"gpu":"yes"},"containers":[{"name":"c","image":"x"}]}}`))
	if w := r.header.Get("Warning"); w != `299 - "unknown field \"spec.yyy\""` || strings.Contains(string(r.body), "yyy") {
		t.Errorf("warning %q: %s", w, r.body)
	}
	// No node is like that, so there is no log and nowhere to run a command.
	if r := c.want(204, c.do("GET", pods+"/x/log", "")); len(r.body) != 0 || r.header.Get("X-Kubernetes-Pf-Flowschema-Uid") != "" {
		t.Errorf("log: %q %v", r.body, r.header)
	}
	// Any other is put on the node, whose kubelet cannot be asked.
	if r := c.want(201, c.do("POST", pods, `{"metadata":{"name":"y"},`+spec+`}`)); r.obj.at("spec").has("nodeName") {
		t.Errorf("on a node before anyone could put it there: %s", r.body)
	}
	if o := c.want(200, c.do("GET", pods+"/y", "")).obj; o.at("spec").str("nodeName") == "" || objects(o.at("status").list("conditions"))[0].str("type") != "PodScheduled" {
		t.Errorf("not scheduled: %s", body(t, o))
	}
	c.want(500, c.do("GET", pods+"/y/log", ""))
	c.want(400, c.do("POST", pods+"/x/exec?command=id", ""))
	d := c.sink.kind(event.KindRequestDenied)
	if last := d[len(d)-1].Detail; last["reason"] != "k8s_exec" || last["command"] != "id" {
		t.Errorf("exec: %v", last)
	}
}

func TestListsComeInPages(t *testing.T) {
	c := start(t, Config{})
	const path = "/apis/rbac.authorization.k8s.io/v1/clusterroles"
	all := names(c.do("GET", path, ""))
	var got []string
	for next, pages := "", 0; ; pages++ {
		r := c.want(200, c.do("GET", path+"?limit=25&continue="+next, ""))
		got = append(got, names(r)...)
		m := r.obj.at("metadata")
		if next = m.str("continue"); next == "" {
			if m.has("remainingItemCount") || pages < 2 {
				t.Errorf("after %d pages: %s", pages, body(t, m))
			}
			break
		}
		if integer(m.get("remainingItemCount")) != len(all)-len(got) {
			t.Errorf("remaining: %s after %d of %d", body(t, m), len(got), len(all))
		}
	}
	if strings.Join(got, " ") != strings.Join(all, " ") || len(all) < 60 {
		t.Errorf("paged %d of %d", len(got), len(all))
	}
}

func TestDeletingAJobKeepsItsPods(t *testing.T) {
	c := start(t, Config{})
	const jobs = "/apis/batch/v1/namespaces/prod/jobs"
	job := `{"metadata":{"name":"z"},"spec":{"template":{"spec":{"restartPolicy":"Never","containers":[{"name":"c","image":"a:1"}]}}}}`
	c.want(201, c.do("POST", jobs, job))
	r := c.want(200, c.do("DELETE", jobs+"/z", ""))
	if r.obj.str("kind") != "Job" || body(t, r.obj.at("metadata").get("finalizers")) != `["orphan"]` || !strings.Contains(r.header.Get("Warning"), "child pods are preserved by default") {
		t.Errorf("%v %s", r.header, r.body)
	}
	c.want(201, c.do("POST", jobs, job))
	if r := c.want(200, c.do("DELETE", jobs+"/z", `{"propagationPolicy":"Background"}`)); r.obj.str("kind") != "Status" || r.header.Get("Warning") != "" {
		t.Errorf("%v %s", r.header, r.body)
	}
}

func TestWhatTheServerSaysOfItself(t *testing.T) {
	c := start(t, Config{})
	r := c.want(200, c.do("GET", "/openapi/v2", ""))
	if r.obj.at("info").str("version") != Version || r.header.Get("Etag") != openapiTag || r.header.Get("Content-Type") != jsonType || len(r.header.Values("Vary")) != 2 {
		t.Errorf("openapi: %v", r.header)
	}
	c.want(304, c.do("GET", "/openapi/v2", "", "If-None-Match", openapiTag))
	c.want(406, c.do("GET", "/openapi/v2", "", "Accept", "text/html"))
	pb := c.want(200, c.do("GET", "/openapi/v2", "", "Accept", "application/com.github.proto-openapi.spec.v2@v1.0+protobuf"))
	if !bytes.HasPrefix(pb.body, []byte("\n\x032.0")) || pb.header.Get("Content-Type") != "application/com.github.proto-openapi.spec.v2.v1.0+protobuf" {
		t.Errorf("protobuf: %.20q %v", pb.body, pb.header)
	}
	// Large answers are compressed for whoever takes that, and small ones are not.
	for path, want := range map[string]string{"/openapi/v2": "gzip", "/apis/rbac.authorization.k8s.io/v1/clusterroles?pretty=1&includeObject=Object": "gzip", "/api/v1/pods?limit=1": ""} {
		r := c.want(200, c.do("GET", path, "", "Accept-Encoding", "gzip", "Accept", "application/json;as=Table;v=v1;g=meta.k8s.io,application/json"))
		if r.header.Get("Content-Encoding") != want {
			t.Errorf("%s: %v", path, r.header)
		}
		if want != "" {
			z, err := gzip.NewReader(bytes.NewReader(r.body))
			if err != nil {
				t.Fatal(err)
			}
			if b, err := io.ReadAll(z); err != nil || len(b) < gzipAbove || b[0] != '{' {
				t.Errorf("%s: %v %.20q", path, err, b)
			}
		}
	}
	for path, want := range map[string]string{"/healthz": "ok", "/readyz/etcd": "ok", "/livez?verbose&exclude=etcd": "[+]ping ok\n"} {
		if r := c.want(200, c.do("GET", path, "")); !strings.HasPrefix(string(r.body), want) {
			t.Errorf("%s: %q", path, r.body)
		}
	}
	c.want(404, c.do("GET", "/healthz/nope", ""))
	c.want(405, c.do("HEAD", "/api/v1/pods", ""))
	r = c.want(406, c.do("GET", "/api/v1/pods", "", "Accept", "text/html"))
	if !strings.HasSuffix(r.obj.str("message"), "application/vnd.kubernetes.protobuf;stream=watch") {
		t.Errorf("not acceptable: %s", r.body)
	}
	// The key its own tokens verify with is the one it publishes.
	if r := c.want(200, c.do("GET", "/openid/v1/jwks", "")); !strings.Contains(string(r.body), `"alg":"RS256"`) || r.header.Get("Content-Type") != "application/jwk-set+json" {
		t.Errorf("jwks: %v %s", r.header, r.body)
	}
	// The flow schema it names is one it lists.
	uid := c.do("GET", "/api/v1/pods", "").header.Get("X-Kubernetes-Pf-Flowschema-Uid")
	if fs := c.want(200, c.do("GET", "/apis/flowcontrol.apiserver.k8s.io/v1beta3/flowschemas/global-default", "")).obj; fs.at("metadata").str("uid") != uid {
		t.Errorf("flow schema %s is not %s", fs.at("metadata").str("uid"), uid)
	}
}
