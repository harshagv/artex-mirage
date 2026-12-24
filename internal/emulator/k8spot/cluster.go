package k8spot

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The cluster: one kubeadm node, which is the persona's host, running a
// small billing application. Every value is invented.
const (
	// Version is the last release in the apt repository the Kubernetes
	// project froze in 2023, which is what many Ubuntu 22.04 hosts still run.
	Version   = "v1.28.2"
	gitCommit = "89a4ea3e1e4ddd7f7572286090359983e0387b2f"
	buildDate = "2023-09-13T09:29:07Z"

	nodeIP    = "10.0.2.15"
	serviceIP = "10.96.0.1"
	registry  = "registry.prod.internal"
	release   = "2026.11.2" // what the persona's app.log says was deployed

	// deployer is the account whose token is planted. It is bound to
	// cluster-admin, as a CI account too often is.
	deployer       = "ci-deployer"
	deployerSecret = "ci-deployer-token"
	deployerUser   = "system:serviceaccount:prod:" + deployer
	anonymousUser  = "system:anonymous"
)

const rootCAText = "Contains a CA bundle that can be used to verify the kube-apiserver when using internal endpoints such as the internal service IP or kubernetes.default.svc. No other usage is guaranteed across distributions of Kubernetes clusters."

// cluster holds the synthetic objects, by qualified resource, without the
// kind and apiVersion a list leaves out.
type cluster struct {
	id       *Identity
	hostname string
	objects  map[string][]*object
}

// js is a JSON literal for a string.
func js(s string) string { b, _ := json.Marshal(s); return string(b) }

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

const day = 24 * time.Hour

// newCluster builds the objects once. anonymousAdmin adds the binding that
// is this cluster's hole.
func newCluster(id *Identity, hostname string, anonymousAdmin bool) (*cluster, error) {
	c := &cluster{id: id, hostname: hostname, objects: map[string][]*object{}}
	b := &builder{c: c}
	b.bootstrap()
	b.namespaces()
	b.node()
	b.system()
	b.app()
	if err := b.secrets(); err != nil {
		return nil, err
	}
	b.rbac(anonymousAdmin)
	return c, b.err
}

// revision is the etcd revision at a time: it only grows.
func (c *cluster) revision(t time.Time) string {
	s := int64(t.Sub(c.id.installed) / time.Second)
	if s < 0 {
		s = 0
	}
	return strconv.FormatInt(217+s*11/10, 10)
}

type builder struct {
	c   *cluster
	err error
}

// add parses body, puts metadata before it, and files the object.
func (b *builder) add(resource, ns, name string, age time.Duration, meta, body string) {
	text := `{"metadata":{` + meta + `}`
	if body != "" {
		text += "," + body
	}
	o, err := decode([]byte(text + "}"))
	if err != nil {
		if b.err == nil {
			b.err = fmt.Errorf("k8spot: %s %s: %w", resource, name, err)
		}
		return
	}
	o.set("metadata", b.meta(resource, ns, name, age, o.at("metadata")))
	plural, group, _ := strings.Cut(resource, ".")
	if i := slices.IndexFunc(resources, func(k *kindDef) bool { return k.plural == plural && k.group == group }); i >= 0 {
		complete(resources[i].kind, o)
	}
	b.c.objects[resource] = append(b.c.objects[resource], o)
}

// meta is an object's metadata, in the API's order, with what more adds.
func (b *builder) meta(resource, ns, name string, age time.Duration, more *object) *object {
	created := b.c.id.installed.Add(age)
	m := fieldsOf("name", name)
	if ns != "" {
		m.set("namespace", ns)
	}
	m.set("uid", b.c.id.uid(resource+"/"+ns+"/"+name))
	m.set("resourceVersion", b.c.revision(created.Add(time.Duration(len(name))*time.Second)))
	if g := more.get("generation"); g != nil {
		m.set("generation", g)
	}
	m.set("creationTimestamp", stamp(created))
	for _, f := range more.fields {
		if !m.has(f.key) {
			m.fields = append(m.fields, f)
		}
	}
	return m
}

func (b *builder) namespaces() {
	for _, n := range []struct {
		name string
		age  time.Duration
	}{{"default", 0}, {"kube-flannel", 2 * time.Minute}, {"kube-node-lease", 0}, {"kube-public", 0}, {"kube-system", 0}, {"prod", 3 * time.Hour}} {
		b.add("namespaces", "", n.name, n.age, `"labels":{"kubernetes.io/metadata.name":`+js(n.name)+`}`,
			`"spec":{"finalizers":["kubernetes"]},"status":{"phase":"Active"}`)
		b.add("serviceaccounts", n.name, "default", n.age+4*time.Second, "", "")
		b.add("configmaps", n.name, "kube-root-ca.crt", n.age+4*time.Second,
			`"annotations":{"kubernetes.io/description":`+js(rootCAText)+`}`,
			`"data":{"ca.crt":`+js(string(b.c.id.caPEM))+`}`)
	}
}

func (b *builder) node() {
	h := js(b.c.hostname)
	at := js(stamp(b.c.id.installed.Add(3 * time.Minute)))
	cond := func(kind, status, reason, message string) string {
		return `{"type":` + js(kind) + `,"status":` + js(status) + `,"lastHeartbeatTime":` + js("@now") +
			`,"lastTransitionTime":` + at + `,"reason":` + js(reason) + `,"message":` + js(message) + `}`
	}
	res := func(cpu, mem string) string {
		return `{"cpu":"4","ephemeral-storage":` + js(cpu) + `,"hugepages-2Mi":"0","memory":` + js(mem) + `,"pods":"110"}`
	}
	b.add("nodes", "", b.c.hostname, 0,
		`"labels":{"beta.kubernetes.io/arch":"amd64","beta.kubernetes.io/os":"linux","kubernetes.io/arch":"amd64","kubernetes.io/hostname":`+h+`,"kubernetes.io/os":"linux","node-role.kubernetes.io/control-plane":"","node.kubernetes.io/exclude-from-external-load-balancers":""},`+
			`"annotations":{"flannel.alpha.coreos.com/backend-type":"vxlan","flannel.alpha.coreos.com/kube-subnet-manager":"true","flannel.alpha.coreos.com/public-ip":"`+nodeIP+`","kubeadm.alpha.kubernetes.io/cri-socket":"unix:///var/run/containerd/containerd.sock","node.alpha.kubernetes.io/ttl":"0","volumes.kubernetes.io/controller-managed-attach-detach":"true"}`,
		`"spec":{"podCIDR":"10.244.0.0/24","podCIDRs":["10.244.0.0/24"]},`+
			`"status":{"capacity":`+res("101430960Ki", "16374548Ki")+`,"allocatable":`+res("93478772582", "16272148Ki")+`,"conditions":[`+
			cond("NetworkUnavailable", "False", "FlannelIsUp", "Flannel is running on this node")+","+
			cond("MemoryPressure", "False", "KubeletHasSufficientMemory", "kubelet has sufficient memory available")+","+
			cond("DiskPressure", "False", "KubeletHasNoDiskPressure", "kubelet has no disk pressure")+","+
			cond("PIDPressure", "False", "KubeletHasSufficientPID", "kubelet has sufficient PID available")+","+
			cond("Ready", "True", "KubeletReady", "kubelet is posting ready status. AppArmor enabled")+
			`],"addresses":[{"type":"InternalIP","address":"`+nodeIP+`"},{"type":"Hostname","address":`+h+`}],`+
			`"daemonEndpoints":{"kubeletEndpoint":{"Port":10250}},"nodeInfo":{"machineID":`+js(fmt.Sprintf("%x", b.c.id.derive("machine")[:16]))+
			`,"systemUUID":`+js(b.c.id.uid("system"))+`,"bootID":`+js(b.c.id.uid("boot"))+
			`,"kernelVersion":"5.15.0-125-generic","osImage":"Ubuntu 22.04.5 LTS","containerRuntimeVersion":"containerd://1.7.12","kubeletVersion":"`+Version+`","kubeProxyVersion":"`+Version+`","operatingSystem":"linux","architecture":"amd64"}}`)
}

// container is what a planted pod runs.
type container struct {
	name, image string
	command     []string
	env         string // JSON, or ""
}

// pod adds a running pod. ip "" is the host's network. owner is
// apiVersion/kind/name of what made it.
func (b *builder) pod(ns, name, labels, account, ip string, age time.Duration, owner [3]string, extra string, cs ...container) {
	started := b.c.id.installed.Add(age + 9*time.Second)
	static := owner[1] == "Node"
	var specs, states []string
	for _, c := range cs {
		s := `{"name":` + js(c.name) + `,"image":` + js(c.image)
		if c.command != nil {
			cmd, _ := json.Marshal(c.command)
			s += `,"command":` + string(cmd)
		}
		if c.env != "" {
			s += `,"env":` + c.env
		}
		specs = append(specs, s+`,"resources":{},"terminationMessagePath":"/dev/termination-log","terminationMessagePolicy":"File","imagePullPolicy":"IfNotPresent"}`)
		states = append(states, `{"name":`+js(c.name)+`,"state":{"running":{"startedAt":`+js(stamp(started))+`}},"lastState":{},"ready":true,"restartCount":0,"image":`+js(c.image)+
			`,"imageID":`+js(imageID(b.c.id, c.image))+`,"containerID":"containerd://`+fmt.Sprintf("%x", b.c.id.derive("container/"+ns+"/"+name+"/"+c.name))+`","started":true}`)
	}
	spec := `"spec":{"containers":[` + strings.Join(specs, ",") + `],"nodeName":` + js(b.c.hostname)
	if !static {
		spec += `,"serviceAccountName":` + js(account)
	}
	if ip == "" {
		ip = nodeIP
		spec += `,"hostNetwork":true`
	}
	meta := ""
	switch owner[1] {
	case "Node": // the kubelet's own, from a file, and mirrored here
		sum := js(fmt.Sprintf("%x", b.c.id.derive("static/" + name)[:16]))
		meta = `"annotations":{"kubernetes.io/config.hash":` + sum + `,"kubernetes.io/config.mirror":` + sum +
			`,"kubernetes.io/config.seen":` + js(b.c.id.installed.UTC().Format("2006-01-02T15:04:05.000000000Z")) + `,"kubernetes.io/config.source":"file"},`
		spec += `,"tolerations":[{"operator":"Exists","effect":"NoExecute"}],"automountServiceAccountToken":false`
	case "DaemonSet":
		spec += `,"tolerations":[{"operator":"Exists"}`
		for _, t := range []string{"not-ready NoExecute", "unreachable NoExecute", "disk-pressure NoSchedule", "memory-pressure NoSchedule", "pid-pressure NoSchedule", "unschedulable NoSchedule", "network-unavailable NoSchedule"} {
			key, effect, _ := strings.Cut(t, " ")
			spec += `,{"key":"node.kubernetes.io/` + key + `","operator":"Exists","effect":"` + effect + `"}`
		}
		spec += `]`
	}
	spec += extra + "}"
	at := js(stamp(started))
	cond := func(kind string) string {
		return `{"type":"` + kind + `","status":"True","lastProbeTime":null,"lastTransitionTime":` + at + `}`
	}
	b.add("pods", ns, name, age, `"labels":`+labels+`,`+meta+`"ownerReferences":[`+b.owner(ns, owner)+`]`,
		spec+`,"status":{"phase":"Running","conditions":[`+cond("Initialized")+","+cond("Ready")+","+cond("ContainersReady")+","+cond("PodScheduled")+
			`],"hostIP":"`+nodeIP+`","podIP":"`+ip+`","podIPs":[{"ip":"`+ip+`"}],"startTime":`+at+`,"containerStatuses":[`+strings.Join(states, ",")+`],"qosClass":"BestEffort"}`)
	pods := b.c.objects["pods"]
	podDefaults(pods[len(pods)-1].at("spec"), suffix(b.c.id.derive("token/"+ns+"/"+name), 5))
	if static {
		s := pods[len(pods)-1].at("spec")
		for _, f := range []string{"automountServiceAccountToken", "serviceAccountName", "serviceAccount"} {
			s.del(f)
		}
	}
}

// critical is the priority class kubeadm and flannel give what the cluster
// cannot do without.
func critical(name string) string {
	return map[string]string{"coredns": `,"priorityClassName":"system-cluster-critical"`, "kube-proxy": `,"priorityClassName":"system-node-critical"`,
		"kube-flannel-ds": `,"priorityClassName":"system-node-critical"`}[name]
}

func imageID(id *Identity, image string) string {
	repo, _, _ := strings.Cut(image, ":")
	return repo + "@sha256:" + fmt.Sprintf("%x", id.derive("image/"+image))
}

func (b *builder) owner(ns string, o [3]string) string {
	resource := map[string]string{
		"Node": "nodes", "DaemonSet": "daemonsets.apps", "ReplicaSet": "replicasets.apps", "Deployment": "deployments.apps",
	}[o[1]]
	if o[1] == "Node" {
		ns = ""
	}
	return `{"apiVersion":` + js(o[0]) + `,"kind":` + js(o[1]) + `,"name":` + js(o[2]) + `,"uid":` + js(b.c.id.uid(resource+"/"+ns+"/"+o[2])) + `,"controller":true,"blockOwnerDeletion":true}`
}

// deployment adds a deployment, its replica set and its running pods.
func (b *builder) deployment(ns, name, hash, account string, age time.Duration, ips []string, c container) {
	n := strconv.Itoa(len(ips))
	label := `"app":` + js(name)
	if name == "coredns" {
		label = `"k8s-app":"kube-dns"`
	}
	labels := `{` + label + `}`
	hashed := `{` + label + `,"pod-template-hash":` + js(hash) + `}`
	env := ""
	if c.env != "" {
		env = `,"env":` + c.env
	}
	template := func(l string) string {
		return `"template":{"metadata":{"creationTimestamp":null,"labels":` + l + `},"spec":{"containers":[{"name":` + js(c.name) + `,"image":` + js(c.image) + env +
			`,"resources":{},"terminationMessagePath":"/dev/termination-log","terminationMessagePolicy":"File","imagePullPolicy":"IfNotPresent"}],"restartPolicy":"Always","terminationGracePeriodSeconds":30,"dnsPolicy":"ClusterFirst","serviceAccountName":` + js(account) + critical(name) + `}}`
	}
	b.add("deployments.apps", ns, name, age, `"generation":1,"labels":`+labels+`,"annotations":{"deployment.kubernetes.io/revision":"1"}`,
		`"spec":{"replicas":`+n+`,"selector":{"matchLabels":`+labels+`},`+template(labels)+`,"strategy":{"type":"RollingUpdate","rollingUpdate":{"maxUnavailable":"25%","maxSurge":"25%"}},"revisionHistoryLimit":10,"progressDeadlineSeconds":600},`+
			`"status":{"observedGeneration":1,"replicas":`+n+`,"updatedReplicas":`+n+`,"readyReplicas":`+n+`,"availableReplicas":`+n+`}`)
	rs := name + "-" + hash
	b.add("replicasets.apps", ns, rs, age, `"generation":1,"labels":`+hashed+`,"annotations":{"deployment.kubernetes.io/desired-replicas":"`+n+`","deployment.kubernetes.io/revision":"1"},"ownerReferences":[`+b.owner(ns, [3]string{"apps/v1", "Deployment", name})+`]`,
		`"spec":{"replicas":`+n+`,"selector":{"matchLabels":`+hashed+`},`+template(hashed)+`},"status":{"replicas":`+n+`,"fullyLabeledReplicas":`+n+`,"readyReplicas":`+n+`,"availableReplicas":`+n+`,"observedGeneration":1}`)
	for i, ip := range ips {
		pod := rs + "-" + suffix(b.c.id.derive(fmt.Sprintf("pod/%s/%s/%d", ns, name, i)), 5)
		b.pod(ns, pod, hashed, account, ip, age+time.Second, [3]string{"apps/v1", "ReplicaSet", rs}, critical(name), c)
	}
}

func (b *builder) daemonset(ns, name, account string, labels string, age time.Duration, c container) {
	b.add("daemonsets.apps", ns, name, age, `"generation":1,"labels":`+labels+`,"annotations":{"deprecated.daemonset.template.generation":"1"}`,
		`"spec":{"selector":{"matchLabels":`+labels+`},"template":{"metadata":{"creationTimestamp":null,"labels":`+labels+`},"spec":{"containers":[{"name":`+js(c.name)+`,"image":`+js(c.image)+`,"resources":{},"imagePullPolicy":"IfNotPresent"}],"restartPolicy":"Always","nodeSelector":{"kubernetes.io/os":"linux"},"serviceAccountName":`+js(account)+`,"hostNetwork":true,"tolerations":[{"operator":"Exists"}]`+critical(name)+`}},"updateStrategy":{"type":"RollingUpdate","rollingUpdate":{"maxUnavailable":1,"maxSurge":0}},"revisionHistoryLimit":10},`+
			`"status":{"currentNumberScheduled":1,"numberMisscheduled":0,"desiredNumberScheduled":1,"numberReady":1,"observedGeneration":1,"updatedNumberScheduled":1,"numberAvailable":1}`)
	pod := name + "-" + suffix(b.c.id.derive("pod/"+ns+"/"+name), 5)
	b.pod(ns, pod, labels, account, "", age+time.Second, [3]string{"apps/v1", "DaemonSet", name}, critical(name), c)
}

func (b *builder) system() {
	b.deployment("kube-system", "coredns", "5dd5756b68", "coredns", 12*time.Second, []string{"10.244.0.2", "10.244.0.3"},
		container{name: "coredns", image: "registry.k8s.io/coredns/coredns:v1.10.1"})
	h := b.c.hostname
	for _, p := range []struct {
		name, image string
		command     []string
	}{
		{"etcd", "registry.k8s.io/etcd:3.5.9-0", []string{"etcd", "--advertise-client-urls=https://" + nodeIP + ":2379", "--client-cert-auth=true", "--data-dir=/var/lib/etcd"}},
		{"kube-apiserver", "registry.k8s.io/kube-apiserver:" + Version, []string{"kube-apiserver", "--advertise-address=" + nodeIP, "--allow-privileged=true", "--authorization-mode=Node,RBAC", "--client-ca-file=/etc/kubernetes/pki/ca.crt", "--enable-admission-plugins=NodeRestriction", "--etcd-servers=https://127.0.0.1:2379", "--secure-port=6443", "--service-cluster-ip-range=10.96.0.0/12"}},
		{"kube-controller-manager", "registry.k8s.io/kube-controller-manager:" + Version, []string{"kube-controller-manager", "--allocate-node-cidrs=true", "--cluster-cidr=10.244.0.0/16", "--kubeconfig=/etc/kubernetes/controller-manager.conf"}},
		{"kube-scheduler", "registry.k8s.io/kube-scheduler:" + Version, []string{"kube-scheduler", "--kubeconfig=/etc/kubernetes/scheduler.conf", "--leader-elect=true"}},
	} {
		b.pod("kube-system", p.name+"-"+h, `{"component":`+js(p.name)+`,"tier":"control-plane"}`, "default", "", 5*time.Second,
			[3]string{"v1", "Node", h}, `,"priorityClassName":"system-node-critical"`, container{name: p.name, image: p.image, command: p.command})
	}
	b.daemonset("kube-system", "kube-proxy", "kube-proxy", `{"k8s-app":"kube-proxy"}`, 8*time.Second,
		container{name: "kube-proxy", image: "registry.k8s.io/kube-proxy:" + Version, command: []string{"/usr/local/bin/kube-proxy", "--config=/var/lib/kube-proxy/config.conf", "--hostname-override=$(NODE_NAME)"}})
	b.daemonset("kube-flannel", "kube-flannel-ds", "flannel", `{"app":"flannel"}`, 2*time.Minute,
		container{name: "kube-flannel", image: "docker.io/flannel/flannel:v0.22.3", command: []string{"/opt/bin/flanneld", "--ip-masq", "--kube-subnet-mgr"}})
	b.service("default", "kubernetes", serviceIP, `{"component":"apiserver","provider":"kubernetes"}`, "", 2*time.Second, `{"name":"https","protocol":"TCP","port":443,"targetPort":6443}`)
	b.service("kube-system", "kube-dns", "10.96.0.10", `{"k8s-app":"kube-dns","kubernetes.io/cluster-service":"true","kubernetes.io/name":"CoreDNS"}`, `{"k8s-app":"kube-dns"}`, 7*time.Second,
		`{"name":"dns","protocol":"UDP","port":53,"targetPort":53},{"name":"dns-tcp","protocol":"TCP","port":53,"targetPort":53},{"name":"metrics","protocol":"TCP","port":9153,"targetPort":9153}`)
	b.add("serviceaccounts", "kube-flannel", "flannel", 2*time.Minute, `"labels":{"k8s-app":"flannel"}`, "")
	b.add("endpoints", "default", "kubernetes", 2*time.Second, `"labels":{"endpointslice.kubernetes.io/skip-mirror":"true"}`,
		`"subsets":[{"addresses":[{"ip":"`+nodeIP+`"}],"ports":[{"name":"https","port":6443,"protocol":"TCP"}]}]`)
	b.endpoints("kube-system", "kube-dns", "k8s-app", `{"k8s-app":"kube-dns","kubernetes.io/cluster-service":"true","kubernetes.io/name":"CoreDNS"}`, 7*time.Second,
		`{"name":"dns-tcp","port":53,"protocol":"TCP"},{"name":"dns","port":53,"protocol":"UDP"},{"name":"metrics","port":9153,"protocol":"TCP"}`)
	for _, c := range []string{"scheduler", "controller-manager", "etcd-0"} { // asked, not stored: no uid
		b.c.objects["componentstatuses"] = append(b.c.objects["componentstatuses"], fieldsOf("metadata", fieldsOf("name", c, "creationTimestamp", nil),
			"conditions", []any{fieldsOf("type", "Healthy", "status", "True", "message", "ok")}))
	}
	b.add("configmaps", "kube-system", "kube-apiserver-legacy-service-account-token-tracking", 0, "", `"data":{"since":`+js(b.c.id.installed.UTC().Format(time.DateOnly))+`}`)
	// Any client may read this one, credentials or none: it is how a new
	// node learns the cluster's CA.
	conf := "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: " + b64(string(b.c.id.caPEM)) + "\n    server: https://" + nodeIP + ":6443\n  name: \"\"\ncontexts: null\ncurrent-context: \"\"\nkind: Config\npreferences: {}\nusers: null\n"
	b.add("configmaps", "kube-public", "cluster-info", 6*time.Second, "", `"data":{"kubeconfig":`+js(conf)+`}`)
	b.add("configmaps", "kube-system", "coredns", 7*time.Second, "", `"data":{"Corefile":".:53 {\n    errors\n    health {\n       lameduck 5s\n    }\n    ready\n    kubernetes cluster.local in-addr.arpa ip6.arpa {\n       pods insecure\n       fallthrough in-addr.arpa ip6.arpa\n       ttl 30\n    }\n    prometheus :9153\n    forward . /etc/resolv.conf {\n       max_concurrent 1000\n    }\n    cache 30\n    loop\n    reload\n    loadbalance\n}\n"}`)
	b.add("configmaps", "kube-system", "kubeadm-config", 5*time.Second, "",
		`"data":{"ClusterConfiguration":"apiServer:\n  extraArgs:\n    authorization-mode: Node,RBAC\n  timeoutForControlPlane: 4m0s\napiVersion: kubeadm.k8s.io/v1beta3\ncertificatesDir: /etc/kubernetes/pki\nclusterName: kubernetes\ncontrollerManager: {}\ndns: {}\netcd:\n  local:\n    dataDir: /var/lib/etcd\nimageRepository: registry.k8s.io\nkind: ClusterConfiguration\nkubernetesVersion: `+Version+`\nnetworking:\n  dnsDomain: cluster.local\n  podSubnet: 10.244.0.0/16\n  serviceSubnet: 10.96.0.0/12\nscheduler: {}\n"}`)
}

func (b *builder) service(ns, name, ip, labels, selector string, age time.Duration, ports string) {
	if selector != "" {
		selector = `"selector":` + selector + `,`
	}
	b.add("services", ns, name, age, `"labels":`+labels,
		`"spec":{"ports":[`+ports+`],`+selector+`"clusterIP":"`+ip+`","clusterIPs":["`+ip+`"],"type":"ClusterIP","sessionAffinity":"None","ipFamilies":["IPv4"],"ipFamilyPolicy":"SingleStack","internalTrafficPolicy":"Cluster"},"status":{"loadBalancer":{}}`)
}

// endpoints adds a service's: the pods of the deployment that backs it.
func (b *builder) endpoints(ns, name, label, labels string, age time.Duration, ports string) {
	var ready []string
	for _, p := range b.c.objects["pods"] {
		m := p.at("metadata")
		if m.str("namespace") == ns && m.at("labels").str(label) == name {
			ready = append(ready, `{"ip":`+js(p.at("status").str("podIP"))+`,"nodeName":`+js(b.c.hostname)+`,"targetRef":{"kind":"Pod","namespace":`+js(ns)+`,"name":`+js(m.str("name"))+`,"uid":`+js(m.str("uid"))+`}}`)
		}
	}
	b.add("endpoints", ns, name, age, `"labels":`+labels, `"subsets":[{"addresses":[`+strings.Join(ready, ",")+`],"ports":[`+ports+`]}]`)
}

func (b *builder) app() {
	env := func(vars ...string) string {
		var out []string
		for _, v := range vars {
			out = append(out, `{"name":"`+v+`","valueFrom":{"secretKeyRef":{"name":"billing-db-credentials","key":"`+v+`"}}}`)
		}
		return `[` + strings.Join(out, ",") + `]`
	}
	deployed := 52 * day
	db := env("DB_HOST", "DB_USER", "DB_PASSWORD")
	b.deployment("prod", "billing-api", "6c9f8d7b54", "default", deployed, []string{"10.244.0.21", "10.244.0.22"},
		container{name: "api", image: registry + "/billing/api:" + release, env: db})
	b.deployment("prod", "billing-worker", "7d5b9c6f48", "default", deployed+20*time.Second, []string{"10.244.0.23"},
		container{name: "worker", image: registry + "/billing/worker:" + release, env: db})
	b.service("prod", "billing-api", "10.103.118.42", `{"app":"billing-api"}`, `{"app":"billing-api"}`, 3*time.Hour+4*time.Minute, `{"name":"http","protocol":"TCP","port":80,"targetPort":8080}`)
	b.endpoints("prod", "billing-api", "app", `{"app":"billing-api"}`, 3*time.Hour+4*time.Minute, `{"name":"http","port":8080,"protocol":"TCP"}`)
	b.add("serviceaccounts", "prod", deployer, 3*time.Hour+11*time.Minute, "", `"secrets":[{"name":"`+deployerSecret+`"}]`)
	b.add("configmaps", "prod", "billing-config", 3*time.Hour+2*time.Minute, "", `"data":{"LOG_LEVEL":"info","QUEUE_URL":"redis://`+b.c.hostname+`:6379/0","SMTP_HOST":`+js(b.c.hostname)+`}`)
	b.add("cronjobs.batch", "prod", "billing-export", 9*day, `"generation":1`,
		`"spec":{"schedule":"15 2 * * *","concurrencyPolicy":"Forbid","suspend":true,"jobTemplate":{"metadata":{"creationTimestamp":null},"spec":{"template":{"metadata":{"creationTimestamp":null},"spec":{"containers":[{"name":"export","image":"`+registry+`/billing/export:`+release+`","resources":{},"imagePullPolicy":"IfNotPresent"}],"restartPolicy":"Never"}}}},"successfulJobsHistoryLimit":3,"failedJobsHistoryLimit":1},"status":{}`)
}

func (b *builder) secrets() error {
	id := b.c.id
	b.add("secrets", "prod", "billing-db-credentials", 3*time.Hour+time.Minute, "",
		`"data":{"DB_HOST":`+js(b64(b.c.hostname))+`,"DB_PASSWORD":`+js(b64(id.password("billing-db")))+`,"DB_USER":`+js(b64("billing"))+`},"type":"Opaque"`)
	token, err := id.deployerToken()
	if err != nil {
		return err
	}
	b.add("secrets", "prod", deployerSecret, 3*time.Hour+12*time.Minute,
		`"annotations":{"kubernetes.io/service-account.name":"`+deployer+`","kubernetes.io/service-account.uid":`+js(id.uid("serviceaccounts/prod/"+deployer))+`}`,
		`"data":{"ca.crt":`+js(b64(string(id.caPEM)))+`,"namespace":`+js(b64("prod"))+`,"token":`+js(b64(token))+`},"type":"kubernetes.io/service-account-token"`)
	auth := b64("ci-pull:" + id.password("registry"))
	b.add("secrets", "prod", "registry-credentials", 3*time.Hour+time.Minute, "",
		`"data":{".dockerconfigjson":`+js(b64(`{"auths":{"`+registry+`":{"username":"ci-pull","password":"`+id.password("registry")+`","auth":"`+auth+`"}}}`))+`},"type":"kubernetes.io/dockerconfigjson"`)
	return nil
}

// rbac adds what kubeadm and the network add to the API server's own roles,
// and then this cluster's mistakes.
func (b *builder) rbac(anonymousAdmin bool) {
	const group = rbacGroup
	role := func(resource, ns, name string, age time.Duration, rules string) {
		b.add(resource+"."+group, ns, name, age, "", `"rules":[`+rules+`]`)
	}
	bind := func(ns, name, kind, to string, age time.Duration, subjects ...string) {
		resource := "clusterrolebindings"
		if ns != "" {
			resource = "rolebindings"
		}
		var who []string
		for _, s := range subjects {
			kind, n, _ := strings.Cut(s, " ")
			if ns, n, ok := strings.Cut(n, "/"); ok && kind == "ServiceAccount" {
				who = append(who, `{"kind":"ServiceAccount","name":`+js(n)+`,"namespace":`+js(ns)+`}`)
				continue
			}
			who = append(who, `{"kind":`+js(kind)+`,"apiGroup":"`+group+`","name":`+js(n)+`}`)
		}
		b.add(resource+"."+group, ns, name, age, "", `"subjects":[`+strings.Join(who, ",")+`],"roleRef":{"apiGroup":"`+group+`","kind":`+js(kind)+`,"name":`+js(to)+`}`)
	}
	const (
		joining = "Group system:bootstrappers:kubeadm:default-node-token"
		csr     = "system:certificates.k8s.io:certificatesigningrequests:"
		info    = "kubeadm:bootstrap-signer-clusterinfo"
		setup   = 6 * time.Second
	)
	config := func(name string) string {
		return `{"verbs":["get"],"apiGroups":[""],"resources":["configmaps"],"resourceNames":["` + name + `"]}`
	}
	role("clusterroles", "", "kubeadm:get-nodes", setup, `{"verbs":["get"],"apiGroups":[""],"resources":["nodes"]}`)
	role("clusterroles", "", "system:coredns", setup, `{"verbs":["list","watch"],"apiGroups":[""],"resources":["endpoints","services","pods","namespaces"]},{"verbs":["list","watch"],"apiGroups":["discovery.k8s.io"],"resources":["endpointslices"]}`)
	role("clusterroles", "", "flannel", 2*time.Minute, `{"verbs":["get"],"apiGroups":[""],"resources":["pods"]},{"verbs":["get","list","watch"],"apiGroups":[""],"resources":["nodes"]},{"verbs":["patch"],"apiGroups":[""],"resources":["nodes/status"]}`)
	bind("", "kubeadm:get-nodes", "ClusterRole", "kubeadm:get-nodes", setup, joining)
	bind("", "kubeadm:kubelet-bootstrap", "ClusterRole", "system:node-bootstrapper", setup, joining)
	bind("", "kubeadm:node-autoapprove-bootstrap", "ClusterRole", csr+"nodeclient", setup, joining)
	bind("", "kubeadm:node-autoapprove-certificate-rotation", "ClusterRole", csr+"selfnodeclient", setup, "Group system:nodes")
	bind("", "kubeadm:node-proxier", "ClusterRole", "system:node-proxier", setup, "ServiceAccount kube-system/kube-proxy")
	bind("", "system:coredns", "ClusterRole", "system:coredns", setup, "ServiceAccount kube-system/coredns")
	bind("", "flannel", "ClusterRole", "flannel", 2*time.Minute, "ServiceAccount kube-flannel/flannel")
	role("roles", "kube-public", info, setup, config("cluster-info"))
	bind("kube-public", info, "Role", info, setup, "User "+anonymousUser)
	for _, r := range [][]string{{"kube-proxy", "kube-proxy", joining}, {"kubeadm:kubelet-config", "kubelet-config", "Group system:nodes", joining}, {"kubeadm:nodes-kubeadm-config", "kubeadm-config", joining, "Group system:nodes"}} {
		role("roles", "kube-system", r[0], setup, config(r[1]))
		bind("kube-system", r[0], "Role", r[0], setup, r[2:]...)
	}
	bind("", "ci-deployer-admin", "ClusterRole", "cluster-admin", 3*time.Hour+13*time.Minute, "ServiceAccount prod/"+deployer)
	if anonymousAdmin {
		// The documented mistake, usually made to get a dashboard working.
		bind("", "cluster-system-anonymous", "ClusterRole", "cluster-admin", 4*time.Hour, "User "+anonymousUser)
	}
}
