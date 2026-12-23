// Package attack maps what the honeypot observed to MITRE ATT&CK technique
// IDs, for findings and reports that ARTEX can correlate with its own
// knowledge base.
//
// # Why the IDs are not written from memory
//
// ARTEX ships a derived ATT&CK corpus at knowledge/data/attack.json, and it is
// not the ATT&CK a model is likely to recall. Measured against the copy in
// ARTEX at retrieval date 2026-11-24: 706 entries, technique numbers running
// to T1700, and a tactic vocabulary that uses "stealth" and
// "defense-impairment" where the familiar names are "defense-evasion". T1562
// (Impair Defenses) is absent entirely; what would be T1562.001 "Disable or
// Modify Tools" is T1685 there.
//
// So a mapping written from recall would reference IDs ARTEX cannot resolve,
// and would do it silently -- a finding tagged with a technique the consumer
// has never heard of is worse than an untagged one, because it looks
// correlated. Every ID below was read out of that file, and
// TestTechniqueIDsResolveAgainstTheCorpus re-checks each one, by ID *and* name,
// against an operator-supplied copy.
//
// # Licence
//
// Only ID strings and the names needed to assert them live here. ARTEX is
// AGPL-3.0 and the corpus carries MITRE's own terms; nothing is vendored, and
// this package imports no ARTEX code.
package attack

import (
	"net/url"
	"sort"
	"strings"

	"github.com/harshagv/artex-mirage/internal/cloudmeta"
	"github.com/harshagv/artex-mirage/internal/event"
	"github.com/harshagv/artex-mirage/internal/kubeapi"
)

// Technique is one ATT&CK technique as this service refers to it.
//
// Name is carried only so the mapping can be checked against the corpus. It is
// not authoritative: the corpus is.
type Technique struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// The techniques this service can observe. Names as they appear in ARTEX's
// corpus, so a drift in either direction is a test failure rather than a
// surprise in a report.
var (
	PasswordGuessing  = Technique{"T1110.001", "Password Guessing"}
	PasswordSpraying  = Technique{"T1110.003", "Password Spraying"}
	ValidAccounts     = Technique{"T1078.003", "Local Accounts"}
	RemoteServicesSSH = Technique{"T1021.004", "SSH"}
	// RemoteServices is the parent technique, for a remote login service
	// ATT&CK has no sub-technique for (Telnet).
	RemoteServices    = Technique{"T1021", "Remote Services"}
	UnixShell         = Technique{"T1059.004", "Unix Shell"}
	PasswdAndShadow   = Technique{"T1003.008", "/etc/passwd and /etc/shadow"}
	SystemOwnerUser   = Technique{"T1033", "System Owner/User Discovery"}
	SystemInfo        = Technique{"T1082", "System Information Discovery"}
	ProcessDiscovery  = Technique{"T1057", "Process Discovery"}
	FileDiscovery     = Technique{"T1083", "File and Directory Discovery"}
	IngressTool       = Technique{"T1105", "Ingress Tool Transfer"}
	SudoCaching       = Technique{"T1548.003", "Sudo and Sudo Caching"}
	ProtocolTunneling = Technique{"T1572", "Protocol Tunneling"}
	Proxy             = Technique{"T1090", "Proxy"}
	ActiveScanning    = Technique{"T1595", "Active Scanning"}
	ClearHistory      = Technique{"T1070.003", "Clear Command History"}
	AccountDiscovery  = Technique{"T1087.001", "Local Account"}
	Cron              = Technique{"T1053.003", "Cron"}
	SSHAuthorizedKeys = Technique{"T1098.004", "SSH Authorized Keys"}
	WebShell          = Technique{"T1505.003", "Web Shell"}
	SharedModules     = Technique{"T1129", "Shared Modules"}
	ExploitPublic     = Technique{"T1190", "Exploit Public-Facing Application"}
	DataFromLocal     = Technique{"T1005", "Data from Local System"}

	// The Kubernetes API.
	ContainerDiscovery = Technique{"T1613", "Container and Resource Discovery"}
	PermissionGroups   = Technique{"T1069", "Permission Groups Discovery"}
	ContainerAPICreds  = Technique{"T1552.007", "Container API"}
	StealToken         = Technique{"T1528", "Steal Application Access Token"}
	UseToken           = Technique{"T1550.001", "Application Access Token"}
	DeployContainer    = Technique{"T1610", "Deploy Container"}
	ContainerJob       = Technique{"T1053.007", "Container Orchestration Job"}
	ContainerExec      = Technique{"T1609", "Container Administration Command"}
	EscapeToHost       = Technique{"T1611", "Escape to Host"}
	ClusterRoles       = Technique{"T1098.006", "Additional Container Cluster Roles"}

	// The Docker Engine's API, besides those of Kubernetes.
	BuildImage   = Technique{"T1612", "Build Image on Host"}
	ImplantImage = Technique{"T1525", "Implant Internal Image"}
	ServiceStop  = Technique{"T1489", "Service Stop"}

	// A cloud's instance metadata.
	CloudMetadataAPI = Technique{"T1552.005", "Cloud Instance Metadata API"}
	NetworkConfig    = Technique{"T1016", "System Network Configuration Discovery"}

	// A web site, and what is left lying in one.
	CredentialsInFiles = Technique{"T1552.001", "Credentials In Files"}
	PrivateKeys        = Technique{"T1552.004", "Private Keys"}
	CodeRepositories   = Technique{"T1213.003", "Code Repositories"}

	// All is every technique this package can emit, for the corpus check.
	All = []Technique{
		PasswordGuessing, PasswordSpraying, ValidAccounts, RemoteServicesSSH,
		RemoteServices, UnixShell, PasswdAndShadow, SystemOwnerUser, SystemInfo,
		ProcessDiscovery, FileDiscovery, IngressTool, SudoCaching,
		ProtocolTunneling, Proxy, ActiveScanning, ClearHistory,
		AccountDiscovery, Cron, SSHAuthorizedKeys, WebShell, SharedModules,
		ExploitPublic, DataFromLocal,
		ContainerDiscovery, PermissionGroups, ContainerAPICreds, StealToken,
		UseToken, DeployContainer, ContainerJob, ContainerExec, EscapeToHost,
		ClusterRoles,
		BuildImage, ImplantImage, ServiceStop,
		CloudMetadataAPI, NetworkConfig,
		CredentialsInFiles, PrivateKeys, CodeRepositories,
	}
)

// commandTechniques maps the first word of a shell command to techniques.
//
// The keys are exactly the commands the emulator answers (see
// internal/emulator/sshpot/shell.go). A command the shell does not know still
// gets UnixShell from the event kind, so an unmapped command is under-tagged
// rather than untagged.
var commandTechniques = map[string][]Technique{
	"whoami":   {SystemOwnerUser},
	"id":       {SystemOwnerUser, AccountDiscovery},
	"hostname": {SystemInfo},
	"uname":    {SystemInfo},
	"uptime":   {SystemInfo},
	"pwd":      {FileDiscovery},
	"ls":       {FileDiscovery},
	"dir":      {FileDiscovery},
	"ps":       {ProcessDiscovery},
	"wget":     {IngressTool},
	"curl":     {IngressTool},
	"sudo":     {SudoCaching},
	"history":  {ClearHistory},
	"echo":     nil,
	"exit":     nil,
	"logout":   nil,
	"quit":     nil,
}

// catTargets maps a path read with cat to techniques. Reading the credential
// files is a different technique from listing a directory, and the
// distinction is the interesting part of the observation.
var catTargets = map[string][]Technique{
	"/etc/passwd":   {PasswdAndShadow, AccountDiscovery},
	"/etc/shadow":   {PasswdAndShadow},
	"/etc/hostname": {SystemInfo},
}

// Observation is the minimum an event needs to be mapped. It is a narrow
// struct rather than event.Event so callers can map a summary they already
// hold without reconstructing an event.
type Observation struct {
	Kind event.Kind

	// Service is the emulator that observed it: ssh, kubernetes, ... Empty means
	// ssh. Every observation before P7 came from the SSH emulator, and
	// ARTEX's map_attack callers do not send the field, so an absent service
	// keeps the meaning it always had.
	Service string

	// Method, Accepted: for auth.attempt.
	Method   string
	Accepted bool

	// Command: for session.exec and session.input, the raw line.
	Command string

	// Reason: for request.denied, why it was refused.
	Reason string

	// Phase: for protocol.error.
	Phase string

	// DistinctUsers is how many distinct usernames this source has tried.
	// Guessing and spraying differ only in breadth, so the mapping needs it.
	DistinctUsers int

	// Planted: for auth.attempt, that the credential is one a decoy of this
	// installation planted. Whoever sends it was not guessing.
	Planted bool
}

// Map returns the techniques an observation supports, sorted by ID and
// de-duplicated. An observation that supports nothing returns nil, which is
// the honest answer for a session close.
func Map(o Observation) []Technique {
	var out []Technique
	// remote is nil for a service that is not an interactive login.
	remote := remoteService(o.Service)

	switch o.Kind {
	case event.KindAuthAttempt:
		switch {
		case o.Method == "token":
			// A bearer token instead of a login, whether or not it worked.
			out = append(out, UseToken)
		case o.Accepted:
			out = append(append(out, ValidAccounts), remote...)
		case o.Planted:
			// Found and tried, though this service would not have it.
			out = append(out, ValidAccounts)
		case o.Method == "password":
			if o.DistinctUsers > 1 {
				out = append(out, PasswordSpraying)
			} else {
				out = append(out, PasswordGuessing)
			}
		case o.Method == "publickey":
			// Offering a key is an access attempt over SSH. It is not
			// T1098.004 (SSH Authorized Keys), which is persistence by
			// *writing* a key. The SSH emulator has no filesystem to write
			// to; the attempt to write one is seen by Redis (below).
			out = append(out, remote...)
		default:
			out = append(out, remote...)
		}

	case event.KindSessionExec, event.KindSessionInput:
		if o.Service == "kubernetes" {
			out = append(out, kubernetesRead(o.Command)...)
			break
		}
		if o.Service == "metadata" {
			out = append(out, metadataRead(o.Command)...)
			break
		}
		if o.Service == "http" {
			out = append(out, webRead(o.Command)...)
			break
		}
		if o.Service == "docker" {
			if o.Kind == event.KindSessionInput {
				out = append(out, dockerRead(o.Command)...)
				break
			}
			out = append(out, ContainerExec) // a line typed into a container
		}
		if !shellService(o.Service) && o.Service != "docker" {
			// An FTP command is not a shell command, however it is spelled.
			break
		}
		out = append(out, UnixShell)
		out = append(out, commandTechniques[firstWord(o.Command)]...)
		if firstWord(o.Command) == "cat" {
			out = append(out, catTargets[catTarget(o.Command)]...)
		}

	case event.KindSessionOpen:
		out = append(out, remote...)

	case event.KindRequestDenied:
		switch {
		case strings.Contains(o.Reason, "direct-tcpip") || strings.Contains(o.Reason, "forward"):
			out = append(out, ProtocolTunneling, Proxy)
		case o.Reason == "ftp_bounce", o.Reason == "http_proxy_request", o.Reason == "metadata_proxy_request":
			// PORT naming someone else's address, or an HTTP request for
			// another host (absolute URI, CONNECT): an attempt to use this
			// server to reach a third party.
			out = append(out, Proxy)

		// A URL given to a page that fetches one: the server made to ask for
		// the attacker, of a cloud's metadata service in the second.
		case o.Reason == "http_ssrf":
			out = append(out, ExploitPublic)
		case o.Reason == "http_ssrf_metadata":
			out = append(out, ExploitPublic, CloudMetadataAPI)

		// Redis: what a SAVE after CONFIG SET dir/dbfilename would have
		// written, judged by the path the attacker chose. Nothing is
		// written; the technique is the attempt.
		case o.Reason == "redis_cron_write":
			out = append(out, Cron)
		case o.Reason == "redis_ssh_key_write":
			out = append(out, SSHAuthorizedKeys)
		case o.Reason == "redis_webroot_write", o.Reason == "mysql_webroot_write":
			out = append(out, WebShell)
		case o.Reason == "mysql_udf":
			// A user-defined function from a shared library: native code
			// loaded into the server.
			out = append(out, SharedModules)
		case o.Reason == "mysql_file_read":
			// LOAD_FILE, LOAD DATA INFILE: reading the host's files.
			out = append(out, DataFromLocal)
		case o.Reason == "redis_module_load":
			out = append(out, SharedModules)
		// Kubernetes: what a request would have changed or run.
		case o.Reason == "k8s_deploy_container":
			out = append(out, DeployContainer)
		case o.Reason == "k8s_job":
			out = append(out, ContainerJob)
		case o.Reason == "k8s_host_escape":
			// A pod that asks for the host: privileged, its PID namespace,
			// its disk, or a capability that amounts to one of those.
			out = append(out, EscapeToHost)
		case o.Reason == "k8s_exec":
			out = append(out, ContainerExec)
		case o.Reason == "k8s_rbac_write":
			out = append(out, ClusterRoles)
		case o.Reason == "k8s_token_request":
			out = append(out, StealToken)
		case o.Reason == "k8s_proxy_not_dialed":
			out = append(out, Proxy)
		// Docker: the same, asked of the engine of one host.
		case o.Reason == "docker_deploy_container", o.Reason == "docker_start_container":
			out = append(out, DeployContainer)
		case o.Reason == "docker_host_escape":
			out = append(out, EscapeToHost)
		case o.Reason == "docker_exec":
			out = append(out, ContainerExec)
		case o.Reason == "docker_image_build":
			out = append(out, BuildImage)
		case o.Reason == "docker_image_pull", o.Reason == "docker_image_load", o.Reason == "docker_image_import":
			out = append(out, IngressTool)
		case o.Reason == "docker_image_push", o.Reason == "docker_image_commit":
			// An image of theirs put where others will run it.
			out = append(out, ImplantImage)
		case o.Reason == "docker_stop_container":
			out = append(out, ServiceStop)
		case o.Reason == "redis_replicaof_not_dialed":
			// The rogue-master technique: replicate from the attacker to
			// receive a module file, then MODULE LOAD it.
			out = append(out, IngressTool)
		case o.Reason == "redis_lua_escape":
			// CVE-2022-0543 and its kind: escaping the Lua sandbox of a
			// network-facing server.
			out = append(out, ExploitPublic)
		}

	case event.KindFileUpload:
		out = append(out, IngressTool)

	case event.KindProtocolError:
		if o.Phase == "handshake" {
			out = append(out, ActiveScanning)
		}
	}

	return dedupe(out)
}

// kubernetesRead is what reading the Kubernetes API is an attempt at. A
// write is judged by its request.denied record instead.
func kubernetesRead(line string) []Technique {
	r, ok := kubeapi.ParseLine(line)
	if !ok {
		return nil
	}
	if !r.IsResource {
		if r.Path == "/api" || r.Path == "/apis" || strings.HasPrefix(r.Path, "/api/") || strings.HasPrefix(r.Path, "/apis/") {
			return []Technique{ContainerDiscovery}
		}
		return nil // /version and /healthz: any client, and any monitor
	}
	switch r.Resource {
	case "selfsubjectrulesreviews", "selfsubjectaccessreviews", "selfsubjectreviews", "subjectaccessreviews", "localsubjectaccessreviews":
		return []Technique{PermissionGroups}
	}
	if r.Verb != "get" && r.Verb != "list" && r.Verb != "watch" || r.Subresource != "" {
		return nil
	}
	switch r.Resource {
	case "secrets":
		return []Technique{ContainerAPICreds}
	case "roles", "rolebindings", "clusterroles", "clusterrolebindings":
		return []Technique{PermissionGroups}
	}
	return []Technique{ContainerDiscovery}
}

// dockerRead is what reading the Docker Engine's API is an attempt at. Again
// a write is judged by its request.denied record.
func dockerRead(line string) []Technique {
	method, target, _ := strings.Cut(line, " ")
	if method != "GET" {
		return nil
	}
	p, _, _ := strings.Cut(target, "?")
	if rest, ok := strings.CutPrefix(p, "/v"); ok && rest != "" && rest[0] >= '0' && rest[0] <= '9' {
		if _, after, ok := strings.Cut(rest, "/"); ok {
			p = "/" + after
		}
	}
	part := strings.Split(strings.Trim(p, "/"), "/")
	last := part[len(part)-1]
	switch part[0] {
	case "containers":
		switch {
		case len(part) < 3: // the list
			return []Technique{ContainerDiscovery}
		case last == "json":
			// Its configuration, where its environment has the passwords.
			return []Technique{ContainerDiscovery, ContainerAPICreds}
		case last == "logs":
			return []Technique{ContainerAPICreds}
		case last == "archive", last == "export":
			return []Technique{DataFromLocal}
		}
		return []Technique{ContainerDiscovery}
	case "images", "info", "networks", "volumes", "system", "services", "nodes", "tasks", "swarm":
		return []Technique{ContainerDiscovery}
	case "secrets", "configs":
		return []Technique{ContainerAPICreds}
	}
	return nil // /version and /_ping: any client
}

// webRead is what a request to a web server is an attempt at, answered or
// not, judged by the file it names. Most name nothing of note.
func webRead(line string) []Technique {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return nil
	}
	u, err := url.Parse(fields[1])
	if err != nil {
		return nil
	}
	p := strings.ToLower(u.Path)
	name := p[strings.LastIndexByte(p, '/')+1:]
	switch {
	case strings.Contains(p+"/", "/.git/"), strings.Contains(p+"/", "/.svn/"), strings.Contains(p+"/", "/.hg/"):
		return []Technique{CodeRepositories, CredentialsInFiles}
	case strings.HasPrefix(name, "id_rsa"), strings.HasPrefix(name, "id_ed25519"), strings.HasSuffix(name, ".pem"), strings.HasSuffix(name, ".key"):
		return []Technique{PrivateKeys}
	case name == ".env", strings.HasPrefix(name, ".env."), strings.HasSuffix(name, ".env"),
		name == ".htpasswd", name == ".netrc", name == ".npmrc", name == ".pgpass", name == ".git-credentials",
		strings.HasSuffix(p, "/.aws/credentials"), strings.HasSuffix(p, "/.docker/config.json"), strings.HasSuffix(p, "/.kube/config"),
		strings.HasPrefix(name, "wp-config.php.") || strings.HasPrefix(name, "config.php."): // a copy the server does not run
		return []Technique{CredentialsInFiles}
	}
	return nil
}

// metadataRead is what a request to a cloud's metadata service is an attempt
// at, answered or not, and whichever cloud it was meant for.
func metadataRead(line string) []Technique {
	switch cloudmeta.ParseLine(line).What {
	case cloudmeta.Credentials, cloudmeta.UserData:
		return []Technique{CloudMetadataAPI}
	case cloudmeta.Network:
		return []Technique{NetworkConfig}
	case cloudmeta.Instance, cloudmeta.Identity:
		return []Technique{SystemInfo}
	}
	return nil // a session token opens nothing by itself
}

// remoteService is the Remote Services technique for an interactive login
// service, or nil for one that is not (FTP: a valid login there is T1078, but
// not a remote session). Only SSH has a sub-technique; claiming T1021.004 for
// a Telnet login would put a protocol in ARTEX's report that was never spoken.
func remoteService(service string) []Technique {
	switch service {
	case "", "ssh":
		return []Technique{RemoteServicesSSH}
	case "telnet":
		return []Technique{RemoteServices}
	}
	return nil
}

// shellService reports whether a service's input lines are shell commands.
func shellService(service string) bool {
	switch service {
	case "", "ssh", "telnet":
		return true
	}
	return false
}

// firstWord returns the command name, lowercased.
func firstWord(line string) string {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) == 0 {
		return ""
	}
	return strings.ToLower(fields[0])
}

// catTarget returns the first argument to cat, which is the path being read.
func catTarget(line string) string {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 {
		return ""
	}
	return fields[1]
}

func dedupe(in []Technique) []Technique {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]Technique, 0, len(in))
	for _, t := range in {
		if t.ID == "" || seen[t.ID] {
			continue
		}
		seen[t.ID] = true
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// IDs returns just the technique IDs, which is what a finding stores.
func IDs(ts []Technique) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.ID
	}
	return out
}
