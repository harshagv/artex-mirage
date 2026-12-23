package attack

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/event"
)

// corpusEnv names the environment variable that points at a copy of ARTEX's
// knowledge/data/attack.json.
//
// The file is not vendored: ARTEX is AGPL-3.0 and the corpus carries MITRE's
// own terms. So this check is opt-in, and skips loudly when the operator has
// not supplied a copy.
const corpusEnv = "ARTEX_ATTACK_JSON"

type corpusEntry struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category []string `json:"category"`
}

type corpus struct {
	Title       string        `json:"title"`
	RetrievedAt string        `json:"retrieved_at"`
	Entries     []corpusEntry `json:"entries"`
}

func loadCorpus(t *testing.T) map[string]corpusEntry {
	t.Helper()
	path := os.Getenv(corpusEnv)
	if path == "" {
		t.Skipf("set %s to a copy of ARTEX's knowledge/data/attack.json to check the technique IDs against it; "+
			"the corpus is not vendored here (AGPL-3.0 repo, MITRE terms)", corpusEnv)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var c corpus
	if err := json.Unmarshal(body, &c); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if len(c.Entries) == 0 {
		t.Fatalf("%s holds no entries", path)
	}
	t.Logf("corpus: %q retrieved %s, %d entries", c.Title, c.RetrievedAt, len(c.Entries))

	by := make(map[string]corpusEntry, len(c.Entries))
	for _, e := range c.Entries {
		by[e.ID] = e
	}
	return by
}

// TestTechniqueIDsResolveAgainstTheCorpus is the reason this package does not
// guess. Every ID must exist in ARTEX's corpus, and its name must match --
// an ID that resolves to a different technique than intended is worse than no
// tag at all, because a report built on it looks correlated.
func TestTechniqueIDsResolveAgainstTheCorpus(t *testing.T) {
	by := loadCorpus(t)
	for _, tech := range All {
		got, ok := by[tech.ID]
		if !ok {
			t.Errorf("%s (%s) is not in the corpus: ARTEX could not resolve it", tech.ID, tech.Name)
			continue
		}
		if got.Name != tech.Name {
			t.Errorf("%s is %q in the corpus, not %q", tech.ID, got.Name, tech.Name)
		}
	}
}

// TestCorpusIsNotTheAttackWeRemember records the finding that motivated the
// check above, so a future reader does not quietly "simplify" it away. If
// these stop holding, the corpus has changed and the mapping needs re-reading
// rather than trusting.
func TestCorpusIsNotTheAttackWeRemember(t *testing.T) {
	by := loadCorpus(t)

	if _, ok := by["T1562"]; ok {
		t.Log("T1562 is now present; the mapping may be able to use the familiar Impair Defenses IDs")
	}
	if _, ok := by["T1685"]; !ok {
		t.Log("T1685 is absent; this corpus differs from the one the mapping was built against")
	}

	// The two IDs that differ by one character of plural are the concrete
	// trap: a mapping written from recall confuses them.
	for id, want := range map[string]string{
		"T1078.003": "Local Accounts",
		"T1087.001": "Local Account",
	} {
		e, ok := by[id]
		if !ok {
			t.Errorf("%s missing from the corpus", id)
			continue
		}
		if e.Name != want {
			t.Errorf("%s is %q, not %q: re-read the mapping against this corpus", id, e.Name, want)
		}
	}
}

func TestNoDuplicateTechniqueIDs(t *testing.T) {
	seen := map[string]string{}
	for _, tech := range All {
		if prev, dup := seen[tech.ID]; dup {
			t.Errorf("%s appears twice, as %q and %q", tech.ID, prev, tech.Name)
		}
		seen[tech.ID] = tech.Name
	}
}

// TestEveryShellCommandIsConsidered parses the emulator's shell and checks
// that every command it answers has a decision recorded in the mapping --
// either techniques or a deliberate nil. Adding a command to the shell without
// deciding what it means is then a test failure rather than a silent gap.
func TestEveryShellCommandIsConsidered(t *testing.T) {
	// The shell moved from sshpot/shell.go to persona in P7a, when Telnet
	// came to share it; this reads where it lives now.
	path := filepath.Join(moduleRoot(t), "internal", "emulator", "persona", "persona.go")
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	// The shell answers commands from a switch on the first word, and reads
	// paths from a switch inside cat. Collect every string case label, then
	// check each against one of the two maps.
	var labels []string
	ast.Inspect(f, func(n ast.Node) bool {
		cc, ok := n.(*ast.CaseClause)
		if !ok {
			return true
		}
		for _, e := range cc.List {
			lit, ok := e.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			v, err := strconv.Unquote(lit.Value)
			if err == nil && v != "" {
				labels = append(labels, v)
			}
		}
		return true
	})
	if len(labels) == 0 {
		t.Fatal("found no string case labels in persona.go; the parser or the shell changed shape")
	}

	var unconsidered []string
	for _, l := range labels {
		_, inCommands := commandTechniques[l]
		_, inCat := catTargets[l]
		if l == "cat" {
			continue // handled by catTargets
		}
		if !inCommands && !inCat {
			unconsidered = append(unconsidered, l)
		}
	}
	sort.Strings(unconsidered)
	if len(unconsidered) > 0 {
		t.Errorf("the shell answers these, but the mapping has no decision for them: %v\n"+
			"add techniques, or an explicit nil entry to record that they mean nothing",
			unconsidered)
	}
	t.Logf("checked %d shell case labels", len(labels))
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate this test file")
	}
	// internal/attack/attack_test.go -> module root
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

// --- mapping behaviour ----------------------------------------------------

func TestMapsBruteForceByBreadth(t *testing.T) {
	one := Map(Observation{Kind: event.KindAuthAttempt, Method: "password", DistinctUsers: 1})
	if ids := IDs(one); len(ids) != 1 || ids[0] != PasswordGuessing.ID {
		t.Errorf("one user -> %v; want %s", ids, PasswordGuessing.ID)
	}
	many := Map(Observation{Kind: event.KindAuthAttempt, Method: "password", DistinctUsers: 5})
	if ids := IDs(many); len(ids) != 1 || ids[0] != PasswordSpraying.ID {
		t.Errorf("many users -> %v; want %s", ids, PasswordSpraying.ID)
	}
}

func TestMapsAcceptedAuthToValidAccounts(t *testing.T) {
	got := IDs(Map(Observation{Kind: event.KindAuthAttempt, Method: "password", Accepted: true}))
	if !contains(got, ValidAccounts.ID) || !contains(got, RemoteServicesSSH.ID) {
		t.Errorf("accepted auth -> %v; want %s and %s", got, ValidAccounts.ID, RemoteServicesSSH.ID)
	}
	if contains(got, PasswordGuessing.ID) {
		t.Error("an accepted login was also tagged as guessing")
	}
}

func TestPublicKeyIsNotTaggedAsPersistence(t *testing.T) {
	// T1098.004 is persistence by writing an authorized_keys entry. The
	// emulator cannot observe that -- it has no filesystem to write to.
	got := IDs(Map(Observation{Kind: event.KindAuthAttempt, Method: "publickey"}))
	if contains(got, "T1098.004") {
		t.Error("a public-key offer was tagged as SSH Authorized Keys persistence")
	}
	if !contains(got, RemoteServicesSSH.ID) {
		t.Errorf("publickey -> %v; want %s", got, RemoteServicesSSH.ID)
	}
}

func TestMapsCredentialFileReads(t *testing.T) {
	for _, tc := range []struct{ cmd, want string }{
		{"cat /etc/passwd", PasswdAndShadow.ID},
		{"cat /etc/shadow", PasswdAndShadow.ID},
		{"cat /etc/hostname", SystemInfo.ID},
	} {
		got := IDs(Map(Observation{Kind: event.KindSessionExec, Command: tc.cmd}))
		if !contains(got, tc.want) {
			t.Errorf("%q -> %v; want %s", tc.cmd, got, tc.want)
		}
		if !contains(got, UnixShell.ID) {
			t.Errorf("%q -> %v; every shell command implies %s", tc.cmd, got, UnixShell.ID)
		}
	}
}

func TestUnknownCommandStillGetsUnixShell(t *testing.T) {
	got := IDs(Map(Observation{Kind: event.KindSessionInput, Command: "./implant --install"}))
	if len(got) != 1 || got[0] != UnixShell.ID {
		t.Errorf("unknown command -> %v; want just %s (under-tagged, not untagged)", got, UnixShell.ID)
	}
}

func TestMapsPortForwardRefusalToTunneling(t *testing.T) {
	got := IDs(Map(Observation{Kind: event.KindRequestDenied, Reason: "channel type direct-tcpip refused"}))
	if !contains(got, ProtocolTunneling.ID) || !contains(got, Proxy.ID) {
		t.Errorf("forward refusal -> %v; want %s and %s", got, ProtocolTunneling.ID, Proxy.ID)
	}
}

func TestMapsHandshakeErrorToScanning(t *testing.T) {
	got := IDs(Map(Observation{Kind: event.KindProtocolError, Phase: "handshake"}))
	if len(got) != 1 || got[0] != ActiveScanning.ID {
		t.Errorf("handshake error -> %v; want %s", got, ActiveScanning.ID)
	}
}

func TestSessionCloseMapsToNothing(t *testing.T) {
	if got := Map(Observation{Kind: event.KindSessionClose}); got != nil {
		t.Errorf("session close -> %v; want nil, which is the honest answer", IDs(got))
	}
}

func TestOutputIsSortedAndDeduplicated(t *testing.T) {
	// "id" maps to two techniques, and the kind adds a third.
	got := Map(Observation{Kind: event.KindSessionExec, Command: "id"})
	ids := IDs(got)
	if len(ids) < 3 {
		t.Fatalf("got %v; expected at least three techniques", ids)
	}
	if !sort.StringsAreSorted(ids) {
		t.Errorf("ids are not sorted: %v", ids)
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Errorf("duplicate id %s in %v", id, ids)
		}
		seen[id] = true
	}
}

func TestCommandParsingIgnoresCaseAndPadding(t *testing.T) {
	a := IDs(Map(Observation{Kind: event.KindSessionExec, Command: "  WHOAMI  "}))
	b := IDs(Map(Observation{Kind: event.KindSessionExec, Command: "whoami"}))
	if strings.Join(a, ",") != strings.Join(b, ",") {
		t.Errorf("%v != %v: padding or case changed the mapping", a, b)
	}
}

func TestEmptyObservationIsSafe(t *testing.T) {
	if got := Map(Observation{}); got != nil {
		t.Errorf("empty observation -> %v; want nil", IDs(got))
	}
	if got := Map(Observation{Kind: event.KindSessionExec, Command: ""}); len(IDs(got)) != 1 {
		t.Errorf("empty command -> %v; want just the shell technique", IDs(got))
	}
}

func contains(hay []string, needle string) bool {
	for _, h := range hay {
		if h == needle {
			return true
		}
	}
	return false
}

// FuzzMapNeverPanics: the command string is attacker-authored.
func FuzzMapNeverPanics(f *testing.F) {
	f.Add("whoami", 1)
	f.Add("cat /etc/shadow", 1)
	f.Add("", 0)
	f.Add("\xcd\xff", -3)
	f.Add(strings.Repeat("cat ", 1000), 9999)

	kinds := []event.Kind{
		event.KindAuthAttempt, event.KindSessionExec, event.KindSessionInput,
		event.KindSessionOpen, event.KindSessionClose, event.KindRequestDenied,
		event.KindProtocolError,
	}
	f.Fuzz(func(t *testing.T, cmd string, n int) {
		for _, k := range kinds {
			got := Map(Observation{
				Kind: k, Command: cmd, Reason: cmd, Phase: cmd,
				Method: cmd, DistinctUsers: n,
			})
			ids := IDs(got)
			if !sort.StringsAreSorted(ids) {
				t.Fatalf("kind %s, cmd %q: ids not sorted: %v", k, cmd, ids)
			}
			seen := map[string]bool{}
			for _, id := range ids {
				if seen[id] {
					t.Fatalf("kind %s, cmd %q: duplicate %s", k, cmd, id)
				}
				seen[id] = true
			}
		}
	})
}

// TestRemoteServicesFollowsTheService: a Telnet login is not an SSH login.
// Telnet has no sub-technique, so it maps to the parent; an absent service
// keeps its pre-P7 meaning, ssh.
func TestRemoteServicesFollowsTheService(t *testing.T) {
	for _, c := range []struct {
		service string
		want    Technique
		not     Technique
	}{
		{"", RemoteServicesSSH, RemoteServices},
		{"ssh", RemoteServicesSSH, RemoteServices},
		{"telnet", RemoteServices, RemoteServicesSSH},
	} {
		for _, o := range []Observation{
			{Kind: event.KindAuthAttempt, Method: "password", Accepted: true},
			{Kind: event.KindSessionOpen},
		} {
			o.Service = c.service
			got := IDs(Map(o))
			if !slices.Contains(got, c.want.ID) || slices.Contains(got, c.not.ID) {
				t.Errorf("service %q, %s: %v; want %s and not %s", c.service, o.Kind, got, c.want.ID, c.not.ID)
			}
		}
	}
	// What the shell sees does not depend on how the attacker got there.
	ssh := IDs(Map(Observation{Kind: event.KindSessionInput, Command: "cat /etc/passwd"}))
	tel := IDs(Map(Observation{Kind: event.KindSessionInput, Command: "cat /etc/passwd", Service: "telnet"}))
	if !slices.Equal(ssh, tel) {
		t.Errorf("shell input maps differently by service: %v vs %v", ssh, tel)
	}
}

// TestFTPIsNotAShell: an FTP command spelled like a shell command is still
// not shell input; an upload is ingress; a bounce is proxying.
func TestFTPIsNotAShell(t *testing.T) {
	if got := Map(Observation{Kind: event.KindSessionInput, Command: "cat /etc/passwd", Service: "ftp"}); got != nil {
		t.Errorf("ftp input mapped to %v", IDs(got))
	}
	if got := IDs(Map(Observation{Kind: event.KindFileUpload, Service: "ftp"})); !slices.Equal(got, []string{IngressTool.ID}) {
		t.Errorf("upload: %v", got)
	}
	if got := IDs(Map(Observation{Kind: event.KindRequestDenied, Reason: "ftp_bounce", Service: "ftp"})); !slices.Equal(got, []string{Proxy.ID}) {
		t.Errorf("bounce: %v", got)
	}
	if got := IDs(Map(Observation{Kind: event.KindRequestDenied, Reason: "http_proxy_request", Service: "http"})); !slices.Equal(got, []string{Proxy.ID}) {
		t.Errorf("http proxy probe: %v", got)
	}
	if got := Map(Observation{Kind: event.KindSessionInput, Command: "VRFY root", Service: "smtp"}); got != nil {
		t.Errorf("an smtp command mapped to %v", IDs(got))
	}
	if got := Map(Observation{Kind: event.KindRequestDenied, Reason: "smtp_relay_denied", Service: "smtp"}); got != nil {
		t.Errorf("a refused relay mapped to %v", IDs(got))
	}
	if got := Map(Observation{Kind: event.KindMailMessage, Service: "smtp"}); got != nil {
		t.Errorf("a mail message mapped to %v", IDs(got))
	}
	if got := Map(Observation{Kind: event.KindSessionInput, Command: "GET /etc/passwd HTTP/1.1", Service: "http"}); got != nil {
		t.Errorf("an http request mapped to %v", IDs(got))
	}
	if got := Map(Observation{Kind: event.KindRequestDenied, Reason: "active_mode_not_dialed", Service: "ftp"}); got != nil {
		t.Errorf("a PORT to the client's own address mapped to %v", IDs(got))
	}
	if got := IDs(Map(Observation{Kind: event.KindAuthAttempt, Method: "password", Accepted: true, Service: "ftp"})); !slices.Equal(got, []string{ValidAccounts.ID}) {
		t.Errorf("ftp login: %v; want Valid Accounts alone, not a remote session", got)
	}
	if got := Map(Observation{Kind: event.KindSessionOpen, Service: "ftp"}); got != nil {
		t.Errorf("an ftp connection mapped to %v", IDs(got))
	}
	if got := IDs(Map(Observation{Kind: event.KindAuthAttempt, Method: "password", Service: "ftp"})); !slices.Equal(got, []string{PasswordGuessing.ID}) {
		t.Errorf("an ftp password guess: %v", got)
	}
}

// Redis: the write a SAVE aimed at, a module load, a rogue master and a Lua
// escape map to what they would have achieved; plain commands and config
// changes map to nothing.
func TestRedisAttemptsMapToWhatTheyWouldHaveDone(t *testing.T) {
	cases := []struct {
		reason string
		want   []string
	}{
		{"redis_cron_write", []string{Cron.ID}},
		{"redis_ssh_key_write", []string{SSHAuthorizedKeys.ID}},
		{"redis_webroot_write", []string{WebShell.ID}},
		{"redis_module_load", []string{SharedModules.ID}},
		{"redis_replicaof_not_dialed", []string{IngressTool.ID}},
		{"redis_lua_escape", []string{ExploitPublic.ID}},
		{"redis_file_write", nil},
		{"redis_save_not_written", nil},
		{"redis_config_set_not_applied", nil},
		{"redis_eval_not_executed", nil},
		{"redis_cross_protocol", nil},
	}
	for _, c := range cases {
		got := IDs(Map(Observation{Kind: event.KindRequestDenied, Reason: c.reason, Service: "redis"}))
		if !slices.Equal(got, c.want) {
			t.Errorf("%s mapped to %v, want %v", c.reason, got, c.want)
		}
	}
	if got := Map(Observation{Kind: event.KindSessionInput, Command: "config set dir /root/.ssh", Service: "redis"}); got != nil {
		t.Errorf("a redis command mapped to %v as if it were shell input", IDs(got))
	}
	if got := IDs(Map(Observation{Kind: event.KindAuthAttempt, Method: "password", Service: "redis"})); !slices.Equal(got, []string{PasswordGuessing.ID}) {
		t.Errorf("a failed redis AUTH mapped to %v", got)
	}
	// MySQL: a failed login is password guessing; the handshake is not
	// shell input, and a login is not an interactive remote service.
	if got := IDs(Map(Observation{Kind: event.KindAuthAttempt, Method: "password", Service: "mysql"})); !slices.Equal(got, []string{PasswordGuessing.ID}) {
		t.Errorf("a failed mysql login mapped to %v", got)
	}
	if got := Map(Observation{Kind: event.KindSessionInput, Command: "root", Service: "mysql"}); got != nil {
		t.Errorf("a mysql handshake mapped to %v", IDs(got))
	}
	for reason, want := range map[string][]string{
		"mysql_webroot_write": {WebShell.ID}, "mysql_udf": {SharedModules.ID},
		"mysql_file_read": {DataFromLocal.ID}, "mysql_file_write": nil,
	} {
		if got := IDs(Map(Observation{Kind: event.KindRequestDenied, Reason: reason, Service: "mysql"})); !slices.Equal(got, want) {
			t.Errorf("%s mapped to %v, want %v", reason, got, want)
		}
	}
	if got := IDs(Map(Observation{Kind: event.KindAuthAttempt, Method: "password", Accepted: true, Service: "mysql"})); !slices.Equal(got, []string{ValidAccounts.ID}) {
		t.Errorf("an accepted mysql login mapped to %v", got)
	}
	if got := Map(Observation{Kind: event.KindSessionInput, Command: "select load_file('/etc/passwd')", Service: "mysql"}); got != nil {
		t.Errorf("a mysql query mapped to %v as if it were shell input", IDs(got))
	}
	// SMB is a tripwire: negotiation, refused sessions and SMB1-only
	// sweeps are worth alerting on, but none is a technique by itself.
	for _, o := range []Observation{
		{Kind: event.KindSessionInput, Command: "negotiate", Service: "smb"},
		{Kind: event.KindRequestDenied, Reason: "smb_session_refused", Service: "smb"},
		{Kind: event.KindRequestDenied, Reason: "smb1_only", Service: "smb"},
		{Kind: event.KindSessionOpen, Service: "smb"},
	} {
		if got := Map(o); got != nil {
			t.Errorf("%v mapped to %v", o, IDs(got))
		}
	}
	if got := Map(Observation{Kind: event.KindSessionOpen, Service: "mysql"}); got != nil {
		t.Errorf("a mysql connection mapped to %v", IDs(got))
	}
}

func TestKubernetes(t *testing.T) {
	const k = "kubernetes"
	for line, want := range map[string]string{
		"GET /version":                          "",
		"GET /healthz":                          "",
		"GET /api":                              "T1613",
		"GET /apis/apps/v1":                     "T1613",
		"GET /api/v1/pods":                      "T1613",
		"GET /api/v1/namespaces/prod/pods?x=y":  "T1613",
		"GET /api/v1/secrets":                   "T1552.007",
		"GET /api/v1/namespaces/prod/secrets/x": "T1552.007",
		"GET /apis/rbac.authorization.k8s.io/v1/clusterrolebindings":        "T1069",
		"POST /apis/authorization.k8s.io/v1/selfsubjectrulesreviews":        "T1069",
		"POST /api/v1/namespaces/prod/pods":                                 "", // its request.denied record says
		"GET /api/v1/namespaces/prod/pods/x/exec?command=cat%20/etc/shadow": "",
		"cat /etc/shadow": "",
	} {
		if got := strings.Join(IDs(Map(Observation{Kind: event.KindSessionInput, Service: k, Command: line})), " "); got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
	for reason, want := range map[string]string{
		"k8s_deploy_container": "T1610", "k8s_host_escape": "T1611", "k8s_job": "T1053.007", "k8s_exec": "T1609",
		"k8s_rbac_write": "T1098.006", "k8s_token_request": "T1528", "k8s_proxy_not_dialed": "T1090",
		"k8s_port_forward": "T1090 T1572", "k8s_write": "", "k8s_delete": "",
	} {
		if got := strings.Join(IDs(Map(Observation{Kind: event.KindRequestDenied, Service: k, Reason: reason})), " "); got != want {
			t.Errorf("%s: %q, want %q", reason, got, want)
		}
	}
	for _, accepted := range []bool{true, false} {
		if got := IDs(Map(Observation{Kind: event.KindAuthAttempt, Service: k, Method: "token", Accepted: accepted})); !slices.Equal(got, []string{"T1550.001"}) {
			t.Errorf("a token (accepted %v): %v", accepted, got)
		}
	}
	if got := Map(Observation{Kind: event.KindSessionOpen, Service: k}); got != nil {
		t.Errorf("a connection: %v", got)
	}
}

func TestCloudMetadata(t *testing.T) {
	ids := func(o Observation) string { o.Service = "metadata"; return strings.Join(IDs(Map(o)), " ") }
	for line, want := range map[string]string{
		"PUT /latest/api/token":                                           "",
		"GET /latest/meta-data/iam/security-credentials/x":                "T1552.005",
		"GET /latest/user-data":                                           "T1552.005",
		"GET /computeMetadata/v1/instance/service-accounts/default/token": "T1552.005",
		"GET /metadata/identity/oauth2/token?api-version=2018-02-01":      "T1552.005",
		"GET /latest/meta-data/network/interfaces/macs/":                  "T1016",
		"GET /latest/meta-data/instance-id":                               "T1082",
		"GET /latest/dynamic/instance-identity/document":                  "T1082",
		"GET /": "", "GET /favicon.ico": "", "": "", "cat /etc/shadow": "",
	} {
		if got := ids(Observation{Kind: event.KindSessionInput, Command: line}); got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
	for reason, want := range map[string]string{"metadata_proxy_request": "T1090", "metadata_token_required": "", "metadata_token_via_proxy": ""} {
		if got := ids(Observation{Kind: event.KindRequestDenied, Reason: reason}); got != want {
			t.Errorf("%s: %q, want %q", reason, got, want)
		}
	}
}

func TestWeb(t *testing.T) {
	ids := func(o Observation) string { o.Service = "http"; return strings.Join(IDs(Map(o)), " ") }
	for line, want := range map[string]string{
		"GET / HTTP/1.1": "", "GET /login.php HTTP/1.1": "", "GET /environment HTTP/1.1": "", "GET /config.php HTTP/1.1": "", "": "", "GET": "", "GET %zz": "", "cat /etc/shadow": "",
		"GET /.env HTTP/1.1":                     "T1552.001",
		"GET /api/.env.production?x=1 HTTP/1.1":  "T1552.001",
		"GET /%2eenv HTTP/1.1":                   "T1552.001",
		"GET /prod.env HTTP/1.1":                 "T1552.001",
		"GET /wp-config.php.bak HTTP/1.1":        "T1552.001",
		"GET /config.php.old HTTP/1.1":           "T1552.001",
		"GET /.aws/credentials HTTP/1.1":         "T1552.001",
		"GET /root/.docker/config.json HTTP/1.1": "T1552.001",
		"GET /.kube/config HTTP/1.1":             "T1552.001",
		"HEAD /.htpasswd HTTP/1.1":               "T1552.001",
		"GET /.git HTTP/1.1":                     "T1213.003 T1552.001",
		"GET /app/.git/objects/0a/1b HTTP/1.1":   "T1213.003 T1552.001",
		"GET http://x/.svn/entries HTTP/1.1":     "T1213.003 T1552.001",
		"GET /.hg/ HTTP/1.1":                     "T1213.003 T1552.001",
		"GET /.gitignore HTTP/1.1":               "",
		"GET /id_rsa HTTP/1.1":                   "T1552.004",
		"GET /.ssh/id_ed25519 HTTP/1.1":          "T1552.004",
		"GET /server.key HTTP/1.1":               "T1552.004",
		"GET /cert.pem HTTP/1.1":                 "T1552.004",
	} {
		if got := ids(Observation{Kind: event.KindSessionInput, Command: line}); got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
	for reason, want := range map[string]string{"http_ssrf": "T1190", "http_ssrf_metadata": "T1190 T1552.005", "http_proxy_request": "T1090"} {
		if got := ids(Observation{Kind: event.KindRequestDenied, Reason: reason}); got != want {
			t.Errorf("%s: %q, want %q", reason, got, want)
		}
	}
}

// Whoever sends a planted password read it somewhere. That is not guessing.
func TestAPlantedCredentialIsNotAGuess(t *testing.T) {
	for _, users := range []int{1, 5} {
		o := Observation{Kind: event.KindAuthAttempt, Service: "smtp", Method: "password", DistinctUsers: users, Planted: true}
		if got := strings.Join(IDs(Map(o)), " "); got != "T1078.003" {
			t.Errorf("%d users: %q", users, got)
		}
	}
	o := Observation{Kind: event.KindAuthAttempt, Service: "kubernetes", Method: "token", Planted: true}
	if got := strings.Join(IDs(Map(o)), " "); got != "T1550.001" {
		t.Errorf("a token: %q", got)
	}
}

func TestDocker(t *testing.T) {
	const d = "docker"
	ids := func(o Observation) string { o.Service = d; return strings.Join(IDs(Map(o)), " ") }
	for line, want := range map[string]string{
		"GET /_ping": "", "HEAD /_ping": "", "GET /version": "", "GET /v1.43/version": "",
		"GET /v1.43/containers/json?all=1":                 "T1613",
		"GET /containers/json":                             "T1613",
		"GET /info":                                        "T1613",
		"GET /v1.24/images/json":                           "T1613",
		"GET /v1.43/networks":                              "T1613",
		"GET /v1.43/volumes/x":                             "T1613",
		"GET /v1.43/containers/x/top":                      "T1613",
		"GET /v1.43/containers/x/json":                     "T1552.007 T1613",
		"GET /v1.43/containers/x/logs?stdout=1":            "T1552.007",
		"GET /v1.43/containers/x/archive?path=/etc/shadow": "T1005",
		"GET /v1.43/containers/x/export":                   "T1005",
		"GET /v1.43/secrets":                               "T1552.007",
		"POST /v1.43/containers/create?name=json":          "", // its request.denied record says
		"PUT /v1.43/containers/x/archive?path=/tmp":        "",
		"GET /v1.43":                                       "", "GET /v": "", "GET": "", "GET /": "", "": "", "cat /etc/shadow": "",
	} {
		if got := ids(Observation{Kind: event.KindSessionInput, Command: line}); got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
	for reason, want := range map[string]string{
		"docker_deploy_container": "T1610", "docker_start_container": "T1610", "docker_host_escape": "T1611", "docker_exec": "T1609",
		"docker_image_build": "T1612", "docker_image_pull": "T1105", "docker_image_load": "T1105", "docker_image_import": "T1105",
		"docker_image_push": "T1525", "docker_image_commit": "T1525", "docker_stop_container": "T1489",
		"docker_delete": "", "docker_write": "", "docker_registry_login": "", "docker_swarm_init": "", "docker_swarm_join": "",
	} {
		if got := ids(Observation{Kind: event.KindRequestDenied, Reason: reason}); got != want {
			t.Errorf("%s: %q, want %q", reason, got, want)
		}
	}
	// A line typed into a container is a shell's.
	for line, want := range map[string]string{"cat /etc/shadow": "T1003.008 T1059.004 T1609", "x": "T1059.004 T1609", "uname -a": "T1059.004 T1082 T1609"} {
		if got := ids(Observation{Kind: event.KindSessionExec, Command: line}); got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
	if got := ids(Observation{Kind: event.KindFileUpload}); got != "T1105" {
		t.Errorf("an upload: %q", got)
	}
	if got := ids(Observation{Kind: event.KindSessionOpen}); got != "" {
		t.Errorf("a connection: %q", got)
	}
}
