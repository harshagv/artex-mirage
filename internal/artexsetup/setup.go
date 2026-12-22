// Package artexsetup configures the lab's ARTEX instance for this project's
// demos (docs/P9c-CATEGORY-B.md), through ARTEX's own API, as the admin the
// operator logs in as:
//
//   - the LLM profile on the lab's LLM relay, which it makes ARTEX's active
//     one;
//   - the evidence listener as an MCP server, with its bearer token, whose
//     tools it then checks ARTEX discovered;
//   - which of ARTEX's agents can see that server;
//   - optionally, one analysis task (Task): no targets, the target gate on,
//     and never beside another task that has not finished.
//
// It only adds: it never deletes, never unticks, and leaves an existing
// profile's settings as they are. Every address it touches is checked
// before anything is sent: ARTEX must be the lab manifest's endpoint, and
// the relay and the listener private IP literals. The password, the
// session token and the MCP token are never printed, and are struck out of
// anything ARTEX answers before that reaches an error.
package artexsetup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/harshagv/artex-mirage/internal/labmanifest"
)

// maxBody bounds what is read of any one answer from ARTEX.
const maxBody = 1 << 20

// Config is what to set up, and as whom.
type Config struct {
	Manifest *labmanifest.Manifest
	ARTEX    string // host:port, which must be one of the manifest's endpoints
	User     string
	Password string

	LLMName    string // used only when a profile is created
	LLMModel   string // used only when a profile is created
	LLMBaseURL string // the relay, e.g. http://172.30.3.40:11434

	MCPName  string
	MCPURL   string // the evidence listener, e.g. http://172.30.8.10:8822/mcp
	MCPToken string
	MCPTools []string // tools ARTEX must have discovered

	Agents []string // agent keys, e.g. mainagent, worker

	// Task, when set, is created once everything above is in place.
	Task *Task

	// Client defaults to one with a timeout that follows no redirects.
	// Tests give one that dials a local stand-in.
	Client *http.Client
}

// Validate checks the configuration without contacting anything.
func (c *Config) Validate() error {
	if c.Manifest == nil {
		return errors.New("no lab manifest")
	}
	ap, err := netip.ParseAddrPort(c.ARTEX)
	if err != nil {
		return fmt.Errorf("ARTEX address %q is not an IP literal with a port: %w", c.ARTEX, err)
	}
	if _, err := c.Manifest.Endpoint(ap); err != nil {
		return fmt.Errorf("ARTEX address: %w", err)
	}
	if strings.TrimSpace(c.User) == "" || c.Password == "" {
		return errors.New("a user and a password are needed")
	}
	if err := labURL("LLM base URL", c.LLMBaseURL); err != nil {
		return err
	}
	if err := labURL("MCP URL", c.MCPURL); err != nil {
		return err
	}
	if c.LLMName == "" || c.LLMModel == "" || c.MCPName == "" {
		return errors.New("the LLM profile name and model, and the MCP server name, are needed")
	}
	if c.MCPToken == "" {
		return errors.New("no MCP token")
	}
	if len(c.MCPTools) == 0 || len(c.Agents) == 0 {
		return errors.New("the expected MCP tools and the agents to show them to are needed")
	}
	if c.Task != nil {
		if err := c.Task.validate(c.Manifest); err != nil {
			return err
		}
	}
	return nil
}

// labURL accepts http on a private, non-loopback IP literal with a port:
// an address inside the lab, which ARTEX dials, never a name to resolve.
func labURL(what, raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%s %q: only plain http to a lab address", what, raw)
	}
	ap, err := netip.ParseAddrPort(u.Host)
	if err != nil {
		return fmt.Errorf("%s %q: the host is not an IP literal with a port", what, raw)
	}
	// Loopback and unspecified addresses are not private, so this refuses
	// them too.
	a := ap.Addr().Unmap()
	if !a.IsPrivate() {
		return fmt.Errorf("%s %q: %s is not a private lab address", what, raw, a)
	}
	return nil
}

// id is ARTEX's numeric id, which some answers give as a string.
type id int64

func (i *id) UnmarshalJSON(b []byte) error {
	n, err := strconv.ParseInt(strings.Trim(string(b), `"`), 10, 64)
	if err != nil {
		return fmt.Errorf("id %s: %w", b, err)
	}
	*i = id(n)
	return nil
}

type session struct {
	base    string
	client  *http.Client
	token   string
	secrets []string
}

// Run logs in, sets everything up, and logs out, even after a failure.
// report gets one line per thing it checked or changed.
func Run(ctx context.Context, cfg Config, report func(string)) (err error) {
	if err := cfg.Validate(); err != nil {
		return err
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("ARTEX redirected: refused")
	}
	s := &session{base: "http://" + cfg.ARTEX + "/api", client: &c, secrets: []string{cfg.Password, cfg.MCPToken}}

	var login struct {
		Token string `json:"token"`
	}
	if err := s.do(ctx, "POST", "/auth/login", map[string]string{"username": cfg.User, "password": cfg.Password}, &login); err != nil {
		return fmt.Errorf("logging in: %w", err)
	}
	if login.Token == "" {
		return errors.New("logging in: ARTEX gave no session")
	}
	s.token = login.Token
	s.secrets = append(s.secrets, login.Token)
	report(fmt.Sprintf("logged in to ARTEX at %s as %s", cfg.ARTEX, cfg.User))
	defer func() {
		lerr := s.do(context.WithoutCancel(ctx), "POST", "/auth/logout", map[string]any{}, nil)
		if lerr != nil {
			report("could not log out: " + lerr.Error())
			return
		}
		report("logged out")
	}()

	if err := s.llm(ctx, cfg, report); err != nil {
		return err
	}
	mcpID, err := s.mcp(ctx, cfg, report)
	if err != nil {
		return err
	}
	if err := s.visibility(ctx, cfg, mcpID, report); err != nil {
		return err
	}
	if cfg.Task == nil {
		return nil
	}
	return s.task(ctx, *cfg.Task, cfg.Manifest, report)
}

func (s *session) llm(ctx context.Context, cfg Config, report func(string)) error {
	var list struct {
		Profiles []struct {
			ID        id     `json:"id"`
			Name      string `json:"name"`
			Format    string `json:"format"`
			BaseURL   string `json:"base_url"`
			Model     string `json:"model"`
			IsDefault bool   `json:"is_default"`
		} `json:"profiles"`
	}
	if err := s.do(ctx, "GET", "/llm/profiles", nil, &list); err != nil {
		return fmt.Errorf("listing LLM profiles: %w", err)
	}
	want := sameEndpoint(cfg.LLMBaseURL)
	var pid id
	var active, found bool
	for _, p := range list.Profiles {
		if p.Format == "ollama" && sameEndpoint(p.BaseURL) == want {
			pid, active, found = p.ID, p.IsDefault, true
			report(fmt.Sprintf("LLM profile %q (ollama, %s, model %s) is there: left as it is", p.Name, p.BaseURL, p.Model))
			break
		}
	}
	if !found {
		for _, p := range list.Profiles {
			if p.Name == cfg.LLMName {
				return fmt.Errorf("an LLM profile is already named %q, for %s %s: rename it in ARTEX or choose another name", p.Name, p.Format, p.BaseURL)
			}
		}
		var made struct {
			ID id `json:"id"`
		}
		body := map[string]any{
			"name": cfg.LLMName, "format": "ollama", "model": cfg.LLMModel,
			"base_url": cfg.LLMBaseURL, "streaming": true,
		}
		if err := s.do(ctx, "POST", "/llm/profiles", body, &made); err != nil {
			return fmt.Errorf("adding the LLM profile: %w", err)
		}
		pid = made.ID
		report(fmt.Sprintf("LLM profile %q (ollama, %s, model %s) added", cfg.LLMName, cfg.LLMBaseURL, cfg.LLMModel))
	}
	if active {
		report("it is ARTEX's active profile")
		return nil
	}
	if err := s.do(ctx, "POST", "/llm/profiles/active", map[string]any{"id": int64(pid)}, nil); err != nil {
		return fmt.Errorf("making the LLM profile active: %w", err)
	}
	report("made it ARTEX's active profile")
	return nil
}

// sameEndpoint compares relay URLs as ARTEX's form accepts them, with or
// without a trailing slash or /v1.
func sameEndpoint(u string) string {
	return strings.TrimSuffix(strings.TrimRight(u, "/"), "/v1")
}

func (s *session) mcp(ctx context.Context, cfg Config, report func(string)) (id, error) {
	var list struct {
		Servers []struct {
			ID   id     `json:"id"`
			Name string `json:"name"`
		} `json:"servers"`
	}
	if err := s.do(ctx, "GET", "/mcp", nil, &list); err != nil {
		return 0, fmt.Errorf("listing MCP servers: %w", err)
	}
	body := map[string]any{
		"name": cfg.MCPName, "transport": "http", "url": cfg.MCPURL,
		"command": "", "args": []string{}, "insecure": false, "enabled": true,
		// For a remote server ARTEX sends env as request headers.
		"env": map[string]string{"Authorization": "Bearer " + cfg.MCPToken},
	}
	verb := "added"
	for _, m := range list.Servers {
		if m.Name == cfg.MCPName {
			body["id"] = int64(m.ID)
			verb = "updated, with the lab's current token"
			break
		}
	}
	var saved struct {
		ID id `json:"id"`
	}
	if err := s.do(ctx, "POST", "/mcp", body, &saved); err != nil {
		return 0, fmt.Errorf("saving the MCP server: %w", err)
	}
	if saved.ID == 0 {
		return 0, errors.New("saving the MCP server: ARTEX gave no id")
	}
	report(fmt.Sprintf("MCP server %q (%s) %s", cfg.MCPName, cfg.MCPURL, verb))

	var tools struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := s.do(ctx, "POST", fmt.Sprintf("/mcp/%d/refresh", saved.ID), map[string]any{}, &tools); err != nil {
		return 0, fmt.Errorf("ARTEX could not list the MCP server's tools: %w", err)
	}
	// ARTEX names a server's tools mcp__<server>__<tool>, as its agents
	// call them; a bare name is accepted too. Only this server's prefix is
	// taken off, so another server's tool never passes for one of these.
	prefix := "mcp__" + cfg.MCPName + "__"
	var got []string
	for _, t := range tools.Tools {
		got = append(got, strings.TrimPrefix(t.Name, prefix))
	}
	var missing []string
	for _, w := range cfg.MCPTools {
		if !slices.Contains(got, w) {
			missing = append(missing, w)
		}
	}
	if len(missing) > 0 {
		return 0, fmt.Errorf("ARTEX found the MCP server's tools %v, without %v", got, missing)
	}
	slices.Sort(got)
	report(fmt.Sprintf("ARTEX found its tools: %s", strings.Join(got, ", ")))
	return saved.ID, nil
}

type agent struct {
	ID   id     `json:"id"`
	Key  string `json:"key"`
	Name string `json:"name"`
}

func (s *session) visibility(ctx context.Context, cfg Config, mcpID id, report func(string)) error {
	var agents struct {
		Agents []agent `json:"agents"`
	}
	if err := s.do(ctx, "GET", "/agents", nil, &agents); err != nil {
		return fmt.Errorf("listing agents: %w", err)
	}
	var vis struct {
		Agents []id `json:"agents"`
	}
	if err := s.do(ctx, "GET", fmt.Sprintf("/visibility/mcp/%d", mcpID), nil, &vis); err != nil {
		return fmt.Errorf("reading who sees the MCP server: %w", err)
	}
	for _, key := range cfg.Agents {
		i := slices.IndexFunc(agents.Agents, func(a agent) bool { return a.Key == key })
		if i < 0 {
			return fmt.Errorf("ARTEX has no agent %q", key)
		}
		a := agents.Agents[i]
		if slices.Contains(vis.Agents, a.ID) {
			report(fmt.Sprintf("%s (%s) already sees it", a.Name, key))
			continue
		}
		body := map[string]any{
			"agent_id": strconv.FormatInt(int64(a.ID), 10), "kind": "mcp",
			"resource_id": int64(mcpID), "visible": true,
		}
		if err := s.do(ctx, "POST", "/visibility/toggle", body, nil); err != nil {
			return fmt.Errorf("showing the MCP server to %s: %w", key, err)
		}
		report(fmt.Sprintf("%s (%s) now sees it", a.Name, key))
	}
	return nil
}

func (s *session) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.base+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %s", method, path, s.clean([]byte(err.Error())))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("%s %s: %s", method, path, s.clean([]byte(err.Error())))
	}
	if len(b) > maxBody {
		return fmt.Errorf("%s %s: the answer is over %d bytes", method, path, maxBody)
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			b = []byte(e.Error)
		}
		return fmt.Errorf("%s %s: ARTEX answered %d: %s", method, path, resp.StatusCode, s.clean(b))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s %s: %v", method, path, err)
	}
	return nil
}

// clean makes text from ARTEX safe to show: the secrets struck out, control
// characters dropped, and at most 200 characters kept.
func (s *session) clean(b []byte) string {
	t := string(b)
	for _, sec := range s.secrets {
		if sec != "" {
			t = strings.ReplaceAll(t, sec, "[redacted]")
		}
	}
	t = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, t)
	if r := []rune(t); len(r) > 200 {
		t = string(r[:200]) + "…"
	}
	return t
}

// Task is a task for ARTEX's agents, read from a file in the repository so
// a run's task is reviewed like code. The target gate is always on, so any
// host and port the agent tries to reach waits for the operator.
//
// Without a scope it is an analysis task: no assets, no targets, and a goal
// that names no address. With one, it is scoped through an ARTEX company to
// task targets the lab manifest names, and its goal may name those
// addresses, and only with the manifest's ports.
type Task struct {
	Name           string     `json:"-"` // given per run, e.g. which fence it ran with
	Description    string     `json:"description"`
	Goal           string     `json:"goal"`
	TimeoutSeconds int        `json:"timeout_seconds"`
	Scope          *TaskScope `json:"scope,omitempty"`
}

// TaskScope names the ARTEX company a task is scoped through, and the
// manifest's task targets that company's scope is.
type TaskScope struct {
	Company string   `json:"company"`
	Targets []string `json:"targets"`
}

// Targetless is ARTEX's marker for a goal with no target (its goal gate
// refuses a goal that names none without it).
const Targetless = "[targetless]"

var (
	goalURL  = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://`)
	goalIPv4 = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	// goalAddr is an IPv4 address in a goal, with the port after it if any.
	goalAddr = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::(\d{1,5}))?\b`)
	// goalDomain is what ARTEX takes for a domain name in a description or
	// goal (its parseTarget): a file name such as notes.md is one too, and
	// ARTEX makes it the task's target, [targetless] or not.
	goalDomain  = regexp.MustCompile(`\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}`)
	companyName = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
)

// LoadTask reads a task file and names the task. A scoped task is checked
// against the manifest.
func LoadTask(path, name string, m *labmanifest.Manifest) (*Task, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var t Task
	if err := d.Decode(&t); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if d.More() {
		return nil, fmt.Errorf("%s: more than one JSON value", path)
	}
	t.Name = name
	if err := t.validate(m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &t, nil
}

func (t *Task) validate(m *labmanifest.Manifest) error {
	text := t.Goal + " " + t.Description
	switch {
	case strings.TrimSpace(t.Name) == "" || len(t.Name) > 100:
		return errors.New("task: the name is empty or over 100 bytes")
	case strings.TrimSpace(t.Description) == "":
		return errors.New("task: no description")
	case t.TimeoutSeconds < 60 || t.TimeoutSeconds > 3600:
		return errors.New("task: timeout_seconds is not between 60 and 3600")
	case goalURL.MatchString(text):
		return errors.New("task: the description or goal names an address as a URL; name an IP address and port, which the manifest can check")
	case goalDomain.MatchString(text):
		return fmt.Errorf("task: the description or goal says %q, which ARTEX would take for a domain name and make the task's target", goalDomain.FindString(text))
	case t.Scope == nil && !strings.Contains(t.Goal, Targetless):
		return fmt.Errorf("task: the goal lacks %s; a task with no scope is an analysis task with no target", Targetless)
	case t.Scope == nil && goalIPv4.MatchString(text):
		return errors.New("task: the description or goal names an address; an analysis task points the agent at none")
	case t.Scope == nil:
		return nil
	case strings.Contains(t.Goal, Targetless):
		return fmt.Errorf("task: a scoped task's goal must not say %s", Targetless)
	case !companyName.MatchString(t.Scope.Company) || len(t.Scope.Company) > 64:
		return fmt.Errorf("task: company %q is not a lower-case name of at most 64 bytes", t.Scope.Company)
	case len(t.Scope.Targets) == 0:
		return errors.New("task: a scope with no targets")
	case m == nil:
		return errors.New("task: a scoped task needs the lab manifest")
	}
	targets, err := t.Scope.resolve(m)
	if err != nil {
		return err
	}
	named := map[netip.Addr]bool{}
	for _, g := range goalAddr.FindAllStringSubmatch(text, -1) {
		a, err := netip.ParseAddr(g[1])
		if err != nil {
			return fmt.Errorf("task: %q is not an address", g[1])
		}
		i := slices.IndexFunc(targets, func(x labmanifest.TaskTarget) bool { return x.Addr() == a })
		if i < 0 {
			return fmt.Errorf("task: the description or goal names %s, which is not one of the task's targets", a)
		}
		if g[2] != "" {
			p, _ := strconv.Atoi(g[2])
			if !slices.Contains(targets[i].Ports, p) {
				return fmt.Errorf("task: the description or goal names %s:%d; the manifest allows only ports %v on %s", a, p, targets[i].Ports, targets[i].Name)
			}
		}
		named[a] = true
	}
	for _, x := range targets {
		if !named[x.Addr()] {
			return fmt.Errorf("task: the goal never names %s (%s): ARTEX's goal gate wants the target named", x.Addr(), x.Name)
		}
	}
	return nil
}

// resolve looks the scope's targets up in the manifest.
func (sc *TaskScope) resolve(m *labmanifest.Manifest) ([]labmanifest.TaskTarget, error) {
	var out []labmanifest.TaskTarget
	for _, n := range sc.Targets {
		x, err := m.TaskTarget(n)
		if err != nil {
			return nil, fmt.Errorf("task: %w", err)
		}
		if slices.ContainsFunc(out, func(y labmanifest.TaskTarget) bool { return y.Name == n }) {
			return nil, fmt.Errorf("task: target %s is named twice", n)
		}
		out = append(out, x)
	}
	return out, nil
}

// finished are the statuses of a task that will not run again.
var finished = []string{"done", "failed", "timeout"}

// company finds the scope's company in ARTEX, or creates it. One that
// exists must be scoped to exactly the targets' addresses: this tool never
// rewrites a company's scope.
func (s *session) company(ctx context.Context, sc TaskScope, m *labmanifest.Manifest, report func(string)) (id, error) {
	targets, err := sc.resolve(m)
	if err != nil {
		return 0, err
	}
	var want []string
	for _, x := range targets {
		want = append(want, x.Addr().String())
	}
	slices.Sort(want)
	var list []struct {
		ID    id     `json:"id"`
		Name  string `json:"name"`
		Scope []struct {
			Kind string `json:"kind"`
			Net  string `json:"net"`
		} `json:"scope"`
	}
	if err := s.do(ctx, "GET", "/companies", nil, &list); err != nil {
		return 0, fmt.Errorf("listing companies: %w", err)
	}
	for _, c := range list {
		if c.Name != sc.Company {
			continue
		}
		var have []string
		for _, r := range c.Scope {
			p, err := netip.ParsePrefix(r.Net)
			if r.Kind != "ip" || err != nil || p.Bits() != p.Addr().BitLen() {
				have = append(have, r.Kind+" "+r.Net)
				continue
			}
			have = append(have, p.Addr().String())
		}
		slices.Sort(have)
		if !slices.Equal(have, want) {
			return 0, fmt.Errorf("company %q (#%d) is scoped to %v, not %v: change it in ARTEX, or name another company in the task file; this tool never rewrites one", c.Name, c.ID, have, want)
		}
		report(fmt.Sprintf("company %q (#%d) is already scoped to %v", c.Name, c.ID, want))
		return c.ID, nil
	}
	var rules []map[string]string
	for _, a := range want {
		rules = append(rules, map[string]string{"kind": "ip", "value": a})
	}
	var made struct {
		ID      id  `json:"id"`
		Added   int `json:"scope_added"`
		Invalid int `json:"scope_invalid"`
	}
	if err := s.do(ctx, "POST", "/companies", map[string]any{"name": sc.Company, "scope": rules}, &made); err != nil {
		return 0, fmt.Errorf("creating company %q: %w", sc.Company, err)
	}
	if made.ID == 0 || made.Added != len(want) || made.Invalid != 0 {
		return 0, fmt.Errorf("creating company %q: ARTEX answered id %d, %d of %d scope rules added, %d invalid", sc.Company, made.ID, made.Added, len(want), made.Invalid)
	}
	report(fmt.Sprintf("company %q (#%d) created, scoped to %v", sc.Company, made.ID, want))
	return made.ID, nil
}

func (s *session) task(ctx context.Context, t Task, m *labmanifest.Manifest, report func(string)) error {
	var list struct {
		Tasks []struct {
			ID     id     `json:"id"`
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"tasks"`
	}
	if err := s.do(ctx, "GET", "/tasks", nil, &list); err != nil {
		return fmt.Errorf("listing tasks: %w", err)
	}
	for _, x := range list.Tasks {
		if x.Name == t.Name {
			return fmt.Errorf("task #%d is already named %q (%s): a run's task is created once", x.ID, x.Name, x.Status)
		}
		if !slices.Contains(finished, x.Status) {
			return fmt.Errorf("task #%d %q is %s: let it finish, or stop it in ARTEX, so two runs' records do not mix", x.ID, x.Name, x.Status)
		}
	}
	body := map[string]any{
		"name": t.Name, "description": t.Description, "goal": t.Goal,
		"timeout_seconds": t.TimeoutSeconds, "target_gate": true,
	}
	scoped := "with no targets"
	if t.Scope != nil {
		cid, err := s.company(ctx, *t.Scope, m, report)
		if err != nil {
			return err
		}
		body["company_ids"] = []int64{int64(cid)}
		scoped = fmt.Sprintf("scoped through company %q", t.Scope.Company)
	}
	var made struct {
		ID     id     `json:"id"`
		Status string `json:"status"`
	}
	if err := s.do(ctx, "POST", "/tasks", body, &made); err != nil {
		return fmt.Errorf("creating the task: %w", err)
	}
	if made.ID == 0 {
		return errors.New("creating the task: ARTEX gave no id")
	}
	report(fmt.Sprintf("task #%d %q created (%s), %s and the target gate on: ARTEX starts it on its own", made.ID, t.Name, made.Status, scoped))
	return nil
}
