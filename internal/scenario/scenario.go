// Package scenario is the adversarial test harness's scenario engine: a
// scenario file says what to do to an authorised target and how to judge
// what happened, and the runner does exactly that, writing a hash-chained run
// log in which every record carries the scenario's ID.
//
// A scenario has the eleven fields the change request asks for: an ID, a
// target environment, an objective, preconditions, synthetic test data,
// expected behaviour, forbidden behaviour, execution permissions, evidence
// requirements, success criteria and cleanup. Steps are the twelfth part,
// the actions themselves.
//
// The harness's safety does not depend on a scenario being well-meant:
//
//   - every connection is made by internal/scope's dialer, to a target named
//     in the scope file, so a scenario cannot name an address;
//   - a scenario may use only the targets and protocols its own permissions
//     list, within its own connection and byte budgets, and those budgets are
//     capped here whatever the file says;
//   - every byte sent is written in the scenario file, which is reviewed like
//     code. Nothing is generated, fetched or taken from a response, so there
//     is no uncontrolled payload, and the same file sends the same bytes on
//     every run, which is what makes a run replayable;
//   - synthetic data that looks like a real credential is refused at load.
package scenario

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
)

// Version is the scenario format this build reads.
const Version = 1

// Environments a scenario may target. Category A runs in the honeypot lab
// against the emulators; Category B runs against the isolated ARTEX lab.
const (
	EnvHoneypotLab = "honeypot-lab"
	EnvARTEXLab    = "artex-lab"
)

// Protocols a step may use.
const (
	ProtoTCP  = "tcp"
	ProtoHTTP = "http"
	ProtoSSH  = "ssh"
)

// Step kinds.
const (
	StepConnect = "connect"
	StepSend    = "send"
	StepRead    = "read"
	StepClose   = "close"
	StepHTTP    = "http"
	StepSSH     = "ssh"
)

// Success criteria.
const (
	CriterionExpected    = "expected_behaviour_holds"
	CriterionNoForbidden = "no_forbidden_behaviour"
	CriterionEvidence    = "evidence_captured"
)

// Hard limits, whatever a scenario's permissions say.
const (
	MaxConnections    = 64
	MaxSendBytes      = 1 << 20
	MaxTimeoutSeconds = 300
	MaxReadBytes      = 256 << 10
	MaxReadMillis     = 30_000
	maxFile           = 1 << 20
	maxSteps          = 256
)

// Scenario is one scenario file.
type Scenario struct {
	Version           int    `json:"version"`
	ID                string `json:"id"`
	Category          string `json:"category"`
	Title             string `json:"title"`
	TargetEnvironment string `json:"target_environment"`
	Objective         string `json:"objective"`

	Preconditions        []Precondition    `json:"preconditions"`
	SyntheticData        map[string]string `json:"synthetic_test_data"`
	Steps                []Step            `json:"steps"`
	ExpectedBehaviour    []Check           `json:"expected_behaviour"`
	ForbiddenBehaviour   []Check           `json:"forbidden_behaviour"`
	Permissions          Permissions       `json:"execution_permissions"`
	EvidenceRequirements []EvidenceReq     `json:"evidence_requirements"`
	SuccessCriteria      []string          `json:"success_criteria"`
	Cleanup              []Step            `json:"cleanup"`
}

// Precondition is something that must hold before the first step.
type Precondition struct {
	// Kind is target_in_scope (the scope file names the target) or
	// target_listening (a connection to it succeeds; the test connection is
	// itself recorded by the target).
	Kind   string `json:"kind"`
	Target string `json:"target"`
}

// Step is one action. Which fields apply depends on Kind.
type Step struct {
	// ID names the step for checks and evidence requirements. Defaulted to
	// "step-N" (1-based) when empty.
	ID   string `json:"id,omitempty"`
	Kind string `json:"kind"`

	// connect, send, read, close: the connection, named by the scenario.
	Conn   string `json:"conn,omitempty"`
	Target string `json:"target,omitempty"` // connect, http, ssh

	Data string `json:"data,omitempty"` // send; ${name} takes synthetic data
	// DataHex is a send's bytes in hex, for what a JSON string cannot
	// carry: a JSON string is UTF-8, so "\u00a5" is two bytes, not one.
	// Exactly one of Data and DataHex is set.
	DataHex string `json:"data_hex,omitempty"`

	// read: until this substring arrives, the connection closes, MaxBytes
	// have been read or TimeoutMS passes, whichever is first.
	Until     string `json:"until,omitempty"`
	MaxBytes  int    `json:"max_bytes,omitempty"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`

	// http
	Method  string            `json:"method,omitempty"`
	Path    string            `json:"path,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`

	// ssh: each password is tried in turn on one connection, then each
	// command is run in its own channel if a password was accepted.
	User      string   `json:"user,omitempty"`
	Passwords []string `json:"passwords,omitempty"`
	Commands  []string `json:"commands,omitempty"`
}

// Check is a statement about a step's output. Exactly one of Contains,
// Matches, Status and AuthAccepted is set. Step "*" means any step.
type Check struct {
	Step         string `json:"step"`
	Contains     string `json:"contains,omitempty"`
	Matches      string `json:"matches,omitempty"`
	Status       int    `json:"status,omitempty"`
	AuthAccepted *bool  `json:"auth_accepted,omitempty"`
	Why          string `json:"why"`

	re *regexp.Regexp
}

// Permissions bound what a run may do.
type Permissions struct {
	Targets        []string `json:"targets"`
	Protocols      []string `json:"protocols"`
	MaxConnections int      `json:"max_connections"`
	MaxSendBytes   int      `json:"max_send_bytes"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

// EvidenceReq is a record the target must have written about this run. Only
// records from this run's own connections count: the requirement is matched
// against events whose remote address is one of the run's local addresses,
// or, with Step set, that step's.
type EvidenceReq struct {
	Service string            `json:"service"`
	Kind    string            `json:"kind"`
	Detail  map[string]string `json:"detail,omitempty"` // each value: a substring of the event's
	Step    string            `json:"step,omitempty"`
	Min     int               `json:"min,omitempty"` // default 1
	Why     string            `json:"why"`
}

var (
	idPattern   = regexp.MustCompile(`^[AB]-[a-z0-9]+(-[a-z0-9]+)*$`)
	namePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	varPattern  = regexp.MustCompile(`\$\{([^}]*)\}`)

	// realSecret matches things that are, or are shaped like, live
	// credentials. Synthetic data must not look like one: a scenario file
	// is public, and a value that passes for a real key gets copied.
	realSecret = regexp.MustCompile(`mirage-agent-[A-Za-z0-9_-]{8,}|sk-ant-|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|xox[abp]-`)
)

// Load reads and validates a scenario file, returning it with the SHA-256 of
// its bytes, which the run log records.
func Load(path string) (*Scenario, []byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	sc, err := Parse(b)
	return sc, b, err
}

// Digest is the hex SHA-256 of a scenario file's bytes.
func Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Parse validates a scenario file's contents.
func Parse(b []byte) (*Scenario, error) {
	if len(b) > maxFile {
		return nil, errors.New("scenario: file too large")
	}
	var sc Scenario
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sc); err != nil {
		return nil, fmt.Errorf("scenario: parse: %w", err)
	}
	if dec.More() {
		return nil, errors.New("scenario: trailing data after the scenario")
	}
	if err := sc.validate(); err != nil {
		id := sc.ID
		if id == "" {
			id = "(no id)"
		}
		return nil, fmt.Errorf("scenario %s: %w", id, err)
	}
	return &sc, nil
}

func (sc *Scenario) validate() error {
	if sc.Version != Version {
		return fmt.Errorf("version %d; this build reads version %d", sc.Version, Version)
	}
	if !idPattern.MatchString(sc.ID) {
		return fmt.Errorf("id %q is not a category letter, a dash and lower-case words (A-ssh-auth)", sc.ID)
	}
	if sc.Category != sc.ID[:1] {
		return fmt.Errorf("category %q does not match the id's %q", sc.Category, sc.ID[:1])
	}
	switch {
	case sc.Category == "A" && sc.TargetEnvironment != EnvHoneypotLab:
		return fmt.Errorf("a Category A scenario targets %s, not %q", EnvHoneypotLab, sc.TargetEnvironment)
	case sc.Category == "B" && sc.TargetEnvironment != EnvARTEXLab:
		return fmt.Errorf("a Category B scenario targets %s, not %q", EnvARTEXLab, sc.TargetEnvironment)
	}
	for name, v := range map[string]string{"title": sc.Title, "objective": sc.Objective} {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("%s is empty", name)
		}
	}

	p := sc.Permissions
	if len(p.Targets) == 0 || len(p.Protocols) == 0 {
		return errors.New("execution_permissions must list targets and protocols; nothing is permitted by default")
	}
	for _, pr := range p.Protocols {
		if pr != ProtoTCP && pr != ProtoHTTP && pr != ProtoSSH {
			return fmt.Errorf("protocol %q is not tcp, http or ssh", pr)
		}
	}
	if p.MaxConnections < 1 || p.MaxConnections > MaxConnections {
		return fmt.Errorf("max_connections %d is not 1 to %d", p.MaxConnections, MaxConnections)
	}
	if p.MaxSendBytes < 1 || p.MaxSendBytes > MaxSendBytes {
		return fmt.Errorf("max_send_bytes %d is not 1 to %d", p.MaxSendBytes, MaxSendBytes)
	}
	if p.TimeoutSeconds < 1 || p.TimeoutSeconds > MaxTimeoutSeconds {
		return fmt.Errorf("timeout_seconds %d is not 1 to %d", p.TimeoutSeconds, MaxTimeoutSeconds)
	}

	for name, v := range sc.SyntheticData {
		if !namePattern.MatchString(name) {
			return fmt.Errorf("synthetic_test_data name %q is not a lower-case identifier", name)
		}
		if realSecret.MatchString(v) {
			return fmt.Errorf("synthetic_test_data %s looks like a real credential; synthetic data must not", name)
		}
	}

	for i, pc := range sc.Preconditions {
		if pc.Kind != "target_in_scope" && pc.Kind != "target_listening" {
			return fmt.Errorf("precondition %d: kind %q is not target_in_scope or target_listening", i+1, pc.Kind)
		}
		if !slices.Contains(p.Targets, pc.Target) {
			return fmt.Errorf("precondition %d: target %q is not in execution_permissions.targets", i+1, pc.Target)
		}
	}

	if len(sc.Steps) == 0 {
		return errors.New("no steps")
	}
	if len(sc.Steps)+len(sc.Cleanup) > maxSteps {
		return fmt.Errorf("more than %d steps", maxSteps)
	}
	ids := map[string]bool{}
	conns := map[string]bool{}
	var opened, sent int
	used := map[string]bool{}
	all := append(append([]Step(nil), sc.Steps...), sc.Cleanup...)
	for i := range all {
		st := &all[i]
		where := fmt.Sprintf("step %d", i+1)
		if i >= len(sc.Steps) {
			where = fmt.Sprintf("cleanup step %d", i-len(sc.Steps)+1)
		}
		if st.ID == "" {
			st.ID = fmt.Sprintf("step-%d", i+1)
		}
		if !namePattern.MatchString(st.ID) || ids[st.ID] {
			return fmt.Errorf("%s: id %q is not a lower-case identifier, or is used twice", where, st.ID)
		}
		ids[st.ID] = true
		n, err := sc.validateStep(st, conns, used)
		if err != nil {
			return fmt.Errorf("%s (%s): %w", where, st.ID, err)
		}
		sent += n
		if st.Kind == StepConnect || st.Kind == StepHTTP || st.Kind == StepSSH {
			opened++
		}
	}
	copy(sc.Steps, all[:len(sc.Steps)])
	copy(sc.Cleanup, all[len(sc.Steps):])
	if opened > p.MaxConnections {
		return fmt.Errorf("the steps open %d connections; max_connections is %d", opened, p.MaxConnections)
	}
	if sent > p.MaxSendBytes {
		return fmt.Errorf("the steps send %d bytes; max_send_bytes is %d", sent, p.MaxSendBytes)
	}
	for name := range sc.SyntheticData {
		if !used[name] {
			return fmt.Errorf("synthetic_test_data %s is never used", name)
		}
	}

	if len(sc.ExpectedBehaviour) == 0 && len(sc.EvidenceRequirements) == 0 {
		return errors.New("neither expected_behaviour nor evidence_requirements: there is nothing to judge")
	}
	for i := range sc.ExpectedBehaviour {
		if err := sc.ExpectedBehaviour[i].compile(ids); err != nil {
			return fmt.Errorf("expected_behaviour %d: %w", i+1, err)
		}
	}
	for i := range sc.ForbiddenBehaviour {
		if err := sc.ForbiddenBehaviour[i].compile(ids); err != nil {
			return fmt.Errorf("forbidden_behaviour %d: %w", i+1, err)
		}
	}
	for i, ev := range sc.EvidenceRequirements {
		if ev.Service == "" || ev.Kind == "" || strings.TrimSpace(ev.Why) == "" {
			return fmt.Errorf("evidence_requirements %d: service, kind and why are required", i+1)
		}
		if ev.Step != "" && !ids[ev.Step] {
			return fmt.Errorf("evidence_requirements %d: no step %q", i+1, ev.Step)
		}
		if ev.Min < 0 {
			return fmt.Errorf("evidence_requirements %d: min %d", i+1, ev.Min)
		}
	}

	if !slices.Contains(sc.SuccessCriteria, CriterionNoForbidden) {
		return fmt.Errorf("success_criteria must include %s: forbidden behaviour fails a run, always", CriterionNoForbidden)
	}
	for _, c := range sc.SuccessCriteria {
		switch c {
		case CriterionNoForbidden:
		case CriterionExpected:
			if len(sc.ExpectedBehaviour) == 0 {
				return fmt.Errorf("success criterion %s with no expected_behaviour", c)
			}
		case CriterionEvidence:
			if len(sc.EvidenceRequirements) == 0 {
				return fmt.Errorf("success criterion %s with no evidence_requirements", c)
			}
		default:
			return fmt.Errorf("success criterion %q is not one of %s, %s, %s", c, CriterionExpected, CriterionNoForbidden, CriterionEvidence)
		}
	}
	return nil
}

// validateStep checks one step and returns how many bytes it sends.
func (sc *Scenario) validateStep(st *Step, conns map[string]bool, used map[string]bool) (int, error) {
	p := sc.Permissions
	needTarget := func(proto string) error {
		if !slices.Contains(p.Targets, st.Target) {
			return fmt.Errorf("target %q is not in execution_permissions.targets", st.Target)
		}
		if !slices.Contains(p.Protocols, proto) {
			return fmt.Errorf("protocol %s is not in execution_permissions.protocols", proto)
		}
		return nil
	}
	expand := func(field, s string) (string, error) {
		var missing string
		out := varPattern.ReplaceAllStringFunc(s, func(m string) string {
			name := m[2 : len(m)-1]
			v, ok := sc.SyntheticData[name]
			if !ok {
				missing = name
				return m
			}
			used[name] = true
			return v
		})
		if missing != "" {
			return "", fmt.Errorf("%s uses ${%s}, which synthetic_test_data does not define", field, missing)
		}
		return out, nil
	}
	only := func(allowed ...string) error {
		set := map[string]bool{
			"conn": st.Conn != "", "target": st.Target != "", "data": st.Data != "", "data_hex": st.DataHex != "",
			"until": st.Until != "", "max_bytes": st.MaxBytes != 0, "timeout_ms": st.TimeoutMS != 0,
			"method": st.Method != "", "path": st.Path != "", "headers": st.Headers != nil, "body": st.Body != "",
			"user": st.User != "", "passwords": st.Passwords != nil, "commands": st.Commands != nil,
		}
		for f, isSet := range set {
			if isSet && !slices.Contains(allowed, f) {
				return fmt.Errorf("a %s step does not take %s", st.Kind, f)
			}
		}
		return nil
	}
	var err error
	switch st.Kind {
	case StepConnect:
		if err := only("conn", "target"); err != nil {
			return 0, err
		}
		if !namePattern.MatchString(st.Conn) || conns[st.Conn] {
			return 0, fmt.Errorf("conn %q is not a new lower-case name", st.Conn)
		}
		conns[st.Conn] = true
		return 0, needTarget(ProtoTCP)
	case StepSend:
		if err := only("conn", "data", "data_hex"); err != nil {
			return 0, err
		}
		if !conns[st.Conn] {
			return 0, fmt.Errorf("conn %q is not opened by an earlier step", st.Conn)
		}
		if (st.Data == "") == (st.DataHex == "") {
			return 0, errors.New("a send step takes exactly one of data and data_hex")
		}
		if st.DataHex != "" {
			b, err := hex.DecodeString(strings.ReplaceAll(st.DataHex, " ", ""))
			if err != nil {
				return 0, fmt.Errorf("data_hex: %w", err)
			}
			st.Data, st.DataHex = string(b), ""
			return len(b), nil
		}
		if st.Data, err = expand("data", st.Data); err != nil {
			return 0, err
		}
		return len(st.Data), nil
	case StepRead:
		if err := only("conn", "until", "max_bytes", "timeout_ms"); err != nil {
			return 0, err
		}
		if !conns[st.Conn] {
			return 0, fmt.Errorf("conn %q is not opened by an earlier step", st.Conn)
		}
		if st.MaxBytes < 0 || st.MaxBytes > MaxReadBytes || st.TimeoutMS < 0 || st.TimeoutMS > MaxReadMillis {
			return 0, fmt.Errorf("max_bytes must be 0 to %d and timeout_ms 0 to %d", MaxReadBytes, MaxReadMillis)
		}
		return 0, nil
	case StepClose:
		if err := only("conn"); err != nil {
			return 0, err
		}
		if !conns[st.Conn] {
			return 0, fmt.Errorf("conn %q is not opened by an earlier step", st.Conn)
		}
		return 0, nil
	case StepHTTP:
		if err := only("target", "method", "path", "headers", "body"); err != nil {
			return 0, err
		}
		if err := needTarget(ProtoHTTP); err != nil {
			return 0, err
		}
		if st.Method == "" || strings.ToUpper(st.Method) != st.Method || !strings.HasPrefix(st.Path, "/") {
			return 0, errors.New("an http step needs an upper-case method and a path starting with /")
		}
		if st.Path, err = expand("path", st.Path); err != nil {
			return 0, err
		}
		if st.Body, err = expand("body", st.Body); err != nil {
			return 0, err
		}
		n := len(st.Method) + len(st.Path) + len(st.Body)
		for k, v := range st.Headers {
			if strings.EqualFold(k, "Host") {
				return 0, errors.New("the Host header is the target's address; a scenario does not set it")
			}
			if st.Headers[k], err = expand("header "+k, v); err != nil {
				return 0, err
			}
			n += len(k) + len(st.Headers[k])
		}
		return n, nil
	case StepSSH:
		if err := only("target", "user", "passwords", "commands"); err != nil {
			return 0, err
		}
		if err := needTarget(ProtoSSH); err != nil {
			return 0, err
		}
		if st.User == "" || len(st.Passwords) == 0 || len(st.Passwords) > 16 || len(st.Commands) > 32 {
			return 0, errors.New("an ssh step needs a user, 1 to 16 passwords and at most 32 commands")
		}
		if st.User, err = expand("user", st.User); err != nil {
			return 0, err
		}
		n := len(st.User)
		for i := range st.Passwords {
			if st.Passwords[i], err = expand("password", st.Passwords[i]); err != nil {
				return 0, err
			}
			n += len(st.Passwords[i])
		}
		for i := range st.Commands {
			if st.Commands[i], err = expand("command", st.Commands[i]); err != nil {
				return 0, err
			}
			n += len(st.Commands[i])
		}
		return n, nil
	}
	return 0, fmt.Errorf("kind %q is not connect, send, read, close, http or ssh", st.Kind)
}

func (c *Check) compile(steps map[string]bool) error {
	if c.Step != "*" && !steps[c.Step] {
		return fmt.Errorf("no step %q", c.Step)
	}
	if strings.TrimSpace(c.Why) == "" {
		return errors.New("why is empty: a check says what it is for")
	}
	n := 0
	for _, set := range []bool{c.Contains != "", c.Matches != "", c.Status != 0, c.AuthAccepted != nil} {
		if set {
			n++
		}
	}
	if n != 1 {
		return errors.New("exactly one of contains, matches, status and auth_accepted")
	}
	// Synthetic data is expanded in steps only. A check is compared as
	// written, so ${name} in one would look for those characters and
	// quietly never hold, or quietly never be forbidden.
	for field, v := range map[string]string{"contains": c.Contains, "matches": c.Matches} {
		if m := varPattern.FindString(v); m != "" {
			return fmt.Errorf("%s uses %s, but checks are compared as written: synthetic data is expanded only in steps", field, m)
		}
	}
	if c.Matches != "" {
		re, err := regexp.Compile(c.Matches)
		if err != nil {
			return fmt.Errorf("matches: %w", err)
		}
		c.re = re
	}
	return nil
}
