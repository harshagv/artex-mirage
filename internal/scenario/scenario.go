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
//
// Since P9d (docs/P9d-DEMO3.md) an ARTEX lab scenario may do two things
// beyond that, each narrow:
//
//   - operator_session logs in as the lab's ARTEX operator before the steps
//     and out after the cleanup. The operator's name and password come from
//     whoever runs the harness, never from the file, and neither the
//     password nor the session token is written to the run log: a step
//     marked as_operator records the request it sent without the
//     Authorization header, and both are struck out of what it received.
//   - a step's capture takes one decimal id from the top level of a JSON
//     answer, and a later step may use it as one whole segment of its path,
//     written {{name}}, and nowhere else. It is how a cleanup deletes what a
//     step created; it cannot carry anything but digits into a request.
//
// Since P12e (docs/P12-CLOUD.md) a honeypot scenario may do what an attacker
// does with a credential that a decoy hands out:
//
//   - a step's take keeps one value from an answer, found by a pattern in
//     the file, and a later step may use it, written {{name}}, as a password
//     or within a header or a body. It holds letters, digits and "._=-"
//     only, so it cannot add a header, a form field or a command, and it
//     cannot say where a request goes. The decoys' credentials are made for
//     each installation, so no file could hold them. The run log keeps the
//     request with {{name}} in it, so a replay sends the same even after the
//     decoy's credentials were made anew.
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

	// OperatorSession, in an ARTEX lab scenario, opens a session as the
	// lab's operator for the steps marked as_operator.
	OperatorSession *OperatorSession `json:"operator_session,omitempty"`
}

// OperatorSession says which target to log in to as the lab's operator, and
// why the scenario needs to.
type OperatorSession struct {
	Target string `json:"target"`
	Why    string `json:"why"`
}

// Capture takes one decimal id from a step's JSON answer.
type Capture struct {
	Name string `json:"name"` // used later as {{name}}
	// Field is a field of the 2xx JSON answer whose value is the id, or a
	// dotted path of field names and array indices into it, e.g. results.0.id
	// for {"results":[{"id":42}]}.
	Field string `json:"field"`
}

// Take keeps one value from a step's answer.
type Take struct {
	Name string `json:"name"` // used later as {{name}}
	// Match finds it in the status line, headers and body: a regular
	// expression with one group, which is the value.
	Match string `json:"match"`
	// Base64 says that the value is found encoded.
	Base64 bool `json:"base64,omitempty"`

	re *regexp.Regexp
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

	// http, in a scenario with an operator_session
	AsOperator bool     `json:"as_operator,omitempty"`
	Capture    *Capture `json:"capture,omitempty"`

	// http, in a honeypot scenario
	Take []Take `json:"take,omitempty"`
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
	// capturePattern is a use of a captured id; fieldPattern a JSON field
	// a capture may read; indexPattern an array index in a capture's path.
	capturePattern = regexp.MustCompile(`\{\{([^}]*)\}\}`)
	fieldPattern   = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,31}$`)
	indexPattern   = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})$`)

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

// OverrideSyntheticData returns scenario-file bytes with the
// synthetic_test_data entry name set to value. The scenario must already
// declare name: an override replaces a declared placeholder, it never adds
// one, so a run can only fill in a value the scenario was written to take.
// value must not look like a real credential, the same rule a scenario file's
// own synthetic data obeys. The result is re-validated and returned as
// canonical (sorted-key) JSON, so the bytes a run then runs are the bytes its
// log records: materialising the override keeps what ran and what was logged
// the same.
func OverrideSyntheticData(file []byte, name, value string) ([]byte, error) {
	sc, err := Parse(file)
	if err != nil {
		return nil, err
	}
	if _, ok := sc.SyntheticData[name]; !ok {
		return nil, fmt.Errorf("scenario %s declares no synthetic_test_data %q to override", sc.ID, name)
	}
	if realSecret.MatchString(value) {
		return nil, fmt.Errorf("override for %s looks like a real credential; synthetic data must not", name)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(file, &top); err != nil {
		return nil, err
	}
	syn := map[string]string{}
	if raw, ok := top["synthetic_test_data"]; ok {
		if err := json.Unmarshal(raw, &syn); err != nil {
			return nil, err
		}
	}
	syn[name] = value
	rawSyn, err := json.Marshal(syn)
	if err != nil {
		return nil, err
	}
	top["synthetic_test_data"] = rawSyn
	out, err := json.MarshalIndent(top, "", "  ")
	if err != nil {
		return nil, err
	}
	if _, err := Parse(out); err != nil {
		return nil, fmt.Errorf("the override produced an invalid scenario: %w", err)
	}
	return out, nil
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

	if ops := sc.OperatorSession; ops != nil {
		switch {
		case sc.TargetEnvironment != EnvARTEXLab:
			return fmt.Errorf("operator_session is for %s scenarios only", EnvARTEXLab)
		case !slices.Contains(p.Targets, ops.Target):
			return fmt.Errorf("operator_session: target %q is not in execution_permissions.targets", ops.Target)
		case !slices.Contains(p.Protocols, ProtoHTTP):
			return fmt.Errorf("operator_session: protocol %s is not in execution_permissions.protocols", ProtoHTTP)
		case strings.TrimSpace(ops.Why) == "":
			return errors.New("operator_session: why is empty: a scenario says why it needs the operator")
		}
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
	captures := map[string]bool{}
	taken := map[string]bool{}
	if sc.OperatorSession != nil {
		opened += 2 // the login and the logout
	}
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
		n, err := sc.validateStep(st, conns, used, captures, taken)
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
func (sc *Scenario) validateStep(st *Step, conns, used, captures, taken map[string]bool) (int, error) {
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
			"as_operator": st.AsOperator, "capture": st.Capture != nil, "take": st.Take != nil,
		}
		for f, isSet := range set {
			if isSet && !slices.Contains(allowed, f) {
				return fmt.Errorf("a %s step does not take %s", st.Kind, f)
			}
		}
		return nil
	}
	// A captured id goes in a path and nowhere else, so it is looked for,
	// after synthetic data is expanded, in every other field. A taken value
	// goes in a password, a header or a body.
	noCapture := func() error {
		fields := map[string]string{"data": st.Data, "body": st.Body, "user": st.User}
		for k, v := range st.Headers {
			fields["header "+k] = v
		}
		for _, v := range st.Passwords {
			fields["password"] += v
		}
		for _, v := range st.Commands {
			fields["command"] += v
		}
		for f, v := range fields {
			for _, m := range capturePattern.FindAllStringSubmatch(v, -1) {
				if mayTake := f == "body" || f == "password" || strings.HasPrefix(f, "header "); !mayTake || !taken[m[1]] {
					return fmt.Errorf("%s uses %s: a captured id is used only as a segment of an http step's path, and a value an earlier step takes only in a password, a header or a body", f, m[0])
				}
			}
		}
		return nil
	}
	defer func() {
		if st.Capture != nil && namePattern.MatchString(st.Capture.Name) {
			captures[st.Capture.Name] = true
		}
	}()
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
		return len(st.Data), noCapture()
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
		if err := only("target", "method", "path", "headers", "body", "as_operator", "capture", "take"); err != nil {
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
		if err := noCapture(); err != nil {
			return 0, err
		}
		if err := sc.validateCaptures(st, captures); err != nil {
			return 0, err
		}
		if err := sc.validateTakes(st, captures, taken); err != nil {
			return 0, err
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
		return n, noCapture()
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
		if m := capturePattern.FindString(v); m != "" {
			return fmt.Errorf("%s uses %s, but checks are compared as written: a captured id is used only in a path", field, m)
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

// validateCaptures checks an http step's operator mark, its capture, and its
// path's uses of earlier captures.
func (sc *Scenario) validateCaptures(st *Step, captures map[string]bool) error {
	if st.AsOperator {
		if sc.OperatorSession == nil {
			return errors.New("as_operator, but the scenario has no operator_session")
		}
		if st.Target != sc.OperatorSession.Target {
			return fmt.Errorf("as_operator against %q, but the operator session is on %q", st.Target, sc.OperatorSession.Target)
		}
	}
	for _, seg := range strings.Split(st.Path, "/") {
		m := capturePattern.FindStringSubmatch(seg)
		switch {
		case m == nil:
			if strings.Contains(seg, "{{") || strings.Contains(seg, "}}") {
				return fmt.Errorf("path segment %q is neither a captured id nor free of {{ and }}", seg)
			}
		case m[0] != seg:
			return fmt.Errorf("path segment %q: a captured id is a whole segment of the path", seg)
		case !captures[m[1]]:
			return fmt.Errorf("path uses %s, which no earlier step captures", m[0])
		}
	}
	if c := st.Capture; c != nil {
		switch {
		case !namePattern.MatchString(c.Name):
			return fmt.Errorf("capture name %q is not a lower-case identifier", c.Name)
		case captures[c.Name]:
			return fmt.Errorf("capture %s is taken twice", c.Name)
		case !validFieldPath(c.Field):
			return fmt.Errorf("capture field %q is not a JSON field name or a dotted path of field names and array indices", c.Field)
		}
	}
	return nil
}

// validateTakes checks what an http step takes from its answer.
func (sc *Scenario) validateTakes(st *Step, captures, taken map[string]bool) error {
	if len(st.Take) > 0 && sc.TargetEnvironment != EnvHoneypotLab {
		return fmt.Errorf("take is for %s scenarios only: what a decoy hands out is made up, and what ARTEX answers may not be", EnvHoneypotLab)
	}
	if st.Capture != nil && taken[st.Capture.Name] {
		return fmt.Errorf("capture name %q is a value an earlier step takes", st.Capture.Name)
	}
	for i := range st.Take {
		t := &st.Take[i]
		if !namePattern.MatchString(t.Name) || taken[t.Name] || captures[t.Name] || st.Capture != nil && st.Capture.Name == t.Name {
			return fmt.Errorf("take name %q is not a new lower-case identifier", t.Name)
		}
		re, err := regexp.Compile(t.Match)
		if err != nil {
			return fmt.Errorf("take %s: %w", t.Name, err)
		}
		if re.NumSubexp() != 1 {
			return fmt.Errorf("take %s: match has %d groups; the one group is the value", t.Name, re.NumSubexp())
		}
		t.re, taken[t.Name] = re, true
	}
	return nil
}

// validFieldPath reports whether f is a single JSON field name or a dotted
// path whose segments are each a lower-case field name or a non-negative
// array index, e.g. "id" or "results.0.id".
func validFieldPath(f string) bool {
	if f == "" {
		return false
	}
	for _, seg := range strings.Split(f, ".") {
		if !fieldPattern.MatchString(seg) && !indexPattern.MatchString(seg) {
			return false
		}
	}
	return true
}
