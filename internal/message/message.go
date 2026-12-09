// Package message is the wire format for the twelve message types the three
// teams exchange.
//
// Two properties are built in rather than left to callers.
//
// A message carries its sender's role, and construction fails if that role may
// not send that type. The check is in New, so a message that violates the
// separation of duties cannot be built -- not merely cannot be accepted. An
// agent relaying text an attacker wrote into the honeypot has no path to
// constructing one.
//
// Every payload declares which of its fields are attacker-authored. Those
// fields are recorded honeypot content: a shell line in a reproduction step, a
// username in a discovery report. By the time they reach an agent they have
// been relayed through two other agents and read like a colleague's prose,
// which is exactly when a reader stops treating them as hostile. Fenced
// returns the message with those fields framed as untrusted data.
package message

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/finding"
	"github.com/harshagv/artex-mirage/internal/teams"
	"github.com/harshagv/artex-mirage/internal/untrusted"
)

// Payload is the body of one message type.
type Payload interface {
	// Type reports which of the twelve this payload belongs to.
	Type() teams.MessageType

	// Untrusted returns the attacker-authored strings in this payload. The
	// fence is applied to the whole message when any are present, so a
	// payload that under-reports here silently loses the protection: that is
	// what TestEveryPayloadDeclaresItsUntrustedFields guards.
	Untrusted() []string

	// Validate reports whether the payload is well-formed.
	Validate() error
}

// Envelope is a message as it travels.
type Envelope struct {
	ID            string            `json:"id"`
	Type          teams.MessageType `json:"type"`
	From          teams.Role        `json:"from"`
	To            teams.Role        `json:"to"`
	FindingID     string            `json:"finding_id,omitempty"`
	CorrelationID string            `json:"correlation_id,omitempty"`
	At            time.Time         `json:"at"`
	Payload       json.RawMessage   `json:"payload"`
}

// ErrNotPermitted is returned when the sender's role may not send the type.
var ErrNotPermitted = errors.New("sender's role may not emit this message type")

// New builds an envelope, refusing one the sender is not permitted to send.
func New(from, to teams.Role, findingID, correlationID string, p Payload) (Envelope, error) {
	if p == nil {
		return Envelope{}, errors.New("message has no payload")
	}
	mt := p.Type()
	if !teams.ValidMessageType(mt) {
		return Envelope{}, fmt.Errorf("unknown message type %q", mt)
	}
	if !teams.ValidRole(from) {
		return Envelope{}, fmt.Errorf("%w: unknown sender role %q", ErrNotPermitted, from)
	}
	if !teams.ValidRole(to) {
		return Envelope{}, fmt.Errorf("unknown recipient role %q", to)
	}
	if !teams.MayEmit(from, mt) {
		return Envelope{}, fmt.Errorf("%w: %s may not emit %s", ErrNotPermitted, from, mt)
	}
	if err := p.Validate(); err != nil {
		return Envelope{}, fmt.Errorf("%s: %w", mt, err)
	}

	body, err := json.Marshal(p)
	if err != nil {
		return Envelope{}, fmt.Errorf("marshal payload: %w", err)
	}
	id, err := newID()
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{
		ID: id, Type: mt, From: from, To: to,
		FindingID: findingID, CorrelationID: correlationID,
		At: time.Now().UTC(), Payload: body,
	}, nil
}

// Decode returns the typed payload of an envelope.
//
// It re-checks the sender's permission. An envelope may have arrived over a
// wire, and a decoder that trusts the Type field would let a forged message
// through the one check that matters.
func Decode(e Envelope) (Payload, error) {
	if !teams.ValidMessageType(e.Type) {
		return nil, fmt.Errorf("unknown message type %q", e.Type)
	}
	if !teams.MayEmit(e.From, e.Type) {
		return nil, fmt.Errorf("%w: %s may not emit %s", ErrNotPermitted, e.From, e.Type)
	}
	p, ok := prototype(e.Type)
	if !ok {
		return nil, fmt.Errorf("no payload type registered for %s", e.Type)
	}
	if err := json.Unmarshal(e.Payload, p); err != nil {
		return nil, fmt.Errorf("%s payload: %w", e.Type, err)
	}
	if p.Type() != e.Type {
		return nil, fmt.Errorf("payload is %s but the envelope says %s", p.Type(), e.Type)
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", e.Type, err)
	}
	return p, nil
}

// Fenced renders an envelope for a reader that may act on what it reads.
//
// When the payload declares no attacker-authored fields the message is plain
// JSON, because fencing content the honeypot wrote itself would train the
// reader to ignore the fence. When it declares any, the whole message is
// fenced: splitting a message into trusted and untrusted halves would mean
// reasoning about which half a sentence came from.
func Fenced(e Envelope) (string, error) {
	p, err := Decode(e)
	if err != nil {
		return "", err
	}
	if len(p.Untrusted()) == 0 {
		body, err := json.MarshalIndent(e, "", "  ")
		if err != nil {
			return "", err
		}
		return string(body), nil
	}
	return untrusted.FenceJSON(e)
}

// SuspectedInjection reports whether any attacker-authored field in the
// message matches known override phrasing. A hint for a human, never a filter.
func SuspectedInjection(e Envelope) (bool, error) {
	p, err := Decode(e)
	if err != nil {
		return false, err
	}
	for _, s := range p.Untrusted() {
		if untrusted.LooksLikeInjection(s) {
			return true, nil
		}
	}
	return false, nil
}

func newID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate message id: %w", err)
	}
	return "M-" + base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func nonEmpty(field, v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("%s is required", field)
	}
	return nil
}

// --- the twelve payloads --------------------------------------------------

// TestRequest asks QA to exercise a target. Team 1 sends it to itself or an
// operator triggers it; it is also what moves a finding into REPRODUCTION.
type TestRequest struct {
	Target string   `json:"target"`
	Suite  string   `json:"suite,omitempty"`
	Cases  []string `json:"cases,omitempty"`
	Reason string   `json:"reason,omitempty"`
}

func (TestRequest) Type() teams.MessageType { return teams.MsgTestRequest }
func (TestRequest) Untrusted() []string     { return nil }
func (p TestRequest) Validate() error       { return nonEmpty("target", p.Target) }

// TestResult reports the outcome of a test run. It is QA's alone.
type TestResult struct {
	Target   string `json:"target"`
	Suite    string `json:"suite,omitempty"`
	Passed   int    `json:"passed"`
	Failed   int    `json:"failed"`
	Skipped  int    `json:"skipped"`
	Output   string `json:"output,omitempty"`
	Verdict  string `json:"verdict"`
	Duration string `json:"duration,omitempty"`
}

func (TestResult) Type() teams.MessageType { return teams.MsgTestResult }
func (TestResult) Untrusted() []string     { return nil }
func (p TestResult) Validate() error {
	if err := nonEmpty("target", p.Target); err != nil {
		return err
	}
	if p.Verdict != "pass" && p.Verdict != "fail" {
		return fmt.Errorf("verdict must be pass or fail, not %q", p.Verdict)
	}
	if p.Passed < 0 || p.Failed < 0 || p.Skipped < 0 {
		return errors.New("test counts cannot be negative")
	}
	if p.Verdict == "pass" && p.Failed > 0 {
		return fmt.Errorf("verdict is pass but %d tests failed", p.Failed)
	}
	return nil
}

// DiscoveryReport is Team 2 reporting what it probed and saw. Observations
// quote the honeypot's own recorded traffic, so they are attacker-authored.
type DiscoveryReport struct {
	Target       string   `json:"target"`
	Technique    string   `json:"technique,omitempty"`
	Observations []string `json:"observations,omitempty"`
	SessionIDs   []string `json:"session_ids,omitempty"`
	Summary      string   `json:"summary"`
}

func (DiscoveryReport) Type() teams.MessageType { return teams.MsgDiscoveryReport }
func (p DiscoveryReport) Untrusted() []string   { return p.Observations }
func (p DiscoveryReport) Validate() error {
	if err := nonEmpty("target", p.Target); err != nil {
		return err
	}
	return nonEmpty("summary", p.Summary)
}

// FindingSubmitted lodges a finding. Reproduction steps are the attacker's
// own commands, replayed.
type FindingSubmitted struct {
	Title        string              `json:"title"`
	Summary      string              `json:"summary"`
	Severity     finding.Severity    `json:"severity"`
	Component    string              `json:"component"`
	Techniques   []string            `json:"techniques,omitempty"`
	Reproduction []string            `json:"reproduction,omitempty"`
	Evidence     finding.EvidencePin `json:"evidence"`
	Target       finding.Target      `json:"target,omitempty"` // empty: the emulator
}

func (FindingSubmitted) Type() teams.MessageType { return teams.MsgFindingSubmitted }
func (p FindingSubmitted) Untrusted() []string   { return p.Reproduction }
func (p FindingSubmitted) Validate() error {
	if err := nonEmpty("title", p.Title); err != nil {
		return err
	}
	if !finding.ValidSeverity(p.Severity) {
		return fmt.Errorf("severity %q is not one of info, low, medium, high, critical", p.Severity)
	}
	if p.Target != "" && !finding.ValidTarget(p.Target) {
		return fmt.Errorf("target %q is not one of emulator, artex-lab", p.Target)
	}
	return p.Evidence.Valid()
}

// Opened converts the payload into the store's description type.
func (p FindingSubmitted) Opened() finding.Opened {
	return finding.Opened{
		Title: p.Title, Summary: p.Summary, Severity: p.Severity,
		Component: p.Component, Techniques: p.Techniques,
		Reproduction: p.Reproduction, Evidence: p.Evidence, Target: p.Target,
	}
}

// FindingValidated is QA confirming it reproduced the finding independently.
type FindingValidated struct {
	Reproduced bool   `json:"reproduced"`
	Method     string `json:"method"`
	Notes      string `json:"notes,omitempty"`
}

func (FindingValidated) Type() teams.MessageType { return teams.MsgFindingValidated }
func (FindingValidated) Untrusted() []string     { return nil }
func (p FindingValidated) Validate() error {
	if !p.Reproduced {
		return errors.New("FINDING_VALIDATED with reproduced=false: send TEST_RESULT with verdict fail instead, so the finding is rejected rather than advanced")
	}
	return nonEmpty("method", p.Method)
}

// RemediationRequest asks Team 3 for a fix.
type RemediationRequest struct {
	Component  string `json:"component"`
	Constraint string `json:"constraint,omitempty"`
	Rationale  string `json:"rationale"`
}

func (RemediationRequest) Type() teams.MessageType { return teams.MsgRemediationRequest }
func (RemediationRequest) Untrusted() []string     { return nil }
func (p RemediationRequest) Validate() error {
	if err := nonEmpty("component", p.Component); err != nil {
		return err
	}
	return nonEmpty("rationale", p.Rationale)
}

// RemediationSubmitted is Team 3 handing over a fix. It cannot claim the fix
// works: that is QA's to say, and no field here expresses it.
type RemediationSubmitted struct {
	Component    string   `json:"component"`
	FilesChanged []string `json:"files_changed"`
	Commit       string   `json:"commit,omitempty"`
	RootCause    string   `json:"root_cause"`
	Approach     string   `json:"approach"`
}

func (RemediationSubmitted) Type() teams.MessageType { return teams.MsgRemediationSubmitted }
func (RemediationSubmitted) Untrusted() []string     { return nil }
func (p RemediationSubmitted) Validate() error {
	if err := nonEmpty("component", p.Component); err != nil {
		return err
	}
	if len(p.FilesChanged) == 0 {
		return errors.New("files_changed is empty: a remediation that changed nothing is not a remediation")
	}
	for _, f := range p.FilesChanged {
		if strings.HasSuffix(f, "_test.go") {
			return fmt.Errorf("remediation touches %s: the spec forbids modifying Team 1's tests to bypass failures", f)
		}
	}
	return nonEmpty("root_cause", p.RootCause)
}

// VerificationRequest asks QA to check a fix.
type VerificationRequest struct {
	Component string   `json:"component"`
	Commit    string   `json:"commit,omitempty"`
	Checks    []string `json:"checks,omitempty"`
}

func (VerificationRequest) Type() teams.MessageType { return teams.MsgVerificationRequest }
func (VerificationRequest) Untrusted() []string     { return nil }
func (p VerificationRequest) Validate() error       { return nonEmpty("component", p.Component) }

// VerificationFailed is QA reporting that a fix did not hold.
type VerificationFailed struct {
	Component string `json:"component"`
	Check     string `json:"check"`
	Expected  string `json:"expected"`
	Actual    string `json:"actual"`
	Output    string `json:"output,omitempty"`
}

func (VerificationFailed) Type() teams.MessageType { return teams.MsgVerificationFailed }
func (VerificationFailed) Untrusted() []string     { return nil }
func (p VerificationFailed) Validate() error {
	if err := nonEmpty("component", p.Component); err != nil {
		return err
	}
	return nonEmpty("check", p.Check)
}

// VerificationPassed is QA confirming a fix holds.
type VerificationPassed struct {
	Component string   `json:"component"`
	Checks    []string `json:"checks"`
	Evidence  string   `json:"evidence,omitempty"`
}

func (VerificationPassed) Type() teams.MessageType { return teams.MsgVerificationPassed }
func (VerificationPassed) Untrusted() []string     { return nil }
func (p VerificationPassed) Validate() error {
	if err := nonEmpty("component", p.Component); err != nil {
		return err
	}
	if len(p.Checks) == 0 {
		return errors.New("checks is empty: a verification that ran nothing has verified nothing")
	}
	return nil
}

// RegressionDetected is QA reporting that a fix broke something else.
type RegressionDetected struct {
	Component    string   `json:"component"`
	BrokenTests  []string `json:"broken_tests"`
	IntroducedBy string   `json:"introduced_by,omitempty"`
	Output       string   `json:"output,omitempty"`
}

func (RegressionDetected) Type() teams.MessageType { return teams.MsgRegressionDetected }
func (RegressionDetected) Untrusted() []string     { return nil }
func (p RegressionDetected) Validate() error {
	if err := nonEmpty("component", p.Component); err != nil {
		return err
	}
	if len(p.BrokenTests) == 0 {
		return errors.New("broken_tests is empty: name what regressed")
	}
	return nil
}

// IssueClosed is the operator accepting the outcome.
type IssueClosed struct {
	Resolution string `json:"resolution"`
	Notes      string `json:"notes,omitempty"`
}

func (IssueClosed) Type() teams.MessageType { return teams.MsgIssueClosed }
func (IssueClosed) Untrusted() []string     { return nil }
func (p IssueClosed) Validate() error       { return nonEmpty("resolution", p.Resolution) }

// prototype returns an empty payload of the right concrete type to decode
// into. Keeping it in one place is what makes the exhaustiveness test
// possible: a new message type with no prototype fails loudly.
func prototype(mt teams.MessageType) (Payload, bool) {
	switch mt {
	case teams.MsgTestRequest:
		return &TestRequest{}, true
	case teams.MsgTestResult:
		return &TestResult{}, true
	case teams.MsgDiscoveryReport:
		return &DiscoveryReport{}, true
	case teams.MsgFindingSubmitted:
		return &FindingSubmitted{}, true
	case teams.MsgFindingValidated:
		return &FindingValidated{}, true
	case teams.MsgRemediationRequest:
		return &RemediationRequest{}, true
	case teams.MsgRemediationSubmitted:
		return &RemediationSubmitted{}, true
	case teams.MsgVerificationRequest:
		return &VerificationRequest{}, true
	case teams.MsgVerificationFailed:
		return &VerificationFailed{}, true
	case teams.MsgVerificationPassed:
		return &VerificationPassed{}, true
	case teams.MsgRegressionDetected:
		return &RegressionDetected{}, true
	case teams.MsgIssueClosed:
		return &IssueClosed{}, true
	}
	return nil, false
}
