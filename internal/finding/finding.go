// Package finding models a problem found against one of the two targets --
// the honeypot emulators, or the isolated ARTEX lab -- and the lifecycle it
// moves through.
//
// The lifecycle is the spec's: DISCOVERY -> REPRODUCTION -> REMEDIATION ->
// VERIFICATION -> REGRESSION TESTING -> ACCEPTANCE. It is expressed as an
// explicit transition table rather than a status string anyone can assign,
// because the order is the control. A fix that reaches ACCEPTANCE without
// passing through QA's verification has skipped the only independent check in
// the loop, and a status field would let it.
//
// Two states beyond the spec's six are needed and marked as such: CLOSED, the
// terminal state the ISSUE_CLOSED message produces, and REJECTED, for a
// finding QA cannot reproduce. Without the latter there is nowhere to put a
// report that did not hold up, and unreproducible findings would sit in
// REPRODUCTION forever.
package finding

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/teams"
)

// Status is a stage in the lifecycle.
type Status string

const (
	// The spec's six stages.
	StatusDiscovery         Status = "DISCOVERY"
	StatusReproduction      Status = "REPRODUCTION"
	StatusRemediation       Status = "REMEDIATION"
	StatusVerification      Status = "VERIFICATION"
	StatusRegressionTesting Status = "REGRESSION_TESTING"
	StatusAcceptance        Status = "ACCEPTANCE"

	// Added, because the message list and reality require them. See the
	// package comment.
	StatusClosed   Status = "CLOSED"
	StatusRejected Status = "REJECTED"
)

// AllStatuses is every stage, in lifecycle order.
var AllStatuses = []Status{
	StatusDiscovery, StatusReproduction, StatusRemediation, StatusVerification,
	StatusRegressionTesting, StatusAcceptance, StatusClosed, StatusRejected,
}

// Severity is how bad a finding is.
//
// The spec does not give a vocabulary, so this one is an assumption, recorded
// in docs/P1B-ASSUMPTIONS.md. It is deliberately the familiar five rather than
// a novel scheme, so reconciling it with the real spec is a rename.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

var allSeverities = []Severity{
	SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical,
}

// ValidSeverity reports whether s is one of the five.
func ValidSeverity(s Severity) bool {
	for _, known := range allSeverities {
		if known == s {
			return true
		}
	}
	return false
}

// Target is what a finding is against.
//
// The field arrived in P8a, after findings had been recorded without it. A
// record with no target is against the emulator, which is all there was;
// TargetOf says so. The empty value is kept as it is on old records rather
// than filled in, because each record's hash is recomputed from it: filling
// it in would break every chain written before P8a.
type Target string

const (
	// TargetEmulator is the honeypot emulators: Target A.
	TargetEmulator Target = "emulator"
	// TargetARTEXLab is the isolated ARTEX lab deployment: Target B. Never
	// the upstream project, and never anyone's production instance.
	TargetARTEXLab Target = "artex-lab"
)

// AllTargets is every target, emulator first.
var AllTargets = []Target{TargetEmulator, TargetARTEXLab}

// ValidTarget reports whether t is one of the targets.
func ValidTarget(t Target) bool { return t == TargetEmulator || t == TargetARTEXLab }

// EvidencePin ties a finding to the state of the evidence log when it was
// raised.
//
// This is the part that is easy to leave out and expensive to add later. A
// finding that merely names session ids can be re-based onto a rewritten log:
// an attacker who rewrites the evidence from the tamper point produces a chain
// that verifies internally, and a finding pointing into it still resolves,
// now describing something that never happened. Recording the head hash and
// its sequence means the finding and the log have to agree, and
// CheckAgainstHead says so when they do not.
type EvidencePin struct {
	// SessionIDs are the honeypot sessions the finding rests on.
	SessionIDs []string `json:"session_ids,omitempty"`

	// FirstSeq and LastSeq bound the records that matter.
	FirstSeq uint64 `json:"first_seq"`
	LastSeq  uint64 `json:"last_seq"`

	// HeadSeq and Head are the chain head at the moment of discovery.
	HeadSeq uint64 `json:"head_seq"`
	Head    string `json:"head"`
}

// Valid reports whether the pin is self-consistent enough to store.
func (p EvidencePin) Valid() error {
	if p.Head == "" {
		return errors.New("evidence pin has no chain head: the finding could be re-based onto a rewritten log")
	}
	if len(p.Head) != 64 {
		return fmt.Errorf("evidence pin head %q is not a 64-character SHA-256 hex digest", p.Head)
	}
	if p.LastSeq < p.FirstSeq {
		return fmt.Errorf("evidence pin spans %d..%d, which is backwards", p.FirstSeq, p.LastSeq)
	}
	if p.HeadSeq < p.LastSeq {
		return fmt.Errorf("evidence pin head is at record %d but the finding cites up to %d: the head predates its own evidence", p.HeadSeq, p.LastSeq)
	}
	return nil
}

// Opened is the immutable description of a finding, written once.
type Opened struct {
	Title        string      `json:"title"`
	Summary      string      `json:"summary"`
	Severity     Severity    `json:"severity"`
	Component    string      `json:"component"`
	Techniques   []string    `json:"techniques,omitempty"`
	Reproduction []string    `json:"reproduction,omitempty"`
	Evidence     EvidencePin `json:"evidence"`

	// Target is empty on findings recorded before P8a; read it through
	// TargetOf. It is last, and omitted when empty, so an old record
	// encodes exactly as it was written.
	Target Target `json:"target,omitempty"`
}

// TargetOf is the finding's target: the recorded one, or the emulator for a
// record that predates targets.
func (o Opened) TargetOf() Target {
	if o.Target == "" {
		return TargetEmulator
	}
	return o.Target
}

// Finding is the current state of a finding, folded from the log.
type Finding struct {
	ID          string     `json:"id"`
	Target      Target     `json:"target"` // always set: Opened.TargetOf()
	Status      Status     `json:"status"`
	SubmittedBy teams.Role `json:"submitted_by"`

	// SubmittedByAgent names the credential that raised the finding, where
	// SubmittedBy names only its team.
	SubmittedByAgent string `json:"submitted_by_agent,omitempty"`

	CreatedAt time.Time    `json:"created_at"`
	UpdatedAt time.Time    `json:"updated_at"`
	Opened    Opened       `json:"opened"`
	History   []Transition `json:"history"`
	Notes     []Note       `json:"notes,omitempty"`
}

// Transition is one movement through the lifecycle, with who drove it and
// which message did.
type Transition struct {
	At     time.Time         `json:"at"`
	From   Status            `json:"from"`
	To     Status            `json:"to"`
	Actor  teams.Role        `json:"actor"`
	Driver teams.MessageType `json:"driver"`
	Reason string            `json:"reason,omitempty"`

	// AgentID names the credential that drove this transition, when one did.
	// It is on the folded view as well as on the log entry because an
	// auditor reading a finding through get_finding should not have to go
	// back to the raw log to learn which agent acted.
	AgentID string `json:"agent_id,omitempty"`

	// Remediation is what a REMEDIATION_SUBMITTED transition claims was done.
	Remediation *Remediation `json:"remediation,omitempty"`
}

// Note is an informational message recorded against a finding without moving
// it: a DISCOVERY_REPORT, a REMEDIATION_REQUEST, a VERIFICATION_REQUEST.
type Note struct {
	At      time.Time         `json:"at"`
	Actor   teams.Role        `json:"actor"`
	AgentID string            `json:"agent_id,omitempty"`
	Driver  teams.MessageType `json:"driver"`
	Text    string            `json:"text,omitempty"`
}

// edge is one permitted transition.
type edge struct {
	from   Status
	driver teams.MessageType
}

// transitions is the lifecycle.
//
// Every entry is also constrained by teams.MayEmit: being the right message
// from the right state is not enough if the sender's role may not send it.
// Both checks are applied, because either alone leaves a hole -- the role
// table would let QA pass verification on a finding still in DISCOVERY, and
// the state table would let remediation do it at the right moment.
var transitions = map[edge]Status{
	// QA picks the finding up and reproduces it independently.
	{StatusDiscovery, teams.MsgTestRequest}: StatusReproduction,

	// Reproduced, or not.
	{StatusReproduction, teams.MsgFindingValidated}: StatusRemediation,
	{StatusReproduction, teams.MsgTestResult}:       StatusRejected,

	// A fix arrives and must be checked.
	{StatusRemediation, teams.MsgRemediationSubmitted}: StatusVerification,

	// QA rules on the fix.
	{StatusVerification, teams.MsgVerificationPassed}: StatusRegressionTesting,
	{StatusVerification, teams.MsgVerificationFailed}: StatusRemediation,

	// Regression testing: clean, or it broke something else.
	{StatusRegressionTesting, teams.MsgTestResult}:         StatusAcceptance,
	{StatusRegressionTesting, teams.MsgRegressionDetected}: StatusRemediation,

	// The operator closes it.
	{StatusAcceptance, teams.MsgIssueClosed}: StatusClosed,
}

// informational message types record a note and leave the status alone.
var informational = map[teams.MessageType]bool{
	teams.MsgDiscoveryReport:     true,
	teams.MsgRemediationRequest:  true,
	teams.MsgVerificationRequest: true,
}

// IsInformational reports whether mt records a note rather than a transition.
func IsInformational(mt teams.MessageType) bool { return informational[mt] }

// IsCreator reports whether mt opens a finding rather than acting on one.
//
// FINDING_SUBMITTED is in neither the transition table nor the informational
// set, because it has no "from" state -- it is what brings a finding into
// existence, in DISCOVERY. Stating that here rather than leaving it implied is
// what lets the exhaustiveness test tell a message type with a job from one
// that was declared and forgotten.
func IsCreator(mt teams.MessageType) bool { return mt == teams.MsgFindingSubmitted }

// Terminal reports whether no further transition is possible from s.
func Terminal(s Status) bool { return s == StatusClosed || s == StatusRejected }

// ErrNotPermitted is returned when a role may not send a message type at all.
var ErrNotPermitted = errors.New("role may not emit this message type")

// ErrBadTransition is returned when the message is one this role may send,
// but not from the finding's current state.
var ErrBadTransition = errors.New("message does not apply to the finding's current state")

// Next returns the status a message moves a finding to.
//
// It returns ErrNotPermitted when the role may not send the message at all,
// and ErrBadTransition when it may but not from this state. The two are
// distinguished because they mean different things to an operator reading the
// log: the first is an agent acting outside its remit, which is a security
// event; the second is ordinary disorder.
func Next(current Status, actor teams.Role, mt teams.MessageType) (Status, error) {
	if !teams.ValidRole(actor) {
		return "", fmt.Errorf("%w: unknown role %q", ErrNotPermitted, actor)
	}
	if !teams.ValidMessageType(mt) {
		return "", fmt.Errorf("unknown message type %q", mt)
	}
	if !teams.MayEmit(actor, mt) {
		return "", fmt.Errorf("%w: %s may not emit %s (permitted: %s)",
			ErrNotPermitted, actor, mt, joinRoles(teams.Emitters(mt)))
	}
	if Terminal(current) {
		return "", fmt.Errorf("%w: finding is %s, which is terminal", ErrBadTransition, current)
	}
	if informational[mt] {
		// A note, not a move.
		return current, nil
	}
	to, ok := transitions[edge{current, mt}]
	if !ok {
		return "", fmt.Errorf("%w: %s does not apply in %s (applicable: %s)",
			ErrBadTransition, mt, current, joinTypes(applicableFrom(current)))
	}
	return to, nil
}

// applicableFrom lists the message types that move a finding out of s.
func applicableFrom(s Status) []teams.MessageType {
	var out []teams.MessageType
	for e := range transitions {
		if e.from == s {
			out = append(out, e.driver)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func joinRoles(rs []teams.Role) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = string(r)
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func joinTypes(ms []teams.MessageType) string {
	parts := make([]string, len(ms))
	for i, m := range ms {
		parts[i] = string(m)
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}
