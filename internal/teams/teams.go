// Package teams holds the vocabulary the three agent teams share: who they
// are, and what each one is allowed to say.
//
// The spec states the separation of duties as rules addressed to the teams --
// "Never modify production emulator code to make tests pass", "Never silently
// weaken an existing test", "Do not modify Team 1's tests to bypass failures".
// Those are instructions, and an instruction is only as good as the agent's
// willingness to follow it. An agent that has been argued into ignoring one,
// or that is relaying text an attacker wrote into the honeypot, will ignore it
// exactly when it matters.
//
// So the rules live here as data the rest of the service enforces: a role may
// emit only the message types listed for it. The remediation team cannot
// report its own fix as verified, because there is no code path that lets it
// construct that message -- not because it was asked not to.
package teams

import "sort"

// Role is one of the three teams, or the human operating the service.
type Role string

const (
	// RoleResearch is Team 2: discovery against authorised emulator
	// instances. It never modifies the emulator, so it submits findings and
	// reports discovery activity, and nothing else.
	RoleResearch Role = "research"

	// RoleQA is Team 1: independent validation. It owns reproduction,
	// verification and regression outcomes -- the judgements that must not be
	// made by whoever did the work.
	RoleQA Role = "qa"

	// RoleRemediation is Team 3: fixes. It may submit a fix and ask for it to
	// be verified. It may not pronounce on the result.
	RoleRemediation Role = "remediation"

	// RoleOperator is a person. Acceptance is theirs, because the spec puts
	// privileged actions behind human approval.
	RoleOperator Role = "operator"
)

// MessageType is one of the twelve message types in the spec.
type MessageType string

const (
	MsgTestRequest          MessageType = "TEST_REQUEST"
	MsgTestResult           MessageType = "TEST_RESULT"
	MsgDiscoveryReport      MessageType = "DISCOVERY_REPORT"
	MsgFindingSubmitted     MessageType = "FINDING_SUBMITTED"
	MsgFindingValidated     MessageType = "FINDING_VALIDATED"
	MsgRemediationRequest   MessageType = "REMEDIATION_REQUEST"
	MsgRemediationSubmitted MessageType = "REMEDIATION_SUBMITTED"
	MsgVerificationRequest  MessageType = "VERIFICATION_REQUEST"
	MsgVerificationFailed   MessageType = "VERIFICATION_FAILED"
	MsgVerificationPassed   MessageType = "VERIFICATION_PASSED"
	MsgRegressionDetected   MessageType = "REGRESSION_DETECTED"
	MsgIssueClosed          MessageType = "ISSUE_CLOSED"
)

// AllMessageTypes is every type in the spec, for exhaustiveness tests.
var AllMessageTypes = []MessageType{
	MsgTestRequest, MsgTestResult, MsgDiscoveryReport, MsgFindingSubmitted,
	MsgFindingValidated, MsgRemediationRequest, MsgRemediationSubmitted,
	MsgVerificationRequest, MsgVerificationFailed, MsgVerificationPassed,
	MsgRegressionDetected, MsgIssueClosed,
}

// AllRoles is every role.
var AllRoles = []Role{RoleResearch, RoleQA, RoleRemediation, RoleOperator}

// emitters maps each message type to the roles permitted to send it.
//
// Read it as the separation of duties:
//
//   - Only QA judges. TEST_RESULT, FINDING_VALIDATED, VERIFICATION_PASSED,
//     VERIFICATION_FAILED and REGRESSION_DETECTED are QA's alone, so neither
//     the team that found the problem nor the team that fixed it can rule on
//     whether it is fixed.
//   - Only research submits findings. QA validates what it is given rather
//     than discovering and confirming in one step.
//   - Remediation may submit a fix and ask for verification. It cannot report
//     the outcome.
//   - Acceptance is the operator's, because closing an issue ends the loop.
var emitters = map[MessageType][]Role{
	MsgDiscoveryReport:      {RoleResearch},
	MsgFindingSubmitted:     {RoleResearch},
	MsgTestRequest:          {RoleQA, RoleOperator},
	MsgTestResult:           {RoleQA},
	MsgFindingValidated:     {RoleQA},
	MsgVerificationPassed:   {RoleQA},
	MsgVerificationFailed:   {RoleQA},
	MsgRegressionDetected:   {RoleQA},
	MsgRemediationRequest:   {RoleQA, RoleOperator},
	MsgRemediationSubmitted: {RoleRemediation},
	MsgVerificationRequest:  {RoleRemediation, RoleQA},
	MsgIssueClosed:          {RoleOperator},
}

// MayEmit reports whether role is permitted to send this message type.
func MayEmit(role Role, mt MessageType) bool {
	for _, r := range emitters[mt] {
		if r == role {
			return true
		}
	}
	return false
}

// Emitters returns the roles permitted to send mt, sorted, for error messages
// and documentation. The returned slice is a copy.
func Emitters(mt MessageType) []Role {
	out := append([]Role(nil), emitters[mt]...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// ValidRole reports whether r is a role this service knows.
func ValidRole(r Role) bool {
	for _, known := range AllRoles {
		if known == r {
			return true
		}
	}
	return false
}

// ValidMessageType reports whether mt is one of the spec's twelve.
func ValidMessageType(mt MessageType) bool {
	for _, known := range AllMessageTypes {
		if known == mt {
			return true
		}
	}
	return false
}
