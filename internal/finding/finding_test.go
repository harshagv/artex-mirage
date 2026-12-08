package finding

import (
	"errors"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/teams"
)

// happyPath is the spec's lifecycle, with the role that drives each step.
var happyPath = []struct {
	actor  teams.Role
	msg    teams.MessageType
	expect Status
}{
	{teams.RoleQA, teams.MsgTestRequest, StatusReproduction},
	{teams.RoleQA, teams.MsgFindingValidated, StatusRemediation},
	{teams.RoleRemediation, teams.MsgRemediationSubmitted, StatusVerification},
	{teams.RoleQA, teams.MsgVerificationPassed, StatusRegressionTesting},
	{teams.RoleQA, teams.MsgTestResult, StatusAcceptance},
	{teams.RoleOperator, teams.MsgIssueClosed, StatusClosed},
}

func TestHappyPathFollowsTheSpecLifecycle(t *testing.T) {
	status := StatusDiscovery
	for i, step := range happyPath {
		next, err := Next(status, step.actor, step.msg)
		if err != nil {
			t.Fatalf("step %d (%s by %s from %s): %v", i, step.msg, step.actor, status, err)
		}
		if next != step.expect {
			t.Fatalf("step %d: %s moved %s to %s; want %s", i, step.msg, status, next, step.expect)
		}
		status = next
	}
	if !Terminal(status) {
		t.Errorf("the lifecycle ended at %s, which is not terminal", status)
	}
}

// TestRemediationCannotJudgeItsOwnWork is the separation of duties the spec
// asks for. These are the messages that decide whether a fix worked, and the
// team that wrote the fix must not be able to send any of them.
func TestRemediationCannotJudgeItsOwnWork(t *testing.T) {
	for _, mt := range []teams.MessageType{
		teams.MsgTestResult,
		teams.MsgFindingValidated,
		teams.MsgVerificationPassed,
		teams.MsgVerificationFailed,
		teams.MsgRegressionDetected,
	} {
		if teams.MayEmit(teams.RoleRemediation, mt) {
			t.Errorf("remediation may emit %s: it can rule on its own fix", mt)
		}
		// And the lifecycle must refuse it even at the exact moment the
		// message would otherwise apply.
		_, err := Next(StatusVerification, teams.RoleRemediation, teams.MsgVerificationPassed)
		if !errors.Is(err, ErrNotPermitted) {
			t.Errorf("remediation passing its own verification gave %v; want ErrNotPermitted", err)
		}
	}
}

func TestResearchCannotValidateItsOwnFinding(t *testing.T) {
	// Team 2 discovers; Team 1 confirms. One team doing both removes the
	// independent check entirely.
	_, err := Next(StatusReproduction, teams.RoleResearch, teams.MsgFindingValidated)
	if !errors.Is(err, ErrNotPermitted) {
		t.Errorf("research validating its own finding gave %v; want ErrNotPermitted", err)
	}
	if teams.MayEmit(teams.RoleResearch, teams.MsgFindingValidated) {
		t.Error("research may emit FINDING_VALIDATED")
	}
}

func TestOnlyOperatorCloses(t *testing.T) {
	for _, r := range []teams.Role{teams.RoleQA, teams.RoleResearch, teams.RoleRemediation} {
		if _, err := Next(StatusAcceptance, r, teams.MsgIssueClosed); !errors.Is(err, ErrNotPermitted) {
			t.Errorf("%s closed an issue (err=%v); acceptance is the operator's", r, err)
		}
	}
}

// TestEveryInvalidTransitionIsRefused walks the whole cross product of
// statuses, roles and message types, and checks each outcome against the
// transition table rather than a sample of interesting cases.
func TestEveryInvalidTransitionIsRefused(t *testing.T) {
	var permitted, refused int
	for _, from := range AllStatuses {
		for _, actor := range teams.AllRoles {
			for _, mt := range teams.AllMessageTypes {
				to, err := Next(from, actor, mt)

				wantTo, isEdge := transitions[edge{from, mt}]
				roleOK := teams.MayEmit(actor, mt)
				note := informational[mt]
				shouldWork := roleOK && !Terminal(from) && (note || isEdge)

				switch {
				case shouldWork && err != nil:
					t.Errorf("%s + %s by %s was refused: %v", from, mt, actor, err)
				case !shouldWork && err == nil:
					t.Errorf("%s + %s by %s was permitted (to %s) and should not be", from, mt, actor, to)
				case shouldWork && note && to != from:
					t.Errorf("%s is informational but moved %s to %s", mt, from, to)
				case shouldWork && !note && to != wantTo:
					t.Errorf("%s + %s gave %s; table says %s", from, mt, to, wantTo)
				}

				if err == nil {
					permitted++
				} else {
					refused++
				}
			}
		}
	}
	// A sanity floor: if a bug made everything permitted or everything
	// refused, the loop above would still pass against a matching table.
	if permitted == 0 || refused == 0 {
		t.Fatalf("permitted=%d refused=%d: the cross product is degenerate", permitted, refused)
	}
	t.Logf("cross product: %d permitted, %d refused", permitted, refused)
}

func TestTerminalStatesAcceptNothing(t *testing.T) {
	for _, s := range []Status{StatusClosed, StatusRejected} {
		for _, mt := range teams.AllMessageTypes {
			for _, r := range teams.AllRoles {
				if _, err := Next(s, r, mt); err == nil {
					t.Errorf("%s accepted %s from %s", s, mt, r)
				}
			}
		}
	}
}

func TestUnreproducibleFindingIsRejectedNotStuck(t *testing.T) {
	next, err := Next(StatusReproduction, teams.RoleQA, teams.MsgTestResult)
	if err != nil {
		t.Fatalf("QA reporting a non-reproduction: %v", err)
	}
	if next != StatusRejected {
		t.Errorf("got %s; want REJECTED so the finding does not sit in REPRODUCTION forever", next)
	}
}

func TestFailedVerificationGoesBackToRemediation(t *testing.T) {
	next, err := Next(StatusVerification, teams.RoleQA, teams.MsgVerificationFailed)
	if err != nil {
		t.Fatalf("VERIFICATION_FAILED: %v", err)
	}
	if next != StatusRemediation {
		t.Errorf("got %s; want REMEDIATION", next)
	}
}

func TestRegressionSendsItBack(t *testing.T) {
	next, err := Next(StatusRegressionTesting, teams.RoleQA, teams.MsgRegressionDetected)
	if err != nil {
		t.Fatalf("REGRESSION_DETECTED: %v", err)
	}
	if next != StatusRemediation {
		t.Errorf("got %s; want REMEDIATION", next)
	}
}

func TestUnknownRoleAndMessageAreRefused(t *testing.T) {
	if _, err := Next(StatusDiscovery, teams.Role("sre"), teams.MsgTestRequest); !errors.Is(err, ErrNotPermitted) {
		t.Errorf("unknown role accepted: %v", err)
	}
	_, err := Next(StatusDiscovery, teams.RoleQA, teams.MessageType("DROP_TABLE"))
	if err == nil || !strings.Contains(err.Error(), "unknown message type") {
		t.Errorf("unknown message type gave %v", err)
	}
}

// TestAllTwelveMessageTypesAreUsed guards against a type being declared and
// then quietly having no role, no transition and no note behaviour -- which
// would look complete and do nothing.
func TestAllTwelveMessageTypesAreUsed(t *testing.T) {
	if len(teams.AllMessageTypes) != 12 {
		t.Fatalf("the spec lists 12 message types; found %d", len(teams.AllMessageTypes))
	}
	for _, mt := range teams.AllMessageTypes {
		if len(teams.Emitters(mt)) == 0 {
			t.Errorf("%s has no permitted sender", mt)
		}
		used := informational[mt] || IsCreator(mt)
		for e := range transitions {
			if e.driver == mt {
				used = true
			}
		}
		if !used {
			t.Errorf("%s opens nothing, drives no transition and records no note: it does nothing", mt)
		}
	}
}

// TestMessageCategoriesAreDisjointAndTotal pins the three jobs a message type
// can have. Overlap would mean a type both creating and transitioning, which
// the store has no way to apply.
func TestMessageCategoriesAreDisjointAndTotal(t *testing.T) {
	for _, mt := range teams.AllMessageTypes {
		creator := IsCreator(mt)
		note := IsInformational(mt)
		var transitioner bool
		for e := range transitions {
			if e.driver == mt {
				transitioner = true
			}
		}
		n := 0
		for _, b := range []bool{creator, note, transitioner} {
			if b {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s belongs to %d categories (creator=%v note=%v transition=%v); want exactly 1",
				mt, n, creator, note, transitioner)
		}
	}
}

func TestEverySpecStageIsReachable(t *testing.T) {
	// Each of the spec's six stages must be reachable from DISCOVERY.
	reached := map[Status]bool{StatusDiscovery: true}
	frontier := []Status{StatusDiscovery}
	for len(frontier) > 0 {
		cur := frontier[0]
		frontier = frontier[1:]
		for e, to := range transitions {
			if e.from == cur && !reached[to] {
				reached[to] = true
				frontier = append(frontier, to)
			}
		}
	}
	for _, s := range AllStatuses {
		if !reached[s] {
			t.Errorf("%s is unreachable from DISCOVERY", s)
		}
	}
}

// --- the evidence pin ------------------------------------------------------

func TestEvidencePinRejectsMissingHead(t *testing.T) {
	err := EvidencePin{FirstSeq: 1, LastSeq: 2, HeadSeq: 2}.Valid()
	if err == nil {
		t.Fatal("a pin with no chain head was accepted")
	}
	if !strings.Contains(err.Error(), "re-based") {
		t.Errorf("error = %v; want it to say why the head matters", err)
	}
}

func TestEvidencePinRejectsInconsistentRanges(t *testing.T) {
	head := strings.Repeat("a", 64)
	for name, pin := range map[string]EvidencePin{
		"backwards span":       {FirstSeq: 5, LastSeq: 2, HeadSeq: 9, Head: head},
		"head before evidence": {FirstSeq: 1, LastSeq: 9, HeadSeq: 4, Head: head},
		"short head":           {FirstSeq: 1, LastSeq: 2, HeadSeq: 2, Head: "abc"},
	} {
		if err := pin.Valid(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEvidencePinAcceptsAConsistentPin(t *testing.T) {
	pin := EvidencePin{
		SessionIDs: []string{"s-1"}, FirstSeq: 1, LastSeq: 4,
		HeadSeq: 7, Head: strings.Repeat("b", 64),
	}
	if err := pin.Valid(); err != nil {
		t.Errorf("a consistent pin was refused: %v", err)
	}
}
