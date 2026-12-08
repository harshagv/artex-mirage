package teams

import "testing"

func TestEveryMessageTypeHasAtLeastOneEmitter(t *testing.T) {
	for _, mt := range AllMessageTypes {
		if len(Emitters(mt)) == 0 {
			t.Errorf("%s has no permitted sender: no agent could ever send it", mt)
		}
	}
}

func TestNoUnknownMessageTypeInTheEmitterTable(t *testing.T) {
	// A typo'd key would silently create a message type with permissions and
	// no constant, which nothing could send and nothing would flag.
	for mt := range emitters {
		if !ValidMessageType(mt) {
			t.Errorf("the emitter table has an entry for %q, which is not one of the twelve", mt)
		}
	}
	if len(emitters) != len(AllMessageTypes) {
		t.Errorf("emitter table covers %d types; the spec has %d", len(emitters), len(AllMessageTypes))
	}
}

func TestNoUnknownRoleGrantedAnything(t *testing.T) {
	for mt, roles := range emitters {
		for _, r := range roles {
			if !ValidRole(r) {
				t.Errorf("%s may be sent by %q, which is not a known role", mt, r)
			}
		}
	}
}

// TestJudgementMessagesBelongToQAAlone is the separation of duties in its
// sharpest form. These five are the only messages that decide an outcome, and
// if any other role can send one, the independent check is gone.
func TestJudgementMessagesBelongToQAAlone(t *testing.T) {
	judgements := []MessageType{
		MsgTestResult, MsgFindingValidated, MsgVerificationPassed,
		MsgVerificationFailed, MsgRegressionDetected,
	}
	for _, mt := range judgements {
		got := Emitters(mt)
		if len(got) != 1 || got[0] != RoleQA {
			t.Errorf("%s may be sent by %v; it must be QA alone", mt, got)
		}
	}
}

func TestResearchCannotFixAndRemediationCannotDiscover(t *testing.T) {
	// Team 2 never modifies the emulator, per the spec; Team 3 is not a
	// discovery team. Neither boundary should be expressible as a message.
	if MayEmit(RoleResearch, MsgRemediationSubmitted) {
		t.Error("research may submit a remediation: it is not allowed to modify the emulator")
	}
	if MayEmit(RoleRemediation, MsgFindingSubmitted) {
		t.Error("remediation may submit findings: discovery is Team 2's")
	}
	if MayEmit(RoleRemediation, MsgDiscoveryReport) {
		t.Error("remediation may file discovery reports")
	}
}

func TestOnlyOperatorMayClose(t *testing.T) {
	got := Emitters(MsgIssueClosed)
	if len(got) != 1 || got[0] != RoleOperator {
		t.Errorf("ISSUE_CLOSED may be sent by %v; the spec puts privileged actions behind human approval", got)
	}
}

func TestMayEmitRejectsUnknownInputs(t *testing.T) {
	if MayEmit(Role("root"), MsgTestResult) {
		t.Error("an unknown role was permitted")
	}
	if MayEmit(RoleQA, MessageType("SHUTDOWN")) {
		t.Error("an unknown message type was permitted")
	}
	if MayEmit(Role(""), MessageType("")) {
		t.Error("empty role and type were permitted")
	}
}

func TestEmittersReturnsACopy(t *testing.T) {
	got := Emitters(MsgTestResult)
	if len(got) == 0 {
		t.Fatal("no emitters for TEST_RESULT")
	}
	got[0] = RoleRemediation
	again := Emitters(MsgTestResult)
	if again[0] == RoleRemediation {
		t.Error("a caller rewrote the permission table through the returned slice")
	}
}

func TestEmittersIsSorted(t *testing.T) {
	for _, mt := range AllMessageTypes {
		roles := Emitters(mt)
		for i := 1; i < len(roles); i++ {
			if roles[i-1] > roles[i] {
				t.Errorf("%s emitters are not sorted: %v", mt, roles)
			}
		}
	}
}

func TestNoDuplicateConstants(t *testing.T) {
	seen := map[MessageType]bool{}
	for _, mt := range AllMessageTypes {
		if seen[mt] {
			t.Errorf("%s is listed twice in AllMessageTypes", mt)
		}
		seen[mt] = true
	}
	roles := map[Role]bool{}
	for _, r := range AllRoles {
		if roles[r] {
			t.Errorf("%s is listed twice in AllRoles", r)
		}
		roles[r] = true
	}
}
