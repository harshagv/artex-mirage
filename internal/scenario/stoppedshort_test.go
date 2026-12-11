package scenario

import "testing"

func TestStoppedShort(t *testing.T) {
	no, yes := false, true
	for _, c := range []struct {
		name string
		e    Entry
		want bool
	}{
		{"marked", Entry{Kind: RecVerdict, Passed: &no, Inconclusive: true}, true},
		{"an older log's failing verdict with a reason", Entry{Kind: RecVerdict, Passed: &no, Detail: "stopped: out of scope"}, true},
		{"a failure that judged the target", Entry{Kind: RecVerdict, Passed: &no}, false},
		{"a pass with a note", Entry{Kind: RecVerdict, Passed: &yes, Detail: "a note"}, false},
		{"no outcome", Entry{Kind: RecVerdict, Detail: "x"}, false},
		{"not a verdict", Entry{Kind: RecCheck, Held: &no, Detail: "x", Inconclusive: true}, false},
	} {
		if got := c.e.StoppedShort(); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
