package correlate

import "testing"

func TestRunVerdictWords(t *testing.T) {
	for _, c := range []struct {
		r    Run
		want string
	}{
		{Run{}, "DID NOT FINISH"},
		{Run{Finished: true, Passed: true}, "PASS"},
		{Run{Finished: true, Inconclusive: true}, "INCONCLUSIVE"},
		{Run{Finished: true}, "FAIL"},
	} {
		if got := verdict(c.r); got != c.want {
			t.Errorf("%+v: %s, want %s", c.r, got, c.want)
		}
	}
}
