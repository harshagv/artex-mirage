package ok

import "testing"

func TestPasses(t *testing.T) {}

func TestFailsInASubtest(t *testing.T) {
	t.Run("fine", func(t *testing.T) {})
	t.Run("broken case", func(t *testing.T) { t.Error("want 400, got 63") })
}

func TestSkipsItself(t *testing.T) {
	t.Skip("set SAMPLE_CORPUS to run this")
}

func FuzzSeedsOnly(f *testing.F) {
	f.Add("x")
	f.Fuzz(func(t *testing.T, s string) {})
}
