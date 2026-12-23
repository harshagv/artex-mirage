package scenario

import "testing"

func TestAMissingRecordSaysWhichOne(t *testing.T) {
	for want, d := range map[string]map[string]string{
		"":                                nil,
		` with reason "redis_cron_write"`: {"reason": "redis_cron_write"},
		` with path "/etc/cron.d" and reason "a\"b"`: {"reason": `a"b`, "path": "/etc/cron.d"},
	} {
		if got := wanted(d); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
}
