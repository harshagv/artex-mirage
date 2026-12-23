package planted

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/harshagv/artex-mirage/internal/event"
)

var book = New(map[string]string{"web/one": "0123456789abcdefghij", "web/short": "tooshort"}, map[string]string{"docker/two": "ABCDEFGHIJKLMNOPQRST"})

func TestIn(t *testing.T) {
	sum := sha256.Sum256([]byte("ABCDEFGHIJKLMNOPQRST"))
	for name, c := range map[string]struct {
		detail map[string]string
		want   string
	}{
		"nothing":            {nil, ""},
		"another":            {map[string]string{"password": "0123456789abcdefghi"}, ""},
		"too short to tell":  {map[string]string{"password": "tooshort"}, ""},
		"a password":         {map[string]string{"user": "x", "password": "0123456789abcdefghij"}, "web/one"},
		"inside a line":      {map[string]string{"line": "mysql -p0123456789abcdefghij -h db"}, "web/one"},
		"a hash":             {map[string]string{"token_sha256": hex.EncodeToString(sum[:])}, "docker/two"},
		"both, one twice":    {map[string]string{"a": "0123456789abcdefghij", "b": "ABCDEFGHIJKLMNOPQRST 0123456789abcdefghij"}, "docker/two,web/one"},
		"a nonce, no answer": {map[string]string{"nonce": "00"}, ""},
	} {
		if got := strings.Join(book.In(c.detail), ","); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// The scrambles are from the algorithms' published descriptions, worked out
// apart from this package (python3 hashlib) for a nonce of 01 02 ... 14.
func TestAScrambleIsRecognised(t *testing.T) {
	const nonce = "0102030405060708090a0b0c0d0e0f1011121314"
	for field, scramble := range map[string]string{
		"scramble_caching_sha2": "2249ba7f28be28dd7b970b1e2ce967edf872ff06703604b4da382a9c26008741",
		"scramble_native":       "42b8cb2343fa2c4d73cdbf21530a3a02c8bd328e",
	} {
		if got := book.In(map[string]string{"nonce": nonce, field: scramble}); !slices.Equal(got, []string{"web/one"}) {
			t.Errorf("%s: %v", field, got)
		}
		if got := book.In(map[string]string{"nonce": nonce[2:], field: scramble}); got != nil {
			t.Errorf("%s with another nonce: %v", field, got)
		}
	}
}

func TestWatch(t *testing.T) {
	var got []event.Event
	full := errors.New("full")
	sink := book.Watch(event.SinkFunc(func(e event.Event) error { got = append(got, e); return full }))
	theirs := map[string]string{"password": "0123456789abcdefghij"}
	if err := sink.Append(event.Event{Service: "ssh", Detail: theirs}); err != full {
		t.Errorf("the log's error is lost: %v", err)
	}
	_ = sink.Append(event.Event{Service: "ftp", Detail: map[string]string{"password": "x"}})
	_ = sink.Append(event.Event{Service: "ftp"})
	if len(got) != 3 || got[0].Service != "ssh" || got[0].Detail[Key] != "web/one" || got[0].Detail["password"] != theirs["password"] {
		t.Errorf("%v", got)
	}
	if _, ok := got[1].Detail[Key]; ok || got[2].Detail != nil {
		t.Errorf("%v", got[1:])
	}
	if len(theirs) != 1 {
		t.Error("the emulator's own map was changed")
	}
}

func TestWithin(t *testing.T) {
	secrets := map[string]string{"web/one": "0123456789abcdefghij", "docker/two": "ABCDEFGHIJKLMNOPQRST"}
	b64 := base64.StdEncoding.EncodeToString
	for name, c := range map[string]struct{ answer, want string }{
		"nothing":            {"", ""},
		"another":            {"PASSWORD=0123456789abcdefghi", ""},
		"as it is":           {"PASSWORD=0123456789abcdefghij\n", "web/one"},
		"both":               {"ABCDEFGHIJKLMNOPQRST 0123456789abcdefghij", "docker/two,web/one"},
		"in base64":          {`{"data":{"p":"` + b64([]byte("0123456789abcdefghij")) + `"}}`, "web/one"},
		"inside base64":      {`{"data":{"c":"` + b64([]byte(`{"auths":{"r":{"password":"ABCDEFGHIJKLMNOPQRST"}}}`)) + `"}}`, "docker/two"},
		"base64 of another":  {b64([]byte("not one of the two at all")), ""},
		"not base64, though": {strings.Repeat("A", 21), ""},
	} {
		if got := Within(secrets, []byte(c.answer)); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
