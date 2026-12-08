package centralproto

import (
	"encoding/json"
	"strings"
	"testing"
)

func FuzzCheckIJSON(f *testing.F) {
	for _, seed := range []string{
		`{"a":1,"a":2}`, `{"a":1,"\u0061":2}`, `{"a":"\ud800"}`, `{"\udc00":1}`,
		`{"a":"\ud83d\ude00"}`, strings.Repeat("[", 33) + strings.Repeat("]", 33), `{} {}`, `[1,2`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if checkIJSON(raw) == nil && !json.Valid(raw) {
			t.Fatalf("accepted invalid JSON %q", raw)
		}
	})
}
