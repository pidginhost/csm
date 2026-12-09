package centralproto

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDecodeB64Strict(t *testing.T) {
	got, err := decodeB64("AQID")
	if err != nil || string(got) != "\x01\x02\x03" {
		t.Fatalf("decodeB64(AQID) = %v, %v", got, err)
	}
	for _, in := range []string{"AQI=", "AQ\nID", "AQ+D", "AQ/D", "AR", "A", "AQ ID"} {
		if _, err := decodeB64(in); !errors.Is(err, ErrMalformed) {
			t.Errorf("decodeB64(%q) err = %v, want malformed", in, err)
		}
	}
	if got, err := decodeB64(""); err != nil || len(got) != 0 {
		t.Errorf("decodeB64(\"\") = %v, %v", got, err)
	}
}

func nested(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }

func TestCheckIJSON(t *testing.T) {
	for _, in := range []string{
		`{"a":1,"a":2}`,
		`{"a":1,"a":2}`,
		`{"a":1,"\u0061":2}`,
		`{"a":"\ud800"}`,
		`{"\udc00":1}`,
		`{"a":"\ud800\u0041"}`,
		`{"a":"\udc00\ud800"}`,
		`{"b":[{"a":1,"a":1}]}`,
		nested(33),
		`{} {}`,
		"{\"a\":\"\xff\"}",
		`[1,2`,
		``,
	} {
		if err := checkIJSON([]byte(in)); !errors.Is(err, ErrMalformed) {
			t.Errorf("checkIJSON(%q) err = %v, want malformed", in, err)
		}
	}
	for _, in := range []string{`{"a":"\ud83d\ude00"}`, nested(32), `{"a":"\\ud800"}`, ` {"a":1} `, `{"a":1,"A":2}`} {
		if err := checkIJSON([]byte(in)); err != nil {
			t.Errorf("checkIJSON(%q) = %v, want nil", in, err)
		}
	}
}

func TestObjectInteger(t *testing.T) {
	const max = 1<<53 - 1
	for in, want := range map[string]int64{`0`: 0, `7`: 7, `9007199254740991`: max} {
		o, err := decodeObject([]byte(`{"version":` + in + `}`))
		if err != nil {
			t.Fatal(err)
		}
		got, err := o.integer("version", 0, max)
		if err != nil || got != want {
			t.Errorf("integer(%s) = %d, %v", in, got, err)
		}
	}
	for _, in := range []string{`80.0`, `8e1`, `-1`, `9007199254740992`, `"7"`, `null`, `07`, `-0`, `1E2`} {
		o, err := decodeObject([]byte(`{"version":` + in + `}`))
		if err == nil {
			_, err = o.integer("version", 0, max)
		}
		if !errors.Is(err, ErrMalformed) {
			t.Errorf("integer(%s) err = %v, want malformed", in, err)
		}
	}
	o, _ := decodeObject([]byte(`{}`))
	if _, err := o.integer("version", 0, max); !errors.Is(err, ErrMalformed) {
		t.Errorf("missing integer err = %v", err)
	}
	o, _ = decodeObject([]byte(`{"score":101}`))
	if _, err := o.integer("score", 0, 100); !errors.Is(err, ErrMalformed) {
		t.Errorf("score 101 err = %v", err)
	}
}

func TestObjectTime(t *testing.T) {
	want := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, in := range []string{`"2026-01-01T00:00:00Z"`, `"\u0032026-01-01T00:00:00Z"`} {
		o, err := decodeObject([]byte(`{"t":` + in + `}`))
		if err != nil {
			t.Fatal(err)
		}
		got, err := o.time("t")
		if err != nil || !got.Equal(want) {
			t.Errorf("time(%s) = %v, %v", in, got, err)
		}
	}
	for _, in := range []string{
		`"2026-01-01T00:00:00+00:00"`, `"2026-01-01T00:00:00.5Z"`, `"2026-01-01t00:00:00z"`,
		`"2026-13-01T00:00:00Z"`, `"2026-1-01T00:00:00Z"`, `1767225600`, `null`, `"2026-02-30T00:00:00Z"`,
		`" 2026-01-01T00:00:00Z"`, `"2026-01-01T24:00:00Z"`,
	} {
		o, err := decodeObject([]byte(`{"t":` + in + `}`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := o.time("t"); !errors.Is(err, ErrMalformed) {
			t.Errorf("time(%s) err = %v, want malformed", in, err)
		}
	}
}

// The reader checks field ranges itself; it must accept and refuse exactly
// what time.Parse does for the fixed shape.
func TestTimeValueMatchesParse(t *testing.T) {
	for _, s := range []string{
		"0000-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "2024-02-29T00:00:00Z", "2025-02-29T00:00:00Z",
		"2026-00-10T00:00:00Z", "2026-04-31T00:00:00Z", "2026-04-00T00:00:00Z", "2026-01-01T23:60:00Z",
		"2026-01-01T00:00:60Z", "2026-01-01T99:99:99Z", "2026-12-32T00:00:00Z", "2100-02-29T00:00:00Z",
	} {
		want, wantErr := time.Parse(timeLayout, s)
		got, err := timeValue("t", []byte(`"`+s+`"`))
		if (err == nil) != (wantErr == nil) || got != want {
			t.Errorf("%s: got %v, %v; time.Parse %v, %v", s, got, err, want, wantErr)
		}
	}
}

func TestObjectStrArrayHas(t *testing.T) {
	o, err := decodeObject([]byte(`{"s":"x","n":null,"a":[1,"b"],"num":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if s, err := o.str("s"); err != nil || s != "x" {
		t.Errorf("str(s) = %q, %v", s, err)
	}
	for _, name := range []string{"n", "num", "missing"} {
		if _, err := o.str(name); !errors.Is(err, ErrMalformed) {
			t.Errorf("str(%s) err = %v", name, err)
		}
		if _, err := o.array(name); !errors.Is(err, ErrMalformed) {
			t.Errorf("array(%s) err = %v", name, err)
		}
	}
	if a, err := o.array("a"); err != nil || len(a) != 2 {
		t.Errorf("array(a) = %v, %v", a, err)
	}
	if !o.has("s") || o.has("n") || o.has("missing") {
		t.Error("has() wrong")
	}
	for _, in := range []string{`[]`, `"x"`, `null`, `{"a":1,"a":2}`} {
		if _, err := decodeObject([]byte(in)); !errors.Is(err, ErrMalformed) {
			t.Errorf("decodeObject(%s) err = %v", in, err)
		}
	}
}

func TestKeyIDSpecExample(t *testing.T) {
	pub, err := base64.RawURLEncoding.DecodeString("2WJo4v_jWsepOeWpdKT6SqFIDIm1LMz9RGlw2QOuE3M")
	if err != nil {
		t.Fatal(err)
	}
	if got := KeyID(ed25519.PublicKey(pub)); got != "ed25519-b695a9348735850d" {
		t.Fatalf("KeyID = %s", got)
	}
}
