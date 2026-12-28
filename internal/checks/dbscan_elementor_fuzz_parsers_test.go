package checks

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzElementorPageData(f *testing.F) {
	f.Add(elementorUnknown)
	f.Add(elementorLocal)
	f.Add(`[{"settings": {"html": "line\nbreak"}}]`)
	f.Add(`[{"key":"value"},]`)
	f.Fuzz(func(t *testing.T, data string) {
		ok := parseElementorData(t.Context(), data, func(string) {})
		if ok && (!json.Valid([]byte(data)) || !utf8.ValidString(data)) {
			t.Fatal("malformed page considered complete")
		}
		// JSON quoting must round-trip each widget value independently.
		if len(data) > 32768 || !utf8.ValidString(data) {
			return
		}
		quoted, err := json.Marshal([]map[string]string{{"html": data}, {"editor": "last"}})
		if err != nil {
			t.Fatal(err)
		}
		var values []string
		ok = parseElementorData(t.Context(), string(quoted), func(text string) { values = append(values, text) })
		if !ok || len(values) != 2 || values[0] != data || values[1] != "last" {
			t.Fatal("widget values changed or merged")
		}
		if parseElementorData(t.Context(), strings.Repeat(string(quoted), 2), func(string) {}) {
			t.Fatal("second document accepted")
		}
	})
}
