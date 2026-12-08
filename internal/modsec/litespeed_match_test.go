package modsec

import "testing"

func TestLiteSpeedMatchClient(t *testing.T) {
	for _, tc := range []struct{ field, match, source string }{
		{"203.0.113.1:5000", "203.0.113.1", "203.0.113.1"},
		{"203.0.113.1:5000-2", "203.0.113.1", "203.0.113.1"},
		{"203.0.113.1:5000:HTTP2-1>192.0.2.1", "192.0.2.1", ""},
		{"203.0.113.1:5000:HTTP2-1", "203.0.113.1", "203.0.113.1"},
		{"203.0.113.1:5000:HTTP2->192.0.2.1", "", ""},
		{"203.0.113.1:5000:unknown", "", ""},
		{"203.0.113.1:5000:HTTP2-1>invalid", "", ""},
		{"203.0.113.1:65536-1", "", ""},
	} {
		line := "[NOTICE] [" + tc.field + "#APVH_example.com:443] [MODSEC] triggered!"
		if got := ErrorLogClientIP(line); got != tc.source {
			t.Errorf("%s: source = %q, want %q", tc.field, got, tc.source)
		}
		if got := LiteSpeedMatchClient(line); got != tc.match {
			t.Errorf("%s: matching client = %q, want %q", tc.field, got, tc.match)
		}
	}
}
