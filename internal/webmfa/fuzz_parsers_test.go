package webmfa

import "testing"

func FuzzParseCode(f *testing.F) {
	for _, s := range []string{"123456", " 123 456 ", "12345", "1234567", "12a456", "", "１２３４５６", "\t123456\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got, ok := ParseCode(raw)
		if !ok {
			return
		}
		if len(got) != Digits {
			t.Fatalf("ParseCode(%q) = %q, want %d bytes", raw, got, Digits)
		}
		for i := 0; i < len(got); i++ {
			if got[i] < '0' || got[i] > '9' {
				t.Fatalf("ParseCode(%q) = %q has a non-digit", raw, got)
			}
		}
	})
}
