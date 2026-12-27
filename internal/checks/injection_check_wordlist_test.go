package checks

import (
	"context"
	"testing"
)

// withWeakPasswords seeds the cached weak-password list, so loadWeakPasswords
// skips its disk read.
func withWeakPasswords(t *testing.T, words []string) {
	t.Helper()
	prevWords, prevLoaded := weakPasswords, weakPasswordsLoaded
	weakPasswords, weakPasswordsLoaded = words, true
	t.Cleanup(func() { weakPasswords, weakPasswordsLoaded = prevWords, prevLoaded })
}

func TestEmailPasswordWordlist(t *testing.T) {
	for _, tc := range []struct {
		name  string
		words []string
		want  string
	}{
		{"mismatch", []string{"password", "letmein", "qwerty"}, ""},
		{"match", []string{"wrongpw", "matchme", "thirdpw"}, "matchme"},
		{"empty", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withWeakPasswords(t, tc.words)
			v := mustEmailPasswordVerifier(t, "{PLAIN}matchme")
			words, err := loadWeakPasswords()
			if err != nil {
				t.Fatal(err)
			}
			got, err := v.firstMatch(context.Background(), words)
			if err != nil || got != tc.want {
				t.Fatalf("match = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}
