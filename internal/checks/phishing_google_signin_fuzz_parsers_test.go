package checks

import (
	"strings"
	"testing"
)

func FuzzPhishingGoogleSignInBrandEvidence(f *testing.F) {
	for _, s := range []string{"", "GoOgLe", "https://accounts.google.com/gsi/client", "//", "'"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, prefix string) {
		const independent = " accounts.google/signin google docs"
		if got := PhishingBrandText(prefix + independent); !strings.HasSuffix(got, independent) {
			t.Fatalf("lost independent brand evidence")
		}
	})
}
