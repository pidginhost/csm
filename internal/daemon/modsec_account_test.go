package daemon

import (
	"testing"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
)

// A WAF finding names the hosting account that owns the site, and keeps the
// requested host as its domain.
func TestModSecFindingNamesTheSiteAccount(t *testing.T) {
	restore := checks.SetAccountOwnerLookupForTest(func(domain string) (string, bool) {
		owners := map[string]string{"example.com": "exampleuser", "shop.example.net": "shopuser"}
		return owners[domain], owners[domain] != ""
	})
	defer restore()

	for _, tc := range []struct{ host, account string }{
		{"example.com", "exampleuser"},
		{"www.example.com", "exampleuser"},
		{"WWW.Example.COM", "exampleuser"},
		{"shop.example.net", "shopuser"},
		{"unknown.example.org", ""},
		{"203.0.113.10", ""},
	} {
		line := `[Tue Dec 01 10:00:00.099000 2026] [error] [client 198.51.100.30] ModSecurity: Warning. Matched phrase [id "941100"] [msg "XSS"] [hostname "` + tc.host + `"] [uri "/x"]`
		got := parseModSecLogLine(line, &config.Config{})
		if len(got) != 1 {
			t.Fatalf("%s: findings = %+v", tc.host, got)
		}
		if got[0].TenantID != tc.account {
			t.Errorf("%s: account = %q, want %q", tc.host, got[0].TenantID, tc.account)
		}
		if want := domainOrEmpty(tc.host); got[0].Domain != want {
			t.Errorf("%s: domain = %q, want %q", tc.host, got[0].Domain, want)
		}
	}
}
