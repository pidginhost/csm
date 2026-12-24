package daemon

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/incident"
)

// A WAF finding names the hosting account that owns the site, and keeps the
// requested host as its domain.
func TestModSecFindingNamesTheSiteAccount(t *testing.T) {
	restore := checks.SetAccountOwnerLookupForTest(func(domain string) (string, bool) {
		owners := map[string]string{"example.com": "exampleuser", "shop.example.com": "shopuser"}
		return owners[domain], owners[domain] != ""
	})
	defer restore()

	for _, tc := range []struct{ host, account string }{
		{"example.com", "exampleuser"},
		{"www.example.com", "exampleuser"},
		{"WWW.Example.COM", "exampleuser"},
		{"shop.example.com", "shopuser"},
		{"unknown.example.com", ""},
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

func TestModSecRequestedSiteOnlyLabelsFindings(t *testing.T) {
	installModSecRegistryForTest(t, map[int]string{9900008: "deny"})
	t.Cleanup(checks.SetAccountOwnerLookupForTest(func(domain string) (string, bool) {
		if domain == "shop.example.com" {
			return "shop", true
		}
		return "", false
	}))
	cfg := &config.Config{}
	for _, tc := range []struct{ rule, derived string }{
		{"9900008", "modsec_csm_block_escalation"},
		{"949110", "modsec_low_confidence_burst"},
		{"1001", "modsec_classifier_gap"},
	} {
		resetModSecState()
		t.Cleanup(resetModSecState)
		line := strings.Replace(apacheMatch(0, "192.0.2.10", "Access denied"), "9900008", tc.rule, 1)
		line = strings.Replace(line, "example.com", "SHOP.Example.COM.:443", 1)
		found := false
		for range modsecDefaultEscalationHits {
			for _, f := range parseModSecLogLineDeduped(line, cfg) {
				if f.TenantID != "shop" || incident.KeyFor(f) != (incident.Key{RemoteIP: "192.0.2.10"}) {
					t.Errorf("%s: wrong site account or incident key", f.Check)
				}
				found = found || f.Check == tc.derived
			}
		}
		if !found {
			t.Errorf("missing %s", tc.derived)
		}
	}
	for _, action := range []string{"Warning", "Access denied"} {
		line := strings.Replace(apacheMatch(0, "unknown", action), "example.com", "shop.example.com", 1)
		got := parseModSecLogLine(line, cfg)
		if len(got) != 1 || got[0].TenantID != "shop" || !incident.KeyFor(got[0]).IsEmpty() {
			t.Errorf("a request without a client must stay in account history only: %+v", got)
		}
	}
}
