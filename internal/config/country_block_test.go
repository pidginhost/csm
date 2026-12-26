package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
)

func TestCountryBlockProblem(t *testing.T) {
	list := func(name string) string { return filepath.Join("geoip", name) }
	for name, tc := range map[string]struct {
		files       []string
		codes       []string
		credentials bool
		operator    bool
		off         bool
		problem     string
		fix         string
	}{
		"not used":              {},
		"operator lists":        {codes: []string{"RO"}, operator: true, files: []string{list("RO.cidr")}},
		"operator missing":      {codes: []string{"RO"}, operator: true, problem: "no address list for RO", fix: "supply"},
		"firewall off":          {codes: []string{"RO"}, off: true},
		"nothing at all":        {codes: []string{"RO", "DE"}, problem: "no address list for RO, DE", fix: "geoip.account_id"},
		"credentials, no list":  {codes: []string{"RO"}, credentials: true, problem: "no address list for RO", fix: "run csm firewall"},
		"database, one missing": {codes: []string{"RO", "DE"}, files: []string{list("GeoLite2-City.mmdb"), list("RO.cidr")}, problem: "no address list for DE", fix: "run csm firewall"},
		"old lists, no source":  {codes: []string{"RO"}, files: []string{list("RO.cidr")}, problem: "cannot be updated", fix: "geoip.account_id"},
		"all there":             {codes: []string{"RO"}, credentials: true, files: []string{list("RO.cidr")}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &Config{StatePath: t.TempDir(), Firewall: &firewall.FirewallConfig{Enabled: !tc.off, CountryBlock: tc.codes}}
			if tc.operator {
				cfg.Firewall.IPv6 = true
				cfg.Firewall.CountryDBPath = filepath.Join(cfg.StatePath, "geoip")
				if err := os.Mkdir(cfg.Firewall.CountryDBPath, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(cfg.Firewall.CountryDBPath, "RO.cidr6"), []byte("2001:db8::/32\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.credentials {
				cfg.GeoIP.AccountID, cfg.GeoIP.LicenseKey = "1", "x"
			}
			for _, f := range tc.files {
				path := filepath.Join(cfg.StatePath, f)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("192.0.2.0/24\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			problem, fix := CountryBlockProblem(cfg)
			if tc.operator && strings.Contains(problem, "nothing is blocked") {
				t.Error("warning ignores the installed IPv6 list")
			}
			if tc.problem == "" {
				if problem != "" {
					t.Errorf("problem %q, fix %q, want none", problem, fix)
				}
				return
			}
			if !strings.Contains(problem, tc.problem) || !strings.Contains(fix, tc.fix) {
				t.Errorf("problem %q, fix %q", problem, fix)
			}
			var warned bool
			for _, r := range Validate(cfg) {
				warned = warned || r.Level == "warn" && r.Field == "firewall.country_block" && strings.Contains(r.Message, tc.problem)
			}
			if !warned {
				t.Error("csm validate does not warn")
			}
		})
	}
}
