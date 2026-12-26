package config

import (
	"strings"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/geoip"
)

// CountryBlockProblem says why firewall.country_block does not do what it
// says, and what to do about it. Both are empty when there is no problem.
func CountryBlockProblem(cfg *Config) (problem, fix string) {
	fw := cfg.Firewall
	if fw == nil || !fw.Enabled || len(fw.CountryBlock) == 0 || cfg.StatePath == "" {
		return "", ""
	}
	dir := firewall.CountryDBDir(fw, cfg.StatePath)
	missing := firewall.MissingCountryLists(fw, dir)
	if len(missing) > 0 {
		problem = "no address list for " + strings.Join(missing, ", ") + " in " + dir + " for IPv4"
	}
	if fw.CountryDBPath != "" {
		if problem != "" {
			return problem, "supply the missing country lists in " + dir
		}
		return "", ""
	}
	if (cfg.GeoIP.AccountID == "" || cfg.GeoIP.LicenseKey == "") && geoip.CountryDatabase(dir, cfg.GeoIP.Editions) == "" {
		if problem == "" {
			problem = "the country lists cannot be updated: there are no MaxMind credentials and no GeoLite2 database"
		}
		return problem, "set geoip.account_id and geoip.license_key from a free MaxMind account, then run csm firewall update-geoip"
	}
	if problem != "" {
		return problem, "run csm firewall update-geoip"
	}
	return "", ""
}
