package config

import (
	"path/filepath"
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
	fix = "run csm firewall update-geoip"
	source := cfg.GeoIP.AccountID != "" && cfg.GeoIP.LicenseKey != "" ||
		geoip.CountryDatabase(filepath.Join(cfg.StatePath, "geoip"), cfg.GeoIP.Editions) != ""
	if !source {
		fix = "set geoip.account_id and geoip.license_key from a free MaxMind account, then " + fix
	}
	dir := firewall.CountryDBDir(fw, cfg.StatePath)
	if missing := firewall.MissingCountryLists(fw, dir); len(missing) > 0 {
		return "no address list for " + strings.Join(missing, ", ") + " in " + dir + ", so nothing is blocked for them", fix
	}
	if !source {
		return "the country lists cannot be updated: there are no MaxMind credentials and no GeoLite2 database", fix
	}
	return "", ""
}
