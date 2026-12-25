package firewall

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// CountryDBDir returns the directory holding the per-country CIDR files:
// country_db_path when set, otherwise the geoip directory under the state
// path, which is where `csm firewall update-geoip` writes. Every consumer
// (engine, CLI update and lookup) resolves through here so an empty setting
// cannot leave country blocking armed on one surface and inert on another.
func CountryDBDir(cfg *FirewallConfig, statePath string) string {
	if cfg != nil && cfg.CountryDBPath != "" {
		return cfg.CountryDBPath
	}
	return filepath.Join(statePath, "geoip")
}

// countryBlockingActive reports whether the operator asked for country
// blocking. The DB directory always resolves, so the code list alone decides.
func countryBlockingActive(cfg *FirewallConfig) bool {
	return cfg != nil && len(cfg.CountryBlock) > 0
}

// MissingCountryLists names the blocked countries without a usable IPv4 list
// in dir. Not every country has IPv6 ranges, so those are not counted.
func MissingCountryLists(cfg *FirewallConfig, dir string) []string {
	if cfg == nil {
		return nil
	}
	var missing []string
	for _, code := range cfg.CountryBlock {
		// #nosec G304 -- filepath.Join under the operator-configured list folder.
		data, _ := os.ReadFile(filepath.Join(dir, strings.ToUpper(code)+".cidr"))
		usable := false
		for line := range strings.Lines(string(data)) {
			p, err := netip.ParsePrefix(strings.TrimSpace(line))
			if usable = err == nil && p.Addr().Is4(); usable {
				break
			}
		}
		if !usable {
			missing = append(missing, code)
		}
	}
	return missing
}
