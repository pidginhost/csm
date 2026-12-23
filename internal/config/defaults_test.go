package config

import (
	"slices"
	"testing"
)

// A second entry for a key would be dead or, for a key that keeps written
// zeros, silently win.
func TestBuiltInDefaultsNameEachKeyOnce(t *testing.T) {
	seen := map[string]bool{}
	for _, d := range builtInDefaults() {
		if seen[d.key] {
			t.Errorf("%s has two entries", d.key)
		}
		seen[d.key] = true
	}
}

// The live config is edited in place in a few spots, so a default list must
// never be shared between two loaded configs.
func TestLoadedConfigsDoNotShareDefaultLists(t *testing.T) {
	load := func() *Config {
		t.Helper()
		cfg, err := LoadBytes([]byte("{}"))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	first := load()
	first.GeoIP.Editions[0] = "changed"
	first.Firewall.TCPIn[0] = 1
	first.Thresholds.HTTPScannerStatusCodes[0] = 1
	first.Thresholds.HTTPASNCrawlReverseProxyASNs[0] = 1

	second := load()
	if slices.Contains(second.GeoIP.Editions, "changed") || second.Firewall.TCPIn[0] == 1 ||
		second.Thresholds.HTTPScannerStatusCodes[0] == 1 || second.Thresholds.HTTPASNCrawlReverseProxyASNs[0] == 1 {
		t.Error("a change to one loaded config reached the next one")
	}
}
