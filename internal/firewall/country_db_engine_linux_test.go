//go:build linux

package firewall

import "testing"

// The engine keeps its own state in a subdirectory. Country lists are not
// part of it: `csm firewall update-geoip` writes them under the state path.
func TestEngineReadsCountryListsWhereTheUpdateWritesThem(t *testing.T) {
	state := t.TempDir()
	for _, cfg := range []*FirewallConfig{
		{CountryBlock: []string{"RO"}},
		{CountryBlock: []string{"RO"}, CountryDBPath: t.TempDir()},
	} {
		e, err := newFileStoreEngine(cfg, state)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := e.countryDBDir(), CountryDBDir(cfg, state); got != want {
			t.Errorf("engine reads %s, the update writes %s", got, want)
		}
	}
}
