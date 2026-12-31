//go:build linux && nftkernel

package firewall

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCountryRanges(t *testing.T, dir, code string, ranges int) {
	t.Helper()
	var v4, v6 strings.Builder
	for i := range ranges {
		fmt.Fprintf(&v4, "%d.%d.%d.0/25\n", 20+i>>16, i>>8&0xff, i&0xff)
		fmt.Fprintf(&v6, "2001:db8:%x:%x::/65\n", i>>16, i&0xffff)
	}
	for name, body := range map[string]string{code + ".cidr": v4.String(), code + ".cidr6": v6.String()} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func assertCountryRanges(t *testing.T, e *Engine, ranges int) {
	t.Helper()
	for _, name := range []string{"country_blocked", "country_blocked6"} {
		set, err := e.conn.GetSetByName(e.table, name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := e.conn.GetSetElements(set)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2*ranges {
			t.Errorf("%s holds %d boundaries, want %d", name, len(got), 2*ranges)
		}
	}
}

// A large country has tens of thousands of separate ranges, more than one
// netlink attribute or one of our transactions carries. That must not keep
// the firewall from loading.
func TestKernelLargeCountryListsLoad(t *testing.T) {
	const ranges = 60000
	isolatedFirewallNamespace(t)
	dir := t.TempDir()
	writeCountryRanges(t, dir, "AA", ranges)
	e, err := newFileStoreEngine(&FirewallConfig{Enabled: true, IPv6: true, CountryDBPath: dir, CountryBlock: []string{"AA"}}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := e.Apply(); err != nil {
			t.Fatal(err)
		}
		assertCountryRanges(t, e, ranges)
	}
}

// New lists take effect without replacing the table, and do not read as a
// change somebody else made to the rules.
func TestKernelRefreshCountrySets(t *testing.T) {
	isolatedFirewallNamespace(t)
	dir := t.TempDir()
	e, err := newFileStoreEngine(&FirewallConfig{Enabled: true, IPv6: true, CountryDBPath: dir, CountryBlock: []string{"AA"}}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = e.RefreshCountrySets(); err != nil {
		t.Fatalf("before the first apply there is nothing to refresh: %v", err)
	}
	if err = e.Apply(); err != nil {
		t.Fatal(err)
	}
	assertCountryRanges(t, e, 0)
	for _, ranges := range []int{3, 60000, 5} {
		writeCountryRanges(t, dir, "AA", ranges)
		if err = e.RefreshCountrySets(); err != nil {
			t.Fatal(err)
		}
		assertCountryRanges(t, e, ranges)
	}
	status, err := e.RulesetSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if status.Applied == "" || status.Current != status.Applied {
		t.Error("refreshed country sets read as a changed ruleset")
	}
}

// The lists here need several transactions on the first load, yet fit the
// socket buffer of a host that does not let us enlarge it.
const severalBatches = countryBatchRanges + 500

// One transaction means no packet can meet a half-loaded list.
func TestKernelCountryRefreshIsOneTransaction(t *testing.T) {
	e, dir := kernelCountryEngine(t, severalBatches)
	writeCountryRanges(t, dir, "AA", severalBatches+1)
	before, err := e.rulesetGeneration()
	if err != nil {
		t.Fatal(err)
	}
	if err = e.RefreshCountrySets(); err != nil {
		t.Fatal(err)
	}
	after, err := e.rulesetGeneration()
	if err != nil {
		t.Fatal(err)
	}
	if after != before+1 {
		t.Errorf("refresh took %d transactions, want 1", after-before)
	}
	assertCountryRanges(t, e, severalBatches+1)
}

func TestKernelRefusedCountryRefreshKeepsLists(t *testing.T) {
	e, dir := kernelCountryEngine(t, severalBatches)
	writeCountryRanges(t, dir, "AA", severalBatches+1)
	// The kernel meets the unknown set after the complete IPv4 list.
	set := e.setCountry6
	unknown := *set
	unknown.Name, unknown.ID = "no_such_set", 0
	e.setCountry6 = &unknown
	if err := e.RefreshCountrySets(); err == nil {
		t.Fatal("the kernel accepted ranges for an unknown set")
	}
	e.setCountry6 = set
	assertCountryRanges(t, e, severalBatches)
	if err := e.RefreshChangedCountrySets(); err != nil {
		t.Fatal(err)
	}
	assertCountryRanges(t, e, severalBatches+1)
}

func kernelCountryEngine(t *testing.T, ranges int) (*Engine, string) {
	t.Helper()
	isolatedFirewallNamespace(t)
	dir := t.TempDir()
	writeCountryRanges(t, dir, "AA", ranges)
	e, err := newFileStoreEngine(&FirewallConfig{Enabled: true, IPv6: true, CountryDBPath: dir, CountryBlock: []string{"AA"}}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = e.Apply(); err != nil {
		t.Fatal(err)
	}
	assertCountryRanges(t, e, ranges)
	return e, dir
}
