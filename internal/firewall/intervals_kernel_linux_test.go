//go:build linux && nftkernel

package firewall

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/google/nftables"
	"golang.org/x/sys/unix"
)

func isolatedFirewallNamespace(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	fd, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		_ = unix.Close(fd)
		runtime.UnlockOSThread()
		t.Fatalf("kernel firewall tests require CAP_SYS_ADMIN and CAP_NET_ADMIN: %v", err)
	}
	t.Cleanup(func() {
		err := unix.Setns(fd, unix.CLONE_NEWNET)
		_ = unix.Close(fd)
		if err != nil {
			t.Fatalf("restore network namespace: %v", err)
		}
		runtime.UnlockOSThread()
	})
}

func assertKernelIntervalSet(t *testing.T, e *Engine, set *nftables.Set, want map[string]bool) {
	t.Helper()
	elements, err := e.conn.GetSetElements(set)
	if err != nil {
		t.Fatal(err)
	}
	if len(elements) != len(want) {
		t.Fatalf("%s has %d boundaries, want %d: %+v", set.Name, len(elements), len(want), elements)
	}
	for _, elem := range elements {
		key := net.IP(elem.Key).String()
		end, ok := want[key]
		if !ok || end != elem.IntervalEnd {
			t.Fatalf("%s unexpected boundary %s (end=%v), want %v", set.Name, key, elem.IntervalEnd, want)
		}
	}
}

func TestKernelInfraIntervalsApplyAndReload(t *testing.T) {
	for _, tc := range []struct {
		name         string
		infra        []string
		want4, want6 map[string]bool
	}{
		{"mapped boundary", []string{"::ffff:198.51.100.7/120", "::/80"}, map[string]bool{"198.51.100.0": false, "198.51.101.0": true}, map[string]bool{"::": false, "::1:0:0:0": true}},
		{"nested and duplicate", []string{"198.51.100.0/24", "198.51.100.128/25", "198.51.100.2", "198.51.100.0/24", "2001:db8::/64", "2001:db8::1", "2001:db8::/80"}, map[string]bool{"198.51.100.0": false, "198.51.101.0": true}, map[string]bool{"2001:db8::": false, "2001:db8:0:1::": true}},
		{"adjacent", []string{"198.51.100.0/25", "198.51.100.128/25", "2001:db8::/65", "2001:db8:0:0:8000::/65"}, map[string]bool{"198.51.100.0": false, "198.51.101.0": true}, map[string]bool{"2001:db8::": false, "2001:db8:0:1::": true}},
		{"full address space", []string{"0.0.0.0/0", "198.51.100.1", "::/0", "2001:db8::1"}, map[string]bool{"0.0.0.0": false}, map[string]bool{"::": false}},
		{"upper bounds", []string{"255.255.255.254/31", "255.255.255.255", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}, map[string]bool{"255.255.255.254": false}, map[string]bool{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe": false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolatedFirewallNamespace(t)
			cfg := &FirewallConfig{Enabled: true, IPv6: true, InfraIPs: tc.infra}
			e, err := newFileStoreEngine(cfg, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := e.Apply(); err != nil {
					t.Fatalf("apply: %v", err)
				}
				assertKernelIntervalSet(t, e, e.setInfra, tc.want4)
				assertKernelIntervalSet(t, e, e.setInfra6, tc.want6)
			}
			cfg.InfraIPs = []string{"198.51.100.128/25", "2001:db8::/80"}
			if err := e.Apply(); err != nil {
				t.Fatalf("reload after removing covering entries: %v", err)
			}
			assertKernelIntervalSet(t, e, e.setInfra, map[string]bool{"198.51.100.128": false, "198.51.101.0": true})
			assertKernelIntervalSet(t, e, e.setInfra6, map[string]bool{"2001:db8::": false, "2001:db8:0:0:1::": true})
		})
	}
}

func TestKernelOverlappingSubnetRemovalAndExpiry(t *testing.T) {
	isolatedFirewallNamespace(t)
	e, err := newFileStoreEngine(&FirewallConfig{Enabled: true, IPv6: true}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	for _, cidr := range []string{"198.51.100.0/24", "198.51.100.128/25", "2001:db8::/64", "2001:db8::/80"} {
		if err := e.BlockSubnet(cidr, "via CLI", time.Hour); err != nil {
			t.Fatalf("block %s: %v", cidr, err)
		}
	}
	original := make(map[string]SubnetEntry)
	for _, entry := range e.BlockedSubnets() {
		original[entry.CIDR] = entry
	}
	assertKernelIntervalSet(t, e, e.setBlockedNet, map[string]bool{"198.51.100.0": false, "198.51.101.0": true})
	assertKernelIntervalSet(t, e, e.setBlockedNet6, map[string]bool{"2001:db8::": false, "2001:db8:0:1::": true})
	e.setBlockedNet6.Name = "missing_subnet_set"
	if err := e.UnblockSubnet("198.51.100.0/24"); err == nil {
		t.Fatal("incomplete kernel transaction reported success")
	}
	e.setBlockedNet6.Name = "blocked_nets6"
	assertKernelIntervalSet(t, e, e.setBlockedNet, map[string]bool{"198.51.100.0": false, "198.51.101.0": true})
	if got := e.BlockedSubnets(); len(got) != 4 {
		t.Fatalf("failed removal changed state: %+v", got)
	}
	e.SetConfig(&FirewallConfig{Enabled: true, IPv6: false})
	if err := e.UnblockSubnet("198.51.100.0/24"); err != nil {
		t.Fatal(err)
	}
	assertKernelIntervalSet(t, e, e.setBlockedNet6, map[string]bool{"2001:db8::": false, "2001:db8:0:1::": true})
	e.SetConfig(&FirewallConfig{Enabled: true, IPv6: true})
	assertKernelIntervalSet(t, e, e.setBlockedNet, map[string]bool{"198.51.100.128": false, "198.51.101.0": true})
	state := e.loadStateFile()
	for i := range state.BlockedNet {
		if state.BlockedNet[i].CIDR == "2001:db8::/64" {
			state.BlockedNet[i].Source = SourceAutoResponse
			state.BlockedNet[i].ExpiresAt = time.Now().Add(-time.Second)
		}
	}
	if err := e.saveState(&state); err != nil {
		t.Fatal(err)
	}
	if got := e.CleanExpiredSubnets(); got != 1 {
		t.Fatalf("expired %d entries, want 1", got)
	}
	assertKernelIntervalSet(t, e, e.setBlockedNet6, map[string]bool{"2001:db8::": false, "2001:db8:0:0:1::": true})
	survivors := e.BlockedSubnets()
	if len(survivors) != 2 {
		t.Fatalf("surviving entries = %+v, want two", survivors)
	}
	for _, got := range survivors {
		want := original[got.CIDR]
		if got.Source != SourceCLI || got.Reason != want.Reason || !got.BlockedAt.Equal(want.BlockedAt) || !got.ExpiresAt.Equal(want.ExpiresAt) {
			t.Fatalf("surviving entry changed: got %+v, want %+v", got, want)
		}
	}
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	assertKernelIntervalSet(t, e, e.setBlockedNet6, map[string]bool{"2001:db8::": false, "2001:db8:0:0:1::": true})
}

func kernelSetNames(t *testing.T, e *Engine) map[string]bool {
	t.Helper()
	sets, err := e.conn.GetSets(e.table)
	if err != nil {
		t.Fatal(err)
	}
	names := make(map[string]bool, len(sets))
	for _, set := range sets {
		names[set.Name] = true
	}
	return names
}

// A reload that turns IPv6 off installs a table without the IPv6 sets.
// The kernel refuses a ruleset naming a set it lacks, so a rule left on an
// IPv6 set or meter would keep the old table in place.
func TestKernelIPv6OffReloadDropsV6Sets(t *testing.T) {
	isolatedFirewallNamespace(t)
	pf := PortFloodRule{Port: 25, Proto: "tcp", Hits: 3, Seconds: 1}
	config := func(ipv6 bool) *FirewallConfig {
		return &FirewallConfig{
			Enabled: true, IPv6: ipv6, SYNFloodProtection: true, ConnRateLimit: 100,
			UDPFlood: true, UDPFloodRate: 100, PortFlood: []PortFloodRule{pf},
			DOSExemptRanges: []string{"192.0.2.0/25", "2001:db8:9::/48"}, CountryBlock: []string{"ZZ"},
		}
	}
	e, err := newFileStoreEngine(config(true), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = e.Apply(); err != nil {
		t.Fatal(err)
	}
	v6Sets := []string{
		"blocked_ips6", "blocked_nets6", "allowed_ips6", "infra_ips6", "dos_exempt_nets6",
		"meter_syn6", "meter_conn6", "meter_udp6", portFloodMeterName(pf, portFloodIPv6), "country_blocked6",
	}
	before := kernelSetNames(t, e)
	for _, name := range v6Sets {
		if !before[name] {
			t.Fatalf("IPv6-on table lacks %s", name)
		}
	}
	if err = e.BlockSubnet("198.51.100.0/24", "via CLI", 0); err != nil {
		t.Fatal(err)
	}
	v6 := BlockMember{Action: "act_v6", Net: netip.MustParsePrefix("2001:db8:1::/64"), Reason: "lane general", ExpiresAt: time.Now().Add(time.Hour)}
	results, err := e.ApplyBlockBatch([]BlockMember{v6})
	if err != nil || len(results) != 1 || results[0].Effect != BlockApplied {
		t.Fatalf("IPv6 range = %+v, %v; want applied", results, err)
	}
	e.SetConfig(config(false))
	if err = e.Apply(); err != nil {
		t.Fatalf("IPv6-off reload: %v", err)
	}
	names := kernelSetNames(t, e)
	if !names["blocked_nets"] || !names["meter_syn"] || !names["meter_conn"] || !names["meter_udp"] ||
		!names[portFloodMeterName(pf, portFloodIPv4)] || !names["country_blocked"] {
		t.Fatalf("IPv6-off table lacks an IPv4 set: %v", names)
	}
	for _, name := range v6Sets {
		if names[name] {
			t.Errorf("IPv6-off table holds %s", name)
		}
	}
	if held, err := e.HeldBlockActions([]BlockAction{{Action: v6.Action, Net: v6.Net}}); err != nil || len(held) != 1 || !held[0] {
		t.Fatalf("held = %v, %v; want the unreadable range held", held, err)
	}
	if err := e.BlockSubnet("203.0.113.0/25", "via CLI", 0); err != nil {
		t.Fatalf("IPv4 subnet block: %v", err)
	}
	if err := e.UnblockSubnet("198.51.100.0/24"); err != nil {
		t.Fatalf("IPv4 subnet unblock: %v", err)
	}
	assertKernelIntervalSet(t, e, e.setBlockedNet, map[string]bool{"203.0.113.0": false, "203.0.113.128": true})
	if err := e.RefreshDOSExemptSets([]*net.IPNet{mustCIDR(t, "192.0.2.128/26")}); err != nil {
		t.Fatalf("DoS exemption refresh: %v", err)
	}
	assertKernelIntervalSet(t, e, e.setDOSExempt, map[string]bool{"192.0.2.0": false, "192.0.2.192": true})
}

// Turning country blocking off removes its sets from the reloaded table.
// A rule left on the old set would make the kernel refuse the reload.
func TestKernelCountryOffReloadDropsCountrySets(t *testing.T) {
	isolatedFirewallNamespace(t)
	e, err := newFileStoreEngine(&FirewallConfig{Enabled: true, IPv6: true, CountryBlock: []string{"ZZ"}}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = e.Apply(); err != nil {
		t.Fatal(err)
	}
	if names := kernelSetNames(t, e); !names["country_blocked"] || !names["country_blocked6"] {
		t.Fatalf("country-on table sets = %v", names)
	}
	e.SetConfig(&FirewallConfig{Enabled: true, IPv6: true})
	if err = e.Apply(); err != nil {
		t.Fatalf("country-off reload: %v", err)
	}
	names := kernelSetNames(t, e)
	if !names["blocked_nets"] || !names["blocked_nets6"] || names["country_blocked"] || names["country_blocked6"] {
		t.Fatalf("country-off table sets = %v", names)
	}
}

func TestKernelIntervalFeedRefreshes(t *testing.T) {
	isolatedFirewallNamespace(t)
	dir := t.TempDir()
	for name, body := range map[string]string{
		"AA.cidr":  "198.51.100.0/24\n198.51.100.128/25\n",
		"BB.cidr":  "198.51.100.0/24\n",
		"AA.cidr6": "2001:db8::/64\n",
		"BB.cidr6": "2001:db8::/80\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &FirewallConfig{Enabled: true, IPv6: true, CountryDBPath: dir, CountryBlock: []string{"AA", "BB"}, DOSExemptRanges: []string{"198.51.100.128/25", "2001:db8::/80"}}
	e, err := newFileStoreEngine(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e.SetDOSExemptProviderNets([]*net.IPNet{mustCIDR(t, "198.51.100.0/24"), mustCIDR(t, "2001:db8::/64")})
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	want4 := map[string]bool{"198.51.100.0": false, "198.51.101.0": true}
	want6 := map[string]bool{"2001:db8::": false, "2001:db8:0:1::": true}
	assertKernelIntervalSet(t, e, e.setCountry, want4)
	assertKernelIntervalSet(t, e, e.setCountry6, want6)
	assertKernelIntervalSet(t, e, e.setDOSExempt, want4)
	assertKernelIntervalSet(t, e, e.setDOSExempt6, want6)
	if err := e.RefreshDOSExemptSets(nil); err != nil {
		t.Fatal(err)
	}
	assertKernelIntervalSet(t, e, e.setDOSExempt, map[string]bool{"198.51.100.128": false, "198.51.101.0": true})
	assertKernelIntervalSet(t, e, e.setDOSExempt6, map[string]bool{"2001:db8::": false, "2001:db8:0:0:1::": true})
	for range 2 {
		if err := e.UpdateCloudflareSet([]string{"198.51.100.0/24", "198.51.100.128/25"}, []string{"2001:db8::/64", "2001:db8::/80"}); err != nil {
			t.Fatal(err)
		}
		assertKernelIntervalSet(t, e, e.setCFWhitelist, want4)
		assertKernelIntervalSet(t, e, e.setCFWhitelist6, want6)
	}
	if err := e.UpdateCloudflareSet([]string{"255.255.255.255/32"}, []string{"::/0"}); err != nil {
		t.Fatal(err)
	}
	assertKernelIntervalSet(t, e, e.setCFWhitelist, map[string]bool{"255.255.255.255": false})
	assertKernelIntervalSet(t, e, e.setCFWhitelist6, map[string]bool{"::": false})
}

func TestKernelPartiallyOverlappingIntervals(t *testing.T) {
	isolatedFirewallNamespace(t)
	for _, family := range []struct {
		typ                   nftables.SetDatatype
		first, mid, end, last string
	}{
		{nftables.TypeIPAddr, "198.51.100.1", "198.51.100.5", "198.51.100.8", "198.51.100.12"},
		{nftables.TypeIP6Addr, "2001:db8::1", "2001:db8::5", "2001:db8::8", "2001:db8::c"},
	} {
		conn := &nftables.Conn{}
		table := conn.AddTable(&nftables.Table{Name: "partial", Family: nftables.TableFamilyINet})
		set := &nftables.Set{Table: table, Name: "ranges", KeyType: family.typ, Interval: true}
		raw := intervalSetElements(canonicalIPBytes(net.ParseIP(family.mid)), canonicalIPBytes(net.ParseIP(family.last)))
		raw = appendIntervalSetElements(raw, canonicalIPBytes(net.ParseIP(family.first)), canonicalIPBytes(net.ParseIP(family.end)))
		if err := conn.AddSet(set, NormalizeIntervalElements(raw)); err != nil {
			t.Fatal(err)
		}
		if err := conn.Flush(); err != nil {
			t.Fatal(err)
		}
		end := nextIP(net.ParseIP(family.last)).String()
		assertKernelIntervalSet(t, &Engine{conn: conn}, set, map[string]bool{family.first: false, end: true})
		conn.DelTable(table)
		if err := conn.Flush(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestKernelApplyKeepsCloudflareRanges(t *testing.T) {
	isolatedFirewallNamespace(t)
	e, err := newFileStoreEngine(&FirewallConfig{Enabled: true, TCPIn: []int{80}}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	want4 := map[string]bool{"192.0.2.0": false, "192.0.3.0": true}
	want6 := map[string]bool{"2001:db8::": false, "2001:db9::": true}
	check := func(want4, want6 map[string]bool) {
		t.Helper()
		if err := e.Apply(); err != nil {
			t.Fatal(err)
		}
		assertKernelIntervalSet(t, e, e.setCFWhitelist, want4)
		assertKernelIntervalSet(t, e, e.setCFWhitelist6, want6)
	}
	e.SetCloudflareRanges([]string{"192.0.2.0/24"}, []string{"2001:db8::/32"})
	check(want4, want6)
	if err := e.UpdateCloudflareSet([]string{"198.51.100.0/24"}, []string{"2001:db8::/32"}); err != nil {
		t.Fatal(err)
	}
	check(map[string]bool{"198.51.100.0": false, "198.51.101.0": true}, want6)
}

func TestKernelCleanupFindsExpiredRowsAfterUnrelatedChange(t *testing.T) {
	isolatedFirewallNamespace(t)
	e, err := newFileStoreEngine(&FirewallConfig{Enabled: true}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Apply(); err != nil {
		t.Fatal(err)
	}
	if err := e.TempAllowIP("192.0.2.10", "contractor", SourceCLI, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := e.BlockSubnet("198.51.100.0/24", "manual", 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := e.UnblockIP("203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	// Removing an expired allow by hand leaves cleanup nothing to delete.
	if err := e.RemoveAllowIP("192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	if a, s := e.CleanExpiredAllows(), e.CleanExpiredSubnets(); a != 1 || s != 1 {
		t.Fatalf("cleanup removed %d allows and %d ranges, want one of each", a, s)
	}
	for _, set := range []*nftables.Set{e.setAllowed, e.setBlockedNet} {
		if elements, err := e.conn.GetSetElements(set); err != nil || len(elements) != 0 {
			t.Fatalf("%s holds %d elements (%v), want none", set.Name, len(elements), err)
		}
	}
}
