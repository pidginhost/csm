package checks

import (
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/firewall"
)

// legacyRequestBlocker is an engine without durable actions that still
// takes full requests, as the real engine does.
type legacyRequestBlocker struct {
	outcomeStubBlocker
	requests []firewall.ActionRequest
	budgets  []*firewall.ScanAdmission
}

func (b *legacyRequestBlocker) DurableActionsEnabled() bool { return false }
func (b *legacyRequestBlocker) BlockIPRequest(req firewall.ActionRequest, budget *firewall.ScanAdmission) (firewall.BlockOutcome, error) {
	b.requests = append(b.requests, req)
	b.budgets = append(b.budgets, budget)
	return firewall.BlockOutcomeLive, nil
}

func trackerRows(state *blockState) map[string]blockedIP {
	rows := make(map[string]blockedIP, len(state.IPs))
	for _, row := range state.IPs {
		rows[row.IP] = row
	}
	return rows
}

// The spray flag reaches the engine on both paths and the tracker row keeps
// it; any other block carries none.
func TestApplyBlockPassesLoginSpray(t *testing.T) {
	const sprayIP, wafIP = "192.0.2.110", "198.51.100.110"
	spray := loginSprayFinding(sprayIP)

	t.Run("durable", func(t *testing.T) {
		cfg := pendingTestConfig(t)
		b := &scanAdmissionBlocker{outcomeStubBlocker: outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}}
		applyBlockTestSetup(t, b)
		AutoBlockIPs(cfg, []alert.Finding{spray, wafFinding(wafIP)})
		got := make(map[string]bool)
		for _, req := range b.requests {
			got[req.Target] = req.LoginSpray
		}
		if len(got) != 2 || !got[sprayIP] || got[wafIP] {
			t.Fatalf("durable requests = %+v, want the flag on the spray block only", b.requests)
		}
		rows := trackerRows(loadBlockState(cfg.StatePath))
		if len(rows) != 2 || !rows[sprayIP].LoginSpray || rows[wafIP].LoginSpray {
			t.Fatalf("tracker = %+v, want the flag on the spray row only", rows)
		}
	})

	t.Run("legacy", func(t *testing.T) {
		cfg := pendingTestConfig(t)
		b := &legacyRequestBlocker{outcomeStubBlocker: outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}}
		applyBlockTestSetup(t, b)
		AutoBlockIPs(cfg, []alert.Finding{spray, wafFinding(wafIP)})
		want := firewall.ActionRequest{
			Operation: "block", Target: sprayIP, Reason: "CSM auto-block: " + truncate(spray.Message, 100), TTL: loginSprayTTL,
			FindingID: alert.FindingID(spray), Automatic: true, Actor: "daemon", LoginSpray: true,
		}
		if len(b.requests) != 1 || b.requests[0] != want || b.budgets[0] != nil {
			t.Fatalf("requests = %+v, budgets = %v; want %+v without admission", b.requests, b.budgets, want)
		}
		if len(b.calls) != 1 || b.calls[0].ip != wafIP {
			t.Fatalf("plain calls = %+v, want the WAF block only", b.calls)
		}
		rows := trackerRows(loadBlockState(cfg.StatePath))
		if len(rows) != 2 || !rows[sprayIP].LoginSpray || rows[wafIP].LoginSpray {
			t.Fatalf("tracker = %+v, want the flag on the spray row only", rows)
		}
	})
}

// Mail spray blocks count toward their /24 or /64 like any other block, also
// when the blocker cannot list its live set.
func TestNetblockCountsLoginSprayBlocks(t *testing.T) {
	addresses := []string{"198.51.100.10", "198.51.100.20", "198.51.100.30", "2001:db8:1::10", "2001:db8:1::20", "2001:db8:1::30"}
	run := func(t *testing.T, finding func(string) alert.Finding) []string {
		t.Helper()
		cfg := netblockWindowConfig(t)
		blocker := newNetblockBlocker()
		swapBlocker(t, blocker)
		var findings []alert.Finding
		for _, ip := range addresses {
			findings = append(findings, finding(ip))
		}
		AutoBlockIPs(cfg, findings)
		if len(blocker.live) != len(addresses) {
			t.Fatalf("blocked = %v, want every address", blocker.live)
		}
		// The next cycle sees these blocks in the live set as well.
		AutoBlockIPs(cfg, nil)
		return blocker.subnets
	}

	for name, finding := range map[string]func(string) alert.Finding{"spray blocks": loginSprayFinding, "old-rule blocks": perIPMailFinding} {
		t.Run(name, func(t *testing.T) {
			subnets := run(t, finding)
			if len(subnets) != 2 || !contains(subnets, "198.51.100.0/24") || !contains(subnets, "2001:db8:1::/64") {
				t.Fatalf("subnets = %v, want the /24 and the /64", subnets)
			}
		})
	}
	for _, listed := range []bool{true, false} {
		t.Run(fmt.Sprintf("mixed listed=%t", listed), func(t *testing.T) {
			cfg := netblockWindowConfig(t)
			blocker := newNetblockBlocker()
			if listed {
				swapBlocker(t, blocker)
			} else {
				swapBlocker(t, unlistedNetblockBlocker{blocker})
			}
			AutoBlockIPs(cfg, []alert.Finding{loginSprayFinding("203.0.113.10"), loginSprayFinding("203.0.113.20")})
			if len(blocker.live) != 2 || len(blocker.subnets) != 0 {
				t.Fatalf("blocked = %v, subnets = %v; want two addresses and no subnet", blocker.live, blocker.subnets)
			}
			AutoBlockIPs(cfg, []alert.Finding{perIPMailFinding("203.0.113.30")})
			if len(blocker.subnets) != 1 || blocker.subnets[0] != "203.0.113.0/24" {
				t.Fatalf("subnets = %v, want the /24", blocker.subnets)
			}
		})
	}
}

// customerRange gives one range customer standing.
func customerRange(t *testing.T, cidr string) {
	t.Helper()
	old := customerStanding.Load()
	SetCustomerStanding(func(target string) bool { return target == cidr })
	t.Cleanup(func() { customerStanding.Store(old) })
}

// Mail spray blocks alone never block a /24 a known customer logs in from.
// Other evidence still does, and so do spray blocks once standing ends.
func TestNetblockSprayAloneSparesCustomerRange(t *testing.T) {
	const cidr = "203.0.113.0/24"
	sprays := []alert.Finding{loginSprayFinding("203.0.113.10"), loginSprayFinding("203.0.113.20"), loginSprayFinding("203.0.113.30")}

	t.Run("spray only", func(t *testing.T) {
		cfg := netblockWindowConfig(t)
		blocker := newNetblockBlocker()
		swapBlocker(t, blocker)
		customerRange(t, cidr)
		AutoBlockIPs(cfg, sprays)
		AutoBlockIPs(cfg, []alert.Finding{perIPMailFinding("203.0.113.40"), perIPMailFinding("203.0.113.50")})
		if len(blocker.live) != 5 || len(blocker.subnets) != 0 {
			t.Fatalf("blocked = %v, subnets = %v; want five addresses and no subnet", blocker.live, blocker.subnets)
		}
		AutoBlockIPs(cfg, []alert.Finding{perIPMailFinding("203.0.113.60")})
		if len(blocker.subnets) != 1 || blocker.subnets[0] != cidr {
			t.Fatalf("subnets = %v, want the /24 from three other blocks", blocker.subnets)
		}
	})
	t.Run("spray blocks ended", func(t *testing.T) {
		cfg := netblockWindowConfig(t)
		blocker := newNetblockBlocker()
		swapBlocker(t, blocker)
		customerRange(t, cidr)
		AutoBlockIPs(cfg, sprays)
		clear(blocker.live)
		AutoBlockIPs(cfg, nil)
		if len(blocker.subnets) != 0 {
			t.Fatalf("subnets = %v, want none: ended spray blocks are still spray evidence", blocker.subnets)
		}
		cfg.AutoResponse.DryRun = nil
		if notices := AutoBlockIPs(cfg, nil); len(notices) != 0 {
			t.Fatalf("dry run proposed a block of a customer range: %+v", notices)
		}
		SetCustomerStanding(func(string) bool { return false })
		if notices := AutoBlockIPs(cfg, nil); len(notices) != 1 || findDryRunSubnetNotice(notices, cidr) == nil || len(blocker.subnets) != 0 {
			t.Fatalf("dry run after standing ended: notices=%+v subnets=%v", notices, blocker.subnets)
		}
		setAutoResponseLive(cfg)
		AutoBlockIPs(cfg, nil)
		if len(blocker.subnets) != 1 || blocker.subnets[0] != cidr {
			t.Fatalf("subnets = %v, want the /24 once standing ended", blocker.subnets)
		}
	})
	t.Run("earlier evidence", func(t *testing.T) {
		cfg := netblockWindowConfig(t)
		blocker := newNetblockBlocker()
		swapBlocker(t, blocker)
		customerRange(t, cidr)
		now := time.Now()
		setAutoBlockNow(t, now)
		mustSaveNetblockHistory(t, cfg.StatePath, &netblockHistory{IPs: map[string]time.Time{
			"203.0.113.10": now.Add(-time.Hour),
			"203.0.113.20": now.Add(-time.Hour),
			"203.0.113.30": now.Add(-8 * 24 * time.Hour),
		}})
		AutoBlockIPs(cfg, sprays)
		if len(blocker.subnets) != 0 {
			t.Fatalf("subnets = %v, want none: one address has no other evidence in the window", blocker.subnets)
		}
		AutoBlockIPs(cfg, []alert.Finding{perIPMailFinding("203.0.113.40")})
		if len(blocker.subnets) != 1 || blocker.subnets[0] != cidr {
			t.Fatalf("subnets = %v, want the /24 from earlier evidence and one other block", blocker.subnets)
		}
	})
}

// unlistedNetblockBlocker is a netblockBlocker that cannot list its live set.
type unlistedNetblockBlocker struct{ b *netblockBlocker }

func (u unlistedNetblockBlocker) BlockIP(ip, reason string, ttl time.Duration) error {
	return u.b.BlockIP(ip, reason, ttl)
}
func (u unlistedNetblockBlocker) UnblockIP(ip string) error { return u.b.UnblockIP(ip) }
func (u unlistedNetblockBlocker) IsBlocked(ip string) bool  { return u.b.IsBlocked(ip) }
func (u unlistedNetblockBlocker) BlockSubnet(cidr, reason string, ttl time.Duration) error {
	return u.b.BlockSubnet(cidr, reason, ttl)
}
func (u unlistedNetblockBlocker) IsSubnetBlocked(cidr string) bool { return u.b.IsSubnetBlocked(cidr) }
func (u unlistedNetblockBlocker) IsAllowed(ip string) bool         { return u.b.IsAllowed(ip) }

// A netblock names the newest block that counted toward it, spray blocks
// included.
func TestNetblockCauseNamesNewestSprayRow(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.NetBlock = true
	cfg.AutoResponse.NetBlockThreshold = 3
	b := &findingIDBlocker{outcomeStubBlocker: outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}, live: make(map[string]bool)}
	applyBlockTestSetup(t, b)
	now := time.Now()
	seed := &blockState{}
	for i, id := range []string{"old-rule-1", "old-rule-2", "old-rule-3"} {
		ip := fmt.Sprintf("198.51.100.%d", 10*(i+1))
		seed.IPs = append(seed.IPs, blockedIP{IP: ip, FindingID: id, BlockedAt: now.Add(time.Duration(i-10) * time.Minute), ExpiresAt: now.Add(time.Hour)})
		b.live[ip] = true
	}
	seed.IPs = append(seed.IPs, blockedIP{IP: "198.51.100.40", FindingID: "spray", BlockedAt: now, ExpiresAt: now.Add(loginSprayTTL), LoginSpray: true})
	b.live["198.51.100.40"] = true
	saveBlockState(cfg.StatePath, seed)

	AutoBlockIPs(cfg, nil)
	if len(b.subnetIDs) != 1 || b.subnetIDs[0] != "spray" {
		t.Fatalf("netblock IDs = %q, want the newest block spray", b.subnetIDs)
	}
}

func TestNetblockCauseIgnoresAllowedSprayRow(t *testing.T) {
	cfg := netblockWindowConfig(t)
	b := newNetblockBlocker()
	swapBlocker(t, b)
	now := time.Now()
	seed := &blockState{}
	for i, ip := range []string{"198.51.100.10", "198.51.100.20", "198.51.100.30", "198.51.100.40"} {
		b.live[ip] = struct{}{}
		seed.IPs = append(seed.IPs, blockedIP{IP: ip, FindingID: ip, BlockedAt: now.Add(time.Duration(i-4) * time.Minute), LoginSpray: true})
	}
	b.allowed["198.51.100.40"] = true
	saveBlockState(cfg.StatePath, seed)
	wantCause(t, AutoBlockIPs(cfg, nil), "AUTO-NETBLOCK: ", alert.Cause{FindingID: "198.51.100.30"})
}

// A range lookup walks every known customer. Only ask when its answer
// could change the decision.
func TestNetblockSprayStandingLookups(t *testing.T) {
	cfg := netblockWindowConfig(t)
	cfg.WebServer.TrustedProxies = []string{"192.0.2.99"}
	b := newNetblockBlocker()
	swapBlocker(t, b)
	old := customerStanding.Load()
	t.Cleanup(func() { customerStanding.Store(old) })
	var lookups []string
	SetCustomerStanding(func(target string) bool {
		lookups = append(lookups, target)
		return true
	})
	seed := &blockState{}
	for _, prefix := range []string{"192.0.2.", "198.51.100.", "203.0.113.", "2001:db8::"} {
		for i := 1; i <= 3; i++ {
			ip := fmt.Sprintf("%s%d", prefix, i)
			b.live[ip] = struct{}{}
			seed.IPs = append(seed.IPs, blockedIP{IP: ip, BlockedAt: time.Now(), LoginSpray: prefix != "198.51.100."})
		}
	}
	// This range already qualifies on ordinary evidence alone.
	b.live["198.51.100.4"] = struct{}{}
	seed.IPs = append(seed.IPs, blockedIP{IP: "198.51.100.4", BlockedAt: time.Now(), LoginSpray: true})
	saveBlockState(cfg.StatePath, seed)
	AutoBlockIPs(cfg, nil)
	if len(lookups) != 1 || lookups[0] != "203.0.113.0/24" {
		t.Fatalf("standing lookups = %v, want only the eligible spray /24", lookups)
	}
	if len(b.subnets) != 2 || !contains(b.subnets, "198.51.100.0/24") || !contains(b.subnets, "2001:db8::/64") {
		t.Fatalf("subnets = %v, want the ordinary /24 and the spray /64", b.subnets)
	}
}

// IPv6 spray blocks count toward their /64, so the newest of them names the
// /64 netblock.
func TestNetblockCauseNamesIPv6SprayRows(t *testing.T) {
	cfg := pendingTestConfig(t)
	cfg.AutoResponse.NetBlock = true
	cfg.AutoResponse.NetBlockThreshold = 3
	b := &findingIDBlocker{outcomeStubBlocker: outcomeStubBlocker{outcome: firewall.BlockOutcomeLive}, live: make(map[string]bool)}
	applyBlockTestSetup(t, b)
	now := time.Now()
	seed := &blockState{}
	for i, id := range []string{"spray-1", "spray-2", "spray-3"} {
		ip := fmt.Sprintf("2001:db8:1::%d", 10*(i+1))
		seed.IPs = append(seed.IPs, blockedIP{IP: ip, FindingID: id, BlockedAt: now.Add(time.Duration(i-10) * time.Minute), ExpiresAt: now.Add(loginSprayTTL), LoginSpray: true})
		b.live[ip] = true
	}
	saveBlockState(cfg.StatePath, seed)

	AutoBlockIPs(cfg, nil)
	if len(b.subnetIDs) != 1 || b.subnetIDs[0] != "spray-3" {
		t.Fatalf("netblock IDs = %q, want the newest spray block spray-3", b.subnetIDs)
	}
}
