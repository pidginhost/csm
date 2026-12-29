package checks

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/firewall"
)

type taggedNetblockBlocker struct {
	*netblockBlocker
	rows []firewall.BlockedEntry
	err  error
}

func (b *taggedNetblockBlocker) BlockedEntries() ([]firewall.BlockedEntry, error) {
	return b.rows, b.err
}

func TestNetblockUsesFirewallSprayTags(t *testing.T) {
	for _, mode := range []string{"missing tracker", "unreadable tracker", "untagged tracker", "operator replacement", "metadata unavailable", "absent kernel rows"} {
		t.Run(mode, func(t *testing.T) {
			cfg := netblockWindowConfig(t)
			b := &taggedNetblockBlocker{netblockBlocker: newNetblockBlocker()}
			swapBlocker(t, b)
			now := time.Now()
			tracker := &blockState{}
			for _, ip := range []string{"192.0.2.10", "192.0.2.20", "192.0.2.30", "2001:db8:1::10", "2001:db8:1::20", "2001:db8:1::30"} {
				if mode != "absent kernel rows" {
					b.live[ip] = struct{}{}
				}
				b.rows = append(b.rows, firewall.BlockedEntry{IP: ip, BlockedAt: now, ExpiresAt: now.Add(time.Hour), Automatic: true, LoginSpray: mode != "operator replacement"})
				if mode == "untagged tracker" || mode == "operator replacement" {
					tracker.IPs = append(tracker.IPs, blockedIP{IP: ip, FindingID: "old-finding", BlockedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), LoginSpray: mode == "operator replacement"})
				}
			}
			if mode == "metadata unavailable" {
				b.err = errors.New("block metadata unavailable")
			}
			if mode == "unreadable tracker" {
				if err := os.WriteFile(filepath.Join(cfg.StatePath, "blocked_ips.json"), []byte("invalid JSON"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else if len(tracker.IPs) != 0 {
				saveBlockState(cfg.StatePath, tracker)
			}
			AutoBlockIPs(cfg, nil)
			history, err := loadNetblockHistory(cfg.StatePath)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "operator replacement":
				if len(b.subnets) != 2 || !contains(b.subnets, "192.0.2.0/24") || !contains(b.subnets, "2001:db8:1::/64") || len(history.IPs) != 6 || len(history.Spray) != 0 {
					t.Fatalf("operator blocks inherited spray exemption: subnets=%v, history=%v", b.subnets, history.IPs)
				}
			case "metadata unavailable", "absent kernel rows":
				if len(b.subnets) != 0 || len(history.IPs) != 0 {
					t.Fatalf("unknown or absent blocks became range evidence: subnets=%v, history=%v", b.subnets, history.IPs)
				}
			default:
				// The history keeps which IPv4 rows are spray evidence only.
				if len(b.subnets) != 2 || !contains(b.subnets, "192.0.2.0/24") || !contains(b.subnets, "2001:db8:1::/64") || len(history.IPs) != 6 ||
					len(history.Spray) != 3 || !history.Spray["192.0.2.10"] {
					t.Fatalf("spray tags misclassified: subnets=%v, history=%v", b.subnets, history.IPs)
				}
			}
		})
	}
}

func TestNetblockUntrackedOperatorKeepsObservedHistory(t *testing.T) {
	cfg := netblockWindowConfig(t)
	now := time.Now()
	setAutoBlockNow(t, now)
	const ip, formerSpray = "192.0.2.50", "192.0.2.60"
	mustSaveNetblockHistory(t, cfg.StatePath, &netblockHistory{
		IPs: map[string]time.Time{formerSpray: now.Add(-time.Hour)}, Spray: map[string]bool{formerSpray: true}, Active: map[string]bool{},
	})
	b := &taggedNetblockBlocker{netblockBlocker: newNetblockBlocker()}
	for _, addr := range []string{ip, formerSpray} {
		b.rows = append(b.rows, firewall.BlockedEntry{IP: addr, BlockedAt: now.Add(-8 * 24 * time.Hour)})
		b.live[addr] = struct{}{}
	}
	swapBlocker(t, b)
	AutoBlockIPs(cfg, nil)
	h, err := loadNetblockHistory(cfg.StatePath)
	if err != nil || !h.IPs[ip].Equal(now) || !h.IPs[formerSpray].Equal(now) || h.Spray[formerSpray] {
		t.Fatalf("untracked operator history must start when observed: %+v, %v", h, err)
	}
}

// Kernel membership wins over a stale cache. If that family could not be
// read, retain the cache's answer instead of guessing that a block ended.
func TestNetblockSprayMetadataRequiresMembership(t *testing.T) {
	const ip = "2001:db8:1::10"
	for _, tc := range []struct {
		name                    string
		listed, covered, cached bool
		want                    int
	}{
		{"absent despite cache", true, true, true, 0},
		{"uncovered with cache", true, false, true, 1},
		{"uncovered without cache", true, false, false, 0},
		{"unlisted with cache", false, false, true, 1},
		{"unlisted without cache", false, false, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &taggedNetblockBlocker{netblockBlocker: newNetblockBlocker(), rows: []firewall.BlockedEntry{{IP: ip, LoginSpray: true}}}
			if tc.cached {
				b.live[ip] = struct{}{}
			}
			s := blockSnapshot{live: firewall.LiveBlockedSnapshot{HasV6: tc.covered}, listed: tc.listed}
			s.readRows(b, func() {})
			rows := s.reconcileBlockRows(netblockWindowConfig(t), b, &blockState{}, &centralBlocks{}, &netblockHistory{}, nil, func() {})
			if s.err != nil || len(rows) != tc.want {
				t.Fatalf("rows=%v err=%v, want %d rows", rows, s.err, tc.want)
			}
		})
	}
}

// An older history file contains only ordinary blocks. A later spray
// must not extend their window, even if the spray itself has ended.
func TestNetblockSprayDoesNotRefreshOrdinaryEvidence(t *testing.T) {
	const ip, cidr = "203.0.113.10", "203.0.113.0/24"
	for _, mode := range []string{"live", "evicted", "repeated", "already answered"} {
		t.Run(mode, func(t *testing.T) {
			cfg := netblockWindowConfig(t)
			b := newNetblockBlocker()
			swapBlocker(t, b)
			customerRange(t, cidr)
			start := time.Now()
			h := &netblockHistory{IPs: map[string]time.Time{ip: start}}
			if mode == "already answered" {
				h.Subnets = map[string]time.Time{cidr: start.Add(time.Hour)}
			}
			mustSaveNetblockHistory(t, cfg.StatePath, h)

			sprayAt := start.Add(2 * time.Hour)
			setAutoBlockNow(t, sprayAt)
			AutoBlockIPs(cfg, []alert.Finding{loginSprayFinding(ip)})
			if mode != "already answered" {
				if mode == "evicted" || mode == "repeated" {
					delete(b.live, ip)
				}
				if mode == "repeated" {
					sprayAt = start.Add(4 * time.Hour)
					setAutoBlockNow(t, sprayAt)
					AutoBlockIPs(cfg, []alert.Finding{loginSprayFinding(ip)})
				}
				boundary := start.Add(netblockWindow(cfg))
				setAutoBlockNow(t, boundary)
				AutoBlockIPs(cfg, nil)
				h = mustLoadNetblockHistory(t, cfg.StatePath)
				if h.Spray[ip] || !h.IPs[ip].Equal(sprayAt) {
					t.Fatalf("ordinary evidence lost at window boundary: %+v", h)
				}
				setAutoBlockNow(t, boundary.Add(time.Nanosecond))
			}

			AutoBlockIPs(cfg, []alert.Finding{perIPMailFinding("203.0.113.20"), perIPMailFinding("203.0.113.30")})
			h = mustLoadNetblockHistory(t, cfg.StatePath)
			if len(b.subnets) != 0 || !h.Spray[ip] || !h.IPs[ip].Equal(sprayAt) {
				t.Fatalf("old evidence counted again: subnets=%v history=%+v", b.subnets, h)
			}
			SetCustomerStanding(nil)
			AutoBlockIPs(cfg, nil)
			if len(b.subnets) != 1 || b.subnets[0] != cidr {
				t.Fatalf("subnets = %v, want the spray to count once standing ends", b.subnets)
			}
		})
	}
}

// With no scan tracker, the firewall can still prove a replacement between
// snapshots. A missing row alone cannot prove one.
func TestNetblockSprayReplacementWithoutTracker(t *testing.T) {
	const ip, cidr = "192.0.2.10", "192.0.2.0/24"
	cfg := netblockWindowConfig(t)
	b := &taggedNetblockBlocker{netblockBlocker: newNetblockBlocker()}
	swapBlocker(t, b)
	customerRange(t, cidr)
	now := time.Now()
	setAutoBlockNow(t, now)
	for _, addr := range []string{ip, "192.0.2.20", "192.0.2.30"} {
		b.live[addr] = struct{}{}
	}
	b.rows = []firewall.BlockedEntry{{IP: ip, BlockedAt: now, Automatic: true, LoginSpray: true}}
	AutoBlockIPs(cfg, nil)
	b.rows = nil
	AutoBlockIPs(cfg, nil)
	if h := mustLoadNetblockHistory(t, cfg.StatePath); !h.Spray[ip] || len(b.subnets) != 0 {
		t.Fatalf("lost spray tag without a replacement: subnets=%v history=%+v", b.subnets, h)
	}
	replaced := now.Add(time.Hour)
	setAutoBlockNow(t, replaced)
	b.rows = []firewall.BlockedEntry{{IP: ip, BlockedAt: replaced}}
	AutoBlockIPs(cfg, nil)
	h := mustLoadNetblockHistory(t, cfg.StatePath)
	if len(b.subnets) != 1 || b.subnets[0] != cidr || h.Spray[ip] || !h.IPs[ip].Equal(replaced) {
		t.Fatalf("operator replacement still counted as spray: subnets=%v history=%+v", b.subnets, h)
	}
}

// A stale tracker must not override a confirmed spray if the engine later
// has only kernel membership for the address.
func TestNetblockSpraySurvivesStaleTracker(t *testing.T) {
	const ip, cidr = "192.0.2.10", "192.0.2.0/24"
	cfg := netblockWindowConfig(t)
	customerRange(t, cidr)
	b := &taggedNetblockBlocker{netblockBlocker: newNetblockBlocker()}
	swapBlocker(t, b)
	at := time.Now()
	saveBlockState(cfg.StatePath, &blockState{IPs: []blockedIP{{IP: ip, BlockedAt: at.Add(-time.Hour), FindingID: "old"}}})
	b.live[ip] = struct{}{}
	b.rows = []firewall.BlockedEntry{{IP: ip, BlockedAt: at, Automatic: true, LoginSpray: true}}
	AutoBlockIPs(cfg, nil)
	b.rows = nil
	AutoBlockIPs(cfg, []alert.Finding{perIPMailFinding("192.0.2.20"), perIPMailFinding("192.0.2.30")})
	if h := mustLoadNetblockHistory(t, cfg.StatePath); len(b.subnets) != 0 || !h.Spray[ip] || !h.IPs[ip].Equal(at) {
		t.Fatalf("stale tracker overrode spray: subnets=%v history=%+v", b.subnets, h)
	}
}

func TestNetblockSprayHistoryUsesCanonicalAddress(t *testing.T) {
	const ip, mapped, cidr = "192.0.2.10", "::ffff:c000:20a", "192.0.2.0/24"
	cfg := netblockWindowConfig(t)
	b := newNetblockBlocker()
	swapBlocker(t, b)
	customerRange(t, cidr)
	now := time.Now()
	mustSaveNetblockHistory(t, cfg.StatePath, &netblockHistory{
		IPs:   map[string]time.Time{mapped: now, "192.0.2.20": now, "192.0.2.30": now},
		Spray: map[string]bool{mapped: true},
	})
	AutoBlockIPs(cfg, nil)
	h := mustLoadNetblockHistory(t, cfg.StatePath)
	if len(b.subnets) != 0 || !h.Spray[ip] || len(h.Spray) != 1 {
		t.Fatalf("lost tag on mapped address: subnets=%v history=%+v", b.subnets, h)
	}
	if err := ForgetNetblockHistory(cfg.StatePath, mapped, nil); err != nil {
		t.Fatal(err)
	}
	if h := mustLoadNetblockHistory(t, cfg.StatePath); len(h.Spray) != 0 || len(h.IPs) != 2 {
		t.Fatalf("cleared spray address survived: %+v", h)
	}
}

func TestNetblockSprayHistoryMergesAliases(t *testing.T) {
	const ip, mapped = "192.0.2.10", "::ffff:192.0.2.10"
	at := time.Now()
	for _, tc := range []struct {
		ordinary, spray string
		sprayAt         time.Time
	}{
		{ip, mapped, at.Add(time.Hour)},
		{mapped, ip, at.Add(time.Hour)},
		{ip, mapped, at},
	} {
		cfg := netblockWindowConfig(t)
		mustSaveNetblockHistory(t, cfg.StatePath, &netblockHistory{
			IPs:    map[string]time.Time{tc.ordinary: at, tc.spray: tc.sprayAt},
			Active: map[string]bool{tc.spray: true},
			Spray:  map[string]bool{tc.spray: true},
		})
		h := mustLoadNetblockHistory(t, cfg.StatePath)
		if len(h.IPs) != 1 || !h.IPs[ip].Equal(tc.sprayAt) || !h.Active[ip] || len(h.Spray) != 0 || !h.BeforeSpray[ip].Equal(at) {
			t.Fatalf("lost evidence for %+v: %+v", tc, h)
		}
		if err := ForgetNetblockHistory(cfg.StatePath, ip, nil); err != nil {
			t.Fatal(err)
		}
		h = mustLoadNetblockHistory(t, cfg.StatePath)
		if len(h.IPs)+len(h.Active)+len(h.Spray)+len(h.BeforeSpray) != 0 {
			t.Fatalf("clear left evidence for %+v: %+v", tc, h)
		}
	}
}

type evictingNetblockBlocker struct {
	*taggedNetblockBlocker
	victim string
}

func (b *evictingNetblockBlocker) BlockIP(ip, reason string, ttl time.Duration) error {
	delete(b.live, b.victim)
	b.rows = []firewall.BlockedEntry{{IP: ip, BlockedAt: autoBlockNow(), Automatic: true}}
	return b.netblockBlocker.BlockIP(ip, reason, ttl)
}

// The first scan after an upgrade can see an untracked spray in the
// kernel and evict it to make room for a different block in that scan.
func TestNetblockSprayEvictedDuringScan(t *testing.T) {
	const victim, cidr = "192.0.2.10", "192.0.2.0/24"
	for _, mode := range []string{"live", "cached", "expired spray tracker"} {
		t.Run(mode, func(t *testing.T) {
			cfg := netblockWindowConfig(t)
			customerRange(t, cidr)
			b := &evictingNetblockBlocker{&taggedNetblockBlocker{netblockBlocker: newNetblockBlocker()}, victim}
			if mode == "cached" {
				swapBlocker(t, cachedEvictingBlocker{b})
			} else {
				swapBlocker(t, b)
			}
			at := time.Now().Add(-time.Hour)
			if mode == "expired spray tracker" {
				// A crash can leave the tracker from a previous spray.
				saveBlockState(cfg.StatePath, &blockState{IPs: []blockedIP{{
					IP: victim, LoginSpray: true, BlockedAt: at.Add(-netblockWindow(cfg)), ExpiresAt: at.Add(-time.Hour),
				}}})
			}
			b.rows = []firewall.BlockedEntry{{IP: victim, BlockedAt: at, Automatic: true, LoginSpray: true}}
			b.live[victim] = struct{}{}
			b.live["192.0.2.20"] = struct{}{}
			mustSaveNetblockHistory(t, cfg.StatePath, &netblockHistory{IPs: map[string]time.Time{"192.0.2.20": at}})
			AutoBlockIPs(cfg, []alert.Finding{perIPMailFinding("192.0.2.30")})
			AutoBlockIPs(cfg, nil)
			h := mustLoadNetblockHistory(t, cfg.StatePath)
			if len(b.subnets) != 0 || !h.Spray[victim] || h.Active[victim] || !h.IPs[victim].Equal(at) || len(h.IPs) != 3 {
				t.Fatalf("eviction lost spray evidence: subnets=%v history=%+v", b.subnets, h)
			}
			SetCustomerStanding(nil)
			AutoBlockIPs(cfg, nil)
			if len(b.subnets) != 1 || b.subnets[0] != cidr {
				t.Fatalf("evicted spray did not count after standing ended: %v", b.subnets)
			}
		})
	}
}

type cachedEvictingBlocker struct{ *evictingNetblockBlocker }

func (cachedEvictingBlocker) LiveBlockedSet() (firewall.LiveBlockedSnapshot, error) {
	return firewall.LiveBlockedSnapshot{HasV6: true}, nil
}

func TestNetblockNewBlockSupersedesSavedRow(t *testing.T) {
	const ip = "192.0.2.10"
	for _, spray := range []bool{false, true} {
		cfg := netblockWindowConfig(t)
		b := &taggedNetblockBlocker{netblockBlocker: newNetblockBlocker()}
		swapBlocker(t, b)
		now := time.Now()
		setAutoBlockNow(t, now)
		b.rows = []firewall.BlockedEntry{{IP: ip, BlockedAt: now.Add(-time.Hour), LoginSpray: !spray}}
		f := perIPMailFinding(ip)
		if spray {
			f = loginSprayFinding(ip)
		} else {
			// A new ordinary block can start at the same time as a
			// spray evicted between scans.
			mustSaveNetblockHistory(t, cfg.StatePath, &netblockHistory{
				IPs: map[string]time.Time{ip: now}, Active: map[string]bool{ip: true}, Spray: map[string]bool{ip: true},
			})
		}
		AutoBlockIPs(cfg, []alert.Finding{f})
		if h := mustLoadNetblockHistory(t, cfg.StatePath); len(h.IPs) != 1 || h.Spray[ip] != spray {
			t.Fatalf("new spray=%t block inherited a stale tag: %+v", spray, h)
		}
	}
}

// Firewall and tracker times come from different clocks. Even a matching
// start cannot keep an ended ordinary block alive as long as a live spray.
func TestNetblockSprayWithSameStartAsOrdinaryBlock(t *testing.T) {
	const ip, cidr = "192.0.2.10", "192.0.2.0/24"
	cfg := netblockWindowConfig(t)
	customerRange(t, cidr)
	b := newNetblockBlocker()
	swapBlocker(t, b)
	at := time.Now()
	setAutoBlockNow(t, at)
	mustSaveNetblockHistory(t, cfg.StatePath, &netblockHistory{IPs: map[string]time.Time{ip: at}})
	AutoBlockIPs(cfg, []alert.Finding{loginSprayFinding(ip)})
	setAutoBlockNow(t, at.Add(netblockWindow(cfg)+time.Hour))
	AutoBlockIPs(cfg, []alert.Finding{perIPMailFinding("192.0.2.20"), perIPMailFinding("192.0.2.30")})
	if h := mustLoadNetblockHistory(t, cfg.StatePath); len(b.subnets) != 0 || !h.Spray[ip] {
		t.Fatalf("old ordinary block stayed live: subnets=%v history=%+v", b.subnets, h)
	}
}

func TestNetblockLiveOperatorReplacementCountsWhateverItsAge(t *testing.T) {
	const ip, cidr = "192.0.2.10", "192.0.2.0/24"
	cfg := netblockWindowConfig(t)
	customerRange(t, cidr)
	b := &taggedNetblockBlocker{netblockBlocker: newNetblockBlocker()}
	swapBlocker(t, b)
	at := time.Now()
	setAutoBlockNow(t, at)
	mustSaveNetblockHistory(t, cfg.StatePath, &netblockHistory{
		IPs: map[string]time.Time{ip: at}, Spray: map[string]bool{ip: true}, Active: map[string]bool{ip: true},
	})
	// The engine's lease clock can lag the tracker's wall clock.
	b.rows = []firewall.BlockedEntry{{IP: ip, BlockedAt: at.Add(-time.Minute)}}
	for _, addr := range []string{ip, "192.0.2.20", "192.0.2.30"} {
		b.live[addr] = struct{}{}
	}
	setAutoBlockNow(t, at.Add(netblockWindow(cfg)+time.Hour))
	AutoBlockIPs(cfg, nil)
	if h := mustLoadNetblockHistory(t, cfg.StatePath); len(b.subnets) != 1 || b.subnets[0] != cidr || h.Spray[ip] {
		t.Fatalf("live operator block still treated as spray: subnets=%v history=%+v", b.subnets, h)
	}
}
