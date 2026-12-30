package checks

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
)

func TestCrawlProtectsForwardedClientDespiteRewrite(t *testing.T) {
	withHTTPRewrite(t, activeRewrite)
	a, _ := withCrawlAdmission(t)
	b := withBlocker(t)
	withChallengeList(t, nil)
	f := crawlFinding([]string{"198.51.100.0/24"}, "198.51.100.1")
	f.SprayConstituents[0].Attribution = admission.AttributionTrustedHTTPChain
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
	if len(b.blockedSubnet) != 0 || len(a.responses()) != 0 || !slices.Equal(a.refusedVia, []admission.Entry{admission.EntryASNCrawl}) {
		t.Fatalf("legacy %v, submissions %v, refusals %v", b.blockedSubnet, a.responses(), a.refusedVia)
	}
}

// A partial line can identify a protected address even though its cursor
// cannot supply evidence for a block.
func TestCrawlProtectsAddressesWithoutKeptLines(t *testing.T) {
	withKnownProxyPrefixes(t, "198.51.100.1/32")
	a, _ := withCrawlAdmission(t)
	b := withBlocker(t)
	withChallengeList(t, nil)
	cfg := liveAutoBlockConfig(t)
	s := newDomlogStatsAt(time.Now())
	s.markForwarded(asnCrawlForwardKey("shop"), "203.0.113.1", false)
	asn := &asnCrawlASN{ips: map[string]scanRecord{"198.51.100.1": {}, "203.0.113.1": {}, "192.0.2.1": {}}}
	f := crawlFinding([]string{"198.51.100.0/24", "203.0.113.0/24", "192.0.2.0/24"})
	f.SprayConstituents = s.asnCrawlConstituents("shop", asn, f.CIDRs, cfg)
	AutoBlockIPs(cfg, []alert.Finding{f})
	if !slices.Equal(b.blockedSubnet, f.CIDRs[2:]) || len(a.responses()) != 0 {
		t.Fatalf("legacy %v, submissions %v, want only the unprotected subnet left to legacy", b.blockedSubnet, a.responses())
	}
}

// A finding's list can run past the mint limit. The response checks those
// older addresses against the peer log too, which may only reveal the
// oldest client's proxy when it is drained. That client never connected
// itself: one seen both ways would not withhold the subnet. It withholds
// the subnet only if no newer address supplies evidence.
func TestCrawlPeerLogVetoBeyondMintLimit(t *testing.T) {
	for _, direct := range []bool{false, true} {
		t.Run(fmt.Sprint("direct=", direct), func(t *testing.T) {
			t.Cleanup(ResetWebPeersForTest())
			a, minted := withCrawlAdmission(t)
			a.executes = true
			b := withBlocker(t)
			withChallengeList(t, nil)
			cfg := liveAutoBlockConfig(t)
			f := crawlFinding([]string{"198.51.100.0/24"})
			asn := &asnCrawlASN{ips: make(map[string]scanRecord)}
			const count = 4*admission.MaxRoots + 3
			for i := 1; i <= count; i++ {
				ip := fmt.Sprintf("198.51.100.%d", i)
				at := f.Timestamp.Add(time.Duration(i-count) * time.Second)
				asn.ips[ip] = scanRecord{at: at, stream: "domlog", cursor: "crawl-" + ip, kind: admission.AttributionHTTPPeer}
				if i > 1 && direct {
					webPeers.observe(at, netip.MustParseAddr(ip), PeerDirect)
				}
			}
			for ip, r := range asn.ips {
				f.SprayConstituents = append(f.SprayConstituents, alert.SprayConstituent{Address: ip, LastSeen: r.at, Observation: r.observation(checkpolicy.ProducerDomlogScan), Attribution: r.kind})
			}
			withHTTPRewrite(t, activeRewrite)
			drains := 0
			SetWebPeerDrain(func(time.Duration) bool {
				drains++
				webPeers.observe(asn.ips["198.51.100.1"].at, netip.MustParseAddr("198.51.100.1"), PeerProxied)
				return true
			})
			AutoBlockIPs(cfg, []alert.Finding{f})
			got := a.responses()
			// The newest older client is carried as a direct sighting.
			roots, refusals := 0, 4*admission.MaxRoots+2
			if direct {
				roots, refusals = admission.MaxRoots, 1
			}
			if len(b.blockedSubnet) != 0 || len(got) != roots || len(a.refusedVia) != refusals || drains != 1 || len(*minted) != 4*admission.MaxRoots+2 {
				t.Fatalf("legacy %v, roots %d, refusals %d, drains %d, mints %d", b.blockedSubnet, len(got), len(a.refusedVia), drains, len(*minted))
			}
			for _, call := range got {
				if call.preview {
					t.Fatalf("previewed %+v, want the direct evidence to block the subnet", call)
				}
			}
		})
	}
}

func TestCrawlSharesPeerDrainAcrossRanges(t *testing.T) {
	for _, success := range []bool{false, true} {
		t.Run(fmt.Sprint("success=", success), func(t *testing.T) {
			t.Cleanup(ResetWebPeersForTest())
			withHTTPRewrite(t, activeRewrite)
			a, _ := withCrawlAdmission(t)
			b := withBlocker(t)
			withChallengeList(t, nil)
			f := crawlFinding([]string{"198.51.100.0/24", "203.0.113.0/24"}, "198.51.100.1", "198.51.100.2", "203.0.113.1")
			for _, c := range f.SprayConstituents {
				webPeers.observe(c.LastSeen, netip.MustParseAddr(c.Address), PeerDirect)
			}
			later := crawlFinding([]string{"192.0.2.0/24"}, "192.0.2.1")
			later.Timestamp = f.Timestamp.Add(time.Second)
			c := later.SprayConstituents[0]
			webPeers.observe(c.LastSeen, netip.MustParseAddr(c.Address), PeerDirect)
			now := later.Timestamp
			webPeerClock = func() time.Time { return now }
			webPeerSleep = func(wait time.Duration) { now = now.Add(wait) }
			drains := 0
			SetWebPeerDrain(func(time.Duration) bool {
				drains++
				if now.Before(later.Timestamp.Add(webPeerSettle)) {
					t.Fatal("reader started before the newest crawl settled")
				}
				return success
			})
			AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f, later})
			total := len(f.SprayConstituents) + len(later.SprayConstituents)
			want := 0
			if success {
				want = total
			}
			if drains != 1 || len(a.responses()) != want || len(a.refusedVia) != total-want || !slices.Equal(b.blockedSubnet, slices.Concat(f.CIDRs, later.CIDRs)) {
				t.Fatalf("drains %d, roots %d, refusals %v, legacy %v", drains, len(a.responses()), a.refusedVia, b.blockedSubnet)
			}
		})
	}
}

func TestMailSprayRetainsClaims(t *testing.T) {
	a := withAdmission(t)
	withBlocker(t)
	withChallengeList(t, nil)
	f := sprayFinding(2)
	f.Claims = []admission.Claim{{Kind: admission.ClaimMailbox, Value: "user@example.test"}}
	var minted int
	a.mint = func(root alert.Finding) admission.Evidence {
		minted++
		if !slices.Equal(root.Claims, f.Claims) {
			t.Errorf("mail claims %v, want %v", root.Claims, f.Claims)
		}
		return realRoot(t, root)
	}
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
	if minted != 2 {
		t.Fatalf("minted %d mail roots, want two", minted)
	}
}

// A partial read cannot establish that a client was only proxied, so the
// client stays unverified: it supplies no evidence and does not hold the
// range.
func TestCrawlPeerDrainTimeoutLeavesProxyUnverified(t *testing.T) {
	t.Cleanup(ResetWebPeersForTest())
	withHTTPRewrite(t, activeRewrite)
	a, _ := withCrawlAdmission(t)
	b := withBlocker(t)
	withChallengeList(t, nil)
	f := crawlFinding([]string{"198.51.100.0/24"}, "198.51.100.1")
	c := f.SprayConstituents[0]
	var batch *WebPeerBatch
	mint := a.mintCrawl
	a.mintCrawl = func(root alert.Finding, peers ...*WebPeerBatch) (admission.Evidence, error) {
		batch = peers[0]
		e, err := mint(root, peers...)
		if admission.CauseOf(err) != admission.CauseRewrittenLog {
			t.Errorf("partial read gave %v, want unverified address", err)
		}
		return e, err
	}
	SetWebPeerDrain(func(time.Duration) bool {
		webPeers.observe(c.LastSeen, netip.MustParseAddr(c.Address), PeerProxied)
		return false
	})
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
	if !slices.Equal(b.blockedSubnet, f.CIDRs) || len(a.responses()) != 0 || len(a.refusedVia) != 1 {
		t.Fatalf("legacy %v, submissions %v, refusals %v", b.blockedSubnet, a.responses(), a.refusedVia)
	}
	if got := batch.verdict(netip.MustParseAddr(c.Address), c.LastSeen, f.Timestamp); got != PeerUnknown {
		t.Fatalf("reused partial read gave %v", got)
	}
}

// A different reader has never been drained by this batch.
func TestCrawlPeerDrainReplacementCannotCertifyDirect(t *testing.T) {
	t.Cleanup(ResetWebPeersForTest())
	withHTTPRewrite(t, activeRewrite)
	a, _ := withCrawlAdmission(t)
	b := withBlocker(t)
	withChallengeList(t, nil)
	f := crawlFinding([]string{"198.51.100.0/24"}, "198.51.100.1", "198.51.100.2")
	for _, c := range f.SprayConstituents {
		webPeers.observe(c.LastSeen, netip.MustParseAddr(c.Address), PeerDirect)
	}
	SetWebPeerDrain(func(time.Duration) bool {
		SetWebPeerDrain(func(time.Duration) bool { return true })
		return true
	})
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
	if !slices.Equal(b.blockedSubnet, f.CIDRs) || len(a.responses()) != 0 || len(a.refusedVia) != 2 {
		t.Fatalf("legacy %v, submissions %v, refusals %v", b.blockedSubnet, a.responses(), a.refusedVia)
	}
}

// A crawl client the peer log shows behind a trusted proxy vetoes its
// subnet only if no line in the same window shows it connecting itself.
// A mixed client refuses without protecting the subnet, whether it is
// minted or checked past the mint limit.
func TestCrawlMixedPeerLogClientDoesNotVeto(t *testing.T) {
	for _, past := range []bool{false, true} {
		for _, mixed := range []bool{false, true} {
			t.Run(fmt.Sprintf("past_limit=%v/mixed=%v", past, mixed), func(t *testing.T) {
				t.Cleanup(ResetWebPeersForTest())
				withHTTPRewrite(t, activeRewrite)
				a, _ := withCrawlAdmission(t)
				b := withBlocker(t)
				withChallengeList(t, nil)
				count := 2
				if past {
					count = 4*admission.MaxRoots + 1
				}
				var addrs []string
				for i := 1; i <= count; i++ {
					addrs = append(addrs, fmt.Sprintf("198.51.100.%d", i))
				}
				f := crawlFinding([]string{"198.51.100.0/24"}, addrs...)
				// The oldest address is the one the peer log names.
				c := f.SprayConstituents[0]
				webPeers.observe(c.LastSeen, netip.MustParseAddr(c.Address), PeerProxied)
				if mixed {
					webPeers.observe(c.LastSeen.Add(-10*time.Minute), netip.MustParseAddr(c.Address), PeerDirect)
				}
				AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
				if vetoed := len(b.blockedSubnet) == 0; vetoed == mixed {
					t.Fatalf("legacy subnets %v; only a client never seen direct may withhold the subnet", b.blockedSubnet)
				}
				if len(a.responses()) != 0 {
					t.Fatalf("submissions %v, want none without a verified direct peer", a.responses())
				}
			})
		}
	}
}

func TestCrawlWaitsForDirectLineBeforeProxyVeto(t *testing.T) {
	t.Cleanup(ResetWebPeersForTest())
	withHTTPRewrite(t, activeRewrite)
	a, _ := withCrawlAdmission(t)
	b := withBlocker(t)
	withChallengeList(t, nil)
	f := crawlFinding([]string{"198.51.100.0/24"}, "198.51.100.1")
	c := f.SprayConstituents[0]
	client := netip.MustParseAddr(c.Address)
	webPeers.observe(c.LastSeen, client, PeerProxied)
	drains := 0
	SetWebPeerDrain(func(time.Duration) bool {
		drains++
		webPeers.observe(c.LastSeen, client, PeerDirect)
		return true
	})
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
	if drains != 1 || !slices.Equal(b.blockedSubnet, f.CIDRs) || len(a.responses()) != 0 || len(a.refusedVia) != 1 {
		t.Fatalf("drains %d, legacy %v, submissions %v, refusals %v", drains, b.blockedSubnet, a.responses(), a.refusedVia)
	}
}

// A later visit outside the request's forward skew must not erase a
// direct visit inside the lookback window, in either arrival order.
func TestCrawlRetainsEarlierDirectVisit(t *testing.T) {
	for _, gap := range []time.Duration{10 * time.Minute, 2 * time.Hour} {
		for _, reversed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%v/reversed=%v", gap, reversed), func(t *testing.T) {
				t.Cleanup(ResetWebPeersForTest())
				f := crawlFinding([]string{"198.51.100.0/24"}, "198.51.100.1")
				at := f.SprayConstituents[0].LastSeen
				client := netip.MustParseAddr("198.51.100.1")
				first, last := at.Add(-time.Minute), at.Add(gap)
				if reversed {
					first, last = last, first
				}
				webPeers.observe(first, client, PeerDirect)
				webPeers.observe(last, client, PeerDirect)
				if got := WebPeerVerdict(client, at); got != PeerUnknown {
					t.Fatalf("direct visits outside the request window gave %v", got)
				}
				webPeers.observe(at, client, PeerProxied)
				if got := WebPeerVerdict(client, at); got != PeerProxied {
					t.Fatalf("address verdict %v, want proxied", got)
				}
				batch := crawlPeerBatch([]alert.Finding{f})
				if got := batch.verdict(client, at, f.Timestamp); got != PeerUnknown {
					t.Fatalf("mixed crawl client gave %v", got)
				}
			})
		}
	}
}

// A delayed finding can outlive a whole run of direct visits. Only a
// visit inside the request window can override a forwarded sibling.
func TestCrawlDirectVisitWindowAcrossPeerRuns(t *testing.T) {
	for _, inside := range []bool{false, true} {
		for _, reversed := range []bool{false, true} {
			t.Run(fmt.Sprintf("inside=%v/reversed=%v", inside, reversed), func(t *testing.T) {
				t.Cleanup(ResetWebPeersForTest())
				withHTTPRewrite(t, activeRewrite)
				a, _ := withCrawlAdmission(t)
				b := withBlocker(t)
				withChallengeList(t, nil)
				f := crawlFinding([]string{"198.51.100.0/24"}, "198.51.100.1", "198.51.100.2")
				f.SprayConstituents[0].Attribution = admission.AttributionTrustedHTTPChain
				c := f.SprayConstituents[1]
				visits := []time.Time{c.LastSeen.Add(webPeerSkew + time.Second), c.LastSeen.Add(90 * time.Minute), c.LastSeen.Add(160 * time.Minute)}
				if inside {
					visits = append([]time.Time{c.LastSeen.Add(-time.Minute)}, visits...)
				}
				if reversed {
					slices.Reverse(visits)
				}
				for _, at := range visits {
					webPeers.observe(at, netip.MustParseAddr(c.Address), PeerDirect)
				}
				SetWebPeerDrain(func(time.Duration) bool { return false })
				AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
				var want []string
				if inside {
					want = f.CIDRs
				}
				if !slices.Equal(b.blockedSubnet, want) || len(a.responses()) != 0 {
					t.Fatalf("legacy %v, roots %d, want legacy %v and no roots", b.blockedSubnet, len(a.responses()), want)
				}
			})
		}
	}
}

// A delayed crawl can reach an older run, or fall entirely in a gap.
// Neither the arrival order nor newer visits change that distinction.
func TestCrawlDroppedDirectRunStillCounts(t *testing.T) {
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	cfg := &config.Config{}
	cfg.Thresholds.HTTPASNCrawlWindowMin = 180
	config.SetActive(cfg)
	at := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		runs   []time.Duration
		direct bool
	}{
		{"dropped run in the window", []time.Duration{-30 * time.Minute, 40 * time.Minute, 110 * time.Minute}, true},
		{"dropped run before the window", []time.Duration{-200 * time.Minute, -130 * time.Minute, 70 * time.Minute}, false},
		{"all runs after the window", []time.Duration{webPeerSkew + time.Second, 70 * time.Minute, 140 * time.Minute}, false},
		{"window between older runs", []time.Duration{-70 * time.Minute, 10 * time.Minute, 80 * time.Minute, 150 * time.Minute}, false},
		{"oldest run at the lower bound", []time.Duration{-webPeerWindow, 10 * time.Minute, 80 * time.Minute, 150 * time.Minute}, true},
	} {
		for _, reversed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reversed=%v", tc.name, reversed), func(t *testing.T) {
				t.Cleanup(ResetWebPeersForTest())
				client := netip.MustParseAddr("198.51.100.1")
				runs := slices.Clone(tc.runs)
				if reversed {
					slices.Reverse(runs)
				}
				for _, d := range runs {
					webPeers.observe(at.Add(d), client, PeerDirect)
				}
				if got := webPeers.crawlPeer(client, at); got.mayBeDirect != tc.direct || got.verdict != PeerUnknown {
					t.Fatalf("crawl peer %+v, want mayBeDirect=%v and an unknown verdict", got, tc.direct)
				}
				if got := WebPeerVerdict(client, at); got != PeerUnknown {
					t.Fatalf("address verdict %v, want unknown", got)
				}
				webPeers.observe(at, client, PeerProxied)
				want := PeerProxied
				if tc.direct {
					want = PeerUnknown
				}
				if got := webPeers.crawlPeer(client, at); got.verdict != want || got.mayBeDirect != tc.direct {
					t.Fatalf("crawl peer %+v, want %v with direct=%v", got, want, tc.direct)
				}
				if got := WebPeerVerdict(client, at); got != PeerProxied {
					t.Fatalf("address verdict %v, want proxied", got)
				}
			})
		}
	}
}

// A late line can close a gap. Keeping the two halves as separate runs
// would cost the oldest visit its slot when the next run arrives.
func TestCrawlLateVisitJoinsRunsWithinHistoryLimit(t *testing.T) {
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	config.SetActive(&config.Config{})
	at := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	x := newWebPeerIndex()
	client := netip.MustParseAddr("198.51.100.1")
	for _, minutes := range []int{0, 70, 140, 105, 210} {
		x.observe(at.Add(time.Duration(minutes)*time.Minute), client, PeerDirect)
	}
	if got := x.crawlPeer(client, at); !got.mayBeDirect {
		t.Fatal("late visit displaced the oldest direct visit")
	}
	if got := x.crawlPeer(client, at.Add(135*time.Minute)); !got.mayBeDirect {
		t.Fatal("late visit missing from the gap between runs")
	}
	for i := 4; i <= 100; i++ {
		x.observe(at.Add(time.Duration(i)*70*time.Minute), client, PeerDirect)
	}
	if got := len(x.direct[client].crawlDirect); got != 3 {
		t.Fatalf("kept %d disjoint runs, want three for the default crawl window", got)
	}
	if got := x.crawlPeer(client, at); got.mayBeDirect {
		t.Fatal("newer visits counted for an expired window")
	}
}

func TestCrawlKeepsFourIndependentOutsidePicks(t *testing.T) {
	t.Cleanup(ResetWebPeersForTest())
	withHTTPRewrite(t, activeRewrite)
	withKnownProxyPrefixes(t, "198.51.100.1/32", "198.51.100.4/32", "198.51.100.8/32")
	cfg := liveAutoBlockConfig(t)
	f := crawlFinding([]string{"198.51.100.0/24"})
	s := newDomlogStatsAt(f.Timestamp)
	asn := &asnCrawlASN{ips: map[string]scanRecord{}}
	for i := 1; i <= 4*admission.MaxRoots+6; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		at := f.Timestamp.Add(time.Duration(i-100) * time.Second)
		asn.ips[ip] = scanRecord{stream: "domlog", cursor: "crawl-" + ip, at: at, kind: admission.AttributionHTTPPeer}
		switch i {
		case 2, 5, 9:
			s.markForwarded(asnCrawlForwardKey("shop"), ip, false)
			if i == 2 {
				webPeers.observe(at.Add(-time.Minute), netip.MustParseAddr(ip), PeerDirect)
			}
		case 3, 6, 10:
			webPeers.observe(at, netip.MustParseAddr(ip), PeerProxied)
		}
	}
	f.SprayConstituents = s.asnCrawlConstituents("shop", asn, f.CIDRs, cfg)
	checkPicks := func(stage string, got []alert.SprayConstituent) {
		t.Helper()
		if len(got) != 4*admission.MaxRoots+4 {
			t.Fatalf("%s kept %d addresses, want the newest and four older ones", stage, len(got))
		}
		for i, c := range got[:len(got)-1] {
			if want := fmt.Sprintf("198.51.100.%d", 4*admission.MaxRoots+6-i); c.Address != want {
				t.Fatalf("%s address %d = %s, want %s", stage, i, c.Address, want)
			}
		}
		if last := got[len(got)-1].Address; last != "198.51.100.2" {
			t.Fatalf("%s last address = %s, want the forwarded client with a direct visit", stage, last)
		}
	}
	checkPicks("scan", f.SprayConstituents)
	batch := crawlPeerBatch([]alert.Finding{f})
	candidates, edge, proxied, direct := batch.crawlMintCandidates(slices.Clone(f.SprayConstituents), f.Timestamp)
	checkPicks("response", candidates)
	if !edge || !proxied || !direct {
		t.Fatalf("edge %v, proxy %v, direct %v, want all three", edge, proxied, direct)
	}
}

func TestCrawlDirectHistoryBeyondUnverifiedClients(t *testing.T) {
	for _, tc := range []struct {
		name               string
		forwarded, timeout bool
		roots              int
	}{
		{"forwarded with direct history", true, false, 0},
		{"forwarded with direct history on timeout", true, true, 0},
		{"direct peer", false, false, 1},
		{"direct peer on timeout", false, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(ResetWebPeersForTest())
			withHTTPRewrite(t, activeRewrite)
			a, _ := withCrawlAdmission(t)
			b := withBlocker(t)
			withChallengeList(t, nil)
			cfg := liveAutoBlockConfig(t)
			f := crawlFinding([]string{"198.51.100.0/24"})
			s := newDomlogStatsAt(f.Timestamp)
			asn := &asnCrawlASN{ips: map[string]scanRecord{}}
			const bound = 4 * admission.MaxRoots
			for i := 1; i <= bound+4; i++ {
				ip := fmt.Sprintf("198.51.100.%d", i)
				at := f.Timestamp.Add(time.Duration(i-100) * time.Second)
				asn.ips[ip] = scanRecord{stream: "domlog", cursor: "crawl-" + ip, at: at, kind: admission.AttributionHTTPPeer}
				if i <= 2 {
					webPeers.observe(at, netip.MustParseAddr(ip), PeerDirect)
				}
				if i >= 4 || i <= 2 && tc.forwarded {
					s.markForwarded(asnCrawlForwardKey("shop"), ip, false)
				}
			}
			f.SprayConstituents = s.asnCrawlConstituents("shop", asn, f.CIDRs, cfg)
			got := f.SprayConstituents
			if len(got) != bound+2 || got[bound].Address != "198.51.100.4" || got[bound+1].Address != "198.51.100.2" {
				t.Errorf("older picks %v, want the newest forwarded-only and newest indexed direct client", got[min(bound, len(got)):])
			}
			SetWebPeerDrain(func(time.Duration) bool { return !tc.timeout })
			AutoBlockIPs(cfg, []alert.Finding{f})
			if !slices.Equal(b.blockedSubnet, f.CIDRs) || len(a.responses()) != tc.roots {
				t.Fatalf("legacy %v, roots %d, want the subnet left to legacy and %d roots", b.blockedSubnet, len(a.responses()), tc.roots)
			}
		})
	}
}

func TestCrawlPeerVetoBeforeMint(t *testing.T) {
	t.Cleanup(ResetWebPeersForTest())
	withHTTPRewrite(t, activeRewrite)
	a, _ := withCrawlAdmission(t)
	a.mintErr = fmt.Errorf("admission unavailable")
	b := withBlocker(t)
	withChallengeList(t, nil)
	// Only the peer log can veto this range. The owner might never
	// reach evidence validation if it failed to start.
	peer := crawlFinding([]string{"198.51.100.0/24"}, "198.51.100.10")
	c := peer.SprayConstituents[0]
	webPeers.observe(c.LastSeen, netip.MustParseAddr(c.Address), PeerProxied)
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{peer})
	if len(b.blockedSubnet) != 0 || len(a.refusedVia) != 1 {
		t.Fatalf("legacy %v, refusals %v", b.blockedSubnet, a.refusedVia)
	}
}

func TestCrawlForwardedClientAlsoDirectInPeerLog(t *testing.T) {
	t.Cleanup(ResetWebPeersForTest())
	withHTTPRewrite(t, activeRewrite)
	a, _ := withCrawlAdmission(t)
	b := withBlocker(t)
	withChallengeList(t, nil)
	f := crawlFinding([]string{"198.51.100.0/24"}, "198.51.100.1")
	c := &f.SprayConstituents[0]
	c.Attribution = admission.AttributionTrustedHTTPChain
	webPeers.observe(c.LastSeen.Add(-time.Minute), netip.MustParseAddr(c.Address), PeerDirect)
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
	if !slices.Equal(b.blockedSubnet, f.CIDRs) || len(a.responses()) != 0 || len(a.refusedVia) != 1 {
		t.Fatalf("legacy %v, submissions %v, refusals %v", b.blockedSubnet, a.responses(), a.refusedVia)
	}
}

// A timed-out shared read verifies no client, and a reader an attacker can
// stall must not switch off crawl range blocks. Only what needs no read
// holds the range: a known edge, or a forwarded-only client the direct
// history does not show as mixed.
func TestCrawlPeerDrainTimeoutHoldsOnlyWhatNeedsNoRead(t *testing.T) {
	for _, tc := range []struct {
		name string
		hold bool
		set  func(t *testing.T, c *alert.SprayConstituent)
	}{
		{"unverified clients", false, func(*testing.T, *alert.SprayConstituent) {}},
		{"known edge", true, func(t *testing.T, c *alert.SprayConstituent) {
			withKnownProxyPrefixes(t, c.Address+"/32")
		}},
		{"forwarded only", true, func(_ *testing.T, c *alert.SprayConstituent) {
			c.Attribution = admission.AttributionTrustedHTTPChain
		}},
		{"forwarded and direct", false, func(_ *testing.T, c *alert.SprayConstituent) {
			c.Attribution = admission.AttributionTrustedHTTPChain
			webPeers.observe(c.LastSeen.Add(-10*time.Minute), netip.MustParseAddr(c.Address), PeerDirect)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(ResetWebPeersForTest())
			withHTTPRewrite(t, activeRewrite)
			a, _ := withCrawlAdmission(t)
			b := withBlocker(t)
			withChallengeList(t, nil)
			f := crawlFinding([]string{"198.51.100.0/24"}, "198.51.100.1", "198.51.100.2")
			tc.set(t, &f.SprayConstituents[0])
			drains := 0
			SetWebPeerDrain(func(time.Duration) bool {
				drains++
				return false
			})
			AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
			if held := len(b.blockedSubnet) == 0; held != tc.hold || drains != 1 {
				t.Fatalf("legacy %v after %d reads, want held=%v", b.blockedSubnet, drains, tc.hold)
			}
			if len(a.responses()) != 0 {
				t.Fatalf("submissions %v, want no evidence from unverified clients", a.responses())
			}
		})
	}
}

func TestCrawlPeerTimeoutDuringRewriteReload(t *testing.T) {
	t.Cleanup(ResetWebPeersForTest())
	withHTTPRewrite(t, activeRewrite)
	a, _ := withCrawlAdmission(t)
	b := withBlocker(t)
	withChallengeList(t, nil)
	f := crawlFinding([]string{"198.51.100.0/24", "203.0.113.0/24", "192.0.2.0/24"},
		"198.51.100.1", "203.0.113.1", "192.0.2.1")
	mixed := &f.SprayConstituents[1]
	mixed.Attribution = admission.AttributionTrustedHTTPChain
	drains := 0
	SetWebPeerDrain(func(time.Duration) bool {
		drains++
		webPeers.observe(mixed.LastSeen, netip.MustParseAddr(mixed.Address), PeerDirect)
		SetHTTPRewrite(HTTPRewrite{State: RewriteNone})
		return false
	})
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
	if drains != 1 || len(a.responses()) != 0 || len(a.refusedVia) != 3 || !slices.Equal(b.blockedSubnet, f.CIDRs) {
		t.Fatalf("drains %d, roots %d, refusals %v, legacy %v", drains, len(a.responses()), a.refusedVia, b.blockedSubnet)
	}
}

func TestCrawlReaderReplacementRetainsMixedHistory(t *testing.T) {
	t.Cleanup(ResetWebPeersForTest())
	withHTTPRewrite(t, activeRewrite)
	a, _ := withCrawlAdmission(t)
	b := withBlocker(t)
	withChallengeList(t, nil)
	f := crawlFinding([]string{"198.51.100.0/24"}, "198.51.100.1")
	c := &f.SprayConstituents[0]
	c.Attribution = admission.AttributionTrustedHTTPChain
	webPeers.observe(c.LastSeen, netip.MustParseAddr(c.Address), PeerDirect)
	SetWebPeerDrain(func(time.Duration) bool {
		SetWebPeerDrain(func(time.Duration) bool { return true })
		return true
	})
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
	if !slices.Equal(b.blockedSubnet, f.CIDRs) || len(a.responses()) != 0 || len(a.refusedVia) != 1 {
		t.Fatalf("legacy %v, submissions %v, refusals %v", b.blockedSubnet, a.responses(), a.refusedVia)
	}
}

func TestCrawlPartialForwardedLineOnPeerTimeout(t *testing.T) {
	t.Cleanup(ResetWebPeersForTest())
	withHTTPRewrite(t, activeRewrite)
	prev := CurrentASNLookup()
	t.Cleanup(func() { SetASNLookup(prev) })
	SetASNLookup(func(string) (uint, string) { return 64496, "DocNet" })
	a, _ := withCrawlAdmission(t)
	b := withBlocker(t)
	withChallengeList(t, nil)
	cfg := liveAutoBlockConfig(t)
	cfg.Thresholds.HTTPASNCrawlMinIPs = 1
	f := crawlFinding([]string{"198.51.100.0/24", "203.0.113.0/24"})
	s := newDomlogStatsAt(f.Timestamp)
	at := f.Timestamp.Add(-15 * time.Minute)
	rec := accessLogRecord{Time: at, Account: "shop", Domain: "shop.example", Method: "GET", URI: "/?s=item"}
	for _, ip := range []string{"198.51.100.1", "203.0.113.1"} {
		s.observeASNCrawl(ip, rec, cfg, scanRecord{}, false)
	}
	f.SprayConstituents = s.asnCrawlConstituents("shop", s.asnCrawl["shop"].byASN[64496], f.CIDRs, cfg)
	drains := 0
	SetWebPeerDrain(func(time.Duration) bool {
		drains++
		webPeers.observe(at.Add(-webPeerWindow), netip.MustParseAddr("198.51.100.1"), PeerDirect)
		webPeers.observe(at.Add(webPeerSkew+time.Second), netip.MustParseAddr("203.0.113.1"), PeerDirect)
		return false
	})
	AutoBlockIPs(cfg, []alert.Finding{f})
	if drains != 1 || len(a.responses()) != 0 || len(a.refusedVia) != 2 || !slices.Equal(b.blockedSubnet, f.CIDRs[:1]) {
		t.Fatalf("drains %d, roots %d, refusals %v, legacy %v", drains, len(a.responses()), a.refusedVia, b.blockedSubnet)
	}
}

// Incomplete requests can show that a client also connected directly.
// Neither the mixed address nor a direct visit in the index mints a root.
func TestCrawlPartialDirectHistoryBesideForwardedClient(t *testing.T) {
	t.Cleanup(ResetWebPeersForTest())
	withHTTPRewrite(t, activeRewrite)
	prev := CurrentASNLookup()
	t.Cleanup(func() { SetASNLookup(prev) })
	SetASNLookup(func(string) (uint, string) { return 64496, "DocNet" })
	a, _ := withCrawlAdmission(t)
	b := withBlocker(t)
	withChallengeList(t, nil)
	cfg := liveAutoBlockConfig(t)
	cfg.Thresholds.HTTPASNCrawlMinIPs = 1
	f := crawlFinding([]string{"198.51.100.0/24", "203.0.113.0/24", "192.0.2.0/24"})
	s := newDomlogStatsAt(f.Timestamp)
	rec := accessLogRecord{Time: f.Timestamp.Add(-time.Minute), Account: "shop", Domain: "shop.example", Method: "GET", URI: "/?s=item"}
	for _, ip := range []string{"198.51.100.1", "203.0.113.1", "192.0.2.1", "198.51.100.2"} {
		s.observeASNCrawl(ip, rec, cfg, scanRecord{}, false)
	}
	s.seenDirect = map[string]bool{"198.51.100.2": true}
	for _, ip := range []string{"203.0.113.2", "192.0.2.2"} {
		s.observeASNCrawl(ip, rec, cfg, scanRecord{}, true)
	}
	webPeers.observe(rec.Time, netip.MustParseAddr("203.0.113.2"), PeerDirect)
	f.SprayConstituents = s.asnCrawlConstituents("shop", s.asnCrawl["shop"].byASN[64496], f.CIDRs, cfg)
	SetWebPeerDrain(func(time.Duration) bool { return false })
	AutoBlockIPs(cfg, []alert.Finding{f})
	if !slices.Equal(b.blockedSubnet, f.CIDRs[:2]) || len(a.responses()) != 0 {
		t.Fatalf("legacy %v, roots %d, want only the range without direct history withheld and no roots", b.blockedSubnet, len(a.responses()))
	}
}

// A client seen only through a trusted proxy protects its crawl range only
// when no address in the range connected directly: by supplying evidence,
// by being seen both ways, or by a direct visit the peer index already
// holds, even after a timed-out read. A known edge always protects the
// range. Unverified crawlers with no direct history do not count.
func TestCrawlProxiedClientProtectsOnlyRangeWithoutDirectVisit(t *testing.T) {
	forwarded := func(_ *testing.T, c *alert.SprayConstituent) {
		c.Attribution = admission.AttributionTrustedHTTPChain
	}
	proxied := func(_ *testing.T, c *alert.SprayConstituent) {
		webPeers.observe(c.LastSeen, netip.MustParseAddr(c.Address), PeerProxied)
	}
	edge := func(t *testing.T, c *alert.SprayConstituent) {
		withKnownProxyPrefixes(t, c.Address+"/32")
	}
	direct := func(_ *testing.T, c *alert.SprayConstituent) {
		webPeers.observe(c.LastSeen, netip.MustParseAddr(c.Address), PeerDirect)
	}
	mixed := func(t *testing.T, c *alert.SprayConstituent) {
		direct(t, c)
		proxied(t, c)
	}
	unverified := func(*testing.T, *alert.SprayConstituent) {}
	// The scan saw the address both directly and through the proxy.
	seenBothWays := func(_ *testing.T, c *alert.SprayConstituent) {
		c.Attribution = admission.AttributionUnknown
	}
	newestDirect := func(t *testing.T, c *alert.SprayConstituent) {
		if c.Address == "198.51.100.3" {
			direct(t, c)
		}
	}
	// An edge also seen as a forwarded client gets no refusal as an edge
	// from minting; the range check alone protects the range.
	mixedEdge := func(t *testing.T, c *alert.SprayConstituent) {
		edge(t, c)
		c.Attribution = admission.AttributionUnknown
	}
	for _, tc := range []struct {
		name           string
		oldest, others func(*testing.T, *alert.SprayConstituent)
		timeout        bool
		roots          int
		held           bool
	}{
		{"forwarded beside direct crawlers", forwarded, direct, false, 2, false},
		{"forwarded beside one direct crawler", forwarded, newestDirect, false, 1, false},
		{"peer log proxied beside direct crawlers", proxied, direct, false, 2, false},
		{"only proxied clients", forwarded, proxied, false, 0, true},
		{"edge beside direct crawlers", edge, direct, false, 2, true},
		{"mixed edge beside direct crawlers", mixedEdge, direct, false, 2, true},
		{"forwarded beside indexed direct crawlers after a timed-out read", forwarded, direct, true, 0, false},
		{"forwarded beside crawlers without direct history after a timed-out read", forwarded, unverified, true, 0, true},
		{"forwarded beside crawlers mixed in the peer log", forwarded, mixed, false, 0, false},
		{"peer log proxied beside crawlers mixed in the peer log", proxied, mixed, false, 0, false},
		{"forwarded beside crawlers seen both ways", forwarded, seenBothWays, false, 0, false},
	} {
		for _, executes := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/executes=%v", tc.name, executes), func(t *testing.T) {
				t.Cleanup(ResetWebPeersForTest())
				withHTTPRewrite(t, activeRewrite)
				a, _ := withCrawlAdmission(t)
				a.executes = true
				if !executes {
					a.entries = []admission.Entry{admission.EntryScan}
				}
				b := withBlocker(t)
				withChallengeList(t, nil)
				f := crawlFinding([]string{"198.51.100.0/24"}, "198.51.100.1", "198.51.100.2", "198.51.100.3")
				tc.oldest(t, &f.SprayConstituents[0])
				for i := 1; i < len(f.SprayConstituents); i++ {
					tc.others(t, &f.SprayConstituents[i])
				}
				SetWebPeerDrain(func(time.Duration) bool { return !tc.timeout })
				AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
				// Legacy applies an unprotected range admission did not take.
				var wantLegacy []string
				if !tc.held && (!executes || tc.roots == 0) {
					wantLegacy = f.CIDRs
				}
				got := a.responses()
				if !slices.Equal(b.blockedSubnet, wantLegacy) || len(got) != tc.roots {
					t.Fatalf("legacy %v, roots %d; want legacy %v, roots %d", b.blockedSubnet, len(got), wantLegacy, tc.roots)
				}
				for _, call := range got {
					if live := !call.preview; live != (executes && !tc.held) {
						t.Fatalf("response %+v, want live=%v", call, executes && !tc.held)
					}
				}
			})
		}
	}
}

// A reload can name an edge after the range check. Minting then refuses it
// as an edge, which still protects the range beside crawlers with evidence.
func TestCrawlEdgeNamedByReloadDuringMintProtectsRange(t *testing.T) {
	t.Cleanup(ResetWebPeersForTest())
	withHTTPRewrite(t, activeRewrite)
	withKnownProxyPrefixes(t)
	SetASNLookup(func(ip string) (uint, string) {
		if ip == "198.51.100.1" {
			return 64497, "Edge"
		}
		return 64496, "DocNet"
	})
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	config.SetActive(&config.Config{})
	a, _ := withCrawlAdmission(t)
	b := withBlocker(t)
	withChallengeList(t, nil)
	f := crawlFinding([]string{"198.51.100.0/24"}, "198.51.100.1", "198.51.100.2", "198.51.100.3")
	for _, c := range f.SprayConstituents {
		webPeers.observe(c.LastSeen, netip.MustParseAddr(c.Address), PeerDirect)
	}
	mint := a.mintCrawl
	a.mintCrawl = func(root alert.Finding, peers ...*WebPeerBatch) (admission.Evidence, error) {
		reload := &config.Config{}
		reload.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64497}
		config.SetActive(reload)
		return mint(root, peers...)
	}
	AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
	if len(b.blockedSubnet) != 0 || len(a.responses()) != 2 || !slices.Equal(a.refusedVia, []admission.Entry{admission.EntryASNCrawl}) {
		t.Fatalf("legacy %v, roots %d, refusals %v; want the edge to withhold the range", b.blockedSubnet, len(a.responses()), a.refusedVia)
	}
}

// Clients seen only through a trusted proxy can fill a range's newest
// addresses after its direct crawlers. The finding still carries the
// newest address a line showed connecting directly, unless the peer log
// shows it only behind a proxy, so the clients cannot shield the range.
func TestCrawlCarriesDirectCrawlerPastProxiedClients(t *testing.T) {
	for _, tc := range []struct {
		name                                string
		crawlers                            int
		mixed, rewrite, decoy, forged, edge bool
		carried, held                       bool
	}{
		{"no direct crawler", 0, false, false, false, false, false, false, true},
		{"direct crawlers", 2, false, false, false, false, false, true, false},
		{"crawlers seen both ways", 2, true, false, false, false, false, true, false},
		{"no direct crawler on a peer-log host", 0, false, true, false, false, false, false, true},
		{"direct crawlers on a peer-log host", 2, false, true, false, false, false, true, false},
		{"direct crawlers behind clients the peer log shows proxied", 2, false, true, true, false, false, true, false},
		{"direct crawlers behind a client the peer log shows forged", 2, false, true, false, true, false, true, false},
		{"direct crawlers behind an edge", 2, false, false, false, false, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(ResetWebPeersForTest())
			if tc.rewrite {
				withHTTPRewrite(t, activeRewrite)
			}
			a, _ := withCrawlAdmission(t)
			b := withBlocker(t)
			withChallengeList(t, nil)
			cfg := liveAutoBlockConfig(t)
			f := crawlFinding([]string{"198.51.100.0/24"})
			s := newDomlogStatsAt(f.Timestamp)
			asn := &asnCrawlASN{ips: map[string]scanRecord{}}
			n := 0
			add := func(kind admission.Attribution) (string, time.Time) {
				n++
				ip := fmt.Sprintf("198.51.100.%d", n)
				at := f.Timestamp.Add(time.Duration(n-200) * time.Second)
				asn.ips[ip] = scanRecord{stream: "domlog", cursor: "crawl-" + ip, at: at, kind: kind}
				if kind != admission.AttributionHTTPPeer {
					s.markForwarded(asnCrawlForwardKey("shop"), ip, false)
				}
				return ip, at
			}
			var newestCrawler string
			for range tc.crawlers {
				if tc.mixed {
					ip, _ := add(admission.AttributionUnknown)
					if s.seenDirect == nil {
						s.seenDirect = map[string]bool{}
					}
					s.seenDirect[ip] = true
					newestCrawler = ip
					continue
				}
				ip, at := add(admission.AttributionHTTPPeer)
				webPeers.observe(at, netip.MustParseAddr(ip), PeerDirect)
				newestCrawler = ip
			}
			if tc.decoy {
				// Two, so one remains after the proxied pick.
				for range 2 {
					ip, at := add(admission.AttributionHTTPPeer)
					webPeers.observe(at, netip.MustParseAddr(ip), PeerProxied)
				}
			}
			if tc.forged {
				ip, at := add(admission.AttributionHTTPPeer)
				webPeers.observe(at, netip.MustParseAddr(ip), PeerForged)
			}
			if tc.edge {
				// A forwarded edge: the scan has every other pick before
				// it reaches the direct crawlers.
				ip, _ := add(admission.AttributionUnknown)
				withKnownProxyPrefixes(t, ip+"/32")
			}
			for range 4*admission.MaxRoots + 2 {
				add(admission.AttributionUnknown)
			}
			f.SprayConstituents = s.asnCrawlConstituents("shop", asn, f.CIDRs, cfg)
			carried := slices.ContainsFunc(f.SprayConstituents, func(c alert.SprayConstituent) bool { return c.Address == newestCrawler })
			if carried != tc.carried {
				t.Fatalf("finding carries the newest direct crawler: %v, want %v", carried, tc.carried)
			}
			AutoBlockIPs(cfg, []alert.Finding{f})
			if held := len(b.blockedSubnet) == 0; held != tc.held {
				t.Fatalf("legacy %v, roots %d, want held=%v", b.blockedSubnet, len(a.responses()), tc.held)
			}
		})
	}
}

// A proxy line that made room for others still holds a crawl range: it
// may be the only sign that the range rests on forwarded addresses. A
// dropped line cannot say whether a proxy or a forging peer wrote it, so
// a dropped forged line holds too. Direct visits and unsettled reads keep
// their usual rules.
func TestCrawlDroppedRelayedLineHoldsRange(t *testing.T) {
	for _, tc := range []struct {
		name                             string
		class                            PeerVerdict
		direct, forwarded, timeout, hold bool
	}{
		{name: "dropped proxy", class: PeerProxied, hold: true},
		{name: "dropped forgery", class: PeerForged, hold: true},
		{name: "dropped proxy beside direct", class: PeerProxied, direct: true},
		{name: "dropped proxy on failed read", class: PeerProxied, timeout: true},
		{name: "dropped direct beside proxy", class: PeerDirect, hold: true},
		{name: "dropped direct beside forward", class: PeerDirect, forwarded: true, hold: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withWebPeers(t, 1)
			withHTTPRewrite(t, activeRewrite)
			a, _ := withCrawlAdmission(t)
			b := withBlocker(t)
			withChallengeList(t, nil)
			f := crawlFinding([]string{"198.51.100.0/24"}, "198.51.100.1")
			c := &f.SprayConstituents[0]
			client := netip.MustParseAddr(c.Address)
			if tc.forwarded {
				c.Attribution = admission.AttributionTrustedHTTPChain
			} else if tc.class == PeerDirect {
				webPeers.observe(c.LastSeen, client, PeerProxied)
			}
			if tc.direct {
				webPeers.observe(c.LastSeen, client, PeerDirect)
			}
			webPeers.observe(c.LastSeen, client, tc.class)
			webPeers.observe(f.Timestamp, netip.MustParseAddr("203.0.113.1"), tc.class)
			SetWebPeerDrain(func(time.Duration) bool { return !tc.timeout })
			AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
			var want []string
			if !tc.hold {
				want = f.CIDRs
			}
			if !slices.Equal(b.blockedSubnet, want) || len(a.responses()) != 0 || len(a.refusedVia) != 1 {
				t.Fatalf("legacy %v, roots %d, refusals %v, want legacy %v and one refusal", b.blockedSubnet, len(a.responses()), a.refusedVia, want)
			}
		})
	}
}
