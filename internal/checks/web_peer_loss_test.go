package checks

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

// A delayed crawl must keep its proxy veto even when a newer observation
// has displaced the only record of the visit. A reader gap alone still
// supplies no evidence that a proxy visited.
func TestCrawlRelayedLossHistory(t *testing.T) {
	const ring = webPeerLossEpochs * webPeerLossEpoch
	client := netip.MustParseAddr("198.51.100.1")
	other := netip.MustParseAddr("203.0.113.1")
	next := netip.MustParseAddr("203.0.113.2")
	type line struct {
		offset time.Duration
		addr   netip.Addr
	}
	visit := line{0, client}
	later := line{2 * webPeerWindow, client}
	for _, tc := range []struct {
		name  string
		lines []line
	}{
		{"rotated filter", []line{visit, {ring, other}, {ring, next}}},
		{"late eviction", []line{{ring, other}, visit, {ring, next}}},
		{"replaced run", []line{visit, later}},
		{"late run", []line{later, visit}},
		{"reader gap", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withWebPeers(t, 1)
			withHTTPRewrite(t, activeRewrite)
			a, _ := withCrawlAdmission(t)
			b := withBlocker(t)
			withChallengeList(t, nil)
			f := crawlFinding([]string{"198.51.100.0/24"}, client.String())
			c := f.SprayConstituents[0]
			at := c.LastSeen.Add(-webPeerWindow)
			var wantLegacy []string
			if tc.lines == nil {
				MarkWebPeerLoss(at)
				wantLegacy = f.CIDRs
			}
			for _, l := range tc.lines {
				webPeers.observe(at.Add(l.offset), l.addr, PeerProxied)
			}
			if v := WebPeerVerdict(client, c.LastSeen); v != PeerUnknown {
				t.Fatalf("individual verdict = %v, want unknown", v)
			}
			AutoBlockIPs(liveAutoBlockConfig(t), []alert.Finding{f})
			if len(a.responses()) != 0 || len(a.refusedVia) != 1 || !slices.Equal(b.blockedSubnet, wantLegacy) {
				t.Fatalf("legacy %v, roots %d, refusals %v, want legacy %v", b.blockedSubnet, len(a.responses()), a.refusedVia, wantLegacy)
			}
		})
	}
}

func TestWebPeerRotationStopsAtLastLoss(t *testing.T) {
	withWebPeers(t, 1)
	const ring = webPeerLossEpochs * webPeerLossEpoch
	start := time.Unix(1800000000, 0)
	client := netip.MustParseAddr("192.0.2.1")
	other := netip.MustParseAddr("192.0.2.2")
	last := start.Add(webPeerLossEpoch - time.Second)
	webPeers.observe(last, client, PeerForged)
	webPeers.observe(start, other, PeerProxied)
	webPeers.observe(start.Add(ring), client, PeerProxied)
	webPeers.observe(start.Add(ring), other, PeerProxied)

	// The last loss in the retired filter was inserted first.
	end := last.Add(webPeerWindow)
	bystander := netip.MustParseAddr("192.0.2.3")
	webPeers.observe(end, bystander, PeerDirect)
	if got := WebPeerVerdict(bystander, end); got != PeerUnknown {
		t.Errorf("last covered second = %v, want unknown", got)
	}
	after := end.Add(time.Second)
	webPeers.observe(after, bystander, PeerDirect)
	if got := WebPeerVerdict(bystander, after); got != PeerDirect {
		t.Errorf("first uncovered second = %v, want direct", got)
	}
}

func TestWebPeerLossFiltersAllocateOnDemand(t *testing.T) {
	withWebPeers(t, 1)
	start := time.Unix(1800000000, 0)
	client := netip.MustParseAddr("2001:db8::1")
	other := netip.MustParseAddr("2001:db8::2")
	webPeers.observe(start, client, PeerDirect)
	webPeers.observe(start, other, PeerDirect)
	webPeers.observe(start, client, PeerProxied)
	var allocated []*uint64
	for i := 0; i <= 2*webPeerLossEpochs; i++ {
		var current []*uint64
		for _, bits := range webPeers.dropped.bits {
			if bits != nil {
				if len(bits) != 1<<17 || cap(bits) != len(bits) {
					t.Fatalf("filter size = %d/%d words, want 1 MiB", len(bits), cap(bits))
				}
				current = append(current, &bits[0])
			}
		}
		if len(current) != min(i, 12) {
			t.Fatalf("after %d evictions allocated %d filters", i, len(current))
		}
		if i == webPeerLossEpochs {
			allocated = current
		} else if i > webPeerLossEpochs && !slices.Equal(current, allocated) {
			t.Fatal("rotation did not reuse the original filters")
		}
		at := start.Add(time.Duration(i+1) * webPeerLossEpoch)
		webPeers.observe(at, other, PeerForged)
		client, other = other, client
	}
}

// A filter answers for its newest loss, not its first: a window that
// starts between two losses must still find the later one.
func TestWebPeerLossFilterKeepsNewestLoss(t *testing.T) {
	withWebPeers(t, 1)
	start := time.Unix(1800000000, 0)
	first := netip.MustParseAddr("192.0.2.1")
	forged := netip.MustParseAddr("192.0.2.2")
	next := netip.MustParseAddr("192.0.2.3")
	webPeers.observe(start.Add(time.Second), first, PeerProxied)
	webPeers.observe(start.Add(10*time.Minute), forged, PeerForged)
	webPeers.observe(start.Add(11*time.Minute), next, PeerProxied)
	at := start.Add(10*time.Minute + webPeerWindow)
	webPeers.observe(at, forged, PeerDirect)
	if got := WebPeerVerdict(forged, at); got != PeerUnknown {
		t.Fatalf("forged client after a later loss in the same filter = %v, want unknown", got)
	}
}
