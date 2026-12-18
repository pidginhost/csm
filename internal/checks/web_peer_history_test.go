package checks

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

// A peer line carries no fraction of a second. A relay at the lower
// boundary can still fall inside a finer-grained error log's window.
func TestWebPeerHistoryRefusalBoundary(t *testing.T) {
	client := netip.MustParseAddr("203.0.113.10")
	other := netip.MustParseAddr("203.0.113.11")
	start := time.Unix(1795200000, 0)
	at := start.Add(webPeerWindow)
	for _, class := range []PeerVerdict{PeerForged, PeerProxied} {
		for _, action := range []string{"kept", "pruned", "evicted", "replaced"} {
			t.Run(class.String()+"/"+action, func(t *testing.T) {
				withWebPeers(t, 1)
				webPeers.observe(start, client, class)
				webPeers.observe(at, client, PeerDirect)
				webPeers.observe(at.Add(time.Second), client, PeerDirect)
				later := start.Add(webPeerRetention + time.Minute)
				webPeers.observe(later, client, PeerDirect)
				want := PeerUnknown
				switch action {
				case "kept":
					want = class
				case "pruned":
					webPeers.pruneLocked()
				case "evicted":
					webPeers.observe(later, other, class)
				case "replaced":
					webPeers.observe(later, client, class)
				}
				if got := WebPeerVerdict(client, at.Add(500*time.Millisecond)); got != want {
					t.Errorf("last covered second = %v, want %v", got, want)
				}
				if got := WebPeerVerdict(client, at.Add(time.Second)); got != PeerDirect {
					t.Errorf("next second = %v, want direct", got)
				}
			})
		}
	}
}

// The two histories bound the number of runs independently. Widely spaced
// visits can displace a crawl run while the request's own run survives.
func TestWebPeerHistoryDelayedCrawl(t *testing.T) {
	prev := config.Active()
	t.Cleanup(func() { config.SetActive(prev) })
	config.SetActive(&config.Config{})
	x := newWebPeerIndex()
	client := netip.MustParseAddr("203.0.113.12")
	at := time.Unix(1795200000, 0)
	for i := 0; i <= crawlRunLimit(); i++ {
		x.observe(at.Add(time.Duration(i)*70*time.Minute), client, PeerDirect)
	}
	if got := x.crawlPeer(client, at); got.verdict != PeerDirect || !got.mayBeDirect {
		t.Errorf("direct visit = %+v, want direct in both lookups", got)
	}
	x.observe(at, client, PeerProxied)
	if got := x.crawlPeer(client, at); got.verdict != PeerUnknown || !got.mayBeDirect {
		t.Errorf("mixed visit = %+v, want unknown with direct visit", got)
	}
	if got := x.crawlPeer(client, at.Add(webPeerWindow+time.Second)); got.mayBeDirect {
		t.Error("visit outside the crawl window counted as direct")
	}
}

// A later visit already in the index cannot replace the settled read for
// an earlier request. Its relay may still be waiting for a flush.
func TestWebPeerHistoryWaitsForRelay(t *testing.T) {
	for _, class := range []PeerVerdict{PeerForged, PeerProxied} {
		t.Run(class.String(), func(t *testing.T) {
			withWebPeers(t, 1)
			client := netip.MustParseAddr("203.0.113.13")
			at := time.Unix(1795200000, 0)
			seen := at.Add(10 * time.Minute)
			webPeers.observe(at, client, PeerDirect)
			webPeers.observe(seen, client, PeerDirect)
			now := seen
			webPeerClock = func() time.Time { return now }
			webPeerSleep = func(d time.Duration) { now = now.Add(d) }
			SetWebPeerDrain(func(time.Duration) bool {
				if !now.Before(seen.Add(webPeerSettle)) {
					webPeers.observe(at, client, class)
				}
				return true
			})
			if got := settledWebPeerVerdict(client, at, seen); got != class {
				t.Fatalf("settled verdict = %v, want %v", got, class)
			}
		})
	}
}

func TestWebPeerHistoryBridgeAtCapacity(t *testing.T) {
	withWebPeers(t, 16)
	start := time.Unix(1795200000, 0)
	const step = 2 * webPeerSkew
	for i := range 2 * webPeerMaxClients {
		client := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(i)})
		for j := webPeerDirectRuns - 1; j >= 0; j-- {
			webPeers.observe(start.Add(time.Duration(j)*step), client, PeerDirect)
		}
		webPeers.observe(start.Add(-step), client, PeerDirect)
		// Join the second and third oldest runs, then fill the freed slot.
		webPeers.observe(start.Add(step+webPeerSkew), client, PeerDirect)
		webPeers.observe(start.Add(webPeerDirectRuns*step), client, PeerDirect)
	}
	if len(webPeers.direct) != webPeerMaxClients {
		t.Fatalf("kept %d clients, want %d", len(webPeers.direct), webPeerMaxClients)
	}
	var want []peerRun
	for j := webPeerDirectRuns; j > 2; j-- {
		at := start.Add(time.Duration(j) * step)
		want = append(want, peerRun{first: at, last: at})
	}
	want = append(want, peerRun{first: start.Add(step), last: start.Add(2 * step)}, peerRun{first: start, last: start})
	for addr, seen := range webPeers.direct {
		if !slices.Equal(seen.direct, want) || !seen.newest().Equal(want[0].last) {
			t.Fatalf("%v: runs = %v, want %v", addr, seen.direct, want)
		}
	}
}
