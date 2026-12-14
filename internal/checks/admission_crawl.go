package checks

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// WebPeerBatch shares a single settled read across the crawl ranges of
// one autoblock cycle. Each observation still needs its own verdict.
type WebPeerBatch struct {
	latest   time.Time
	required atomic.Bool
	once     sync.Once
	version  uint64
	drained  bool
}

func crawlPeerBatch(findings []alert.Finding) *WebPeerBatch {
	b := new(WebPeerBatch)
	now := webPeerClock()
	for i := range findings {
		f := &findings[i]
		if !f.AutoIPResponseEvaluated && f.Severity == alert.Critical && ResponsePolicyFor(f.Check).Subnet == admission.EntryASNCrawl &&
			f.Timestamp.After(b.latest) && !f.Timestamp.After(now) {
			b.latest = f.Timestamp
		}
	}
	return b
}

func (b *WebPeerBatch) drain() {
	drain, version := currentWebPeerDrain()
	if drain == nil {
		return
	}
	// A single read starting after the newest finding has settled
	// covers all earlier findings. A timeout is shared as well.
	now := webPeerClock()
	if b.latest.After(now) {
		return
	}
	if wait := b.latest.Add(webPeerSettle).Sub(now); wait > 0 {
		defer observeWebPeerSettle(time.Now())
		webPeerSleep(wait)
	}
	b.version, b.drained = version, drain(webPeerDrainTimeout)
}

func (b *WebPeerBatch) verdict(client netip.Addr, at, seenAt time.Time) PeerVerdict {
	if b == nil {
		return settledWebPeerVerdict(client, at, seenAt)
	}
	return b.read(client, at, seenAt).verdict
}

type crawlPeerResult struct {
	verdict     PeerVerdict
	mayBeDirect bool
}

func (b *WebPeerBatch) read(client netip.Addr, at, seenAt time.Time) crawlPeerResult {
	// Even a cached proxy line needs the settled read. A direct line
	// still waiting to be flushed would make this client mixed.
	covered := !seenAt.IsZero() && !seenAt.After(b.latest)
	if covered {
		b.once.Do(b.drain)
	}
	webPeerDrainMu.Lock()
	defer webPeerDrainMu.Unlock()
	result := webPeers.crawlPeer(client, at)
	if !covered || !b.drained || b.version != webPeerDrainVersion {
		// An unsettled reader cannot verify a client. Direct visits
		// already in the index still rule out a proxy-only client.
		result.verdict = PeerUnknown
	}
	return result
}

// Check the range independently of minting. The owner can be unavailable
// before it reaches evidence validation. A timed-out read holds no range
// by itself: a stalled reader must not switch off crawl range blocks.
func (b *WebPeerBatch) crawlMintCandidates(in []alert.SprayConstituent, seenAt time.Time) (out []alert.SprayConstituent, edgeHold, proxyHold, direct bool) {
	return selectCrawlConstituents(in, config.Active(), b, seenAt)
}

// Beyond the newest addresses it keeps the newest of each kind: a known
// edge, a forwarded-only client, a client the peer log shows only behind
// a proxy, and an address a line showed connecting itself. The scan
// consults the current index only for these picks. At response time the
// batch checks all carried clients after one shared wait. Both callers
// supply a private slice sorted newest first. The holds report a known edge and a client seen only through a trusted
// proxy anywhere in the range. direct reports an address that connected
// to this host itself without supplying evidence: the scan saw it both
// directly and through a proxy, or the peer index holds a direct visit
// near its request. A minted root shows the same.
func selectCrawlConstituents(in []alert.SprayConstituent, cfg *config.Config, batch *WebPeerBatch, seenAt time.Time) (out []alert.SprayConstituent, edgeHold, proxyHold, direct bool) {
	out = in[:min(len(in), asnCrawlConstituentsPerCIDR)]
	if batch == nil && len(out) == len(in) {
		return out, false, false, false
	}
	checkPeers := batch.needsWebPeerLog()
	var edge, chained, proxied, sighted bool
	for i, c := range in {
		older := i >= asnCrawlConstituentsPerCIDR
		if !older && batch == nil {
			continue
		}
		// The scan marks an address seen both ways with no attribution.
		mixed := c.Attribution == admission.AttributionUnknown
		var peer crawlPeerResult
		checkClient := (!proxied || !sighted) && c.Attribution == admission.AttributionHTTPPeer
		checkChain := !chained && c.Attribution == admission.AttributionTrustedHTTPChain
		at := c.Observation.ObservedAt
		if checkChain && c.LastSeen.After(at) {
			// A partial forwarded line has a request time but no cursor.
			at = c.LastSeen
		}
		if checkPeers && (checkClient || checkChain) && !at.IsZero() {
			client, _ := netip.ParseAddr(c.Address) // Both callers checked CIDR membership.
			if batch == nil {
				peer = webPeers.crawlPeer(client, at)
			} else {
				peer = batch.read(client, at, seenAt)
			}
		}
		proxiedOnly := checkClient && peer.verdict == PeerProxied
		isEdge := !edge && KnownProxyPeer(c.Address, cfg)
		isChained := checkChain && !peer.mayBeDirect
		isProxied := !proxied && proxiedOnly
		// A line showed it connecting itself, and the peer log does not
		// show it only behind a proxy.
		isSighted := !sighted && (mixed || c.Attribution == admission.AttributionHTTPPeer) && !proxiedOnly
		edgeHold = edgeHold || isEdge
		proxyHold = proxyHold || isChained || proxiedOnly
		direct = direct || mixed || peer.mayBeDirect
		if older && (isEdge || isChained || isProxied || isSighted) {
			out = append(out, c)
			edge, chained = edge || isEdge, chained || isChained
			proxied, sighted = proxied || isProxied, sighted || isSighted
			if edge && chained && (proxied || !checkPeers) && sighted {
				break
			}
		}
	}
	return out, edgeHold, proxyHold, direct
}
