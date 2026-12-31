package checks

import (
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
)

// WebPeerBatch shares a single settled read across the crawl ranges of
// one autoblock cycle. Each observation still needs its own verdict.
type WebPeerBatch struct {
	networks proxyNetworks
	single   bool // share network data only, not the peer log read
	recheck  bool // a derived block always asks again before it acts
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
		if !f.AutoIPResponseEvaluated && f.Severity == alert.Critical && checkpolicy.ResponsePolicyFor(f.Check).Subnet == admission.EntryASNCrawl &&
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

// The scan consults the current index only for the extra picks. At
// response time the batch checks all carried clients after one shared
// wait. Both callers supply a private slice sorted newest first.
func selectCrawlConstituents(in []alert.SprayConstituent, cfg *config.Config, batch *WebPeerBatch, seenAt time.Time) (out []alert.SprayConstituent, edgeHold, proxyHold, direct bool) {
	out = in[:min(len(in), asnCrawlConstituentsPerCIDR)]
	if batch == nil && len(out) == len(in) {
		return out, false, false, false
	}
	checkPeers := batch.needsWebPeerLog()
	edge, chained, proxied, sighted, pending := -1, -1, -1, -1, -1
	for i, c := range in {
		older := i >= len(out)
		if !older && batch == nil {
			continue
		}
		checkClient := c.Attribution == admission.AttributionHTTPPeer && (proxied < 0 || sighted < 0)
		checkChain := c.Attribution == admission.AttributionTrustedHTTPChain && (chained < 0 || sighted < 0)
		var peer crawlPeerResult
		if checkPeers && (checkClient || checkChain) {
			peer = batch.crawlVisit(c, seenAt)
		}
		// A forwarded line can still name an address with a direct visit.
		// The scan marks an address seen both ways with no attribution.
		visited := c.Attribution == admission.AttributionUnknown || peer.mayBeDirect
		isEdge := edge < 0 && batch.mayBeKnownProxy(c.Address, cfg)
		forwardedOnly := checkChain && !peer.mayBeDirect
		proxiedOnly := checkClient && peer.verdict == PeerProxied
		edgeHold = edgeHold || isEdge
		proxyHold = proxyHold || forwardedOnly || proxiedOnly
		direct = direct || visited
		if !older {
			continue
		}
		if isEdge {
			edge = i
		}
		if chained < 0 && forwardedOnly {
			chained = i
		}
		if proxied < 0 && proxiedOnly {
			proxied = i
		}
		if sighted < 0 && (visited || checkClient && !checkPeers) {
			sighted = i
		}
		// An unverified peer may mint after the shared read. Keep it
		// only if no older address already proves a direct visit.
		if pending < 0 && checkClient && peer.verdict == PeerUnknown {
			pending = i
		}
		if edge >= 0 && chained >= 0 && (proxied >= 0 || !checkPeers) && sighted >= 0 {
			break
		}
	}
	if sighted < 0 {
		sighted = pending
	}
	// One address can fill several slots. Copy in order so the result
	// stays newest first and never overwrites an unread pick.
	picks := []int{edge, chained, proxied, sighted}
	slices.Sort(picks)
	for _, i := range slices.Compact(picks) {
		if i >= 0 {
			out = append(out, in[i])
		}
	}
	return out, edgeHold, proxyHold, direct
}

func (b *WebPeerBatch) crawlVisit(c alert.SprayConstituent, seenAt time.Time) crawlPeerResult {
	at := c.Observation.ObservedAt
	if c.LastSeen.After(at) {
		// A partial line has a request time but no cursor.
		at = c.LastSeen
	}
	if at.IsZero() {
		return crawlPeerResult{}
	}
	client, _ := netip.ParseAddr(c.Address) // Both callers checked CIDR membership.
	if b == nil {
		return webPeers.crawlPeer(client, at)
	}
	return b.read(client, at, seenAt)
}
