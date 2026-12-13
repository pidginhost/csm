package checks

import (
	"net/netip"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// WebPeerBatch shares a single settled read across the crawl ranges of
// one autoblock cycle. Each observation still needs its own verdict.
type WebPeerBatch struct {
	latest  time.Time
	once    sync.Once
	version uint64
	drained bool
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
	if seenAt.IsZero() || seenAt.After(b.latest) {
		return crawlPeerResult{}
	}
	// Even a cached proxy line needs the settled read. A direct line
	// still waiting to be flushed would make this client mixed.
	b.once.Do(b.drain)
	if !b.drained {
		// A partial read verifies no client, but a direct visit it did
		// read still shows a forwarded client mixed.
		return crawlPeerResult{mayBeDirect: webPeers.crawlPeer(client, at).mayBeDirect}
	}
	webPeerDrainMu.Lock()
	defer webPeerDrainMu.Unlock()
	if b.version != webPeerDrainVersion {
		return crawlPeerResult{}
	}
	return webPeers.crawlPeer(client, at)
}

// Check the range independently of minting. The owner can be unavailable
// before it reaches evidence validation. A timed-out read holds no range
// by itself: a stalled reader must not switch off crawl range blocks.
func (b *WebPeerBatch) crawlMintCandidates(in []alert.SprayConstituent, seenAt time.Time) ([]alert.SprayConstituent, bool) {
	return selectCrawlConstituents(in, config.Active(), b, seenAt)
}

// The scan consults the current index only for the extra picks. At
// response time the batch checks all carried clients after one shared
// wait. Both callers supply a private slice sorted newest first.
func selectCrawlConstituents(in []alert.SprayConstituent, cfg *config.Config, batch *WebPeerBatch, seenAt time.Time) ([]alert.SprayConstituent, bool) {
	out := in[:min(len(in), asnCrawlConstituentsPerCIDR)]
	if batch == nil && len(out) == len(in) {
		return out, false
	}
	checkPeers := needsWebPeerLog()
	var edge, chained, proxied, hold bool
	for i, c := range in {
		older := i >= asnCrawlConstituentsPerCIDR
		if !older && batch == nil {
			continue
		}
		var peer crawlPeerResult
		checkClient := !proxied && c.Attribution == admission.AttributionHTTPPeer
		checkChain := !chained && c.Attribution == admission.AttributionTrustedHTTPChain
		if checkPeers && (checkClient || checkChain) && !c.Observation.ObservedAt.IsZero() {
			client, _ := netip.ParseAddr(c.Address) // Both callers checked CIDR membership.
			if batch == nil {
				peer = webPeers.crawlPeer(client, c.Observation.ObservedAt)
			} else {
				peer = batch.read(client, c.Observation.ObservedAt, seenAt)
			}
		}
		isEdge := !edge && KnownProxyPeer(c.Address, cfg)
		isChained := checkChain && !peer.mayBeDirect
		isProxied := checkClient && peer.verdict == PeerProxied
		pick := isEdge || isChained || isProxied
		hold = hold || pick
		if older && pick {
			out = append(out, c)
			edge, chained, proxied = edge || isEdge, chained || isChained, proxied || isProxied
			if edge && chained && (proxied || !checkPeers) {
				break
			}
		}
	}
	return out, hold
}
