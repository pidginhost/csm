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
	v := b.read(client, at, seenAt)
	if v == PeerProxied && !webPeerProxiedOnly(client, at) {
		// A crawl client also seen connecting itself is unverified.
		return PeerUnknown
	}
	return v
}

func (b *WebPeerBatch) read(client netip.Addr, at, seenAt time.Time) PeerVerdict {
	if v := WebPeerVerdict(client, at); v == PeerForged || v == PeerProxied {
		return v
	}
	if seenAt.IsZero() || seenAt.After(b.latest) {
		return PeerUnknown
	}
	b.once.Do(b.drain)
	if !b.drained {
		// Even a partial read can establish a refusal.
		if v := WebPeerVerdict(client, at); v == PeerForged || v == PeerProxied {
			return v
		}
		return PeerUnknown
	}
	return drainedWebPeerVerdict(client, at, b.version)
}

// A forwarded address can lack a stable cursor or get a rewrite refusal
// before the mint reaches the chain check. Keep its veto independently.
// Only the newest observations and one older example of each refusal
// need a mint. The input is a private copy in newest-first order.
func (b *WebPeerBatch) crawlMintCandidates(in []alert.SprayConstituent, seenAt time.Time) ([]alert.SprayConstituent, bool) {
	const limit = 4 * admission.MaxRoots
	out := in[:min(len(in), limit)]
	checkPeers := len(in) > limit && needsWebPeerLog()
	cfg := config.Active()
	edge, chained := false, false
	for i, c := range in {
		isEdge := !edge && KnownProxyPeer(c.Address, cfg)
		isChained := !chained && c.Attribution == admission.AttributionTrustedHTTPChain
		if checkPeers && !chained && !isChained && i >= limit {
			client, _ := netip.ParseAddr(c.Address) // constituentsIn parsed it.
			isChained = b.verdict(client, c.Observation.ObservedAt, seenAt) == PeerProxied
		}
		if i >= limit && (isChained || isEdge) {
			out = append(out, c)
		}
		chained, edge = chained || isChained, edge || isEdge
		if chained && edge {
			break
		}
	}
	return out, edge || chained
}
