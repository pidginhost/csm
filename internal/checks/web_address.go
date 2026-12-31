package checks

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
)

// WebAddress keeps only the facts needed to check an address off the
// alert path. A reload can require a peer read but cannot waive one.
type WebAddress struct {
	ip, check            string
	at, seenAt, queuedAt time.Time
	kind                 admission.Attribution
	producer             admission.ProducerID
	rewrite              *HTTPRewrite
	trusted              []string
	proxyASNs            []uint
}

func WebAddressFor(f alert.Finding) WebAddress {
	w := WebAddress{ip: f.SourceIP, check: f.Check, at: f.Observation.ObservedAt, seenAt: f.Timestamp, queuedAt: webPeerClock(),
		kind: f.Attribution, producer: admission.ProducerID(f.Observation.Producer)}
	// HTTP checks remain web traffic when a scan or replay has lost the
	// request. Only an observed HTTP peer can be matched to the peer log.
	if w.kind != admission.AttributionHTTPPeer && checkpolicy.ResponsePolicyFor(f.Check).Evidence == admission.FamilyHTTP {
		w.kind = admission.AttributionTrustedHTTPChain
	}
	if mayRelayRequest(w.check, w.kind, string(w.producer)) {
		w.proxyASNs = proxyASNs(config.Active())
	}
	// Published settings are immutable. Keep the original trust decision's
	// inputs so only the worker needs to enumerate the host's interfaces.
	if webServerAddress(w.kind, w.producer) {
		w.rewrite = httpRewrite.Load()
		if w.rewrite != nil && w.rewrite.RealIP != nil {
			w.trusted = webTrustedProxies(config.Active())
		}
	}
	return w
}

// MayRewrite reports whether the original server settings require the
// worker to verify the address before preparing admission evidence.
func (w WebAddress) MayRewrite() bool {
	return webServerAddress(w.kind, w.producer) && (w.rewrite == nil || w.rewrite.State != RewriteNone)
}

// PrepareQueuedRoot runs on the alert hook. Leave both network lookups
// and peer log reads to Verify, including if policy changes mid-mint.
func (w WebAddress) PrepareQueuedRoot(f alert.Finding) (admission.Evidence, error) {
	if w.MayRewrite() {
		return admission.Evidence{}, nil
	}
	return PrepareAdmissionRoot(f, &WebPeerBatch{networks: proxyNetworks{}, recheck: true})
}

// NeedsPeerLog checks both the queued settings and the live ones. A reload
// that starts trusting a proxy cannot vouch for earlier requests.
func (w WebAddress) NeedsPeerLog() bool {
	if !webServerAddress(w.kind, w.producer) {
		return false
	}
	if w.rewrite.needsPeerLog(w.trusted) {
		return true
	}
	current, trusted := httpRewrite.Load(), webTrustedProxies(config.Active())
	if current == w.rewrite && slices.Equal(w.trusted, trusted) {
		return false
	}
	return current.needsPeerLog(trusted)
}

// WebPeerReads shares a settled read, including a timeout, across a single
// worker's backlog. Later findings need a read covering their flush time.
type WebPeerReads struct {
	batch   *WebPeerBatch
	through time.Time
}

func (r *WebPeerReads) batchFor(w WebAddress) *WebPeerBatch {
	if b := r.batch; b != nil && !w.queuedAt.After(r.through) && !w.seenAt.After(b.latest) {
		return b
	}
	// Limit reuse to work already queued when the read began. Older
	// findings have settled and can share an immediate read.
	r.through = webPeerClock()
	latest := r.through.Add(-webPeerSettle)
	if w.seenAt.After(latest) {
		latest = r.through
	}
	r.batch = &WebPeerBatch{latest: latest}
	return r.batch
}

// Verify returns the settled batch so central admission can use the same
// read. A nil batch means this address needed no peer log.
func (w WebAddress) Verify(reads *WebPeerReads) (*WebPeerBatch, error) {
	if mayRelayRequest(w.check, w.kind, string(w.producer)) {
		asns := proxyASNs(config.Active())
		if len(w.proxyASNs) != 0 && !slices.Equal(w.proxyASNs, asns) {
			asns = slices.Concat(w.proxyASNs, asns)
		}
		if proxy, known := proxyNetworks(nil).peer(w.ip, asns); proxy || !known {
			return nil, proxyPeerRefusal()
		}
	}
	if !w.NeedsPeerLog() {
		return nil, nil
	}
	client, err := netip.ParseAddr(strings.TrimSpace(w.ip))
	if err != nil || w.kind != admission.AttributionHTTPPeer || w.producer == "" {
		return nil, peerRefusal(PeerUnknown)
	}
	b := reads.batchFor(w)
	v, verified := b.reportVerdict(client, w.at, w.seenAt)
	if !verified {
		return b, peerRefusal(v)
	}
	return b, nil
}

// UnverifiedWebAddress checks an individual finding for reporting or central confirmation.
func UnverifiedWebAddress(f alert.Finding) error {
	_, err := WebAddressFor(f).Verify(new(WebPeerReads))
	return err
}
