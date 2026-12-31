package checks

import (
	"hash/maphash"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/metrics"
)

// PeerVerdict is what the web peer log says about the requests a client
// address made: whether the web server logged it for a direct peer, for a
// client behind a trusted proxy, or for a peer that chose it.
type PeerVerdict uint8

const (
	// PeerUnknown: no peer log line for the address in the window, or the
	// index lost lines in it.
	PeerUnknown PeerVerdict = iota
	// PeerDirect: every line logged the address for its own connection.
	PeerDirect
	// PeerProxied: a trusted proxy or a known CDN edge forwarded it.
	PeerProxied
	// PeerForged: another peer, one this host must not trust for a
	// forwarded address, made the web server log it.
	PeerForged
	// peerEdge counts as proxied for admission. Only a trusted remote
	// proxy can also confirm the address to other hosts.
	peerEdge
)

func (v PeerVerdict) String() string {
	switch v {
	case PeerDirect:
		return "direct"
	case PeerProxied:
		return "proxied"
	case PeerForged:
		return "forged"
	}
	return "unknown"
}

const (
	// webPeerWindow is how far back a verdict reads the peer log.
	webPeerWindow = time.Hour
	// webPeerSkew lets a finding be judged a little before the lines it
	// rests on were read.
	webPeerSkew = 2 * time.Minute
	// webPeerDirectRuns is how many separate direct visits a client keeps.
	// A finding is judged up to a scan after its request, and a client that
	// came back in between must not erase that request's own line.
	webPeerDirectRuns = 8
	// webPeerRetention is how long a client outlives its newest line. A
	// finding is judged minutes after its lines while traffic keeps
	// arriving, so pruning keeps a second window: routine pruning then never
	// reaches a live verdict window, and the loss mark it leaves only covers
	// findings judged over a window late.
	webPeerRetention = 2 * webPeerWindow
	// webPeerPruneEvery amortizes pruning over observations, and
	// webPeerPruneInterval bounds how often a busy host sweeps every client.
	webPeerPruneEvery    = 4096
	webPeerPruneInterval = time.Minute
	// webPeerMaxLine bounds the line a parser reads.
	webPeerMaxLine = 512
	// webPeerSettle is how long after a finding's line was read the web
	// server may still hold the peer line it wrote for the same request:
	// LiteSpeed flushes its logs about once a second.
	webPeerSettle = 2 * time.Second
	// webPeerDrainTimeout bounds one read of the peer log to its end.
	webPeerDrainTimeout = 5 * time.Second
	// webPeerEvictSample is how many clients a full index compares to find
	// the one whose newest line is oldest.
	webPeerEvictSample = 8
	// Dropped relayed lines are remembered per quarter window of the newest
	// one, in filters that outlast retention. Each holds about 870000
	// addresses before one in a hundred others reads unknown with them,
	// and a verdict reads about five: a sustained flood past that rate
	// leaves a growing share of verdicts unknown.
	webPeerLossEpoch  = webPeerWindow / 4
	webPeerLossEpochs = 12
	webPeerLossBits   = 1 << 23
	webPeerLossProbes = 6
)

var (
	webPeerDrainMu      sync.Mutex
	webPeerDrainVersion uint64
	webPeerDrain        func(timeout time.Duration) bool
	webPeerTrust        func() bool
	webPeerSleep        = time.Sleep
	webPeerClock        = time.Now
)

// SetWebPeerDrain registers the reader that brings the peer index to the end
// of the peer log before it returns, or reports false when it cannot; nil
// when the daemon reads no peer log.
func SetWebPeerDrain(drain func(timeout time.Duration) bool) {
	webPeerDrainMu.Lock()
	defer webPeerDrainMu.Unlock()
	webPeerDrain = drain
	webPeerDrainVersion++
}

// SetWebPeerTrust registers whether the daemon currently trusts the peer
// log it reads; nil when it reads none. Once trusted, a reader keeps final
// refusals even if its log loses trust: losing evidence cannot authorize a block.
func SetWebPeerTrust(trust func() bool) {
	if trust != nil {
		current := trust
		var trusted atomic.Bool
		trusted.Store(current())
		trust = func() bool {
			if current() {
				trusted.Store(true)
			}
			return trusted.Load()
		}
	}
	webPeerDrainMu.Lock()
	defer webPeerDrainMu.Unlock()
	webPeerTrust = trust
}

// WebPeerLogActive reports that the daemon reads a peer log it has trusted:
// an address it cannot verify stays refused even after trust is revoked.
func WebPeerLogActive() bool {
	webPeerDrainMu.Lock()
	drain, trust := webPeerDrain, webPeerTrust
	webPeerDrainMu.Unlock()
	return drain != nil && trust != nil && trust()
}

func currentWebPeerDrain() (func(time.Duration) bool, uint64) {
	webPeerDrainMu.Lock()
	defer webPeerDrainMu.Unlock()
	return webPeerDrain, webPeerDrainVersion
}

// webPeerMaxClients bounds the distinct addresses each index map holds.
var webPeerMaxClients = 500000

// ParseWebPeerLine reads one peer log line, "<unix seconds> <vhost> <peer>
// <client>": the connection's peer, with or without a port, and the client
// address the web server logged. Both come back canonical and unmapped.
func ParseWebPeerLine(line string) (at time.Time, vhost string, peer, client netip.Addr, ok bool) {
	if len(line) > webPeerMaxLine {
		return
	}
	fields := strings.Fields(line)
	if len(fields) != 4 {
		return
	}
	secs, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || secs <= 0 {
		return
	}
	peer, okPeer := parseWebPeerAddr(fields[2], true)
	client, okClient := parseWebPeerAddr(fields[3], false)
	if !okPeer || !okClient {
		return time.Time{}, "", netip.Addr{}, netip.Addr{}, false
	}
	return time.Unix(secs, 0), fields[1], peer, client, true
}

// parseWebPeerAddr reads an address, with a port when withPort allows one.
func parseWebPeerAddr(s string, withPort bool) (netip.Addr, bool) {
	if withPort {
		if ap, err := netip.ParseAddrPort(s); err == nil {
			s = ap.Addr().String()
		} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			s = s[1 : len(s)-1]
		}
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// peerRun bounds observations of one class with no gap wider than its
// lookup window. Any lookup window overlapping it contains a line.
type peerRun struct{ first, last time.Time }

// add returns the latest discarded observation, if any. Disjoint runs cannot
// be joined: their empty gap could otherwise prove a client direct without data.
func (r *peerRun) add(at time.Time, span time.Duration) (lostThrough time.Time) {
	switch {
	case r.first.IsZero():
		r.first, r.last = at, at
	case at.After(r.last.Add(span)):
		lostThrough = r.last
		r.first, r.last = at, at
	case at.Before(r.first.Add(-span)):
		// Keep the newer run, but remember that older verdicts are incomplete.
		lostThrough = at
	case at.Before(r.first):
		r.first = at
	case at.After(r.last):
		r.last = at
	}
	return
}

// within reports whether the run overlaps [from, to].
func (r peerRun) within(from, to time.Time) bool {
	return !r.first.IsZero() && !r.first.After(to) && !r.last.Before(from)
}

type directSeen struct {
	// Disjoint runs, newest first. Only a run in a request's own window
	// certifies it as direct.
	direct []peerRun
	// A direct visit anywhere in the longer crawl window rules out a
	// proxy-only client. It cannot certify a later request as direct.
	crawlDirect []peerRun // Disjoint runs, newest first.
}

// relayedSeen holds the lines a proxy relayed or another peer forged for
// a client: the evidence that refuses a block.
type relayedSeen struct {
	proxied, forged peerRun
	lostThrough     time.Time
	// A proxied run can span gaps much wider than a request window.
	// Keep short runs for positive evidence, as for direct visits.
	trusted []peerRun
	// A shared edge or local proxy rules out confirmation for the full window.
	edge            peerRun
	edgeLostThrough time.Time
}

func (s *relayedSeen) newest() time.Time {
	t := s.lostThrough
	if s.proxied.last.After(t) {
		t = s.proxied.last
	}
	if s.forged.last.After(t) {
		t = s.forged.last
	}
	return t
}

func (s *directSeen) newest() time.Time { return s.direct[0].last }

// Each gap exceeds webPeerWindow. One run per started hour of crawl
// lookback, plus the peer retention period, covers delayed requests
// without keeping a growing history for a long-lived client.
func crawlRunLimit() int {
	minutes := config.DefaultHTTPASNCrawlWindowMin
	if cfg := config.Active(); cfg != nil && cfg.Thresholds.HTTPASNCrawlWindowMin > 0 {
		minutes = cfg.Thresholds.HTTPASNCrawlWindowMin
	}
	return int(webPeerRetention/webPeerWindow) + 1 + (minutes-1)/int(webPeerWindow/time.Minute)
}

// observeRun adds at to runs, disjoint and newest first, and keeps the
// newest limit of them. Both ends of each run are kept: a delayed request
// can predate every direct visit or lie in the gap between two older runs.
func observeRun(runs []peerRun, at time.Time, span time.Duration, limit int) []peerRun {
	i := 0
	for i < len(runs) && at.Before(runs[i].first.Add(-span)) {
		i++
	}
	if i < len(runs) && !at.After(runs[i].last.Add(span)) {
		runs[i].add(at, span)
		// An out-of-order visit can bridge two runs.
		if i+1 < len(runs) && !runs[i+1].last.Before(runs[i].first.Add(-span)) {
			runs[i].first = runs[i+1].first
			runs = slices.Delete(runs, i+1, i+2)
		}
		return runs
	}
	if i < limit {
		runs = slices.Insert(runs[:min(len(runs), limit-1)], i, peerRun{first: at, last: at})
	}
	return runs
}

type webPeerIndex struct {
	mu sync.Mutex
	// Direct and relayed lines are bounded apart, so a flood of one class
	// never pushes out the other's evidence.
	direct  map[netip.Addr]*directSeen
	relayed map[netip.Addr]*relayedSeen
	// dropped covers relayed lines lost to eviction or pruning.
	dropped relayLoss
	// A gap in the reader alone cannot establish a proxy visit.
	readerLostThrough time.Time
	newest            time.Time
	prunedAt          time.Time
	observed          int
}

func newWebPeerIndex() *webPeerIndex {
	return &webPeerIndex{
		direct:  make(map[netip.Addr]*directSeen),
		relayed: make(map[netip.Addr]*relayedSeen),
		dropped: relayLoss{seed: maphash.MakeSeed()},
	}
}

var webPeers = newWebPeerIndex()

// ObserveWebPeer records one peer log line for client and returns its
// class: the same address is a direct peer; a trusted proxy or a known CDN
// edge forwarded a client behind it; any other peer chose the address.
func ObserveWebPeer(at time.Time, peer, client netip.Addr, cfg *config.Config) PeerVerdict {
	return ClassifyWebPeer(at, peer, client, cfg).Record()
}

// WebPeerObservation can be discarded if trust in the log was revoked
// while the reader waited for a network lookup.
type WebPeerObservation struct {
	at     time.Time
	client netip.Addr
	class  PeerVerdict
}

func ClassifyWebPeer(at time.Time, peer, client netip.Addr, cfg *config.Config) WebPeerObservation {
	peer, client = peer.Unmap(), client.Unmap()
	o := WebPeerObservation{at: at, client: client}
	if peer == client {
		o.class = PeerDirect
		return o
	}
	proxies := config.TrustedProxies(cfg)
	switch {
	case proxies.Has(peer):
		o.class = PeerProxied
	case proxies.Covers(peer):
		o.class = peerEdge
	default:
		if edge, known := proxyPeer(peer.String(), cfg); edge {
			o.class = peerEdge
		} else if known {
			o.class = PeerForged
		}
	}
	return o
}

func (o WebPeerObservation) Record() PeerVerdict {
	webPeers.observe(o.at, o.client, o.class)
	if o.class == peerEdge {
		return PeerProxied
	}
	return o.class
}

func (x *webPeerIndex) observe(at time.Time, client netip.Addr, class PeerVerdict) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if at.After(x.newest) {
		x.newest = at
	}
	x.observed++
	if x.observed%webPeerPruneEvery == 0 && x.newest.Sub(x.prunedAt) >= webPeerPruneInterval {
		x.pruneLocked()
		x.prunedAt = x.newest
	}
	if class == PeerUnknown {
		// An unresolved relay is missing evidence for just this client.
		// A direct visit must not outvote it or release a proxy-only range.
		x.dropped.add(client, at)
		return
	}
	if class == PeerDirect {
		seen := x.direct[client]
		if seen == nil {
			if len(x.direct) >= webPeerMaxClients {
				// Without its direct lines a client only reads unknown.
				evictOldest(x.direct, (*directSeen).newest)
			}
			seen = &directSeen{}
			x.direct[client] = seen
		}
		seen.direct = observeRun(seen.direct, at, webPeerSkew, webPeerDirectRuns)
		seen.crawlDirect = observeRun(seen.crawlDirect, at, webPeerWindow+webPeerSkew, crawlRunLimit())
		return
	}
	seen := x.relayed[client]
	if seen == nil {
		if len(x.relayed) >= webPeerMaxClients {
			// Without them a forged client could read direct: remember it.
			gone, s := evictOldest(x.relayed, (*relayedSeen).newest)
			x.dropped.add(gone, s.newest())
		}
		seen = &relayedSeen{}
		x.relayed[client] = seen
	}
	var lostThrough time.Time
	if class == PeerForged {
		lostThrough = seen.forged.add(at, webPeerWindow+webPeerSkew)
	} else {
		lostThrough = seen.proxied.add(at, webPeerWindow+webPeerSkew)
	}
	if class == PeerProxied {
		seen.trusted = observeRun(seen.trusted, at, webPeerSkew, webPeerDirectRuns)
	}
	if class == peerEdge {
		if lost := seen.edge.add(at, webPeerWindow+webPeerSkew); lost.After(seen.edgeLostThrough) {
			seen.edgeLostThrough = lost
		}
	}
	if lostThrough.After(seen.lostThrough) {
		seen.lostThrough = lostThrough
	}
}

// evictOldest removes the client whose newest line is oldest among a few
// picked at random, or among all of a small map. One range yields
// neighbouring slots, so each pick starts its own range at a random point.
func evictOldest[V any](m map[netip.Addr]V, newest func(V) time.Time) (netip.Addr, V) {
	var (
		victim netip.Addr
		seen   V
		oldest time.Time
		n      int
	)
	consider := func(c netip.Addr, s V) {
		if t := newest(s); n == 0 || t.Before(oldest) {
			victim, seen, oldest = c, s, t
		}
		n++
	}
	if len(m) <= webPeerEvictSample {
		for c, s := range m {
			consider(c, s)
		}
	} else {
		for range webPeerEvictSample {
			for c, s := range m {
				consider(c, s)
				break
			}
		}
	}
	delete(m, victim)
	return victim, seen
}

// pruneLocked forgets clients no line named within the retention of the
// newest line.
func (x *webPeerIndex) pruneLocked() {
	cutoff := x.newest.Add(-webPeerRetention)
	for c, s := range x.direct {
		// Without its direct lines a client only reads unknown.
		if s.newest().Before(cutoff) {
			delete(x.direct, c)
		}
	}
	for c, s := range x.relayed {
		if at := s.newest(); at.Before(cutoff) {
			x.dropped.add(c, at)
			delete(x.relayed, c)
		}
	}
}

// WebPeerVerdict is what the peer log says about client's requests in the
// hour before at, and the skew after it: forged over proxied over direct,
// and unknown without a line or when the index lost lines in that window.
func WebPeerVerdict(client netip.Addr, at time.Time) PeerVerdict {
	return webPeers.verdict(client.Unmap(), at)
}

func (x *webPeerIndex) verdict(client netip.Addr, at time.Time) PeerVerdict {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.verdictLocked(client, at, PeerUnknown)
}

func (x *webPeerIndex) verdictLocked(client netip.Addr, at time.Time, onRelayLoss PeerVerdict) PeerVerdict {
	// Peer lines have whole seconds. A finer error log timestamp must
	// not exclude a relay or its loss marker in the first covered second.
	request := at.Truncate(time.Second)
	from, to := request.Add(-webPeerWindow), at.Add(webPeerSkew)
	r := x.relayed[client]
	runLost := r != nil && !r.lostThrough.IsZero() && !from.After(r.lostThrough)
	if runLost || x.dropped.since(client, from) {
		return onRelayLoss
	}
	if !x.readerLostThrough.IsZero() && !from.After(x.readerLostThrough) {
		return PeerUnknown
	}
	if r != nil {
		switch {
		case r.forged.within(from, to):
			return PeerForged
		case r.proxied.within(from, to):
			return PeerProxied
		}
	}
	own := func(r peerRun) bool { return r.within(request, to) }
	if d := x.direct[client]; d != nil && slices.ContainsFunc(d.direct, own) {
		// Direct lines before the request cannot vouch for it: its own peer
		// line, or a later direct one, must have been read. Peer lines carry
		// whole seconds; error logs can stamp the same request finer.
		return PeerDirect
	}
	return PeerUnknown
}

// Read both classes under one lock. A proxy line alone can withhold a
// range only if no direct visit falls in the same window.
func (x *webPeerIndex) crawlPeer(client netip.Addr, at time.Time) crawlPeerResult {
	x.mu.Lock()
	defer x.mu.Unlock()
	client = client.Unmap()
	// A dropped relayed line may have been a proxy visit, and a proxy
	// visit holds a range: dropping it must not release one.
	result := crawlPeerResult{verdict: x.verdictLocked(client, at, PeerProxied)}
	if seen := x.direct[client]; seen != nil {
		from, to := at.Add(-webPeerWindow), at.Add(webPeerSkew)
		// Widely spaced visits can exhaust the crawl history while the
		// shorter runs still prove a direct visit in this window.
		inWindow := func(r peerRun) bool { return r.within(from, to) }
		result.mayBeDirect = slices.ContainsFunc(seen.crawlDirect, inWindow) || slices.ContainsFunc(seen.direct, inWindow)
		if result.mayBeDirect && result.verdict == PeerProxied {
			result.verdict = PeerUnknown
		}
	}
	return result
}

// settledWebPeerVerdict is WebPeerVerdict for a finding whose line was read
// at seenAt. The web server writes a request's peer line with its access line
// but may flush it later, and the two logs are read on separate polls. So the
// peer log is read to its end first, and anything but a refusal is decided
// again after a read that starts a settle period after seenAt: a forged line
// still on its way must not be outvoted by the client's earlier direct lines.
func settledWebPeerVerdict(client netip.Addr, at, seenAt time.Time) PeerVerdict {
	// A forged or proxied verdict cannot turn into a block whatever later
	// lines say, so it needs no reader round trip and a busy reader cannot
	// hold the dispatcher for it. An unknown one may be the request's own
	// line still waiting to be read.
	if v := WebPeerVerdict(client, at); v == PeerForged || v == PeerProxied {
		return v
	}
	started := webPeerClock()
	drain, version := currentWebPeerDrain()
	if drain != nil && !drain(webPeerDrainTimeout) {
		return PeerUnknown
	}
	v := drainedWebPeerVerdict(client, at, version)
	switch {
	case webPeerRefusalReady(v):
		return v
	case drain == nil || seenAt.IsZero() || seenAt.After(started):
		// An invalid read time cannot establish when the request's peer
		// line will be visible. Refuse without delaying each batch item.
		return PeerUnknown
	}
	deadline := seenAt.Add(webPeerSettle)
	if !started.Before(deadline) {
		return v
	}
	defer observeWebPeerSettle(time.Now())
	if wait := deadline.Sub(webPeerClock()); wait > 0 {
		webPeerSleep(wait)
	}
	// Even if the first drain took the entire wait, its EOF may predate
	// the flush. Only a read started after the deadline can prove direct.
	if !drain(webPeerDrainTimeout) {
		return PeerUnknown
	}
	return drainedWebPeerVerdict(client, at, version)
}

func webPeerRefusalReady(v PeerVerdict) bool {
	return v == PeerForged || v == PeerProxied ||
		v == PeerUnknown && (rewrittenRefusalFinal(CurrentHTTPRewrite()) || WebPeerLogActive())
}

var (
	webPeerSettleOnce    sync.Once
	webPeerSettleSeconds *metrics.Histogram
)

// observeWebPeerSettle times a direct verdict's wait for the peer log.
func observeWebPeerSettle(start time.Time) {
	webPeerSettleOnce.Do(func() {
		webPeerSettleSeconds = metrics.NewHistogram("csm_web_peer_settle_seconds",
			"Time a direct web peer verdict waited for the web server to flush its peer log.",
			[]float64{.01, .1, .5, 1, 2, 3, 5})
		metrics.MustRegister("csm_web_peer_settle_seconds", webPeerSettleSeconds)
	})
	webPeerSettleSeconds.Observe(time.Since(start).Seconds())
}

// A replacement watcher has not been drained by this caller. Keep the
// registration stable through the verdict so an old reader cannot vouch
// for the new one, including a replacement during the settle wait.
func drainedWebPeerVerdict(client netip.Addr, at time.Time, version uint64) PeerVerdict {
	webPeerDrainMu.Lock()
	defer webPeerDrainMu.Unlock()
	if version != webPeerDrainVersion {
		return PeerUnknown
	}
	return WebPeerVerdict(client, at)
}

// webPeerDirect requires a settled read before a reputation sighting can
// become derived evidence and bypass HTTP verification at mint time.
func webPeerDirect(ip string, at, seenAt time.Time) bool {
	client, err := netip.ParseAddr(strings.TrimSpace(ip))
	return err == nil && settledWebPeerVerdict(client, at, seenAt) == PeerDirect
}

// reportVerdict reads the request and its proxy history under the same
// reader registration and index lock. A proxy verdict is a refusal for
// admission, but can confirm an address only after the log has settled.
func (b *WebPeerBatch) reportVerdict(client netip.Addr, at, seenAt time.Time) (PeerVerdict, bool) {
	if at.IsZero() || seenAt.IsZero() || seenAt.After(b.latest) {
		return PeerUnknown, false
	}
	b.once.Do(b.drain)
	webPeerDrainMu.Lock()
	defer webPeerDrainMu.Unlock()
	if !b.drained || b.version != webPeerDrainVersion {
		return PeerUnknown, false
	}
	x := webPeers
	x.mu.Lock()
	defer x.mu.Unlock()
	client = client.Unmap()
	v := x.verdictLocked(client, at, PeerUnknown)
	if v != PeerProxied {
		return v, v == PeerDirect
	}
	request := at.Truncate(time.Second)
	from, to := request.Add(-webPeerWindow), at.Add(webPeerSkew)
	r := x.relayed[client]
	return v, !r.edge.within(from, to) && (r.edgeLostThrough.IsZero() || from.After(r.edgeLostThrough)) &&
		slices.ContainsFunc(r.trusted, func(run peerRun) bool { return run.within(request, to) })
}

// MarkWebPeerLoss records that peer log lines up to at may be missing: the
// reader started late, or the log was truncated or rotated. A verdict whose
// window reaches that point, or the newest line already read, is unknown.
func MarkWebPeerLoss(at time.Time) { webPeers.markLoss(at) }

func (x *webPeerIndex) markLoss(at time.Time) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.newest.After(at) {
		at = x.newest
	}
	if at.After(x.readerLostThrough) {
		x.readerLostThrough = at
	}
}

// ResetWebPeersForTest gives a test an empty, complete peer index: reads of
// the log succeed at once and settle waits do not sleep. It returns the
// function that restores the previous state.
func ResetWebPeersForTest() func() {
	prevDrain, _ := currentWebPeerDrain()
	webPeerDrainMu.Lock()
	prevTrust := webPeerTrust
	webPeerDrainMu.Unlock()
	prev, prevSleep, prevClock := webPeers, webPeerSleep, webPeerClock
	webPeers = newWebPeerIndex()
	SetWebPeerDrain(func(time.Duration) bool { return true })
	SetWebPeerTrust(nil)
	webPeerSleep, webPeerClock = func(time.Duration) {}, time.Now
	return func() {
		webPeers = prev
		SetWebPeerDrain(prevDrain)
		webPeerDrainMu.Lock()
		webPeerTrust = prevTrust
		webPeerDrainMu.Unlock()
		webPeerSleep, webPeerClock = prevSleep, prevClock
	}
}

// relayLoss names the clients whose relayed lines were dropped, in one
// Bloom filter per quarter window of each client's newest dropped line. A
// filter may also name a client it never held, which then reads unknown,
// but it never misses one it holds.
type relayLoss struct {
	seed    maphash.Seed
	through [webPeerLossEpochs]time.Time
	bits    [webPeerLossEpochs][]uint64
	// After a slot is reused we can no longer rule out any client for
	// windows reaching the last loss in the discarded filter.
	lostThrough time.Time
}

func lossEpoch(at time.Time) int64 { return at.Unix() / int64(webPeerLossEpoch/time.Second) }

func (l *relayLoss) add(client netip.Addr, through time.Time) {
	e := lossEpoch(through)
	i := max(e, 0) % webPeerLossEpochs
	switch held := lossEpoch(l.through[i]); {
	case e <= 0 || held > e:
		if through.After(l.lostThrough) {
			l.lostThrough = through
		}
		return
	case held < e:
		if l.through[i].After(l.lostThrough) {
			l.lostThrough = l.through[i]
		}
		if l.bits[i] == nil {
			l.bits[i] = make([]uint64, webPeerLossBits/64)
		} else {
			clear(l.bits[i])
		}
	}
	if through.After(l.through[i]) {
		l.through[i] = through
	}
	h := maphash.Comparable(l.seed, client)
	step := h>>32 | 1
	for range webPeerLossProbes {
		b := h % webPeerLossBits
		l.bits[i][b/64] |= 1 << (b % 64)
		h += step
	}
}

// since reports whether client may have lost relayed lines at or after from.
func (l *relayLoss) since(client netip.Addr, from time.Time) bool {
	if !l.lostThrough.IsZero() && !from.After(l.lostThrough) {
		return true
	}
	var h0, step uint64
	hashed := false
	for i := range l.through {
		through := l.through[i]
		if through.IsZero() || through.Before(from) {
			continue
		}
		if !hashed {
			h0 = maphash.Comparable(l.seed, client)
			step, hashed = h0>>32|1, true
		}
		h, all := h0, true
		for range webPeerLossProbes {
			b := h % webPeerLossBits
			if l.bits[i][b/64]&(1<<(b%64)) == 0 {
				all = false
				break
			}
			h += step
		}
		if all {
			return true
		}
	}
	return false
}
