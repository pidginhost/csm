package checks

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/metrics"
	"github.com/pidginhost/csm/internal/platform"
)

// ResponseAdmission is the admission owner as the response funnels see it.
// Every automatic response the legacy funnels select is also handed to it,
// where it is previewed, forecast in dry run, or, for a block admission
// applies, executed instead of the legacy block. The funnels never wait for
// admission.
type ResponseAdmission interface {
	// Mint mints the evidence f's own observation supports, aimed at the
	// address its parser read. It counts nothing.
	Mint(f alert.Finding, peers ...*WebPeerBatch) (admission.Evidence, error)
	admissionResponder
}

// EvidenceAdmission is an admission owner that takes finished evidence, so it
// needs nothing the evidence was built from.
type EvidenceAdmission interface {
	Mint(producer admission.ProducerID, in admission.EvidenceInput) (admission.Evidence, error)
	admissionResponder
}

// admissionResponder is the owner contract shared by both sides of the
// finding adapter.
type admissionResponder interface {
	// Refuse counts a response that could not be answered because f could
	// not be minted.
	Refuse(kind admission.Kind, f alert.Finding, via admission.Entry, err error)
	// Respond hands the ingress a response of kind to target, the address
	// or prefix the legacy path acts on, with e as its root, through the
	// derived entry via when it is set. Admission refuses a target that is
	// not e's address and does not contain it.
	Respond(kind admission.Kind, target string, e admission.Evidence, via admission.Entry, ttl ...time.Duration) error
	// RespondPreview hands admission a block for preview only, including
	// ranges withheld because one of their addresses was refused.
	RespondPreview(kind admission.Kind, target string, e admission.Evidence, via admission.Entry, ttl ...time.Duration) error
	// ExecutesBlock reports whether admission runs blocks at all (live)
	// and whether it applies a block of lifetime through entry, so legacy
	// must leave it alone (executes). Zero lifetime is the entry's own.
	ExecutesBlock(entry admission.Entry, lifetime time.Duration) (live, executes bool)
	// AdmissionBlockOwnership identifies pending central deliveries and
	// later local claims before the scan counts blocks toward escalation.
	AdmissionBlockOwnership(rows map[string]firewall.BlockedEntry, pending, local map[string]bool) error
}

type findingAdmission struct{ EvidenceAdmission }

// AdmitFindings lets the funnels hand findings to owner: it builds the
// evidence each finding supports before the owner mints it.
func AdmitFindings(owner EvidenceAdmission) ResponseAdmission { return findingAdmission{owner} }

func (a findingAdmission) Mint(f alert.Finding, peers ...*WebPeerBatch) (admission.Evidence, error) {
	producer, in, err := AdmissionEvidence(f, peers...)
	if err != nil {
		return admission.Evidence{}, err
	}
	return a.EvidenceAdmission.Mint(producer, in)
}

type responseAdmissionSlot struct{ a ResponseAdmission }

var responseAdmissionHolder atomic.Pointer[responseAdmissionSlot]

// SetResponseAdmission wires the admission owner; nil unwires it.
func SetResponseAdmission(a ResponseAdmission) {
	responseAdmissionHolder.Store(&responseAdmissionSlot{a: a})
}

func getResponseAdmission() ResponseAdmission {
	if slot := responseAdmissionHolder.Load(); slot != nil {
		return slot.a
	}
	return nil
}

var (
	handoffSeconds     *metrics.Histogram
	handoffSecondsOnce sync.Once
)

// timeHandoff records how long a funnel waited on admission since start.
// The comparison reads the 10 ms bucket for its p99 criterion.
func timeHandoff(start time.Time) {
	handoffSecondsOnce.Do(func() {
		handoffSeconds = metrics.NewHistogram("csm_admission_handoff_seconds",
			"Time a response funnel waits to hand an automatic response to admission.",
			[]float64{.001, .0025, .005, .01, .025, .1, 1})
		metrics.MustRegister("csm_admission_handoff_seconds", handoffSeconds)
	})
	handoffSeconds.Observe(time.Since(start).Seconds())
}

// MailSprayBlockChecks are the checks an enforce mode mail spray block
// arrives under, through the scan entry.
var MailSprayBlockChecks = []string{"smtp_bruteforce", "mail_bruteforce", "mail_account_compromised"}

// respond asks admission for a response of kind to the address or prefix
// f names, through via when it is set, and returns whether legacy must
// leave the block to admission and whether admission accepted it to apply.
func respond(kind admission.Kind, f alert.Finding, target string, via admission.Entry, batches ...*WebPeerBatch) (bool, bool) {
	var peers *WebPeerBatch
	if len(batches) > 0 {
		peers = batches[0]
	}
	taken, accepted, _ := respondRoot(kind, f, target, via, peers)
	return taken, accepted
}

// errNoAdmission is respondRoot's mint error when admission is not running.
var errNoAdmission = errors.New("admission is not running")

// respondRoot also returns why f's evidence did not mint, or nil when it
// minted and was submitted.
func respondRoot(kind admission.Kind, f alert.Finding, target string, via admission.Entry, peers *WebPeerBatch) (bool, bool, error) {
	a := getResponseAdmission()
	if a == nil {
		return false, false, errNoAdmission
	}
	live, executes := a.ExecutesBlock(scopeEntry(via), f.BlockTTL)
	// Spray stays with legacy and its hourly budget until its flip.
	var ttl []time.Duration
	if kind == admission.KindBlockIP && f.BlockTTL > 0 {
		executes = false
		ttl = []time.Duration{f.BlockTTL}
	}
	e, err := mintResponse(a, kind, f, via, peers)
	if err != nil {
		return taken(executes, kind, err, nil), false, err
	}
	took, accepted := respondMinted(a, live, executes, kind, target, e, via, ttl...)
	return took, accepted, nil
}

// Building evidence, including a web peer verdict's wait for the peer
// log, takes no admission lock and is not the handoff.
func mintResponse(a ResponseAdmission, kind admission.Kind, f alert.Finding, via admission.Entry, peers *WebPeerBatch) (admission.Evidence, error) {
	e, err := a.Mint(f, peers)
	if err != nil {
		defer timeHandoff(time.Now())
		a.Refuse(kind, f, via, err)
	}
	return e, err
}

func respondMinted(a ResponseAdmission, live, executes bool, kind admission.Kind, target string, e admission.Evidence, via admission.Entry, ttl ...time.Duration) (bool, bool) {
	defer timeHandoff(time.Now())
	err := submit(a, live, executes, kind, target, e, via, ttl...)
	return taken(executes, kind, nil, err), err == nil && executes && admissionBlock(kind)
}

// refusesTarget reports a mint refusal of the address itself rather than of
// its evidence: a known edge relays other people's traffic and a client
// behind a trusted proxy sends none here, so no block may contain either.
func refusesTarget(mintErr error) bool {
	c := admission.CauseOf(mintErr)
	return c == admission.CauseProxyPeer || c == admission.CauseUnreachable
}

// admissionBlock reports whether admission applies blocks of kind itself
// while it runs blocks: an address's or a range's.
func admissionBlock(kind admission.Kind) bool {
	return kind == admission.KindBlockIP || kind == admission.KindBlockSubnet
}

// scopeEntry is the entry a response through via answers through. A zero
// via is the root's own entry, and every producer table entry is the scan
// entry.
func scopeEntry(via admission.Entry) admission.Entry {
	if via == 0 {
		return admission.EntryScan
	}
	return via
}

// taken reports whether legacy must leave a response of kind to admission.
// While admission applies block picks its answer is final: a block it
// accepted is its own to apply, and one it refused is applied by neither
// path. Two answers leave the block to legacy: an address Apache or nginx
// may have rewritten from a proxy header, which this build cannot verify
// yet, and an error that is not an admission answer or a closed ingress,
// where admission could not answer at all. A rewritten address anyone can
// choose is refused for good: see forgeableRewrite.
func taken(executes bool, kind admission.Kind, mintErr, respondErr error) bool {
	if !executes || !admissionBlock(kind) {
		return false
	}
	err := mintErr
	if err == nil {
		err = respondErr
	}
	if err == nil {
		return true
	}
	if admission.CauseOf(err) == admission.CauseRewrittenLog {
		return forgeableRewrite(err)
	}
	reason, answered := admission.ReasonOf(err)
	return answered && reason != admission.ReasonEngineUnavailable
}

// forgeableRewrite reports whether err refuses a rewritten address someone
// other than the sender can choose: LiteSpeed applies forwarding headers to
// requests from the host itself, so any local user chooses it, and a log
// format that writes request data where CSM reads the client lets any
// client choose it. nginx PROXY protocol also lets customer code on shared
// edges choose an address unless its configured sources were verified.
func forgeableRewrite(err error) bool {
	// Where the daemon reads and trusts the web peer log, an address it
	// cannot verify is refused for good (operator ruling 2026-11-21).
	return admission.CauseOf(err) == admission.CauseRewrittenLog && (rewrittenRefusalFinal(CurrentHTTPRewrite()) || WebPeerLogActive())
}

// rewrittenRefusalFinal reports a rewrite any local process or edge customer
// can drive, whose rewritten_log refusal the legacy path must not override.
func rewrittenRefusalFinal(r HTTPRewrite) bool {
	return r.Server == platform.WSLiteSpeed || r.Format || r.NginxProxyProtocol()
}

// writableSpray rejects summaries that depend on any writable log line,
// including a mixed-source spray whose latest observation was trusted.
func writableSpray(f alert.Finding) bool {
	if checkpolicy.ProducerWritableLog(admission.ProducerID(f.Observation.Producer)) {
		return true
	}
	for _, c := range f.SprayConstituents {
		if checkpolicy.ProducerWritableLog(admission.ProducerID(c.Observation.Producer)) {
			return true
		}
	}
	return false
}

// respondConstituents reports whether legacy must leave the prefix cidr of
// a mail spray or ASN crawl alone. It answers through via with each address
// f counted inside cidr as a root. A known edge protects the whole prefix,
// even if another root gets no answer or admission only previews the
// range. So does a client behind a trusted proxy, except in an ASN crawl
// prefix where another address connected directly. Otherwise admission
// takes an accepted range or one for which every submitted root got a
// final answer. A prefix holding no counted address answers with f's own
// evidence. With no admission owner nothing checks for an edge, so legacy
// applies the range under its own guards.
func respondConstituents(f alert.Finding, cidr string, via admission.Entry, peers *WebPeerBatch) bool {
	a := getResponseAdmission()
	if a == nil {
		return false
	}
	constituents := f.SprayConstituents
	if via == admission.EntryASNCrawl {
		constituents = constituentsIn(constituents, cidr)
	} else {
		// A mail tracker already groups the entire spray by subnet.
		constituents = slices.Clone(constituents)
	}
	if len(constituents) == 0 {
		taken, _, mintErr := respondRoot(admission.KindBlockSubnet, f, cidr, via, peers)
		return refusesTarget(mintErr) || taken && mintErr == nil
	}
	const kind = admission.KindBlockSubnet
	live, executes := a.ExecutesBlock(via, f.BlockTTL)
	slices.SortFunc(constituents, newestConstituentFirst)
	var edge, proxied, direct bool
	if via == admission.EntryASNCrawl {
		// One address cannot claim every site the crawl visited.
		f.Claims = nil
		constituents, edge, proxied, direct = peers.crawlMintCandidates(constituents, f.Timestamp)
	}
	// An older address can veto the range after the candidate fills.
	// Check every address before any root can authorize a live block.
	roots := make([]admission.Evidence, 0, min(len(constituents), admission.MaxRoots))
	for _, c := range constituents {
		root := f
		root.SourceIP = c.Address
		root.Observation, root.Attribution = c.Observation, c.Attribution
		e, err := mintResponse(a, kind, root, via, peers)
		if err != nil {
			cause := admission.CauseOf(err)
			edge = edge || cause == admission.CauseProxyPeer
			proxied = proxied || cause == admission.CauseUnreachable
		} else if len(roots) < admission.MaxRoots {
			roots = append(roots, e)
		}
	}
	// A crawler that connected to this host itself shares the range.
	direct = direct || len(roots) > 0
	protected := edge || proxied && (via != admission.EntryASNCrawl || !direct)
	accepted, allTaken := false, len(roots) > 0
	for _, e := range roots {
		took, ok := respondMinted(a, live, executes && !protected, kind, cidr, e, via)
		accepted = accepted || ok
		allTaken = allTaken && took
	}
	return protected || accepted || allTaken
}

// constituentsIn returns the constituents whose address lies inside cidr.
func constituentsIn(all []alert.SprayConstituent, cidr string) []alert.SprayConstituent {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil
	}
	var in []alert.SprayConstituent
	for _, c := range all {
		if addr, err := netip.ParseAddr(c.Address); err == nil && prefix.Contains(addr.Unmap()) {
			in = append(in, c)
		}
	}
	return in
}

// newestConstituentFirst orders constituents by when they were last seen,
// newest first, then by address.
func newestConstituentFirst(a, b alert.SprayConstituent) int {
	if c := b.LastSeen.Compare(a.LastSeen); c != 0 {
		return c
	}
	return strings.Compare(a.Address, b.Address)
}

// ErrBlockNetworkUnavailable is a temporary refusal. It must not advance
// an incident's block ladder or stand as evidence that the peer is a proxy.
var ErrBlockNetworkUnavailable = fmt.Errorf("%w: %w", ErrBlockRefusedOnEvidence, &admission.Error{
	Reason: admission.ReasonAttribution, Cause: admission.CauseProxyPeer, Detail: "cannot rule out a proxy during a network lookup interruption",
})

// respondDerived returns nil when legacy should apply the requested lifetime.
// Admission previews longer temporary blocks and counts permanent requests
// as rootless refusals. While live it owns final attribution refusals for
// every lifetime, and a legacy fallback must pass its entry's switches.
func respondDerived(req ApplyBlockRequest, cfg *config.Config) error {
	a := getResponseAdmission()
	if a != nil {
		defer timeHandoff(time.Now())
	}
	var live, executes bool
	if a != nil {
		live, executes = a.ExecutesBlock(scopeEntry(req.Entry), req.TTL)
	}
	// A lifetime-free handoff, including a repeat-offender notification,
	// only records the policy refusal.
	if req.TTL <= 0 {
		executes = false
	}
	if live {
		// Record a final attribution refusal before the independent proxy
		// guard so the correlator can latch a request to a protected address.
		if err := req.finalRefusal(cfg); err != nil {
			a.Refuse(admission.KindBlockIP, req.refusalFinding(), req.Entry, err)
			if errors.Is(err, ErrBlockNetworkUnavailable) {
				return err
			}
			return ErrBlockRefusedOnEvidence
		}
	} else if req.mayRelay() || admission.CauseOf(req.RootErr) == admission.CauseProxyPeer {
		// During a lookup interruption a preview or a missing owner must
		// not let the fallback block a possible edge.
		if _, known := proxyPeer(req.IP, cfg); !known {
			return ErrBlockNetworkUnavailable
		}
	}
	// A configured proxy is protected even without an admission owner.
	if IsTrustedProxy(req.IP, cfg) {
		return fmt.Errorf("%w: %s is a trusted proxy", firewall.ErrIPProtected, req.IP)
	}
	if a == nil {
		return nil
	}
	// A legacy fallback never reaches admission's own switch check. A nil
	// config is the notification of an already selected permblock.
	allowed := !live || cfg == nil || AutomaticResponseAllowed(cfg, admission.KindBlockIP, scopeEntry(req.Entry), req.originatingCheck())
	// A disabled block legacy would apply is neither applied nor previewed.
	if !allowed && !executes {
		return ErrAutoBlockDisabled
	}
	if req.TTL <= 0 {
		answerRoot(a, live, executes, admission.KindBlockIP, req.IP, admission.Evidence{}, req.Entry)
		return nil
	}
	if req.RootErr != nil {
		a.Refuse(admission.KindBlockIP, req.RootFinding, req.Entry, req.RootErr)
		if taken(executes, admission.KindBlockIP, req.RootErr, nil) {
			return takenRefusal(req.RootErr)
		}
	} else {
		err := submit(a, live, executes, admission.KindBlockIP, req.IP, req.Root, req.Entry, req.TTL)
		switch {
		case err == nil && executes:
			return errBlockAdmitted
		case taken(executes, admission.KindBlockIP, nil, err):
			return takenRefusal(err)
		}
	}
	// An executing owner that could not take the block leaves it to legacy.
	if !allowed {
		return ErrAutoBlockDisabled
	}
	return nil
}

// Attribution can fail either while minting or when the ingress binds the
// target. Submission already counted its own refusal.
func takenRefusal(err error) error {
	if reason, _ := admission.ReasonOf(err); reason == admission.ReasonAttribution {
		return ErrBlockRefusedOnEvidence
	}
	return ErrBlockTakenByAdmission
}

func (req ApplyBlockRequest) finalRefusal(cfg *config.Config) error {
	switch admission.CauseOf(req.RootErr) {
	case admission.CauseForgedClient, admission.CauseWritableLog, admission.CauseProxyPeer, admission.CauseUnreachable, admission.CauseMissingVerdict:
		return req.RootErr
	case admission.CauseRewrittenLog:
		if forgeableRewrite(req.RootErr) {
			return req.RootErr
		}
	}
	f := req.RootFinding
	if f.Attribution == admission.AttributionTrustedHTTPChain {
		return proxiedClientRefusal()
	}
	// A closed ingress can send even an eligible block directly to legacy.
	if req.mayRelay() {
		if proxy, known := proxyPeer(req.IP, cfg); proxy {
			return proxyPeerRefusal()
		} else if !known {
			return ErrBlockNetworkUnavailable
		}
	}
	return nil
}

func (req ApplyBlockRequest) mayRelay() bool {
	f := req.RootFinding
	return producerMayRelay(req.Root.Producer()) || mayRelayRequest(req.originatingCheck(), f.Attribution, f.Observation.Producer)
}

// A challenge timeout can retain minted evidence without its source finding.
func (req ApplyBlockRequest) refusalFinding() alert.Finding {
	if req.RootFinding.Check != "" {
		return req.RootFinding
	}
	severity := alert.Warning
	switch req.Root.Severity() {
	case admission.SeverityCritical:
		severity = alert.Critical
	case admission.SeverityHigh:
		severity = alert.High
	}
	return alert.Finding{Check: req.Root.Check(), Severity: severity}
}

// AdmissionRoot keeps a root for a derived path whose retained finding
// may no longer be available when it responds. Failure leaves no root.
func AdmissionRoot(f alert.Finding) admission.Evidence {
	e, _ := PrepareAdmissionRoot(f)
	return e
}

// PrepareAdmissionRoot preserves a local finding's mint refusal so a
// selected response can count it once with its original check and reason.
func PrepareAdmissionRoot(f alert.Finding, peers ...*WebPeerBatch) (admission.Evidence, error) {
	// Derived paths must retain this refusal even while no owner is wired.
	if checkpolicy.ProducerWritableLog(admission.ProducerID(f.Observation.Producer)) {
		_, _, err := AdmissionEvidence(f)
		return admission.Evidence{}, err
	}
	a := getResponseAdmission()
	if a == nil {
		return admission.Evidence{}, nil
	}
	// Incidents and challenge timeouts retain their root. Only a
	// confirmed proxy can veto it permanently. The block itself must
	// still pass the live network check in respondDerived.
	if len(peers) == 0 {
		return a.Mint(f, &WebPeerBatch{single: true, recheck: true})
	}
	return a.Mint(f, peers...)
}

// AnswerPreparedRoot counts a failed mint once, without replacing its
// provenance refusal with a second rootless-response refusal. It reports
// whether legacy must leave the response to admission.
func AnswerPreparedRoot(kind admission.Kind, target string, root admission.Evidence, via admission.Entry, f alert.Finding, err error, ttl time.Duration) bool {
	a := getResponseAdmission()
	if a == nil {
		return false
	}
	defer timeHandoff(time.Now())
	live, executes := a.ExecutesBlock(scopeEntry(via), ttl)
	return answerPreparedRoot(a, live, executes, kind, target, root, via, f, err, ttl)
}

// AnswerRoot hands admission a response of kind to target a derived path
// decided, with the root it kept, through its entry, and reports whether
// legacy must leave it to admission.
func AnswerRoot(kind admission.Kind, target string, root admission.Evidence, via admission.Entry, ttl ...time.Duration) bool {
	a := getResponseAdmission()
	if a == nil {
		return false
	}
	defer timeHandoff(time.Now())
	var lifetime time.Duration
	if len(ttl) != 0 {
		lifetime = ttl[0]
	}
	live, executes := a.ExecutesBlock(scopeEntry(via), lifetime)
	return answerRoot(a, live, executes, kind, target, root, via, ttl...)
}

// answerPreparedRoot and answerRoot answer with the caller's reading of
// whether a executes blocks, so one hand-off decides on one reading.
func answerPreparedRoot(a ResponseAdmission, live, executes bool, kind admission.Kind, target string, root admission.Evidence, via admission.Entry, f alert.Finding, err error, ttl time.Duration) bool {
	if err != nil {
		a.Refuse(kind, f, via, err)
		return taken(executes, kind, err, nil)
	}
	return answerRoot(a, live, executes, kind, target, root, via, ttl)
}

func answerRoot(a ResponseAdmission, live, executes bool, kind admission.Kind, target string, root admission.Evidence, via admission.Entry, ttl ...time.Duration) bool {
	return taken(executes, kind, nil, submit(a, live, executes, kind, target, root, via, ttl...))
}

// submit hands a the response on the caller's one reading of its scope.
// While admission runs blocks, a block outside that scope is legacy's to
// apply, so admission only previews it.
func submit(a ResponseAdmission, live, executes bool, kind admission.Kind, target string, e admission.Evidence, via admission.Entry, ttl ...time.Duration) error {
	// A range left to legacy during an outage can still be queued when the
	// engine returns. Keep that ownership decision on the submission.
	if !executes && (kind == admission.KindBlockSubnet || (live && kind == admission.KindBlockIP)) {
		return a.RespondPreview(kind, target, e, via, ttl...)
	}
	return a.Respond(kind, target, e, via, ttl...)
}

// respondNetblock hands admission a netblock escalation and reports
// whether legacy must leave it alone. While admission applies netblock
// ranges, it derives them from its own verified blocks. Otherwise the
// escalation rests on past blocks rather than a root admission could
// answer, so admission refuses it.
func respondNetblock() bool {
	a := getResponseAdmission()
	if a == nil {
		return false
	}
	defer timeHandoff(time.Now())
	if _, executes := a.ExecutesBlock(admission.EntryNetblock, 0); executes {
		return true
	}
	_ = a.Respond(admission.KindBlockSubnet, "", admission.Evidence{}, admission.EntryNetblock)
	return false
}
