package checks

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/clientaddr"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/mailranges"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/threatintel"
)

const (
	blockStateFile = "blocked_ips.json"

	// maxPendingBlocks bounds the retry queue. Under a sustained flood or
	// firewall outage the daemon can accumulate more distinct attacker IPs
	// than it can block; without a bound the queue grows without limit and
	// bloats blocked_ips.json. Overflow is named in stderr and surfaced as
	// a warning so the resulting loss is visible to operators.
	maxPendingBlocks = 1000

	// maxPendingAge drops queued entries whose evidence has gone stale: a
	// pending IP survives requeue cycles (rate limit, engine down, block
	// errors), and blocking hours after the triggering findings is worse
	// than not blocking. Two hours covers one full rate-limit window plus
	// slack for the queue to drain.
	maxPendingAge = 2 * time.Hour
)

// PendingRetryAge is how long a queued scan block may still be retried;
// the comparison tool matches such a retry to its earlier preview.
const PendingRetryAge = maxPendingAge

// IPBlocker abstracts the firewall engine for auto-blocking.
// When set, blocks go through nftables firewall engine.
type IPBlocker interface {
	BlockIP(ip string, reason string, timeout time.Duration) error
	UnblockIP(ip string) error
	IsBlocked(ip string) bool
}

// outcomeBlocker is satisfied by engines that report what they actually
// did. When the wired IPBlocker supports it, the auto-block path uses the
// outcome to decide whether to apply local side effects: a dry-run or
// verdict-allowed call must not mutate blocked_ips.json, must not bump the
// hourly counter, and must not emit the operator-facing "AUTO-BLOCK"
// finding (which would falsely claim a real block landed). The plain
// IPBlocker interface stays as a back-compat fallback for tests and any
// legacy implementation.
type outcomeBlocker interface {
	BlockIPOutcome(ip, reason string, timeout time.Duration) (firewall.BlockOutcome, error)
}

// liveBlocker is satisfied by engines that can query the live kernel firewall
// state, not just an in-memory cache built from state.json. The tracker
// reconcile loop prefers this because the cache can drift when nft
// auto-expires entries faster than CSM rewrites state.json, or when an
// out-of-band flush dropped entries the cache still claims are live. Falls
// back to IPBlocker.IsBlocked when the live query is unavailable.
type liveBlocker interface {
	IsBlockedLive(ip string) (bool, error)
}

// liveBlockedLister is satisfied by engines that can dump their live blocked
// sets once per cycle. The reconcile pass prefers it over liveBlocker: the
// per-IP query dumps an entire family set on every call, so pruning N tracked
// IPs cost N full dumps of the same data.
type liveBlockedLister interface {
	LiveBlockedSet() (firewall.LiveBlockedSnapshot, error)
}

type subnetBlocker interface {
	BlockSubnet(cidr string, reason string, timeout time.Duration) error
}

// subnetBlockValidator is satisfied by firewall engines that can run their
// subnet safety and capability checks without changing firewall state. Dry-run
// notices use it so they only describe blocks the live path could attempt.
type subnetBlockValidator interface {
	ValidateSubnetBlock(cidr string) error
}

// cloudflareCoverChecker is satisfied by engines that can report whether an
// IP falls inside the Cloudflare allow ranges. The input chain accepts
// Cloudflare edges on TCP 80/443 before the blocked drop, so a block of a
// covered IP does not stop its web traffic; findings carry that caveat.
type cloudflareCoverChecker interface {
	CloudflareCovers(ip string) bool
}

// allowChecker is satisfied by engines that can report whether an IP is
// firewall-allowed (whitelisted). http_asn_crawl uses it at emit time to drop
// any candidate subnet that contains an observed source IP which is already
// allowed, so a surgical subnet tempban can never include a whitelisted host.
// Optional: blockers that do not implement it leave all candidate CIDRs intact.
type allowChecker interface {
	IsAllowed(ip string) bool
}

// blockProtector is satisfied by engines that report whether no block may
// name an address. Challenge routing skips those addresses, since a challenge
// can end in a block. Optional: without it only the configured lists apply.
type blockProtector interface {
	BlockProtected(ip string) bool
}

// blockLengthener is satisfied by engines that can re-arm an existing
// temporary block to a longer lifetime. Repeat-offender escalation runs in the
// same scan cycle as the temp block that triggered it, so the ordinary block
// path (which skips an already-blocked IP and returns BlockOutcomeNoop) would
// never replace the kernel timeout and the longer block would silently expire.
type blockLengthener interface {
	LengthenBlockWithFindingID(ip, reason, findingID string, timeout time.Duration) (firewall.BlockOutcome, error)
}

type subnetBlockStatus interface {
	IsSubnetBlocked(cidr string) bool
}

// subnetManager is satisfied by firewall engines that expose their blocked
// subnet state and support targeted unblock calls. Used by
// PruneExemptAutoSubnets to enumerate and remove stale subnet blocks whose
// CIDR has become DoS-exempt.
type subnetManager interface {
	BlockedSubnets() []firewall.SubnetEntry
	UnblockSubnetIfUnchanged(expected firewall.SubnetEntry) error
}

// fwBlockerSlot wraps an IPBlocker so atomic.Pointer can store it. The
// extra struct layer is required because atomic.Pointer needs a
// concrete type and interfaces cannot be stored directly.
type fwBlockerSlot struct {
	b             IPBlocker
	journalWarned bool // shared by scans and direct requests under blockStateMu
}

var fwBlockerHolder atomic.Pointer[fwBlockerSlot]
var blockStateMu sync.Mutex
var autoBlockNow = time.Now

// SetIPBlocker installs the firewall engine for auto-blocking. Safe to
// call concurrently with AutoBlockIPs: each call publishes the new
// blocker atomically and any in-flight scan keeps the snapshot it
// already loaded.
func SetIPBlocker(b IPBlocker) {
	fwBlockerHolder.Store(&fwBlockerSlot{b: b})
}

// getIPBlocker returns the current blocker via a single atomic load.
// Callers should capture the result into a local variable and reuse it
// for the duration of one operation so a concurrent SetIPBlocker
// cannot split a single scan across two different engines.
func getIPBlocker() IPBlocker {
	return currentBlockerSlot().b
}

func currentBlockerSlot() *fwBlockerSlot {
	slot := fwBlockerHolder.Load()
	if slot == nil {
		return &fwBlockerSlot{}
	}
	return slot
}

type blockedIP struct {
	FindingID string    `json:"finding_id,omitempty"`
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	BlockedAt time.Time `json:"blocked_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// LoginSpray marks a mail spray block (sprayOnly).
	LoginSpray bool `json:"login_spray,omitempty"`
}

type pendingIP struct {
	ActionID  string         `json:"action_id,omitempty"`
	ActionTTL time.Duration  `json:"action_ttl,omitempty"`
	FindingID string         `json:"finding_id,omitempty"`
	Cause     *alert.Cause   `json:"cause,omitempty"`
	IP        string         `json:"ip"`
	Reason    string         `json:"reason"`
	Check     string         `json:"check,omitempty"`
	Severity  alert.Severity `json:"severity,omitempty"`
	// TTL is the longest block length the findings asked for. Only a mail
	// spray block uses it; any other block gets block_expiry. LoginSpray
	// marks a mail spray block, which draws on its own hourly budget.
	TTL              time.Duration `json:"ttl,omitempty"`
	LoginSpray       bool          `json:"login_spray,omitempty"`
	SprayBreadthOnly bool          `json:"spray_breadth_only,omitempty"`
	// QueuedAt is when the IP first entered the queue; it survives
	// requeue cycles so age accumulates instead of resetting. Stamped on
	// the first requeue for eligible entries with no timestamp.
	QueuedAt       time.Time `json:"queued_at,omitempty"`
	queueRecord    *autoBlockPendingRecord
	queueCandidate *autoBlockCandidate
}

type blockState struct {
	IPs            []blockedIP `json:"ips"`
	Pending        []pendingIP `json:"pending,omitempty"` // IPs waiting for another block attempt
	CleanupPending []string    `json:"cleanup_pending,omitempty"`
	BlocksThisHour int         `json:"blocks_this_hour"`
	// LoginSprayBlocksThisHour counts mail spray blocks against a budget of
	// the same size, so a spray wave cannot crowd out other blocks.
	LoginSprayBlocksThisHour int    `json:"login_spray_blocks_this_hour,omitempty"`
	HourKey                  string `json:"hour_key"`
	// RateLimitWarnedHour is the HourKey for which the rate-limit warning
	// was already emitted. The warning reflects a steady-state condition,
	// not a per-IP event, so it fires once per hour window instead of on
	// every scan tick -- the per-tick emission flooded the audit log with
	// one identical finding every few seconds during a sustained attack.
	RateLimitWarnedHour string `json:"rate_limit_warned_hour,omitempty"`
	// PendingDropWarnedHour throttles queue-overflow findings independently
	// from rate-limit warnings. Engine-down and block-error retries can fill
	// the queue without reaching the hourly block limit.
	PendingDropWarnedHour string `json:"pending_drop_warned_hour,omitempty"`
}

func (p pendingIP) request(expiry time.Duration, durable bool) ApplyBlockRequest {
	// A block that mixes in any other finding is a normal block. A
	// durable retry must first account for its original request.
	if p.LoginSpray && p.TTL > 0 {
		expiry = p.TTL
	}
	if durable && p.ActionTTL != 0 {
		expiry = p.ActionTTL
	}
	return ApplyBlockRequest{
		ActionID: p.ActionID, IP: p.IP, Source: BlockSourceScan,
		EngineReason: fmt.Sprintf("CSM auto-block: %s", truncate(p.Reason, 100)),
		Reason:       p.Reason, Check: p.Check, FindingID: p.FindingID, TTL: expiry,
		LoginSpray: p.LoginSpray, previousTTL: p.ActionTTL, sprayBreadthOnly: p.SprayBreadthOnly,
	}
}

// blockableCheck reports whether a finding's check may drive a firewall block.
func blockableCheck(check string, blockCpanelLogins bool) bool {
	switch checkpolicy.ResponsePolicyFor(check).Block {
	case checkpolicy.BlockAlways:
		return true
	case checkpolicy.BlockWithCpanelLogins:
		return blockCpanelLogins
	default:
		return false
	}
}

func blockableFinding(f alert.Finding, blockCpanelLogins bool) bool {
	return blockableCheck(f.Check, blockCpanelLogins) &&
		(!checkpolicy.ResponsePolicyFor(f.Check).CriticalOnly || f.Severity == alert.Critical) &&
		!checkpolicy.ProducerWritableLog(admission.ProducerID(f.Observation.Producer))
}

// A login since the detector ran can turn a spray block into an advisory.
// Keep the evidence, but do not let an incident reuse it as a block request.
func customerSprayAdvisory(ip string, f alert.Finding) alert.Finding {
	proto := "SMTP"
	if f.Check == "mail_bruteforce" {
		proto = "IMAP/POP"
	}
	return alert.Finding{
		Check: "mail_bruteforce_suspected", Severity: alert.High, SourceIP: ip,
		Message:   fmt.Sprintf("Suspected %s password spray from %s (customer address, not blocked)", proto, ip),
		Details:   strings.TrimSpace(f.Message + " " + f.Details),
		Timestamp: f.Timestamp, LogReplayAt: f.LogReplayAt, DedupKey: f.DedupKey, Cause: f.Cause,
		Observation: f.Observation, Attribution: f.Attribution, Claims: f.Claims,
	}
}

// AutoBlockIPs processes all findings, including repeats, for IP blocking.
func AutoBlockIPs(cfg *config.Config, findings []alert.Finding) []alert.Finding {
	if !cfg.AutoResponse.Enabled || !cfg.AutoResponse.BlockIPs {
		return nil
	}
	work := autoBlockQueues.acquire()
	defer work.finish()
	var pending firewall.PendingAudit

	// Snapshot the wired firewall engine ONCE per call. A concurrent
	// SetIPBlocker (SIGHUP re-wire, test cleanup) can swap the global
	// mid-scan; reading the atomic pointer once and reusing the
	// returned value keeps every block decision in this batch routed
	// to the same engine. The previous unsynchronized read of the
	// global also tripped the race detector.
	slot := currentBlockerSlot()
	blocker := slot.b

	// exemptLogged holds the exempt subnets this call left alone. The netblock
	// sweep meets the same ones every few seconds, so a subnet the previous
	// call also left alone is not logged again.
	exemptLogged := make(map[string]struct{})
	defer func() { exemptSubnetsLogged = exemptLogged }()

	var actions []alert.Finding
	answeredSubnets := make(map[string]bool)

	// Load block state
	work.progress()
	state := work.loadState(cfg.StatePath)
	claims := loadCentralBlocks(cfg.StatePath)
	claims.audit.start(slot)
	blocks := snapshotBlocks(blocker, cfg.AutoResponse.NetBlock || len(claims.IPs) != 0, work.progress)
	var history *netblockHistory
	var historyErr error
	if cfg.AutoResponse.NetBlock && blocker != nil && blocks.err == nil {
		work.progress()
		// Keep unreadable history for inspection and count current blocks only.
		history, historyErr = loadNetblockHistory(cfg.StatePath)
		if historyErr != nil {
			work.observe(historyErr)
			fmt.Fprintf(os.Stderr, "autoblock: netblock history unavailable, counting current blocks only: %v\n", historyErr)
			history = &netblockHistory{IPs: map[string]time.Time{}, Subnets: map[string]time.Time{}}
		}
	}
	// A local request for an address central intelligence alone blocked
	// makes that block local; notices carry the request as the scan's do.
	claim := func(ip, findingID, check string) {
		cause := &alert.Cause{FindingID: findingID, Check: check}
		actions = append(actions, claimLocalBlock(cfg, blocker, state, claims, ip, cause, work.progress)...)
	}
	// Reservations retain the on-disk backlog until the cycle finishes.
	// Saving the drained queue here would lose unprocessed retries on a crash.
	sprayReservation := *state

	// Prune IPs that the firewall engine no longer has blocked.
	// The engine handles expiry natively via nftables timeouts -
	// we just sync our state to match. Use the live nftables query
	// when the engine supports it so the tracker stays in lock-step
	// with the kernel; the in-memory cache (IsBlocked) can lag when
	// the kernel expires entries before state.json is rewritten.
	var stillBlocked []blockedIP
	for _, b := range state.IPs {
		work.progress()
		if blocker != nil {
			if !blocks.contains(blocker, b.IP) {
				// Engine expired this block - clean up our state
				fmt.Fprintf(os.Stderr, "[%s] AUTO-UNBLOCK: %s removed (engine expired)\n", time.Now().Format("2006-01-02 15:04:05"), b.IP)
				continue
			}
		}
		stillBlocked = append(stillBlocked, b)
	}
	state.IPs = stillBlocked

	// Finish interrupted local claims even if their finding is never delivered again.
	for ip, c := range claims.IPs {
		if c.Local != nil && !c.Admission {
			actions = append(actions, claimLocalBlock(cfg, blocker, state, claims, ip, c.Local.Cause, work.progress)...)
		}
	}

	// Prune auto-response subnet blocks that now intersect the DoS-exempt set
	// before making new subnet decisions this cycle.
	if blocker != nil {
		pruneExemptAutoSubnets(cfg, blocker, work.progress, &pending)
	}

	// Check rate limit
	currentHour := autoBlockNow().Format("2006-01-02T15")
	if state.HourKey != currentHour {
		state.HourKey = currentHour
		state.BlocksThisHour = 0
		state.LoginSprayBlocksThisHour = 0
	}

	// Collect IPs to block from findings
	ipsToBlock := make(map[string]pendingIP)
	type evaluatedBlock struct{ findingID, ip string }
	evaluated := make(map[evaluatedBlock]bool)
	freshIPs := make(map[string]bool)
	breadth := make(map[string][]int)
	for i, f := range findings {
		switch {
		case f.AutoIPResponseEvaluated:
			evaluated[evaluatedBlock{alert.FindingID(f), extractIPFromFinding(f)}] = true
		case BlockableFinding(cfg, f):
			ip := extractIPFromFinding(f)
			if f.SprayBreadthOnly {
				if CustomerStanding(ip) {
					findings[i] = customerSprayAdvisory(ip, f)
					continue
				}
				breadth[ip] = append(breadth[ip], i)
			}
			freshIPs[ip] = true
		}
	}

	// Drain pending queue first (IPs from prior rate-limited or failed
	// cycles). Stale entries are dropped by name so the audit trail shows
	// exactly which attackers aged out instead of being blocked.
	var deferredPending []pendingIP
	pendingClaims := make(map[evaluatedBlock]pendingIP)
	for _, p := range state.Pending {
		work.beginPending(p)
		ip := normalizeBlockIP(p.IP)
		if ip == "" {
			fmt.Fprintf(os.Stderr, "auto-block: dropping invalid pending IP %q\n", p.IP)
			continue
		}
		p.IP = ip
		// A newly trusted proxy is no longer a retry candidate, even when
		// the budget or engine would defer its block before the final guard.
		if IsTrustedProxy(ip, cfg) {
			work.completePending(p)
			continue
		}
		// Retry only evidence still eligible under the current policy. Older
		// queues lack check identity; a free-text reason cannot establish it.
		if !BlockableFinding(cfg, alert.Finding{Check: p.Check, Severity: p.Severity, Cause: p.Cause}) {
			work.completePending(p)
			fmt.Fprintf(os.Stderr, "auto-block: dropping ineligible pending %s (check %q)\n", p.IP, p.Check)
			continue
		}
		if !p.QueuedAt.IsZero() && autoBlockNow().Sub(p.QueuedAt) > maxPendingAge {
			fmt.Fprintf(os.Stderr, "auto-block: dropping stale pending %s (queued %s)\n",
				p.IP, p.QueuedAt.Format(time.RFC3339))
			continue
		}
		if p.SprayBreadthOnly && CustomerStanding(ip) {
			// Retire a declined spray before merging fresh evidence. An
			// admitted request may still need its original outcome recovered.
			if p.ActionTTL != 0 && blocker == nil {
				deferredPending = append(deferredPending, p)
				continue
			}
			found, err := p.request(p.ActionTTL, true).recoverCustomerBlock(blocker, true)
			err = pending.Settle(err)
			if err != nil && !errors.Is(err, firewall.ErrActionFailed) {
				work.observe(err)
				deferredPending = append(deferredPending, p)
				continue
			}
			if !found || err != nil {
				actions = append(actions, customerSprayAdvisory(ip, alert.Finding{
					Check: p.Check, Message: p.Reason, Timestamp: autoBlockNow(),
					Cause: &alert.Cause{FindingID: p.FindingID, Check: p.Check},
				}))
			}
			work.completePending(p)
			continue
		}
		// Redispatch of the same observation must not retry a failed scan
		// block through the pending queue. A later cycle can still drain it.
		if evaluated[evaluatedBlock{p.FindingID, p.IP}] && !freshIPs[p.IP] && !isAlreadyBlocked(state, p.IP) {
			deferredPending = append(deferredPending, p)
			continue
		}
		if !isAlreadyBlocked(state, p.IP) {
			p.queueCandidate = work.candidate(p, ipsToBlock[p.IP].queueCandidate)
			ipsToBlock[p.IP] = p
		} else {
			if _, ok := claims.IPs[ip]; ok || claims.unread != nil {
				pendingClaims[evaluatedBlock{p.FindingID, ip}] = p
			}
			work.completePending(p)
		}
	}
	state.Pending = nil

	// Subnet fast-path: checks that represent a subnet directly.
	// Independent of the per-IP rate limit, because a single subnet block
	// replaces what would otherwise be hundreds of per-IP blocks.
	for _, f := range findings {
		work.progress()
		if f.AutoIPResponseEvaluated || checkpolicy.ResponsePolicyFor(f.Check).Subnet != admission.EntryMailSubnet || writableSpray(f) {
			continue
		}
		cidr := extractCIDRFromFinding(f)
		if cidr == "" {
			continue
		}
		// Admission checks standing before collateral. Legacy still applies
		// its own guards when the handoff leaves the range here.
		if respondConstituents(f, cidr, admission.EntryMailSubnet, nil) {
			continue
		}
		if cidrIntersectsInfra(cidr, cfg.InfraIPs) {
			continue
		}
		if shouldSkipAutoSubnet(cfg, cidr, exemptLogged) {
			continue
		}
		if isSubnetAlreadyBlocked(blocker, cidr) {
			continue
		}
		if !isAutoResponseActive(cfg) {
			if !canDryRunBlockSubnet(blocker, cidr) {
				continue
			}
			// Dry-run: same visibility contract as per-IP blocks - emit a
			// Warning notice instead of skipping silently.
			actions = append(actions, dryRunSubnetNotice(cidr, "", f))
			continue
		}
		if blocker == nil {
			fmt.Fprintf(os.Stderr, "auto-block: firewall engine not available, skipping subnet %s\n", cidr)
			continue
		}
		sb, ok := blocker.(subnetBlocker)
		if !ok {
			fmt.Fprintf(os.Stderr, "auto-block: firewall engine does not support subnet blocking, skipping %s\n", cidr)
			continue
		}
		reason := fmt.Sprintf("CSM auto-block (subnet): %s", truncate(f.Message, 100))
		err := callBlockSubnet(sb, cidr, reason, parseExpiry(cfg.AutoResponse.BlockExpiry), alert.FindingID(f))
		if !claims.audit.applied(cidr, err, true) {
			continue
		}
		answeredSubnets[cidr] = true
		fmt.Fprintf(os.Stderr, "[%s] AUTO-BLOCK-SUBNET: %s blocked\n", time.Now().Format("2006-01-02 15:04:05"), cidr)
		cause := alert.CauseOf(f)
		actions = append(actions, alert.Finding{
			Severity:  alert.Critical,
			Check:     "auto_block",
			Message:   fmt.Sprintf("AUTO-BLOCK-SUBNET: %s blocked", cidr),
			Details:   fmt.Sprintf("Reason: %s", f.Message),
			Timestamp: time.Now(),
			Cause:     &cause,
		})
	}

	// A durable retry must replay its stored request unchanged. Without
	// durable actions an action ID names no stored request.
	durableActions := false
	if durable, ok := blocker.(durableActionBlocker); ok {
		durableActions = durable.DurableActionsEnabled()
	}
	// An address admission accepted a block for has one enforcer: legacy
	// drops its queued retry and every other finding for that address this
	// scan. A refusal ends only a retry of that finding; independent evidence
	// and legacy-only spray retries keep their blocks.
	takenIPs := make(map[string]bool)
	for _, f := range findings {
		work.progress()
		if f.AutoIPResponseEvaluated || !BlockableFinding(cfg, f) {
			continue
		}

		ip := extractIPFromFinding(f)
		if ip == "" {
			continue
		}

		// Never block infra IPs or a trusted proxy, which carries every
		// visitor behind it.
		if isInfraIP(ip, cfg.InfraIPs) || ip == "127.0.0.1" || IsTrustedProxy(ip, cfg) {
			continue
		}

		// Admission is asked for the block the policy selects; the tracker,
		// the kernel and the hourly budget below are the legacy path's, and
		// a block admission takes leaves them alone. Mail spray keeps its
		// legacy block, whose lifetime and budget admission does not model,
		// so an executing admission only previews it.
		challenge := challengeSelected(cfg, f)
		if challenge {
			delete(pendingClaims, evaluatedBlock{alert.FindingID(f), ip})
		} else {
			if taken, accepted := respond(admission.KindBlockIP, f, ip, 0); taken {
				if accepted {
					takenIPs[ip] = true
					claim(ip, alert.FindingID(f), f.Check)
				} else {
					key := evaluatedBlock{alert.FindingID(f), ip}
					if !pendingClaims[key].LoginSpray {
						delete(pendingClaims, key)
					}
				}
				if p, ok := ipsToBlock[ip]; ok && (accepted || !p.LoginSpray && p.FindingID == alert.FindingID(f)) {
					work.candidateOutcome(p.queueCandidate, nil)
					work.finishCandidate(p.queueCandidate)
					delete(ipsToBlock, ip)
				}
				continue
			}
		}
		if takenIPs[ip] {
			continue
		}

		// Don't re-block already blocked IPs. A local block request still
		// makes a central-only block local.
		if isAlreadyBlocked(state, ip) || (blocker != nil && blocks.contains(blocker, ip)) {
			if !challenge {
				claim(ip, alert.FindingID(f), f.Check)
			}
			continue
		}

		// Skip IPs that are already being challenged, but do not let a
		// prior challenge suppress a later hard-block-only finding.
		if cl := GetChallengeIPList(); cl != nil && shouldSkipAutoBlockForChallenge(cfg, f) && localChallengeCovered(cl, ip, f.Timestamp) {
			continue
		}

		// A drained pending entry keeps its QueuedAt when the same IP
		// recurs in fresh findings; the check, severity and reason are refreshed.
		// The longest asked length survives the refresh. The block stays a
		// spray block only while every finding for the IP asks for one: any
		// other finding gives it block_expiry and the scan budget.
		findingID := alert.FindingID(f)
		if existing, ok := ipsToBlock[ip]; ok {
			if existing.ActionID == "" || !durableActions {
				existing.Reason = f.Message
				existing.Check = f.Check
				existing.Severity = f.Severity
				existing.FindingID = findingID
				existing.Cause = f.Cause
				existing.TTL = max(existing.TTL, f.BlockTTL)
				existing.LoginSpray = existing.LoginSpray && f.BlockTTL > 0
				existing.SprayBreadthOnly = existing.SprayBreadthOnly && f.SprayBreadthOnly
			}
			ipsToBlock[ip] = existing
		} else {
			p := pendingIP{IP: ip, Reason: f.Message, Check: f.Check, Severity: f.Severity, FindingID: findingID,
				Cause: f.Cause, TTL: f.BlockTTL, LoginSpray: f.BlockTTL > 0, SprayBreadthOnly: f.SprayBreadthOnly}
			p.queueCandidate = work.candidate(p, nil)
			ipsToBlock[ip] = p
		}
	}

	// Admission may have refused the same queued observation above.
	for _, p := range pendingClaims {
		claim(p.IP, p.FindingID, p.Check)
	}

	// Block IPs and queue candidates that cannot be attempted or completed.
	expiry := parseExpiry(cfg.AutoResponse.BlockExpiry)
	maxPerHour := cfg.AutoResponse.MaxBlocksPerHour
	if maxPerHour <= 0 {
		maxPerHour = config.DefaultMaxBlocksPerHour
	}

	budgetUnavailable := false
	if durable, ok := blocker.(interface {
		DurableActionsEnabled() bool
		FirewallScanBudget(string) (int, error)
	}); ok && durable.DurableActionsEnabled() {
		used, budgetErr := durable.FirewallScanBudget(currentHour)
		if budgetErr != nil {
			budgetUnavailable = true
			actions = append(actions, alert.Finding{Severity: alert.Warning, Check: "auto_block", Message: "Firewall action accounting unavailable; scan blocks deferred", Details: budgetErr.Error(), DedupKey: "accounting", Timestamp: time.Now()})
		} else {
			state.BlocksThisHour = used
		}
	}
	// http_asn_crawl: surgical subnet tempban for confirmed Critical findings.
	// Each CIDR consumes one MaxBlocksPerHour slot. Independent of the per-IP
	// list but shares its hourly budget. Skips infra intersections and
	// already-blocked subnets; dry-run emits notices instead of blocking and
	// consumes no budget.
	if sb, ok := blocker.(subnetBlocker); ok {
		peers := crawlPeerBatch(findings)
		tempban := parseExpiryWithDefault(cfg.AutoResponse.HTTPASNCrawlTempban, config.DefaultHTTPASNCrawlTempban)
		for _, f := range findings {
			work.progress()
			if f.AutoIPResponseEvaluated || checkpolicy.ResponsePolicyFor(f.Check).Subnet != admission.EntryASNCrawl || f.Severity != alert.Critical || len(f.CIDRs) == 0 {
				continue
			}
			for _, cidr := range f.CIDRs {
				work.progress()
				// As for a mail spray, admission sees the range before
				// legacy's own guards, so its collateral answer is recorded.
				if respondConstituents(f, cidr, admission.EntryASNCrawl, peers) {
					continue
				}
				if cidrIntersectsInfra(cidr, cfg.InfraIPs) {
					continue
				}
				if shouldSkipAutoSubnet(cfg, cidr, exemptLogged) {
					continue
				}
				if isSubnetAlreadyBlocked(blocker, cidr) {
					continue
				}
				if !isAutoResponseActive(cfg) {
					if !canDryRunBlockSubnet(blocker, cidr) {
						continue
					}
					actions = append(actions, dryRunSubnetNotice(cidr, " (asn-crawl)", f))
					continue
				}
				if budgetUnavailable || state.BlocksThisHour >= maxPerHour {
					continue
				}
				reason := fmt.Sprintf("CSM auto-block (asn-crawl): %s", truncate(f.Message, 100))
				ttl := tempban
				if ttl > expiry && CustomerStanding(cidr) {
					ttl = expiry
				}
				var subnetErr error
				if durable, ok := blocker.(interface {
					DurableActionsEnabled() bool
					BlockSubnetRequest(firewall.ActionRequest, *firewall.ScanAdmission) error
				}); ok && durable.DurableActionsEnabled() {
					subnetErr = durable.BlockSubnetRequest(firewall.ActionRequest{ID: rand.Text(), Operation: "block_subnet", Target: cidr, Reason: reason, TTL: ttl, FindingID: alert.FindingID(f), Actor: "daemon", Source: BlockSourceScan, Automatic: true}, &firewall.ScanAdmission{Window: currentHour, Limit: maxPerHour})
				} else {
					subnetErr = callBlockSubnet(sb, cidr, reason, ttl, alert.FindingID(f))
				}
				if !claims.audit.applied(cidr, subnetErr, true) {
					continue
				}
				state.BlocksThisHour++
				cause := alert.CauseOf(f)
				actions = append(actions, alert.Finding{
					Severity:  alert.Critical,
					Check:     "auto_block",
					Message:   fmt.Sprintf("AUTO-BLOCK-SUBNET: %s blocked (asn-crawl)", cidr),
					Details:   fmt.Sprintf("Reason: %s", f.Message),
					Timestamp: time.Now(),
					Cause:     &cause,
				})
			}
		}
	}

	scanLimited, sprayLimited := false, false
	sprayBudgetUnavailable := false
	droppedPending := 0
	engineUnavailableRequeued := 0
	// requeue preserves an IP that could not be blocked this cycle (rate
	// limit, engine unavailable, transient block error). QueuedAt is
	// stamped on first entry so the drain's age check can retire it; the
	// bound keeps a sustained flood from growing the queue without limit,
	// and overflow drops are named so they remain identifiable in logs.
	// Spray retries hold at most half the queue, so a spray backlog over its
	// own budget cannot push other retries out.
	sprayPending, sprayShareDropped := 0, 0
	requeue := func(p pendingIP) bool {
		if p.QueuedAt.IsZero() {
			p.QueuedAt = autoBlockNow()
		}
		if len(state.Pending) < maxPendingBlocks && (!p.LoginSpray || sprayPending < maxPendingBlocks/2) {
			state.Pending = append(state.Pending, work.requeueCandidate(p))
			if p.LoginSpray {
				sprayPending++
			}
			return true
		}
		work.rejectCandidate(p.queueCandidate)
		full := "pending queue"
		if len(state.Pending) < maxPendingBlocks {
			full = "mail spray share of the pending queue"
			sprayShareDropped++
		}
		fmt.Fprintf(os.Stderr, "auto-block: %s full, dropping %s\n", full, p.IP)
		droppedPending++
		return false
	}
	// Admit all non-spray retries before spray retries, including deferred
	// redispatches. Otherwise map order can discard non-spray evidence even
	// while spray occupies less than half the queue.
	type queuedCandidate struct {
		pending  pendingIP
		deferred bool
	}
	candidates := make([]queuedCandidate, 0, len(ipsToBlock)+len(deferredPending))
	for _, spray := range []bool{false, true} {
		for _, p := range deferredPending {
			if p.LoginSpray == spray {
				p.queueCandidate = work.candidate(p, nil)
				candidates = append(candidates, queuedCandidate{pending: p, deferred: true})
			}
		}
		for _, p := range ipsToBlock {
			if p.LoginSpray == spray {
				candidates = append(candidates, queuedCandidate{pending: p})
			}
		}
	}
	for _, candidate := range candidates {
		cand := candidate.pending
		ip := cand.IP
		work.progress()
		work.startCandidate(cand.queueCandidate)
		if candidate.deferred {
			requeue(cand)
			continue
		}
		durableRetry := false
		if durable, ok := blocker.(durableActionBlocker); ok {
			durableRetry = cand.ActionID != "" && durable.DurableActionsEnabled()
		}
		// Spray blocks have their own budget of the same size. The durable
		// store counts only the scan budget.
		used := &state.BlocksThisHour
		if cand.LoginSpray {
			used = &state.LoginSprayBlocksThisHour
			// Nothing in the store caps a spray block: its retries wait
			// for the spray budget like a first attempt.
			durableRetry = false
		}
		// Existing requests need recovery even when their admission used the
		// last slot. The durable store still caps any identity not yet admitted.
		accountingUnavailable := budgetUnavailable || (cand.LoginSpray && sprayBudgetUnavailable)
		if accountingUnavailable || (*used >= maxPerHour && !durableRetry) {
			requeue(cand)
			if !accountingUnavailable {
				sprayLimited = sprayLimited || cand.LoginSpray
				scanLimited = scanLimited || !cand.LoginSpray
			}
			continue
		}

		// Block via firewall engine (nftables)
		if blocker == nil {
			work.candidateOutcome(cand.queueCandidate, ErrNoIPBlocker)
			observeBlockOutcome(firewall.BlockOutcomeNoop, ErrNoIPBlocker, BlockSourceScan)
			if requeue(cand) {
				engineUnavailableRequeued++
			}
			continue
		}
		if cand.ActionID == "" {
			cand.ActionID = rand.Text()
		}
		if cand.LoginSpray {
			// Charge before the kernel call: an uncertain result or a crash
			// after mutation must not leave the next cycle with fresh credit.
			sprayReservation.HourKey = state.HourKey
			sprayReservation.BlocksThisHour = state.BlocksThisHour
			sprayReservation.LoginSprayBlocksThisHour = *used + 1
			if err := persistAutoBlockState(cfg.StatePath, &sprayReservation); err != nil {
				work.observe(err)
				work.candidateOutcome(cand.queueCandidate, err)
				sprayBudgetUnavailable = true
				requeue(cand)
				actions = append(actions, alert.Finding{Severity: alert.Warning, Check: "auto_block", Message: "Block accounting unavailable; mail spray blocks deferred", Details: err.Error(), DedupKey: "spray_accounting", Timestamp: time.Now()})
				continue
			}
			*used++
		}
		res, err := applyBlockLocked(cfg, blocker, state, claims, cand.request(expiry, durableActions),
			work.progress, func(err error) { work.candidateOutcome(cand.queueCandidate, err) })
		if durableActions {
			cand.ActionTTL = res.actionTTL
		}
		err = pending.Settle(err)
		// Keep the original reservation for an uncertain block. A verified
		// replay is a no-op and must release this attempt's reservation.
		if cand.LoginSpray && ((err == nil && res.Outcome != firewall.BlockOutcomeLive) ||
			errors.Is(err, firewall.ErrActionFailed) || errors.Is(err, firewall.ErrIPProtected) || errors.Is(err, firewall.ErrActionDryRun) ||
			errors.Is(err, firewall.ErrJournalUnavailable)) {
			*used--
		}
		if err != nil {
			if errors.Is(err, firewall.ErrActionFailed) {
				// A proven rejection is terminal for this request ID. A later
				// attempt gets independent admission under the current policy.
				cand.ActionID = ""
				cand.ActionTTL = 0
			}
			// Protected IPs (the server's own interface or infra_ips) are
			// intentionally never blocked -- an expected no-op, not a failure.
			// The triggering finding still stands, so suspicious activity from a
			// protected address is still surfaced. Any other error is treated
			// as transient and the IP is requeued when capacity permits; the
			// age cap retires it if the failure persists.
			if !errors.Is(err, firewall.ErrIPProtected) {
				if requeue(cand) {
					fmt.Fprintf(os.Stderr, "auto-block: error blocking %s: %v (requeued)\n", ip, err)
				} else {
					fmt.Fprintf(os.Stderr, "auto-block: error blocking %s: %v (retry dropped)\n", ip, err)
				}
			} else {
				work.finishCandidate(cand.queueCandidate)
			}
			continue
		}
		// Each notice names the finding behind the block, so the known-
		// customer alert and the summary can say which check blocked.
		for _, notice := range res.Findings {
			if notice.Check == "mail_bruteforce_suspected" && len(breadth[ip]) > 0 {
				// The incident correlator reads this batch after the block.
				for _, i := range breadth[ip] {
					findings[i] = customerSprayAdvisory(ip, findings[i])
				}
				continue
			}
			notice.Cause = &alert.Cause{FindingID: cand.FindingID, Check: cand.Check}
			actions = append(actions, notice)
		}
		if res.Outcome != firewall.BlockOutcomeLive {
			work.finishCandidate(cand.queueCandidate)
			continue
		}
		// This is a new block even if the previous one ended between scans.
		delete(blocks.byIP, ip)
		if history != nil {
			delete(history.Active, ip)
		}
		if blocker.IsBlocked(ip) {
			fmt.Fprintf(os.Stderr, "[%s] AUTO-BLOCK: %s blocked (expires in %s)\n", time.Now().Format("2006-01-02 15:04:05"), ip, res.actionTTL)
		}
		if !cand.LoginSpray {
			*used++
		}
		work.finishCandidate(cand.queueCandidate)
	}
	if engineUnavailableRequeued > 0 {
		fmt.Fprintf(os.Stderr, "auto-block: firewall engine not available, requeued %d IPs\n", engineUnavailableRequeued)
	}

	// One warning an hour covers both budgets; a budget that fills after it
	// is named in the next hour's warning.
	rateLimited := scanLimited || sprayLimited
	warnRateLimit := rateLimited && state.RateLimitWarnedHour != currentHour
	warnPendingDrop := droppedPending > 0 && state.PendingDropWarnedHour != currentHour
	if warnRateLimit || warnPendingDrop {
		dropped := "queue full"
		switch {
		case sprayShareDropped == droppedPending:
			dropped = "mail spray share of the queue full"
		case sprayShareDropped > 0:
			dropped = "queue or mail spray share full"
		}
		var msg string
		kind := "pending_dropped"
		if rateLimited {
			kind = "rate_limit"
			limit := fmt.Sprintf("rate limit reached (%d/hour)", maxPerHour)
			switch {
			case scanLimited && sprayLimited:
				limit = fmt.Sprintf("rate limit and mail login spray budget reached (%d/hour each)", maxPerHour)
			case sprayLimited:
				limit = fmt.Sprintf("mail login spray budget reached (%d/hour)", maxPerHour)
			}
			msg = fmt.Sprintf("Auto-block %s, %d IPs queued for next cycle", limit, len(state.Pending))
			if droppedPending > 0 {
				// Drops are IPs that will never be blocked. They must not
				// hide behind a rate limit that was already reported.
				kind = "rate_limit_dropped"
				msg += fmt.Sprintf(", %d dropped (%s)", droppedPending, dropped)
			}
		} else {
			full := "pending " + dropped
			if sprayShareDropped > 0 {
				full = dropped
			}
			msg = fmt.Sprintf("Auto-block %s, %d IPs queued for retry, %d dropped", full, len(state.Pending), droppedPending)
		}
		// The identity is the kind: the counts change every hour it lasts.
		actions = append(actions, alert.Finding{
			Severity:  alert.Warning,
			Check:     "auto_block",
			Message:   msg,
			DedupKey:  kind,
			Timestamp: time.Now(),
		})
		if rateLimited {
			state.RateLimitWarnedHour = currentHour
		}
		if droppedPending > 0 {
			state.PendingDropWarnedHour = currentHour
		}
	}

	// Subnet auto-blocking: detect per-family subnet patterns. Runs in
	// dry-run too so escalations that would fire (from live blocks recorded
	// before dry-run was enabled) surface as notices.
	excludedCentral := make(map[string]bool)
	netblockRows := blocks.reconcileBlockRows(cfg, blocker, state, claims, history, excludedCentral, work.progress)
	if blocks.err != nil {
		work.observe(blocks.err)
		fmt.Fprintf(os.Stderr, "autoblock: block provenance unavailable, deferring netblock escalation: %v\n", blocks.err)
	}
	if history != nil {
		threshold := NetBlockThreshold(cfg)
		subnetExpiry := parseExpiry(cfg.AutoResponse.BlockExpiry)
		// Count addresses blocked inside the window per subnet (IPv4 /24,
		// IPv6 /64), not only those blocked right now: a subnet that rotates
		// addresses keeps one block live at a time and would never escalate.
		now := autoBlockNow()
		window := netblockWindow(cfg)
		for ip, c := range claims.IPs {
			// A claim settled this cycle is local now.
			if !c.settled {
				excludedCentral[ip] = true
			}
		}
		current := currentlyBlocked(netblockRows, blocks.live, blocks.listed, history, blocker, excludedCentral)
		historyChanged := recordNetblockHistory(history, netblockRows, current, blocker, now, window)
		// Direct mail-spray blocks answer the same prior offenders as a
		// threshold-based block, even when the IP blocks have already ended.
		for cidr := range answeredSubnets {
			history.Subnets[cidr] = now
			historyChanged = true
		}
		subnetCounts, sprayCounts := netblockCounts(cfg, history, current, blocker, now, window)
		// The cause is the newest block that counted; listed C2 servers
		// never do.
		subnetCauses := make(map[string]blockedIP)
		subnetBlocked := make(map[string]bool)
		for _, b := range netblockRows {
			if b.FindingID == "" || !current[b.IP] || c2Listed(cfg, b.IP) {
				continue
			}
			cidr := subnetEscalationCIDR(b.IP)
			prior := subnetCauses[cidr]
			if cidr != "" && (prior.FindingID == "" || b.BlockedAt.After(prior.BlockedAt) || (b.BlockedAt.Equal(prior.BlockedAt) && b.FindingID > prior.FindingID)) {
				subnetCauses[cidr] = b
			}
		}
		for cidr, count := range subnetCounts {
			work.progress()
			if count >= threshold && !subnetBlocked[cidr] {
				if sb, ok := blocker.(subnetBlocker); ok {
					if isSubnetAlreadyBlocked(blocker, cidr) {
						continue
					}
					if cidrIntersectsInfra(cidr, cfg.InfraIPs) {
						continue
					}
					if shouldSkipAutoSubnet(cfg, cidr, exemptLogged) {
						continue
					}
					// Only scan customer logins if the range needs spray evidence.
					if count-sprayCounts[cidr] < threshold && CustomerStanding(cidr) {
						continue
					}
					if respondNetblock() {
						continue
					}
					if !isAutoResponseActive(cfg) {
						if !canDryRunBlockSubnet(blocker, cidr) {
							continue
						}
						subnetBlocked[cidr] = true
						actions = append(actions, alert.Finding{
							Severity:  alert.Warning,
							Check:     "auto_block",
							Message:   fmt.Sprintf("AUTO-NETBLOCK [dry-run]: %s would be blocked (%d IPs from same subnet)", cidr, count),
							Timestamp: time.Now(),
							Cause:     netblockCause(subnetCauses[cidr]),
						})
						continue
					}
					reason := fmt.Sprintf("Auto-netblock: %d IPs from %s within %s", count, cidr, window)
					err := callBlockSubnet(sb, cidr, reason, subnetExpiry, subnetCauses[cidr].FindingID)
					if claims.audit.applied(cidr, err, true) {
						subnetBlocked[cidr] = true
						history.Subnets[cidr] = now
						historyChanged = true
						fmt.Fprintf(os.Stderr, "[%s] AUTO-NETBLOCK: %s blocked (%d IPs from same subnet)\n", time.Now().Format("2006-01-02 15:04:05"), cidr, count)
						actions = append(actions, alert.Finding{
							Severity:  alert.Critical,
							Check:     "auto_block",
							Message:   fmt.Sprintf("AUTO-NETBLOCK: %s blocked (%d IPs from same subnet)", cidr, count),
							Timestamp: time.Now(),
							Cause:     netblockCause(subnetCauses[cidr]),
						})
					}
				}
			}
		}
		if historyChanged && historyErr == nil {
			work.progress()
			if err := saveNetblockHistory(cfg.StatePath, history); err != nil {
				work.observe(err)
				fmt.Fprintf(os.Stderr, "autoblock: %v\n", err)
			}
		}
	}

	// Save state (expired IPs were already pruned at the top of this function).
	work.saveClaimedState(cfg.StatePath, state, claims)
	work.complete()
	warnPendingAutoAudit(pending || claims.audit.pending)
	return claims.audit.appendNotice(actions)
}

// isBlockedLiveOrCached returns the live nftables status when the
// blocker supports it, otherwise falls back to the cached IsBlocked
// view. The reconcile loop relies on this to prune blocked_ips.json
// entries the kernel has already expired even when state.json has not
// caught up yet. Live lookup errors keep the cached answer so transient
// netlink failures do not erase the local tracker.
func isBlockedLiveOrCached(b IPBlocker, ip string) bool {
	if lb, ok := b.(liveBlocker); ok {
		blocked, err := lb.IsBlockedLive(ip)
		if err == nil {
			return blocked
		}
	}
	return b.IsBlocked(ip)
}

// liveBlockedSnapshot takes one bulk membership snapshot for the cycle. A
// blocker that cannot produce one leaves callers on the legacy per-IP path.
// A failed bulk dump returns an uncovered snapshot so valid IPs use cached
// status without issuing the same failing dump once per tracked address.
func liveBlockedSnapshot(b IPBlocker) (firewall.LiveBlockedSnapshot, bool) {
	lister, ok := b.(liveBlockedLister)
	if !ok {
		return firewall.LiveBlockedSnapshot{}, false
	}
	snap, err := lister.LiveBlockedSet()
	if err != nil {
		// The snapshot still describes whichever families answered, so keep
		// it: discarding it would drop a healthy family to cached status
		// because the other one failed.
		fmt.Fprintf(os.Stderr, "auto-block: live blocked-set dump incomplete, using cached status for uncovered families: %v\n", err)
	}
	return snap, true
}

// contains answers from the cycle's bulk snapshot when it covers
// the IP's address family. An uncovered family uses cached status; retrying a
// live query would repeat the same set dump and could turn an unknown result
// into a false absence. Blockers without snapshot support retain the legacy
// per-IP live lookup.
func (s blockSnapshot) contains(b IPBlocker, ip string) bool {
	if s.listed {
		if blocked, known := s.live.Contains(ip); known {
			return blocked
		}
		return b.IsBlocked(ip)
	}
	return isBlockedLiveOrCached(b, ip)
}

// callBlockIP dispatches to the outcome-reporting interface when the
// underlying blocker implements it, otherwise falls back to the legacy
// IPBlocker interface and assumes the call landed live (the behaviour
// every IPBlocker had before BlockIPOutcome existed). This keeps tests
// and any third-party implementations of IPBlocker working unchanged.
func callBlockIP(b IPBlocker, ip, reason string, timeout time.Duration, findingID string) (firewall.BlockOutcome, error) {
	if ob, ok := b.(interface {
		BlockIPOutcomeWithFindingID(string, string, time.Duration, string) (firewall.BlockOutcome, error)
	}); ok {
		return ob.BlockIPOutcomeWithFindingID(ip, reason, timeout, findingID)
	}
	if ob, ok := b.(outcomeBlocker); ok {
		return ob.BlockIPOutcome(ip, reason, timeout)
	}
	err := b.BlockIP(ip, reason, timeout)
	if err != nil && !errors.Is(err, firewall.ErrActionAuditPending) {
		return firewall.BlockOutcomeNoop, err
	}
	return firewall.BlockOutcomeLive, err
}

// shouldSkipAutoBlockForChallenge reports whether an IP carrying this finding
// should be left for the challenge gate instead of hard-blocked. It is the
// exact inverse of responseActionForFinding resolving to a block, so the two
// auto-response paths share one decision.
func shouldSkipAutoBlockForChallenge(cfg *config.Config, f alert.Finding) bool {
	return responseActionForFinding(cfg, f) == responseChallenge
}

// lengthenRepeatBlock lengthens an existing temp block to the long lifetime.
// The real engine implements blockLengthener and re-arms the kernel timeout in
// place. Legacy blockers that only implement BlockIP have not marked the IP
// blocked in a way that trips skipExisting, so a fresh long block on them
// lands live; that fallback preserves pre-existing behaviour for tests and
// third-party implementations.
func lengthenRepeatBlock(b IPBlocker, ip, reason, findingID string, ttl time.Duration, expected *firewall.BlockedEntry, audit *autoBlockAudit) bool {
	if ttl <= 0 {
		return false
	}
	_ = respondDerived(ApplyBlockRequest{Entry: admission.EntryPermblock}, nil)
	if guarded, ok := b.(interface {
		LengthenBlockIfUnchanged(firewall.BlockedEntry, string, string, time.Duration) (firewall.BlockOutcome, error)
	}); ok && expected != nil {
		outcome, err := guarded.LengthenBlockIfUnchanged(*expected, reason, findingID, ttl)
		return audit.applied(ip, err, outcome == firewall.BlockOutcomeLive)
	}
	if bl, ok := b.(blockLengthener); ok {
		outcome, err := bl.LengthenBlockWithFindingID(ip, reason, findingID, ttl)
		return audit.applied(ip, err, outcome == firewall.BlockOutcomeLive)
	}
	outcome, err := callBlockIP(b, ip, reason, ttl, findingID)
	return audit.applied(ip, err, outcome == firewall.BlockOutcomeLive)
}

// The engine's last error can change again before this batch ends. Keep the
// first refusal here and share the outage notice with the other block paths.
type autoBlockAudit struct {
	slot    *fwBlockerSlot
	pending firewall.PendingAudit
	refused error
}

func (a *autoBlockAudit) start(slot *fwBlockerSlot) {
	a.slot = slot
	// A maintenance tick or an operator write may have restored the journal.
	if j, ok := slot.b.(interface{ JournalError() error }); ok && slot.journalWarned && j.JournalError() == nil {
		slot.journalWarned = false
	}
}

func (a *autoBlockAudit) observe(err error, live bool) {
	if a.slot == nil {
		return
	}
	if errors.Is(err, firewall.ErrJournalUnavailable) {
		if !a.slot.journalWarned && a.refused == nil {
			a.refused = err
		}
		a.slot.journalWarned = true
	} else if err == nil && live {
		a.slot.journalWarned = false
	}
}

func (a *autoBlockAudit) applied(target string, err error, live bool) bool {
	err = a.pending.Settle(err)
	a.observe(err, live)
	if err != nil {
		fmt.Fprintf(os.Stderr, "auto-block: firewall action for %s: %v\n", target, err)
		return false
	}
	return live
}

func (a *autoBlockAudit) appendNotice(findings []alert.Finding) []alert.Finding {
	if a.refused == nil {
		return findings
	}
	return append(findings, alert.Finding{
		Severity: alert.Warning, Check: "auto_block", DedupKey: "firewall_journal",
		Message: "Firewall action journal unavailable; some automatic blocks deferred",
		Details: a.refused.Error(), Timestamp: time.Now(),
	})
}

func warnPendingAutoAudit(pending firewall.PendingAudit) {
	if pending {
		fmt.Fprintf(os.Stderr, "auto-block: %v\n", firewall.ErrActionAuditPending)
	}
}

func isSubnetAlreadyBlocked(b IPBlocker, cidr string) bool {
	sb, ok := b.(subnetBlockStatus)
	return ok && sb.IsSubnetBlocked(cidr)
}

// ExtractIPFromFinding is the address a finding's parser read, the one the
// automatic responses act on.
func ExtractIPFromFinding(f alert.Finding) string {
	return extractIPFromFinding(f)
}

// ManualBlockIP returns the address an operator may block from a finding: the
// one auto-block would act on, for any check that reports an attacker,
// including the login-failure checks that block only when configured. It is
// empty for every other check, whose messages can quote a victim or customer
// address from a log line.
func ManualBlockIP(f alert.Finding) string {
	if !blockableCheck(f.Check, true) {
		return ""
	}
	return extractIPFromFinding(f)
}

// extractIPFromFinding is the address a finding's parser read. Message text
// is never read for one: it can carry log-injected content.
func extractIPFromFinding(f alert.Finding) string {
	return normalizeBlockIP(f.SourceIP)
}

// canonicalBlockIP preserves invalid literals for the normal firewall refusal.
func canonicalBlockIP(raw string) string {
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	return raw
}

func normalizeBlockIP(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.Trim(raw, "[]")
	ip := net.ParseIP(raw)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

func isAlreadyBlocked(state *blockState, ip string) bool {
	for _, b := range state.IPs {
		if b.IP == ip {
			return true
		}
	}
	return false
}

func parseExpiry(s string) time.Duration {
	return parseExpiryWithDefault(s, config.DefaultBlockExpiry)
}

func parseExpiryWithDefault(s, fallback string) time.Duration {
	d, err := time.ParseDuration(s)
	if s != "" && err == nil && d > 0 {
		return d
	}
	d, _ = time.ParseDuration(fallback)
	return d
}

func loadBlockState(statePath string) *blockState {
	state, err := readBlockState(statePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "autoblock: %v; ignoring queued blocks\n", err)
		return &blockState{}
	}
	return state
}

func readBlockState(statePath string) (*blockState, error) {
	path := filepath.Join(statePath, blockStateFile)
	data, err := osFS.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &blockState{}, nil
		}
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	state := &blockState{}
	if err := json.Unmarshal(data, state); err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	for i := range state.IPs {
		state.IPs[i].IP = canonicalBlockIP(state.IPs[i].IP)
	}
	return state, nil
}

func saveBlockState(statePath string, s *blockState) {
	if err := writeBlockState(statePath, s); err != nil {
		logBlockStateFailure(statePath, err)
	}
}

func writeBlockState(statePath string, s *blockState) error {
	return atomicio.AtomicWriteJSON(filepath.Join(statePath, blockStateFile), 0o600, s)
}

func logBlockStateFailure(statePath string, err error) {
	fmt.Fprintf(os.Stderr, "autoblock: persist %s failed: %v\n", filepath.Join(statePath, blockStateFile), err)
}

// subnetEscalationCIDR returns the canonical CIDR used by the
// auto-netblock escalation path for the given IP. IPv4 collapses to
// /24 (the historical block size); IPv6 collapses to /64 because most
// providers hand out /64 prefixes to end users -- /128 would let
// attackers rotate addresses inside the same /64 and never escalate,
// while a wider prefix would risk taking down legitimate neighbours.
// Returns "" for unparseable input.
func subnetEscalationCIDR(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ""
	}
	if ip4 := parsed.To4(); ip4 != nil {
		return fmt.Sprintf("%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2])
	}
	ip16 := parsed.To16()
	if ip16 == nil {
		return ""
	}
	mask := net.CIDRMask(64, 128)
	network := ip16.Mask(mask)
	return (&net.IPNet{IP: network, Mask: mask}).String()
}

// --- Repeat-offender escalation to 30-day blocks (LF_PERMBLOCK) ---

type permBlockTracker struct {
	IPs      map[string][]time.Time `json:"ips"` // IP -> list of block timestamps
	LongEnds map[string]time.Time   `json:"long_ends,omitempty"`
}

// checkPermBlockEscalation records a strike. It returns the tracker when
// the address qualifies for a long block or renewal.
func checkPermBlockEscalation(statePath, ip string, count int, interval time.Duration) *permBlockTracker {
	tracker, due, _ := recordPermBlockStrike(statePath, ip, count, interval, autoBlockNow(), false)
	if due {
		return tracker
	}
	return nil
}

// A replay uses the timestamp durably assigned to the local observation.
// Rewriting the tracker with the same strike is safe after an uncertain write.
func recordPermBlockStrike(statePath, ip string, count int, interval time.Duration, at time.Time, replay bool) (*permBlockTracker, bool, error) {
	tracker, err := readPermBlockTracker(statePath)
	if err != nil {
		return nil, false, err
	}
	// Older derived requests stored the address exactly as their caller supplied it.
	canonical := canonicalBlockIP(ip)
	for raw, times := range tracker.IPs {
		if raw != ip && canonicalBlockIP(raw) == canonical {
			tracker.IPs[ip] = append(tracker.IPs[ip], times...)
			delete(tracker.IPs, raw)
		}
	}
	for raw, end := range tracker.LongEnds {
		if raw != ip && canonicalBlockIP(raw) == canonical {
			if end.After(tracker.LongEnds[ip]) {
				tracker.LongEnds[ip] = end
			}
			delete(tracker.LongEnds, raw)
		}
	}
	cutoff := at.Add(-interval)
	if !replay || !slices.ContainsFunc(tracker.IPs[ip], at.Equal) {
		tracker.IPs[ip] = append(tracker.IPs[ip], at)
	}

	// Clean old entries for this IP
	var recent []time.Time
	for _, t := range tracker.IPs[ip] {
		if t.After(cutoff) {
			recent = append(recent, t)
		}
	}
	slices.SortFunc(recent, time.Time.Compare)
	tracker.IPs[ip] = recent

	// Clean old IPs entirely (haven't been seen in 2x the interval)
	// Doubling a valid duration can overflow.
	inactiveBefore := cutoff.Add(-interval)
	for k, times := range tracker.IPs {
		if len(times) == 0 {
			delete(tracker.IPs, k)
			continue
		}
		latest := times[len(times)-1]
		if latest.Before(inactiveBefore) {
			delete(tracker.IPs, k)
		}
	}

	for address, end := range tracker.LongEnds {
		if !at.Before(end.Add(admission.LongRenewal)) {
			delete(tracker.LongEnds, address)
		}
	}
	if err := writePermBlockTracker(statePath, tracker); err != nil {
		return nil, false, err
	}
	end, wasLong := tracker.LongEnds[ip]
	due := len(recent) >= count || (wasLong && !at.Before(end))
	return tracker, due, nil
}

func readPermBlockTracker(statePath string) (*permBlockTracker, error) {
	tracker := &permBlockTracker{IPs: make(map[string][]time.Time)}
	path := filepath.Join(statePath, "permblock_tracker.json")
	data, err := osFS.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return tracker, nil
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "autoblock: reading %s: %v\n", path, err)
		return tracker, err
	}
	// A failed read keeps the file for a retry; a corrupt one starts over,
	// so escalation keeps working.
	if err = json.Unmarshal(data, tracker); err != nil {
		fmt.Fprintf(os.Stderr, "autoblock: %s is corrupt, ignoring escalation history: %v\n", path, err)
		return &permBlockTracker{IPs: make(map[string][]time.Time)}, nil
	}
	if tracker.IPs == nil {
		tracker.IPs = make(map[string][]time.Time)
	}
	return tracker, nil
}

func writePermBlockTracker(statePath string, tracker *permBlockTracker) error {
	path := filepath.Join(statePath, "permblock_tracker.json")
	if err := atomicio.AtomicWriteJSON(path, 0o600, tracker); err != nil {
		fmt.Fprintf(os.Stderr, "autoblock: persist %s failed: %v\n", path, err)
		return err
	}
	return nil
}

// AutoBlockFlushResult reports which phases of a coordinated firewall flush
// completed and whether its best-effort persisted-state snapshot was readable.
type AutoBlockFlushResult struct {
	Flushed      bool
	BlockedCount int
	SnapshotErr  error
	AuditPending firewall.PendingAudit // flushed, but not logged yet
}

// FlushAutoBlockState snapshots the engine's pre-flush IPs, runs an operator
// firewall flush, and clears the auto-block bookkeeping in one critical
// section. Without this the flush was self-reverting: surviving ThreatDB temp
// rows re-flagged every flushed IP through ip_reputation on the next scan and
// re-blocked it, and stale tracker entries suppressed re-block accounting.
// Tracker entries the engine never held are cleaned up too. Pending entries
// are kept - they are queued candidates, not blocks.
//
// The firewall mutation and cleanup stay serialized with AutoBlockIPs so a
// concurrent scan either finishes before the snapshot or starts after cleanup
// with fresh evidence. Result.Flushed is true with a non-nil error when the
// firewall was flushed but bookkeeping cleanup was only partial. SnapshotErr
// is advisory because the tracker-side union still covers tracked auto-blocks.
func FlushAutoBlockState(statePath string, flush func() error) (AutoBlockFlushResult, error) {
	work := autoBlockQueues.acquire()
	defer work.finish()

	var result AutoBlockFlushResult
	work.progress()
	engineState, snapshotErr := firewall.LoadState(statePath)
	result.SnapshotErr = snapshotErr
	var ips []string
	if snapshotErr == nil {
		ips = make([]string, 0, len(engineState.Blocked))
		for _, b := range engineState.Blocked {
			if !b.Unverified {
				ips = append(ips, b.IP)
			}
		}
		result.BlockedCount = len(ips)
	}
	work.progress()
	if err := result.AuditPending.Settle(flush()); err != nil {
		work.observe(err)
		work.complete()
		return result, fmt.Errorf("flushing blocked IPs: %w", err)
	}
	result.Flushed = true
	work.beginCleanup(statePath, ips, snapshotErr)

	var cleanupErr error
	work.progress()
	state, err := work.readState(statePath)
	seenCapacity := len(ips)
	if state != nil {
		seenCapacity += len(state.IPs) + len(state.CleanupPending)
	}
	seen := make(map[string]bool, seenCapacity)
	cleanupIPs := make([]string, 0, seenCapacity)
	addCleanupIP := func(ip string) {
		if !seen[ip] {
			seen[ip] = true
			cleanupIPs = append(cleanupIPs, ip)
			work.admitCleanup(ip)
		}
	}
	for _, ip := range ips {
		addCleanupIP(ip)
	}
	if err != nil {
		work.observe(err)
		cleanupErr = errors.Join(cleanupErr, fmt.Errorf("reading auto-block state: %w", err))
	} else {
		for _, b := range state.IPs {
			addCleanupIP(b.IP)
		}
		for _, ip := range state.CleanupPending {
			addCleanupIP(ip)
		}
	}

	sdb := store.Global()
	tdb := GetThreatDB()
	failed := make([]string, 0)
	for _, ip := range cleanupIPs {
		work.startCleanup(ip)
		cleanupFailed := false
		if sdb != nil {
			if err := RemoveStoredTemporaryBlock(sdb, ip); err != nil {
				cleanupFailed = true
				work.cleanupOutcome(ip, true)
				work.observe(err)
				cleanupErr = errors.Join(cleanupErr, fmt.Errorf("removing auto-block store row for %s: %w", ip, err))
				failed = append(failed, ip)
			}
		}
		if tdb != nil {
			tdb.RemoveTemporary(ip)
		}
		work.cleanupOutcome(ip, cleanupFailed)
	}
	work.progress()
	if err := saveNetblockHistory(statePath, &netblockHistory{}); err != nil {
		work.observe(err)
		cleanupErr = errors.Join(cleanupErr, fmt.Errorf("clearing netblock history: %w", err))
	}
	if state != nil {
		state.IPs = nil
		// A failed bbolt cleanup must survive in the tracker after the
		// firewall state is empty, or a retry has no way to identify the
		// stale row that can recreate the block after restart.
		state.CleanupPending = failed
		work.progress()
		if err := work.writeState(statePath, state); err != nil {
			work.observe(err)
			logBlockStateFailure(statePath, err)
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("clearing auto-block state: %w", err))
		} else {
			claims := loadCentralBlocks(statePath)
			claims.prune(state, autoBlockNow())
			if err := claims.saveIfChanged(statePath); err != nil {
				work.observe(err)
				cleanupErr = errors.Join(cleanupErr, err)
			}
		}
	}
	work.complete()
	return result, cleanupErr
}

// netblockCause names the newest counted block behind a netblock. Tracker
// rows keep the finding, not its check.
func netblockCause(b blockedIP) *alert.Cause {
	if b.FindingID == "" {
		return nil
	}
	return &alert.Cause{FindingID: b.FindingID}
}

// dryRunSubnetNotice mirrors the per-IP dry-run notice for the subnet block
// paths so operators evaluating dry-run see subnet decisions instead of
// silence. The message deliberately differs from the live
// "AUTO-BLOCK-SUBNET:" token so alert-filter suppression never treats a
// notice as a real block.
func dryRunSubnetNotice(cidr, kind string, source alert.Finding) alert.Finding {
	cause := alert.CauseOf(source)
	return alert.Finding{
		Severity:  alert.Warning,
		Check:     "auto_block",
		Message:   fmt.Sprintf("AUTO-BLOCK-SUBNET [dry-run]: %s would be blocked%s", cidr, kind),
		Details:   fmt.Sprintf("Reason: %s", source.Message),
		Timestamp: time.Now(),
		Cause:     &cause,
	}
}

// canDryRunBlockSubnet applies the firewall engine's read-only preflight when
// available. A missing or incapable engine cannot make the claimed live block,
// so it must not produce a "would be blocked" notice.
func canDryRunBlockSubnet(blocker IPBlocker, cidr string) bool {
	if blocker == nil {
		fmt.Fprintf(os.Stderr, "auto-block: firewall engine not available, skipping dry-run subnet %s\n", cidr)
		return false
	}
	if _, ok := blocker.(subnetBlocker); !ok {
		fmt.Fprintf(os.Stderr, "auto-block: firewall engine does not support subnet blocking, skipping dry-run subnet %s\n", cidr)
		return false
	}
	if validator, ok := blocker.(subnetBlockValidator); ok {
		if err := validator.ValidateSubnetBlock(cidr); err != nil {
			fmt.Fprintf(os.Stderr, "auto-block: dry-run subnet %s rejected: %v\n", cidr, err)
			return false
		}
	}
	return true
}

// isAutoResponseActive reports whether real blocking should happen now:
// auto-response enabled, IP blocking on, and not in dry-run.
// DryRun defaults to true (safe) when nil — operators must explicitly set
// dry_run: false to enable live nftables blocking.
func isAutoResponseActive(cfg *config.Config) bool {
	return cfg.AutoResponse.Enabled && cfg.AutoResponse.BlockIPs && !cfg.AutoResponseDryRunEnabled()
}

// cidrIntersectsInfra reports whether the CIDR contains an operator infra
// IP/range (or loopback), so the subnet tempban never blackholes protected
// addresses. An unparseable CIDR fails safe (treated as intersecting and
// skipped). The firewall engine's dynamic per-IP allowlist is not
// enumerable across a subnet, so infra_ips is the operator's mechanism to
// exempt a specific address from subnet tempban.
func cidrIntersectsInfra(cidr string, lists ...[]string) bool {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return true
	}
	if ipnet.IP.IsLoopback() || ipnet.Contains(net.IPv4(127, 0, 0, 1)) || ipnet.Contains(net.IPv6loopback) {
		return true
	}
	overlaps := func(raw string) bool {
		raw = strings.TrimSpace(raw)
		if addr := net.ParseIP(raw); addr != nil {
			return ipnet.Contains(addr)
		}
		_, infra, err := net.ParseCIDR(raw)
		return err == nil && (ipnet.Contains(infra.IP) || infra.Contains(ipnet.IP))
	}
	for _, entries := range lists {
		if slices.ContainsFunc(entries, overlaps) {
			return true
		}
	}
	return false
}

// dosExemptNets returns the effective DoS-exempt networks from the same sources
// as the nftables sets.
func dosExemptNets(cfg *config.Config) []*net.IPNet {
	var fc *firewall.FirewallConfig
	if cfg != nil {
		fc = cfg.Firewall
	}
	v4, v6 := firewall.EffectiveDOSExemptNets(fc, mailranges.ProviderNets())
	return append(v4, v6...)
}

// cidrIntersectsDOSExempt reports whether the CIDR overlaps any DoS-exempt
// network, so the subnet tempban never blocks exempt sources (e.g., operator-
// designated ranges or known mail-provider egress). An unparseable CIDR fails
// safe (treated as intersecting, block skipped).
func cidrIntersectsDOSExempt(cfg *config.Config, cidr string) bool {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return true // fail-safe: skip block when CIDR is unreadable
	}
	return overlapsDOSExempt(ipnet, dosExemptNets(cfg))
}

func overlapsDOSExempt(ipnet *net.IPNet, nets []*net.IPNet) bool {
	for _, exempt := range nets {
		if ipnet.Contains(exempt.IP) || exempt.Contains(ipnet.IP) {
			return true
		}
	}
	return false
}

// exemptSubnetsLogged is the exemptLogged of the previous AutoBlockIPs call,
// guarded by blockStateMu.
var exemptSubnetsLogged map[string]struct{}

// shouldSkipAutoSubnet reports whether the auto-block path must suppress a
// BlockSubnet call for cidr because autoSubnetExemptReason spares it. It logs
// the reason unless this call or the previous one already did. Manual operator
// subnet denies bypass this function entirely.
func shouldSkipAutoSubnet(cfg *config.Config, cidr string, logged map[string]struct{}) bool {
	reason := autoSubnetExemptReason(cidr, dosExemptNets(cfg), config.TrustedProxies(cfg))
	if reason == "" {
		return false
	}
	_, already := logged[cidr]
	_, before := exemptSubnetsLogged[cidr]
	logged[cidr] = struct{}{}
	if !already && !before {
		fmt.Fprintf(os.Stderr, "auto-block: skipping subnet %s (%s)\n", cidr, reason)
	}
	return true
}

// autoSubnetExemptReason names why cidr must never carry an automatic subnet
// block, or returns "" when it may. The per-IP auto-block already leaves
// verified bots, trusted proxies and CDN edges alone; a subnet block would drop
// them, and every visitor behind a proxy, all the same.
func autoSubnetExemptReason(cidr string, dosNets []*net.IPNet, proxies clientaddr.Trusted) string {
	_, ipnet, err := net.ParseCIDR(cidr)
	// Crawl findings omit verified crawlers altogether, even when
	// another exemption would leave the subnet in the suggestions.
	if err == nil && threatintel.CIDRIntersectsAnyVerifiedBotRange(ipnet) {
		return "verified_bot_range"
	}
	if err != nil || overlapsDOSExempt(ipnet, dosNets) {
		return "dos_exempt_range"
	}
	// The masked network's text form names an IPv4-mapped range as IPv4.
	p, err := netip.ParsePrefix(ipnet.String())
	if err != nil || slices.ContainsFunc(knownProxyPrefixes, p.Overlaps) {
		return "cdn_edge_range"
	}
	if proxies.Overlaps(p) {
		return "trusted_proxy_range"
	}
	return ""
}

// PruneExemptAutoSubnets removes auto-response subnet blocks whose CIDR now
// intersects the DoS-exempt set (operator ranges or mail-provider overlay), a
// verified-bot range, a CDN edge or a trusted proxy.
// Only proven automatic entries are touched. Older source labels could come
// from a manual reason, so they cannot establish ownership.
// Conditional unblock errors are logged and the entry is not counted as pruned.
// Nothing is pruned unless auto response is live: dry run promises a
// read-only firewall and pruning is a kernel mutation.
func PruneExemptAutoSubnets(cfg *config.Config, b IPBlocker) int {
	var pending firewall.PendingAudit
	pruned := pruneExemptAutoSubnets(cfg, b, func() {}, &pending)
	warnPendingAutoAudit(pending)
	return pruned
}

func pruneExemptAutoSubnets(cfg *config.Config, b IPBlocker, progress func(), pending *firewall.PendingAudit) int {
	if !isAutoResponseActive(cfg) {
		return 0
	}
	sm, ok := b.(subnetManager)
	if !ok {
		return 0
	}
	pruned := 0
	progress()
	entries := sm.BlockedSubnets()
	if len(entries) == 0 {
		return 0
	}
	dosNets, proxies := dosExemptNets(cfg), config.TrustedProxies(cfg)
	for _, entry := range entries {
		progress()
		if !entry.Automatic {
			continue
		}
		if autoSubnetExemptReason(entry.CIDR, dosNets, proxies) == "" {
			continue
		}
		if err := pending.Settle(sm.UnblockSubnetIfUnchanged(entry)); err != nil {
			fmt.Fprintf(os.Stderr, "auto-block: prune exempt subnet %s: %v\n", entry.CIDR, err)
			continue
		}
		pruned++
	}
	return pruned
}

// extractCIDRFromFinding returns the CIDR appearing in the message after
// the canonical " from " separator. Returns "" if the value does not parse
// as a CIDR.
func extractCIDRFromFinding(f alert.Finding) string {
	if cidr := alert.SubnetSprayCIDR(f); cidr != "" {
		if _, ipnet, err := net.ParseCIDR(cidr); err == nil {
			return ipnet.String()
		}
		return ""
	}
	msg := f.Message
	idx := strings.LastIndex(msg, " from ")
	if idx < 0 {
		return ""
	}
	rest := msg[idx+len(" from "):]
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return ""
	}
	// A CIDR never ends in ':' (the prefix length is last), so a trailing
	// separator can be dropped here; IP tokens go through netutil instead.
	candidate := strings.TrimRight(strings.TrimRight(fields[0], ",;)([]"), ":")
	_, ipnet, err := net.ParseCIDR(candidate)
	if err != nil {
		return ""
	}
	return ipnet.String()
}

// History-only escalations are automatic even when no finding ID survives.
func callBlockSubnet(b subnetBlocker, cidr, reason string, timeout time.Duration, findingID string) error {
	if sb, ok := b.(interface {
		BlockSubnetRequest(firewall.ActionRequest, *firewall.ScanAdmission) error
	}); ok {
		return sb.BlockSubnetRequest(firewall.ActionRequest{
			Operation: "block_subnet",
			Target:    cidr,
			Reason:    reason,
			TTL:       timeout,
			FindingID: findingID,
			Source:    firewall.SourceAutoResponse,
			Automatic: true,
		}, nil)
	}
	return b.BlockSubnet(cidr, reason, timeout)
}
