package checks

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// Block sources label who asked for an auto-response block. They feed the
// outcome metric and let evidence rows say which pipeline produced them.
const (
	BlockSourceScan      = "scan"
	BlockSourceChallenge = "challenge"
	BlockSourceIncident  = "incident"
	BlockSourceCentral   = "central_intel"
)

// ApplyBlockRequest describes one auto-response IP block. EngineReason is
// handed to the firewall engine (its provenance inference keys on it);
// Reason is the human evidence recorded in the threat DB, the tracker, and
// findings.
type ApplyBlockRequest struct {
	// ActionID preserves one admission identity across retries.
	ActionID string
	// FindingID is the original audit identity, captured before display truncation.
	// Empty means this decision has no originating finding.
	FindingID    string
	IP           string
	EngineReason string
	Reason       string
	TTL          time.Duration
	Source       string
	// LoginSpray marks a mail spray scan block. It does not charge the
	// durable scan budget; the scan loop counts it on its own budget.
	LoginSpray bool
	// Root is the admission evidence the block answers again, carried by
	// the derived path that applies it; Entry is that path's entry. The
	// zero root means the path kept none.
	Root  admission.Evidence
	Entry admission.Entry
	// RootFinding and RootErr preserve a planned local mint refusal.
	RootFinding alert.Finding
	RootErr     error
	// Check names the check behind the block for a path that kept neither
	// a root nor its finding, as a challenge routed without admission.
	Check string
	// OnCustomerExpiry reports a shorter incident request before it
	// reaches admission or the firewall. It must not acquire locks.
	OnCustomerExpiry func(time.Duration)
	// A loss of standing during the firewall call cannot extend this block.
	customer bool
	// Scan retries can have an admitted action under the previous policy.
	previousTTL      time.Duration
	sprayBreadthOnly bool
}

// originatingCheck is the check whose switch gates the block: the root's,
// then the retained finding's, then the request's own.
func (req ApplyBlockRequest) originatingCheck() string {
	if check := req.Root.Check(); check != "" {
		return check
	}
	if req.RootFinding.Check != "" {
		return req.RootFinding.Check
	}
	return req.Check
}

// ApplyBlockResult carries the engine outcome plus the auto_block findings
// the caller must route into its alert pipeline (scan batch or the daemon's
// async block recorder) so digests and alerting see every block source.
type ApplyBlockResult struct {
	Outcome  firewall.BlockOutcome
	Findings []alert.Finding
	// A scan retry must keep the lifetime of the action it actually sent.
	actionTTL time.Duration
}

// ErrNoIPBlocker is returned when no firewall engine is wired. Callers must
// treat it as "the block did not happen", never as success.
var ErrNoIPBlocker = errors.New("firewall engine not available")

// ErrAutoBlockDisabled is returned when auto_response.enabled or block_ips is
// off, or the originating detector is in observe mode. While admission is
// live, a legacy fallback also returns it when the block's entry switch is
// off. Like ErrNoIPBlocker it means the block did not happen.
var ErrAutoBlockDisabled = errors.New("automatic IP blocking is disabled")

// ErrBlockTakenByAdmission reports that legacy must not apply this block.
// It does not promise that admission applied or will apply it.
var ErrBlockTakenByAdmission = errors.New("block left to admission")

// ErrBlockRefusedOnEvidence is the taken block admission refused for what its
// evidence says of the address. It can never apply, whereas any other taken
// block may, or a later request for it may.
var ErrBlockRefusedOnEvidence = fmt.Errorf("%w: refused on its evidence", ErrBlockTakenByAdmission)

// errBlockAdmitted is the taken block admission accepted to apply.
var errBlockAdmitted = fmt.Errorf("%w: accepted", ErrBlockTakenByAdmission)

// ApplyBlock is the single chokepoint for auto-response IP blocks issued
// outside the scan loop (challenge escalation, central intel, incident
// spray). It performs the block and the same evidence bookkeeping a scan
// auto-block gets: threat-DB row, blocked-IPs tracker entry, auto_block
// finding with the Cloudflare coverage warning, and repeat-offender
// escalation counting. The scan loop shares the inner implementation and
// keeps its own batch semantics (rate limit, pending queue) around it.
//
// auto_response.enabled and block_ips gate every source; with either off
// ApplyBlock refuses with ErrAutoBlockDisabled before reaching the engine.
//
// Non-scan sources deliberately neither consume nor enforce
// auto_response.max_blocks_per_hour: challenge escalation and central intel
// are already gated upstream, and letting them starve or be starved by the
// scan budget would change containment behavior.
func ApplyBlock(cfg *config.Config, req ApplyBlockRequest) (ApplyBlockResult, error) {
	// The engine keys both address families by their canonical literal.
	req.IP = canonicalBlockIP(req.IP)
	if req.Entry == 0 && req.Source == BlockSourceCentral {
		req.Entry = admission.EntryCentral
	}
	// The switches gate every automatic block, not only scan blocks. The
	// engine's dry-run gate still applies below them.
	if !cfg.AutoResponse.Enabled || !cfg.AutoResponse.BlockIPs || !CheckResponseEnabled(cfg, req.originatingCheck()) {
		return ApplyBlockResult{Outcome: firewall.BlockOutcomeNoop}, ErrAutoBlockDisabled
	}
	req.limitCustomerBlock(cfg)
	if err := respondDerived(req, cfg); err != nil {
		res := ApplyBlockResult{Outcome: firewall.BlockOutcomeNoop}
		if errors.Is(err, errBlockAdmitted) {
			if !req.central() {
				res.Findings = claimAdmittedBlock(cfg, req)
			}
			return res, ErrBlockTakenByAdmission
		}
		return res, err
	}
	// Admission refuses such a root while it applies blocks; this holds when
	// it does not, during an engine outage or a held policy.
	if admission.CauseOf(req.RootErr) == admission.CauseWritableLog ||
		checkpolicy.ProducerWritableLog(admission.ProducerID(req.RootFinding.Observation.Producer)) {
		return ApplyBlockResult{Outcome: firewall.BlockOutcomeNoop}, fmt.Errorf("%w: %s came from a log line any local user can write", firewall.ErrIPProtected, req.IP)
	}
	slot := currentBlockerSlot()
	blocker := slot.b
	if blocker == nil {
		res := ApplyBlockResult{Outcome: firewall.BlockOutcomeNoop}
		observeBlockOutcome(res.Outcome, ErrNoIPBlocker, req.Source)
		return res, ErrNoIPBlocker
	}
	work := autoBlockQueues.acquire()
	defer work.finish()
	state := work.loadState(cfg.StatePath)
	claims := loadCentralBlocks(cfg.StatePath)
	claims.audit.start(slot)
	attemptAt := autoBlockNow()
	res, err := applyBlockLocked(cfg, blocker, state, claims, req, work.progress, func(failure error) {
		work.directOutcome(req.IP, attemptAt, failure)
		if !errors.Is(failure, firewall.ErrIPProtected) {
			work.observe(failure)
		}
	})
	// The caller reports the primary block's pending audit, if any.
	if err == nil {
		warnPendingAutoAudit(claims.audit.pending)
	}
	for i := range res.Findings {
		if res.Findings[i].Cause == nil {
			res.Findings[i].Cause = req.cause()
		}
	}
	res.Findings = claims.audit.appendNotice(res.Findings)
	work.progress()
	claims.prune(state, autoBlockNow())
	if req.central() {
		// Publish new central ownership before its row can count as local.
		if claims.deferred.dirty {
			work.observe(claims.unread)
			err = errors.Join(err, fmt.Errorf("deferring central ownership: %w", claims.unread))
		}
		if saveErr := claims.saveChanges(cfg.StatePath); saveErr != nil {
			work.observe(saveErr)
			err = errors.Join(err, saveErr)
		} else {
			work.saveState(cfg.StatePath, state)
		}
	} else {
		work.saveClaimedState(cfg.StatePath, state, claims)
	}
	work.complete()
	return res, err
}

// cause identifies the local evidence behind a request. Derived paths retain the
// admitted root, the source finding or at least its check; keep that
// attribution on their notices as the scan path does.
func (req ApplyBlockRequest) cause() *alert.Cause {
	cause := alert.Cause{FindingID: req.Root.FindingID(), Check: req.Root.Check()}
	if cause.Check == "" && req.RootFinding.Check != "" {
		cause = alert.CauseOf(req.RootFinding)
	}
	if cause.Check == "" {
		cause.Check = req.Check
	}
	if req.FindingID != "" {
		cause.FindingID = req.FindingID
	}
	if cause != (alert.Cause{}) {
		return &cause
	}
	return nil
}

// claimAdmittedBlock lets a local block admission accepted claim a
// central-only legacy block of the same address.
func claimAdmittedBlock(cfg *config.Config, req ApplyBlockRequest) []alert.Finding {
	slot := currentBlockerSlot()
	blocker := slot.b
	if blocker == nil || !isAutoResponseActive(cfg) {
		return nil
	}
	work := autoBlockQueues.acquire()
	defer work.finish()
	claims := loadCentralBlocks(cfg.StatePath)
	if (claims.unread == nil && !claims.hasLegacy(req.IP)) || !isBlockedLiveOrCached(blocker, req.IP) {
		work.complete()
		return nil
	}
	state, err := work.readState(cfg.StatePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "autoblock: %v; deferring local claim\n", err)
		return nil
	}
	claims.audit.start(slot)
	findings := claimLocalBlock(cfg, blocker, state, claims, req.IP, req.cause(), work.progress)
	warnPendingAutoAudit(claims.audit.pending)
	if claims.deferred.dirty {
		work.observe(claims.saveChanges(cfg.StatePath))
	} else if claims.IPs[normalizeBlockIP(req.IP)].settled {
		work.saveClaimedState(cfg.StatePath, state, claims)
	}
	work.complete()
	return claims.audit.appendNotice(findings)
}

// AdmissionBlock is a block the admission owner applied, as its verified
// firewall row records it.
type AdmissionBlock struct {
	ActionID                     string
	IP, Reason, Check, FindingID string
	// CIDR names a range's prefix; IP is then empty.
	CIDR string
	// VerifiedAt dates the firewall read, before the worker queues behind a scan.
	VerifiedAt           time.Time
	BlockedAt, ExpiresAt time.Time
	CentralOnly          bool
}

// RecordAdmissionBlocks records each verified block once in the tracker, or
// a range in the netblock history, and emits its auto_block finding. Only
// local blocks earn repeat-offender strikes. Admission decides the block
// lifetime before delivery.
func RecordAdmissionBlocks(cfg *config.Config, blocks []AdmissionBlock) []alert.Finding {
	work := autoBlockQueues.acquire()
	defer work.finish()
	ranges := recordAdmissionRanges(cfg, work, blocks)
	if !slices.ContainsFunc(blocks, func(b AdmissionBlock) bool { return b.CIDR == "" }) {
		work.complete()
		return ranges
	}
	return append(ranges, recordAdmissionAddresses(cfg, work, blocks)...)
}

type rangeGeneration struct {
	path, cidr  string
	at, expires time.Time
}

// blockStateMu guards the in-process receipts, including deliveries made
// while the state database was unavailable.
var raisedRanges = make(map[rangeGeneration]map[string]bool)

func recordAdmissionRanges(cfg *config.Config, work *autoBlockStateWork, blocks []AdmissionBlock) []alert.Finding {
	var ranges []AdmissionBlock
	now := autoBlockNow()
	oldestRead := now
	for _, b := range blocks {
		if b.CIDR != "" {
			ranges = append(ranges, b)
			read := b.VerifiedAt
			if read.IsZero() {
				read = b.BlockedAt
			}
			if read.Before(oldestRead) {
				oldestRead = read
			}
		}
	}
	if len(ranges) == 0 {
		return nil
	}
	for k := range raisedRanges {
		if k.expires.Before(oldestRead) {
			delete(raisedRanges, k)
		}
	}
	history, err := loadNetblockHistory(cfg.StatePath)
	if err != nil {
		work.observe(err)
		fmt.Fprintf(os.Stderr, "autoblock: netblock history unavailable; admission ranges not recorded: %v\n", err)
	}
	receipts := make([]store.RangeFinding, len(ranges))
	for i, b := range ranges {
		receipts[i] = store.RangeFinding{
			CIDR: b.CIDR, Action: b.ActionID, BlockedAt: b.BlockedAt, ExpiresAt: b.ExpiresAt,
			InHistory: history != nil && history.Subnets[b.CIDR].Equal(b.BlockedAt) && history.AdmissionUntil[b.CIDR].Equal(b.ExpiresAt),
		}
	}
	var fresh []bool
	if db := store.Global(); db != nil {
		fresh, err = db.ClaimRangeFindings(receipts, oldestRead)
		if err != nil {
			work.observe(err)
			fmt.Fprintf(os.Stderr, "autoblock: recording range finding receipts: %v\n", err)
		}
	}
	if history != nil {
		if err := updateRangeHistory(cfg, history, ranges, now); err != nil {
			work.observe(err)
			fmt.Fprintf(os.Stderr, "autoblock: %v; admission ranges not recorded\n", err)
		}
	}
	var findings []alert.Finding
	for i, b := range ranges {
		k := rangeGeneration{cfg.StatePath, b.CIDR, b.BlockedAt.UTC(), b.ExpiresAt.UTC()}
		actions := raisedRanges[k]
		seen := actions[b.ActionID]
		if fresh != nil {
			seen = seen || !fresh[i]
		} else if len(actions) == 0 && receipts[i].InHistory {
			seen = true
		}
		if actions == nil {
			actions = make(map[string]bool)
			raisedRanges[k] = actions
		}
		actions[b.ActionID] = true
		if seen {
			continue
		}
		findings = append(findings, alert.Finding{
			Severity:  alert.Critical,
			Check:     "auto_block",
			DedupKey:  fmt.Sprintf("subnet|%s|%s|%d|%d", b.CIDR, b.ActionID, b.BlockedAt.UnixNano(), b.ExpiresAt.UnixNano()),
			Message:   fmt.Sprintf("AUTO-BLOCK-SUBNET: %s blocked (expires in %s)", b.CIDR, b.ExpiresAt.Sub(b.BlockedAt)),
			Details:   fmt.Sprintf("Reason: %s", b.Reason),
			Timestamp: time.Now(),
			Cause:     &alert.Cause{FindingID: b.FindingID, Check: b.Check},
		})
	}
	return findings
}

// The escalation history tracks the latest answer for each subnet. It can
// already contain a later answer when a verified block reaches this worker.
func updateRangeHistory(cfg *config.Config, history *netblockHistory, ranges []AdmissionBlock, now time.Time) error {
	changed := false
	for _, b := range ranges {
		if !history.Subnets[b.CIDR].Before(b.BlockedAt) {
			continue
		}
		history.Subnets[b.CIDR] = b.BlockedAt
		if history.AdmissionUntil == nil {
			history.AdmissionUntil = make(map[string]time.Time)
		}
		history.AdmissionUntil[b.CIDR] = b.ExpiresAt
		changed = true
	}
	if !history.pruneSubnets(now, netblockWindow(cfg)) && !changed {
		return nil
	}
	return saveNetblockHistory(cfg.StatePath, history)
}

// recordAdmissionAddresses is RecordAdmissionBlocks for the address blocks
// among blocks, under work.
func recordAdmissionAddresses(cfg *config.Config, work *autoBlockStateWork, blocks []AdmissionBlock) []alert.Finding {
	state, err := work.readState(cfg.StatePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "autoblock: %v; skipping admission bookkeeping\n", err)
		return nil
	}
	claims := loadCentralBlocks(cfg.StatePath)
	var fresh []AdmissionBlock
	for _, b := range blocks {
		work.progress()
		if b.CIDR != "" {
			continue
		}
		b.IP = canonicalBlockIP(b.IP)
		if slices.ContainsFunc(state.IPs, func(r blockedIP) bool {
			return r.IP == b.IP && r.BlockedAt.Equal(b.BlockedAt) && r.ExpiresAt.Equal(b.ExpiresAt)
		}) {
			continue
		}
		state.IPs = append(state.IPs, blockedIP{IP: b.IP, FindingID: b.FindingID, Reason: b.Reason, BlockedAt: b.BlockedAt, ExpiresAt: b.ExpiresAt})
		fresh = append(fresh, b)
		// Delivery can lag a newer block of the same address.
		if claims.IPs[b.IP].BlockedAt.After(b.BlockedAt) {
			continue
		}
		owner := centralBlock{Reason: b.Reason, BlockedAt: b.BlockedAt, ExpiresAt: b.ExpiresAt, ActionID: b.ActionID, Admission: true}
		claims.recordOwner(b.IP, owner, b.CentralOnly)
	}
	if len(fresh) == 0 {
		work.complete()
		return nil
	}
	// Commit duplicate markers before any best-effort side effects. A crash
	// may lose a strike or notice, but replay must never count it twice.
	work.progress()
	claims.prune(state, autoBlockNow())
	if err := claims.saveChanges(cfg.StatePath); err != nil {
		work.observe(err)
		// Local deliveries need no ownership grant. Their tracker timestamps
		// still retire older claims when the inventory can next be pruned.
		if claims.unread == nil || slices.ContainsFunc(fresh, func(b AdmissionBlock) bool { return b.CentralOnly }) {
			return nil
		}
	}
	if err := work.writeState(cfg.StatePath, state); err != nil {
		logBlockStateFailure(cfg.StatePath, err)
		return nil
	}
	blocker := getIPBlocker()
	var findings []alert.Finding
	for _, b := range fresh {
		work.progress()
		details := fmt.Sprintf("Reason: %s", b.Reason)
		if cc, ok := blocker.(cloudflareCoverChecker); ok && cc.CloudflareCovers(b.IP) {
			details += " (warning: " + firewall.CloudflareCoverageWarning + ")"
		}
		findings = append(findings, alert.Finding{
			Severity:  alert.Critical,
			Check:     "auto_block",
			Message:   fmt.Sprintf("AUTO-BLOCK: %s blocked (expires in %s)", b.IP, b.ExpiresAt.Sub(b.BlockedAt)),
			Details:   details,
			Timestamp: time.Now(),
			SourceIP:  b.IP,
			Cause:     &alert.Cause{FindingID: b.FindingID, Check: b.Check},
		})
		if !b.CentralOnly {
			permBlockStrike(cfg, b.IP, work.progress)
		}
	}
	work.complete()
	return findings
}

// RecordAdmissionClaims removes central ownership and counts the withheld
// strike for each recorded admission block that a local request claimed.
func RecordAdmissionClaims(cfg *config.Config, notices []admission.BlockClaim) {
	work := autoBlockQueues.acquire()
	defer work.finish()
	claims := loadCentralBlocks(cfg.StatePath)
	if claims.unread != nil {
		for _, n := range notices {
			claims.deferred.request(deferredRequest{IP: normalizeBlockIP(n.IP), ActionID: string(n.Action), ExpiresAt: n.ExpiresAt, Claim: localBlockClaim{At: autoBlockNow()}})
		}
		work.observe(claims.saveChanges(cfg.StatePath))
		work.complete()
		return
	}
	firewallRows := admissionClaimRows(cfg.StatePath)
	matched := make(map[string]centralBlock)
	dropped := false
	for _, notice := range notices {
		work.progress()
		ip := normalizeBlockIP(notice.IP)
		c := claims.IPs[ip]
		matches, err := c.matchesAdmissionClaim(ip, string(notice.Action), notice.ExpiresAt, firewallRows)
		if err != nil {
			fmt.Fprintf(os.Stderr, "autoblock: reading firewall state for admission claims: %v\n", err)
		}
		if !matches {
			continue
		}
		if c.Local == nil {
			matched[ip] = c
		} else if _, _, done := claims.settleClaimStrike(cfg, nil, ip, c, true, nil, work.progress); !done {
			// A scan stamped this claim; its replay owns the strike.
			continue
		}
		claims.drop(ip)
		dropped = true
	}
	if !dropped {
		work.complete()
		return
	}
	state, err := work.readState(cfg.StatePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "autoblock: reading tracker for admission claims: %v\n", err)
		return
	}
	// The claim goes before the strike: a crash may lose the strike but
	// never counts it twice.
	work.progress()
	if err := saveCentralBlocks(cfg.StatePath, claims); err != nil {
		fmt.Fprintf(os.Stderr, "autoblock: recording admission claims: %v\n", err)
		return
	}
	// Ownership can reach disk before its tracker row. A local replay
	// still owes the strike if that row's write was interrupted.
	for _, row := range state.IPs {
		if c, ok := matched[row.IP]; ok && row.BlockedAt.Equal(c.BlockedAt) && row.ExpiresAt.Equal(c.ExpiresAt) {
			permBlockStrike(cfg, row.IP, work.progress)
			delete(matched, row.IP)
		}
	}
	work.complete()
}

// permBlockStrike counts a temporary block of ip toward repeat-offender
// escalation and returns its tracker when a long block is due. A listed
// C2 server is no offender. A customer's address is counted, but its blocks
// keep their length.
func permBlockStrike(cfg *config.Config, ip string, progress func()) *permBlockTracker {
	if !cfg.AutoResponse.PermBlock || c2Listed(cfg, ip) {
		return nil
	}
	count, interval := PermBlockLimits(cfg)
	progress()
	tracker := checkPermBlockEscalation(cfg.StatePath, ip, count, interval)
	if CustomerStanding(ip) {
		return nil
	}
	return tracker
}

// PermBlockLimits is the configured repeat-offender count and interval.
// The legacy tracker keeps its own history, so the interval is not clamped
// to the admission history.
func PermBlockLimits(cfg *config.Config) (int, time.Duration) {
	// Load fills the default and validation rejects anything lower, so
	// this only catches a Config assembled in code.
	count := cfg.AutoResponse.PermBlockCount
	if count < config.MinBlockEscalationCount {
		count = config.DefaultPermBlockCount
	}
	return count, parseExpiryWithDefault(cfg.AutoResponse.PermBlockInterval, config.DefaultPermBlockInterval)
}

// requestBlocker takes a full firewall request.
type requestBlocker interface {
	BlockIPRequest(firewall.ActionRequest, *firewall.ScanAdmission) (firewall.BlockOutcome, error)
}

// durableActionBlocker supplies atomic admission when the engine owns durable
// action state. The existing scan policy is passed to that transaction.
type durableActionBlocker interface {
	DurableActionsEnabled() bool
	requestBlocker
}

// A queued spray or incident can predate the address gaining standing.
func (req *ApplyBlockRequest) limitCustomerBlock(cfg *config.Config) {
	ordinary := cfg.BlockExpiryDuration()
	if !req.customer && (req.LoginSpray || req.TTL > ordinary || cfg.AutoResponse.PermBlock) {
		req.customer = CustomerStanding(req.IP)
	}
	if req.customer {
		if req.LoginSpray && req.TTL > 0 {
			// The detector also uses the ordinary length when it already
			// knows the customer, regardless of the spray setting.
			req.TTL = ordinary
		} else if req.TTL > ordinary {
			req.TTL = ordinary
			if req.OnCustomerExpiry != nil {
				req.OnCustomerExpiry(ordinary)
			}
		}
	}
}

func (req ApplyBlockRequest) durableAction() firewall.ActionRequest {
	return firewall.ActionRequest{
		ID: req.ActionID, Operation: "block", Target: req.IP, Reason: req.EngineReason,
		Source: req.Source, FindingID: req.FindingID, TTL: req.TTL, Actor: "daemon", Automatic: true,
		LoginSpray: req.LoginSpray,
	}
}

// The lifetime is part of the durable identity. Recover an admitted action
// as-is, but never submit its old lifetime for a new block.
func (req ApplyBlockRequest) recoverCustomerBlock(blocker IPBlocker, advisory bool) (bool, error) {
	if req.previousTTL == 0 || (!advisory && req.previousTTL == req.TTL) {
		return false, nil
	}
	recovery, ok := blocker.(interface {
		ReplayBlockIPRequest(firewall.ActionRequest) (bool, error)
	})
	if !ok {
		return false, nil
	}
	old := req.durableAction()
	old.TTL = req.previousTTL
	found, err := recovery.ReplayBlockIPRequest(old)
	// A crash can leave the shortened action ahead of the queue.
	// BlockIPRequest will verify that exact identity.
	if !advisory && errors.Is(err, firewall.ErrStateConflict) {
		return false, nil
	}
	return found, err
}

// applyBlockLocked performs one block attempt plus the evidence bookkeeping
// a live outcome requires. The caller holds blockStateMu and owns loading
// and saving state and claims. It writes no stderr lines for live blocks -
// callers keep their own operational logging - and emits findings instead of
// dispatching them.
func applyBlockLocked(cfg *config.Config, blocker IPBlocker, state *blockState, claims *centralBlocks, req ApplyBlockRequest, progress func(), observe func(error)) (ApplyBlockResult, error) {
	progress()
	req.limitCustomerBlock(cfg)
	advisory := req.customer && req.sprayBreadthOnly
	var pending firewall.PendingAudit
	if recovered, err := req.recoverCustomerBlock(blocker, advisory); recovered || err != nil {
		failure := pending.Settle(err)
		observe(failure)
		observeBlockOutcome(firewall.BlockOutcomeNoop, failure, req.Source)
		return ApplyBlockResult{Outcome: firewall.BlockOutcomeNoop, actionTTL: req.previousTTL}, err
	}
	if advisory {
		observe(nil)
		f := customerSprayAdvisory(req.IP, alert.Finding{Check: req.Check, Message: req.Reason, Timestamp: autoBlockNow()})
		return ApplyBlockResult{Outcome: firewall.BlockOutcomeNoop, Findings: []alert.Finding{f}}, nil
	}
	var outcome firewall.BlockOutcome
	var err error
	if req.TTL <= 0 {
		outcome, err = firewall.BlockOutcomeNoop, errors.New("automatic block requires a positive lifetime")
	} else if durable, ok := blocker.(durableActionBlocker); ok && durable.DurableActionsEnabled() {
		var admission *firewall.ScanAdmission
		if req.Source == BlockSourceScan && !req.LoginSpray {
			limit := cfg.AutoResponse.MaxBlocksPerHour
			if limit <= 0 {
				limit = config.DefaultMaxBlocksPerHour
			}
			admission = &firewall.ScanAdmission{Window: autoBlockNow().Format("2006-01-02T15"), Limit: limit}
		}
		outcome, err = durable.BlockIPRequest(req.durableAction(), admission)
	} else if rb, ok := blocker.(requestBlocker); ok && req.LoginSpray {
		// The request BlockIPOutcomeWithFindingID sends, plus the flag the
		// engine needs to tag the row.
		outcome, err = rb.BlockIPRequest(firewall.ActionRequest{
			Operation: "block", Target: req.IP, Reason: req.EngineReason, TTL: req.TTL,
			FindingID: req.FindingID, Automatic: true, Actor: "daemon", LoginSpray: true,
		}, nil)
	} else {
		outcome, err = callBlockIP(blocker, req.IP, req.EngineReason, req.TTL, req.FindingID)
	}
	// A verified replay finishes the request without creating new evidence.
	// Both it and a new live block still report the late audit to the caller.
	failure := pending.Settle(err)
	claims.audit.observe(failure, outcome == firewall.BlockOutcomeLive)
	observe(failure)
	observeBlockOutcome(outcome, failure, req.Source)
	res := ApplyBlockResult{Outcome: outcome, actionTTL: req.TTL}
	if failure != nil || (pending && outcome != firewall.BlockOutcomeLive) {
		return res, err
	}

	switch outcome {
	case firewall.BlockOutcomeLive:
		// nft was mutated; record the block below.
	case firewall.BlockOutcomeDryRun:
		// dry-run intercepted: nft was NOT mutated. Do not record a real
		// block locally or in the permanent threat DB; emit a Warning
		// notice instead so operators see what would have been blocked.
		res.Findings = append(res.Findings, alert.Finding{
			Severity:  alert.Warning,
			Check:     "auto_block",
			Message:   fmt.Sprintf("AUTO-BLOCK [dry-run]: %s would be blocked (expires in %s)", req.IP, req.TTL),
			Details:   fmt.Sprintf("Reason: %s", req.Reason),
			Timestamp: time.Now(),
			SourceIP:  req.IP,
		})
		return res, nil
	case firewall.BlockOutcomeAllowed, firewall.BlockOutcomeAllowlisted, firewall.BlockOutcomeNoop:
		// Allowed: the verdict callback deliberately declined. Allowlisted:
		// operator allow or verified bot. Noop: already blocked or guard
		// rejected. Nothing to record for any of them, except that a local
		// request makes a central-only block standing there local.
		if outcome == firewall.BlockOutcomeNoop && !req.central() && (claims.unread != nil || claims.hasLegacy(req.IP)) && isBlockedLiveOrCached(blocker, req.IP) {
			res.Findings = append(res.Findings, claimLocalBlock(cfg, blocker, state, claims, req.IP, req.cause(), progress)...)
		}
		return res, nil
	default:
		fmt.Fprintf(os.Stderr, "auto-block: unknown block outcome %q for %s, skipping local state\n", outcome, req.IP)
		return res, nil
	}

	blockedAt := autoBlockNow()
	details := fmt.Sprintf("Reason: %s", req.Reason)
	progress()
	if cc, ok := blocker.(cloudflareCoverChecker); ok && cc.CloudflareCovers(req.IP) {
		details += " (warning: " + firewall.CloudflareCoverageWarning + ")"
	}
	res.Findings = append(res.Findings, alert.Finding{
		Severity:  alert.Critical,
		Check:     "auto_block",
		Message:   fmt.Sprintf("AUTO-BLOCK: %s blocked (expires in %s)", req.IP, req.TTL),
		Details:   details,
		Timestamp: time.Now(),
		SourceIP:  req.IP,
	})

	// Central intelligence alone earns no strike: a node must not escalate
	// on what other nodes saw.
	expiresAt, escalation := blockedAt.Add(req.TTL), ""
	if !req.central() {
		expiresAt, escalation = repeatBlockDeadline(cfg, blocker, req, blockedAt, progress, &claims.audit)
	}
	if escalation != "" {
		res.Findings = append(res.Findings, repeatBlockNotice(req.IP, escalation))
	}

	progress()
	var threatExpiry time.Time
	if db := GetThreatDB(); db != nil {
		threatExpiry = db.AddTemporary(req.IP, req.Reason, expiresAt.Sub(autoBlockNow()))
	}
	state.IPs = append(state.IPs, blockedIP{
		IP:         req.IP,
		FindingID:  req.FindingID,
		Reason:     req.Reason,
		BlockedAt:  blockedAt,
		ExpiresAt:  expiresAt,
		LoginSpray: req.LoginSpray,
	})
	owner := centralBlock{Reason: req.EngineReason, BlockedAt: blockedAt, ExpiresAt: expiresAt, ThreatExpiry: &threatExpiry}
	claims.recordOwner(req.IP, owner, req.central())

	return res, err
}

// repeatBlockNotice reports a block lengthened to the long lifetime.
func repeatBlockNotice(ip, escalation string) alert.Finding {
	return alert.Finding{
		Severity:  alert.Critical,
		Check:     "auto_block",
		Message:   fmt.Sprintf("AUTO-PERMBLOCK: %s block lengthened to 30 days (%s)", ip, escalation),
		Timestamp: time.Now(),
		SourceIP:  ip,
	}
}

// repeatBlockDeadline records the strike for a live block. Only an applied
// extension changes its evidence deadline and produces a second notice.
func repeatBlockDeadline(cfg *config.Config, blocker IPBlocker, req ApplyBlockRequest, blockedAt time.Time, progress func(), audit *autoBlockAudit) (time.Time, string) {
	expiresAt := blockedAt.Add(req.TTL)
	tracker := permBlockStrike(cfg, req.IP, progress)
	if tracker == nil || req.customer {
		return expiresAt, ""
	}
	var notice string
	if req.TTL < admission.LongLifetime {
		reason, detail := repeatBlockReason(cfg, req.IP, tracker)
		progress()
		start := autoBlockNow()
		if !lengthenRepeatBlock(blocker, req.IP, reason, req.FindingID, admission.LongLifetime, nil, audit) {
			return expiresAt, ""
		}
		expiresAt, notice = start.Add(admission.LongLifetime), detail
	}
	_ = tracker.saveLongEnd(cfg.StatePath, req.IP, expiresAt)
	return expiresAt, notice
}

func repeatBlockReason(cfg *config.Config, ip string, tracker *permBlockTracker) (reason, notice string) {
	count, interval := PermBlockLimits(cfg)
	if len(tracker.IPs[ip]) >= count {
		notice = fmt.Sprintf("%d temp blocks", count)
		return fmt.Sprintf("PERMBLOCK: %s within %s", notice, interval), notice
	}
	return "PERMBLOCK: repeat offense after a long block", "renewal"
}

func (tracker *permBlockTracker) saveLongEnd(path, ip string, end time.Time) error {
	if tracker.LongEnds == nil {
		tracker.LongEnds = make(map[string]time.Time)
	}
	tracker.LongEnds[ip] = end
	return writePermBlockTracker(path, tracker)
}
