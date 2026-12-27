package daemon

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/admission"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/store"
)

// modsecDenyEvent is one ModSecurity event recorded in an IP's sliding window.
// Warnings (isBlock=false) are recorded only when high-confidence or unknown,
// to supply fail-secure evidence to a later low-confidence anomaly-threshold
// deny in the same burst (anomaly-scoring WAFs log the specific attack rule as
// a warning, then deny on the points-threshold rule).
type modsecDenyEvent struct {
	t       time.Time
	rule    int
	conf    modsecConfidence
	isBlock bool
}

// modsecIPCounter tracks recent ModSecurity events for a single IP.
type modsecIPCounter struct {
	mu              sync.Mutex
	events          []modsecDenyEvent
	escalated       bool      // latched once escalation fires; reset when the window drains
	lastEscalated   time.Time // lets a sustained source refresh an expired firewall block
	lowBurstEmitted bool      // latched once the low-confidence burst finding fires
}

// modsecEscalationOutcome reports what a single recorded event should produce.
type modsecEscalationOutcome struct {
	escalate      bool // fire the Critical auto-block escalation finding
	lowConfBurst  bool // fire the non-actioned low-confidence-burst visibility finding
	classifierGap bool // fire the non-actioned classifier-gap finding (new unknown rule)
	singleHit     bool // escalation came from an exploit-specific deny, not the hit count
}

type modsecWindowSummary struct {
	totalBlock      int
	lowConfBlock    int
	highEvidence    bool
	unknownEvidence bool
	singleHit       bool
}

var (
	modsecDedup      sync.Map // key: "IP:ruleID" → value: time.Time
	modsecBlockCount sync.Map // key: IP → value: *modsecIPCounter
)

// Classifier gaps describe the confidence table, not a source, so they are
// tracked per rule ID for the whole host.
var (
	modsecGapMu       sync.Mutex
	modsecGapReported = map[int]time.Time{}
)

const (
	modsecDedupTTL              = 60 * time.Second
	modsecEvictInterval         = 10 * time.Minute
	modsecDefaultEscalationWin  = 10 * time.Minute
	modsecDefaultEscalationHits = 3
	// modsecClassifierGapInterval is how long one unknown rule stays quiet after
	// its classifier-gap finding before an unresolved gap is reported again.
	modsecClassifierGapInterval = 24 * time.Hour
)

// modsecEscalationParams returns the operator-tuned (hits, window) pair,
// falling back to the shipped defaults when either is unset or
// non-positive. nil cfg returns the defaults so test wiring without a
// config still behaves predictably.
func modsecEscalationParams(cfg *config.Config) (int, time.Duration) {
	hits := modsecDefaultEscalationHits
	win := modsecDefaultEscalationWin
	if cfg == nil {
		return hits, win
	}
	if cfg.Thresholds.ModSecEscalationHits > 0 {
		hits = cfg.Thresholds.ModSecEscalationHits
	}
	if cfg.Thresholds.ModSecEscalationWindowMin > 0 {
		win = time.Duration(cfg.Thresholds.ModSecEscalationWindowMin) * time.Minute
	}
	return hits, win
}

// modsecDefaultLowConfEscalationHits is the shipped low-confidence-only backstop:
// how many low-confidence policy/anomaly denies from one IP within the
// escalation window force a firewall escalation even with no attack signature.
// It closes the deliberate "only trip anomaly/content-type rules" bypass while
// staying far above any single legitimate checkout-retry pattern.
const modsecDefaultLowConfEscalationHits = 30
const modsecDefaultEscalationRearmInterval = 24 * time.Hour

// modsecLowConfEscalationHits returns the operator-tuned backstop count,
// falling back to the shipped default when unset or non-positive. Raise it on
// hosts with high-volume legitimate apps that trip policy/anomaly rules in
// bulk; it is not meant to be disabled (that would reopen the bypass).
func modsecLowConfEscalationHits(cfg *config.Config) int {
	if cfg == nil {
		return modsecDefaultLowConfEscalationHits
	}
	if cfg.Thresholds.ModSecLowConfidenceEscalationHits > 0 {
		return cfg.Thresholds.ModSecLowConfidenceEscalationHits
	}
	return modsecDefaultLowConfEscalationHits
}

// modsecEscalationRearmInterval mirrors the firewall auto-block expiry so a
// sustained attacker can refresh the ban after it would expire, without
// re-emitting duplicate escalation findings during the active block window.
func modsecEscalationRearmInterval(cfg *config.Config) time.Duration {
	if cfg == nil || cfg.AutoResponse.BlockExpiry == "" {
		return modsecDefaultEscalationRearmInterval
	}
	d, err := time.ParseDuration(cfg.AutoResponse.BlockExpiry)
	if err != nil || d <= 0 {
		return modsecDefaultEscalationRearmInterval
	}
	return d
}

// parseModSecLogLine parses a ModSecurity log line from Apache or LiteSpeed
// error logs and returns findings for blocked requests or warnings.
func parseModSecLogLine(line string, cfg *config.Config) []alert.Finding {
	// Fast reject: not a ModSecurity line.
	logMessage, isLiteSpeed := modsec.ErrorLogMessage(line)
	if logMessage == "" {
		return nil
	}

	ip := modsec.ErrorLogClientIP(line)
	rule, ruleKnown := modsec.ErrorLogRule(line)
	ruleID, msg, hostname, uri := rule.ID, rule.Msg, rule.Hostname, rule.URI

	if ignoreModSecClient(ip, cfg) {
		if !net.ParseIP(ip).IsLoopback() || checks.CurrentHTTPRewrite().State == checks.RewriteNone {
			return nil
		}
		// A rewritten loopback is not proof of a local request. Report
		// the rule hit without escalating against the logged address.
		ip = ""
		// Older consumers recover missing addresses from the raw log.
		line = ""
	}

	// Determine check name.
	//
	// Apache mod_security writes the action verbatim into the message, so
	// "Access denied" at the start of its message is a block signal. Request
	// fields later in the line can contain the same words. LiteSpeed's mod_security
	// front-end writes every match as "triggered!" with no action context,
	// regardless of whether the rule's declared action denied the request
	// or merely incremented a counter. Without further context every match
	// would be counted as a deny, escalating to a 24-hour auto-block after
	// three pass-action triggers from the same IP. Consult the rule-action
	// registry built at daemon start: pass/allow rules produce a warning,
	// deny/drop and the other disruptive actions produce a block, block
	// follows the rule's SecDefaultAction, and an unknown rule ID in a
	// populated registry stays conservative. When the registry is empty, the
	// line remains a warning until a refresh loads rule actions.
	check := "modsec_warning_realtime"
	if strings.HasPrefix(logMessage, "Access denied") {
		check = "modsec_block_realtime"
	} else if isLiteSpeedTrigger(logMessage, isLiteSpeed) {
		check = classifyLiteSpeedTrigger(ruleID)
	}

	ruleNum := 0
	if n, err := strconv.Atoi(ruleID); err == nil {
		ruleNum = n
	}
	conf := classifyModSecRuleConfidence(ruleNum, rule.File)

	// Determine severity from confidence. Individual low-confidence and unknown
	// blocks stay Warning so the confidence-gated escalation path remains the
	// only firewall-grade signal for those rules.
	// Individual blocks are informational - ModSecurity already denied the
	// request. Only the escalation finding (3+ from same IP) is CRITICAL
	// because it triggers auto-block at the firewall level.
	severity := alert.Warning
	if conf == modsecConfHigh {
		severity = alert.High // specific attack/probe evidence, informational
	}

	// Build message.
	label := ruleID
	if !ruleKnown {
		label = "unknown (ambiguous or incomplete log fields)"
	}
	message := fmt.Sprintf("ModSecurity rule %s", label)
	if check == "modsec_block_realtime" {
		message = fmt.Sprintf("ModSecurity blocked request: rule %s", label)
	}
	if ip != "" {
		message += fmt.Sprintf(" from %s", ip)
	}
	if hostname != "" {
		message += fmt.Sprintf(" on %s", hostname)
	}
	if uri != "" {
		message += fmt.Sprintf(" uri=%s", uri)
	}
	if msg != "" {
		message += fmt.Sprintf(" - %s", msg)
	}

	// Store structured details so the web UI can extract fields consistently
	// regardless of whether the source was Apache or LiteSpeed format.
	details := fmt.Sprintf("Rule: %s\nMessage: %s\nHostname: %s\nURI: %s\nRaw: %s",
		ruleID, msg, hostname, uri, truncateDaemon(line, 300))

	domain := domainOrEmpty(hostname)
	return []alert.Finding{{
		Severity: severity,
		Check:    check,
		Message:  message,
		Details:  details,
		SourceIP: ip,
		Domain:   domain,
		TenantID: modsecSiteAccount(domain),
	}}
}

// A proxy or locally forwarded request must never escalate against infrastructure.
func ignoreModSecClient(ip string, cfg *config.Config) bool {
	return checks.IsLocalOrInfraIP(ip, cfg)
}

// modsecSiteAccount names the hosting account that owns the requested site,
// or "" when no account owns it.
func modsecSiteAccount(domain string) string {
	if domain == "" {
		return ""
	}
	if strings.Contains(domain, ":") {
		host, port, err := net.SplitHostPort(domain)
		if err != nil || strings.HasPrefix(domain, "[") {
			return ""
		}
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return ""
		}
		domain = host
	}
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	if owner, ok := checks.AccountOwnerForDomain(domain); ok {
		return owner
	}
	if apex, ok := strings.CutPrefix(domain, "www."); ok {
		owner, _ := checks.AccountOwnerForDomain(apex)
		return owner
	}
	return ""
}

// domainOrEmpty returns hostname unless it parses as a bare IP address
// (v4 or v6, with or without surrounding brackets). Vhosts served on a
// raw IP would otherwise key the incident bucket on the IP literal,
// causing two unrelated victim sites that happen to be reachable over
// their public IPs to merge into a single bucket.
func domainOrEmpty(hostname string) string {
	if hostname == "" {
		return ""
	}
	probe := strings.TrimPrefix(hostname, "[")
	probe = strings.TrimSuffix(probe, "]")
	if net.ParseIP(probe) != nil {
		return ""
	}
	return hostname
}

// isLiteSpeedTrigger reports LiteSpeed's own "triggered!" line, which names
// only the rule.
func isLiteSpeedTrigger(logMessage string, isLiteSpeed bool) bool {
	return isLiteSpeed && strings.HasPrefix(logMessage, "mod_security rule ") && strings.Contains(logMessage, "triggered!")
}

// classifyLiteSpeedTrigger decides whether a LiteSpeed mod_security
// "triggered!" line represents a real deny (block_realtime) or merely an
// informational pass-action match (warning_realtime), based on the rule's
// declared action in the rule-action registry. A populated registry with an
// unknown rule defaults to block; a nil or empty registry cannot distinguish
// pass-action matches from denies, so ambiguous lines stay warnings until a
// refresh loads rule actions.
func classifyLiteSpeedTrigger(ruleID string) string {
	num, err := strconv.Atoi(ruleID)
	if err != nil {
		return "modsec_block_realtime"
	}
	reg := modsec.Global()
	// No rule-action knowledge available: the registry has not been built yet,
	// or the vendor rule tree was transiently empty (cPanel modsec_assemble
	// mid-rewrite, or a boot-time web-server mis-detection). We cannot tell a
	// pass-action scoring rule -- e.g. Comodo CWAF 210710 / 214930, which only
	// add anomaly points and never deny -- from a real deny. Defaulting every
	// "triggered" line to a block in this state false-escalates benign hits
	// into 24h auto-bans of real visitors. Explicit "Access denied" lines are
	// classified as blocks before this function is reached. LiteSpeed deny
	// rules that log only "triggered!" are degraded to warning during this
	// empty-registry window, but ambiguous lines must not auto-escalate while
	// the registry is unavailable.
	if reg == nil || reg.Len() == 0 {
		return "modsec_warning_realtime"
	}
	action, known := reg.Action(num)
	if !known {
		// Registry IS populated but this specific rule is unrecognised -- stay
		// conservative and treat it as a block so a genuinely unknown deny
		// rule still escalates.
		return "modsec_block_realtime"
	}
	if modsec.IsBlockingAction(action) {
		return "modsec_block_realtime"
	}
	return "modsec_warning_realtime"
}

// modsecRuleFileBase returns the base name of the rule file a line names.
func modsecRuleFileBase(path string) string {
	if path == "" {
		return ""
	}
	return filepath.Base(path)
}

// flushModSecHits writes the rule hits still held in memory. Shutdown calls it
// after the log watchers stopped; the daemon never closes the store itself.
func flushModSecHits() {
	if db := store.Global(); db != nil {
		if err := db.FlushModSecRuleHits(); err != nil {
			csmlog.Warn("ModSecurity rule hits not saved", "err", err)
		}
	}
}

// parseModSecLogLineDeduped wraps parseModSecLogLine with dedup and block
// threshold escalation. It is the handler registered with the log watcher.
//
// Order of operations (critical for correctness):
//  1. Parse the raw line.
//  2. ALWAYS increment the block escalation counter (even if dedup will suppress).
//  3. Then check dedup - suppress the base finding if a duplicate, but still
//     return any escalation finding from step 2.
func parseModSecLogLineDeduped(line string, cfg *config.Config) []alert.Finding {
	raw := parseModSecLogLine(line, cfg)
	if len(raw) == 0 {
		return nil
	}
	f := raw[0]

	now := logNow()
	var results []alert.Finding

	// --- Step 1: block escalation (before dedup) ---
	// The parser may have withheld the logged IP. Never recover one
	// from request text or use an address it could not attribute.
	ip := f.SourceIP
	rule, ruleKnown := modsec.ErrorLogRule(line)
	ruleID := rule.ID
	loggedNum, _ := strconv.Atoi(ruleID)
	ruleNum := modsec.CanonicalRuleID(loggedNum)
	isBlock := f.Check == "modsec_block_realtime"
	isCSM := isBlock && modsec.IsCSMRule(ruleNum)

	// Record hit for per-rule stats (24h hourly buckets)
	if modsec.IsCSMRule(ruleNum) {
		if sdb := store.Global(); sdb != nil {
			sdb.IncrModSecRuleHit(ruleNum, now)
		}
	}

	// Classify attack confidence from the rule ID, file, and registry metadata.
	// This decides whether a deny may auto-escalate to a firewall ban
	// (high/unknown) or only feeds the low-confidence visibility/backstop path
	// (low).
	conf := classifyModSecRuleConfidence(ruleNum, rule.File)

	// Feed the per-IP window with every blocking deny, plus high/unknown
	// warnings, which supply attack evidence to a later anomaly-threshold deny
	// in the same burst. LiteSpeed often omits msg/tag on pass-action attack
	// rules; unknown must fail secure instead of disappearing before the low
	// anomaly rule denies. Operator-excluded rules are not recorded at all.
	// A trusted proxy's address stands for every visitor behind it: its
	// denies stay visible below but never escalate to a block of it.
	// A line whose request text imitates rule fields names no rule: it still
	// counts, as an unknown rule, so the imitation cannot dodge escalation.
	if ip != "" && (ruleID != "" || !ruleKnown) && (isBlock || conf == modsecConfHigh || conf == modsecConfUnknown) &&
		!checks.IsTrustedProxy(ip, cfg) {
		hits, win := modsecEscalationParams(cfg)
		lowConfHits := modsecLowConfEscalationHits(cfg)
		rearmAfter := modsecEscalationRearmInterval(cfg)
		key := ip
		if replayTooOldToAct(now) {
			key = "historical " + ip
		}
		outcome := recordModSecEventWithRearm(key, now, ruleNum, conf, isBlock, hits, lowConfHits, win, rearmAfter)
		switch {
		case outcome.escalate:
			check := "modsec_block_escalation"
			label := "ModSecurity"
			if isCSM {
				check = "modsec_csm_block_escalation"
				label = "CSM rule"
			}
			results = append(results, alert.Finding{
				Severity:  alert.Critical,
				Check:     check,
				Message:   modsecEscalationMessage(label, ip, hits, win, outcome.singleHit),
				Details:   f.Details,
				Timestamp: now,
				SourceIP:  ip,
				// modsec.ErrorLogClientIP: the server's own client field.
				Attribution: admission.AttributionHTTPPeer,
				Domain:      f.Domain,
				TenantID:    f.TenantID,
				Claims:      modsecRequestNameClaims(f.Domain),
			})
		case outcome.lowConfBurst:
			results = append(results, alert.Finding{
				Severity: alert.Warning,
				Check:    "modsec_low_confidence_burst",
				Message: fmt.Sprintf("ModSecurity low-confidence burst: %d+ policy/anomaly denies from %s within %v (no attack signature; not auto-blocked)",
					hits, ip, win),
				Details:  f.Details,
				SourceIP: ip,
				Domain:   f.Domain,
				TenantID: f.TenantID,
			})
		}
		if outcome.classifierGap && ruleID != "" {
			results = append(results, alert.Finding{
				Severity: alert.Warning,
				Check:    "modsec_classifier_gap",
				Message: fmt.Sprintf("ModSecurity rule %s from %s is unclassified (escalation-eligible; add it to the confidence table if it is a known policy/anomaly rule)",
					ruleID, ip),
				Details:  f.Details,
				SourceIP: ip,
				Domain:   f.Domain,
				TenantID: f.TenantID,
			})
		}
	}

	// --- Step 2: Dedup ---
	dedupKey := ip + ":" + ruleID
	if prev, loaded := modsecDedup.Load(dedupKey); loaded {
		if now.Sub(prev.(time.Time)) < modsecDedupTTL {
			// Suppress the base finding but still return any escalation.
			if len(results) > 0 {
				return results
			}
			return nil
		}
	}
	modsecDedup.Store(dedupKey, now)

	results = append(results, f)
	return results
}

// recordModSecEvent records one ModSecurity event for an IP's sliding window
// and decides what it should produce. Confidence-gated:
//
//   - escalate (Critical auto-block) fires when total blocking denies reach
//     hits AND the window has high-confidence or unknown evidence; OR when
//     low-confidence-only denies reach the lowConfHits backstop; OR when an
//     exploit-specific rule in modsecSingleHitRules denies a request.
//   - lowConfBurst (non-actioned visibility) fires when the hit count is reached
//     with only low-confidence evidence and the backstop is not yet met.
//   - classifierGap (non-actioned visibility) fires once per unknown rule ID
//     host-wide per modsecClassifierGapInterval so new vendor packs are noticed
//     instead of silently taking the low-confidence path.
//
// Repeating one high-confidence rule still escalates: diversity is never
// required when high-confidence evidence is present. hits/lowConfHits/window are
// operator knobs; callers pull defaults via modsecEscalationParams.
func recordModSecEvent(ip string, now time.Time, rule int, conf modsecConfidence, isBlock bool, hits, lowConfHits int, window time.Duration) modsecEscalationOutcome {
	return recordModSecEventWithRearm(ip, now, rule, conf, isBlock, hits, lowConfHits, window, modsecDefaultEscalationRearmInterval)
}

func recordModSecEventWithRearm(ip string, now time.Time, rule int, conf modsecConfidence, isBlock bool, hits, lowConfHits int, window, rearmAfter time.Duration) modsecEscalationOutcome {
	excluded, err := modsecNoEscalateRules()
	// The optional seed must not stop the daemon, but unreadable operator
	// exclusions cannot authorize a firewall ban. HTTP deny reporting continues.
	if err != nil || excluded[rule] {
		return modsecEscalationOutcome{}
	}
	val, _ := modsecBlockCount.LoadOrStore(ip, &modsecIPCounter{})
	ctr := val.(*modsecIPCounter)

	ctr.mu.Lock()
	defer ctr.mu.Unlock()

	// Prune expired and operator-excluded evidence. Re-arm latches from the
	// pre-append window; otherwise a fresh event that takes the IP from below the
	// trigger back to the trigger would keep the stale latch and never re-emit.
	ctr.events = pruneModSecEvents(ctr.events, now.Add(-window), excluded)
	if len(ctr.events) == 0 {
		ctr.escalated = false
		ctr.lastEscalated = time.Time{}
		ctr.lowBurstEmitted = false
	} else {
		before := summarizeModSecEvents(ctr.events)
		normalBefore, backstopBefore := modsecTriggerStates(before, hits, lowConfHits)
		if !normalBefore && !backstopBefore {
			ctr.escalated = false
			ctr.lastEscalated = time.Time{}
		}
	}
	ctr.events = append(ctr.events, modsecDenyEvent{t: now, rule: rule, conf: conf, isBlock: isBlock})

	// Aggregate the current window.
	summary := summarizeModSecEvents(ctr.events)

	var out modsecEscalationOutcome

	if conf == modsecConfUnknown {
		out.classifierGap = claimModSecClassifierGap(rule, now)
	}

	normalFire, backstopFire := modsecTriggerStates(summary, hits, lowConfHits)

	if ctr.escalated && !modsecEscalationRearmDue(ctr.lastEscalated, now, rearmAfter) {
		return out
	}
	if normalFire || backstopFire {
		ctr.escalated = true
		ctr.lastEscalated = now
		out.escalate = true
		out.singleHit = summary.singleHit && summary.totalBlock < hits
		return out
	}

	// Low-confidence-only burst at the normal bar: visibility, never a ban.
	if summary.totalBlock >= hits && !summary.highEvidence && !summary.unknownEvidence && !ctr.lowBurstEmitted {
		ctr.lowBurstEmitted = true
		out.lowConfBurst = true
	}
	return out
}

// releaseModSecEscalation undoes the escalation claim of f, which the full
// alert queue refused, so the address's next deny raises it again.
func releaseModSecEscalation(f alert.Finding) {
	v, ok := modsecBlockCount.Load(f.SourceIP)
	if !ok {
		return
	}
	ctr := v.(*modsecIPCounter)
	ctr.mu.Lock()
	defer ctr.mu.Unlock()
	if ctr.lastEscalated.Equal(f.Timestamp) {
		ctr.escalated, ctr.lastEscalated = false, time.Time{}
	}
}

func modsecNoEscalateRules() (map[int]bool, error) {
	if db := store.Global(); db != nil {
		return db.GetModSecNoEscalateRules()
	}
	return nil, nil
}

// Exclusions apply to retained evidence too, or another rule's event could
// renew a ban based solely on an exploit deny the operator has since excluded.
func pruneModSecEvents(events []modsecDenyEvent, cutoff time.Time, excluded map[int]bool) []modsecDenyEvent {
	kept := events[:0]
	for _, e := range events {
		if !e.t.Before(cutoff) && !excluded[e.rule] {
			kept = append(kept, e)
		}
	}
	return kept
}

func summarizeModSecEvents(events []modsecDenyEvent) modsecWindowSummary {
	var summary modsecWindowSummary
	for _, e := range events {
		if e.conf == modsecConfHigh {
			summary.highEvidence = true
		}
		if e.conf == modsecConfUnknown {
			summary.unknownEvidence = true
		}
		if !e.isBlock {
			continue
		}
		summary.totalBlock++
		if modsecSingleHitRules[e.rule] {
			summary.singleHit = true
		}
		if e.conf == modsecConfLow {
			summary.lowConfBlock++
		}
	}
	return summary
}

func modsecTriggerStates(summary modsecWindowSummary, hits, lowConfHits int) (normalFire, backstopFire bool) {
	normalFire = summary.singleHit || (summary.totalBlock >= hits && (summary.highEvidence || summary.unknownEvidence))
	backstopFire = !summary.highEvidence && !summary.unknownEvidence && lowConfHits > 0 && summary.lowConfBlock >= lowConfHits
	return normalFire, backstopFire
}

func modsecEscalationMessage(label, ip string, hits int, win time.Duration, singleHit bool) string {
	if singleHit {
		return fmt.Sprintf("%s escalation: exploit-specific deny from %s", label, ip)
	}
	return fmt.Sprintf("%s escalation: %d+ denies from %s within %v", label, hits, ip, win)
}

func modsecEscalationRearmDue(lastEscalated, now time.Time, rearmAfter time.Duration) bool {
	if lastEscalated.IsZero() || rearmAfter <= 0 {
		return false
	}
	return !now.Before(lastEscalated.Add(rearmAfter))
}

// StartModSecEviction starts a background goroutine that prunes expired dedup
// and counter entries every modsecEvictInterval to prevent unbounded memory
// growth. It returns when stopCh is closed. cfgFn supplies the live
// thresholds at each tick so SIGHUP edits to the escalation window take
// effect without restarting the evictor.
func StartModSecEviction(stopCh <-chan struct{}, cfgFn func() *config.Config) {
	if cfgFn == nil {
		cfgFn = func() *config.Config { return nil }
	}
	obs.Go("modsec-eviction", func() {
		ticker := time.NewTicker(modsecEvictInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case now := <-ticker.C:
				cfg := cfgFn()
				hits, win := modsecEscalationParams(cfg)
				lowConfHits := modsecLowConfEscalationHits(cfg)
				evictModSecStateWithLowConf(now, hits, lowConfHits, win)
			}
		}
	})
}

// discoverModSecLogPath returns the path to the web server error log that
// CSM should tail for ModSecurity denies. Config override wins, then the
// first candidate from platform detection that actually exists.
func discoverModSecLogPath(cfg *config.Config) string {
	if cfg.ModSecErrorLog != "" {
		return cfg.ModSecErrorLog
	}
	return firstExistingPath(platform.Detect().ErrorLogPaths)
}

// firstExistingPath returns the first path in the list that exists on disk,
// or "" if none do. Pure function so tests can exercise it directly.
func firstExistingPath(candidates []string) string {
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func evictModSecState(now time.Time, hits int, window time.Duration) {
	evictModSecStateWithLowConf(now, hits, modsecDefaultLowConfEscalationHits, window)
}

// evictModSecStateWithLowConf prunes expired entries from modsecDedup and
// modsecBlockCount. hits, lowConfHits, and window mirror the live thresholds so
// latch reset matches what recordModSecEvent would compute on the next event.
func evictModSecStateWithLowConf(now time.Time, hits, lowConfHits int, window time.Duration) {
	// Prune dedup entries older than modsecDedupTTL.
	modsecDedup.Range(func(key, value any) bool {
		if now.Sub(value.(time.Time)) >= modsecDedupTTL {
			modsecDedup.Delete(key)
		}
		return true
	})

	// Prune counter entries.
	cutoff := now.Add(-window)
	// Even if exclusions are unreadable, expired evidence still needs eviction.
	// Recording and escalation wait for a successful read in recordModSecEvent.
	excluded, _ := modsecNoEscalateRules()
	modsecBlockCount.Range(func(key, value any) bool {
		ctr := value.(*modsecIPCounter)
		ctr.mu.Lock()
		kept := pruneModSecEvents(ctr.events, cutoff, excluded)
		ctr.events = kept
		empty := len(kept) == 0
		summary := summarizeModSecEvents(kept)
		normalFire, backstopFire := modsecTriggerStates(summary, hits, lowConfHits)
		if !normalFire && !backstopFire {
			ctr.escalated = false
			ctr.lastEscalated = time.Time{}
		}
		if empty {
			ctr.lastEscalated = time.Time{}
			ctr.lowBurstEmitted = false
		}
		ctr.mu.Unlock()

		if empty {
			modsecBlockCount.Delete(key)
		}
		return true
	})

	modsecGapMu.Lock()
	for rule, reported := range modsecGapReported {
		if now.Sub(reported) >= modsecClassifierGapInterval {
			delete(modsecGapReported, rule)
		}
	}
	modsecGapMu.Unlock()
}

// claimModSecClassifierGap reports whether this hit of an unknown rule should
// raise the classifier-gap finding: the first hit host-wide, then again once
// per modsecClassifierGapInterval while the rule stays unclassified.
func claimModSecClassifierGap(rule int, now time.Time) bool {
	modsecGapMu.Lock()
	defer modsecGapMu.Unlock()
	if reported, ok := modsecGapReported[rule]; ok && now.Sub(reported) < modsecClassifierGapInterval {
		return false
	}
	modsecGapReported[rule] = now
	return true
}

// modsecRequestNameClaims names the host the client asked for. The client
// chose it, so it is a request name and never verifies an owner.
func modsecRequestNameClaims(host string) []admission.Claim {
	if host == "" {
		return nil
	}
	return []admission.Claim{{Kind: admission.ClaimRequestName, Value: host}}
}
