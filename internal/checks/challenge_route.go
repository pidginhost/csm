package checks

import (
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/metrics"
)

var (
	challengeRoutedMetric     *metrics.CounterVec
	challengeRoutedMetricOnce sync.Once
)

// observeChallengeRouted counts one IP routed to the proof-of-work challenge,
// labelled by the source check that flagged it, so operators can graph
// challenge volume per detector (e.g. http_scanner_profile). Registered lazily
// on first use, mirroring the auto-response metric in the runner.
func observeChallengeRouted(check string) {
	challengeRoutedMetricOnce.Do(func() {
		challengeRoutedMetric = metrics.NewCounterVec(
			"csm_challenge_routed_total",
			"IPs routed to the proof-of-work challenge, by the source check that flagged them.",
			[]string{"check"},
		)
		metrics.MustRegister("csm_challenge_routed_total", challengeRoutedMetric)
	})
	challengeRoutedMetric.With(check).Inc()
}

// ChallengeIPList abstracts the challenge IP list for routing.
type ChallengeIPList interface {
	Add(ip string, reason string, duration time.Duration)
	AddNonEscalating(ip string, reason string, duration time.Duration)
	Remove(ip string)
	Contains(ip string) bool
	// LiftCentral stops a challenge resting on central intelligence alone
	// and reports whether it did.
	LiftCentral(ip string) bool
	CentralIPs() []string
}

func localChallengeCovered(list ChallengeIPList, ip string, observed time.Time) bool {
	if local, ok := list.(interface{ CoversLocal(string, time.Time) bool }); ok {
		return local.CoversLocal(ip, observed)
	}
	if local, ok := list.(interface{ ContainsLocal(string) bool }); ok {
		return local.ContainsLocal(ip)
	}
	if origin, ok := list.(interface{ CentralOnly(string) bool }); ok && origin.CentralOnly(ip) {
		return false
	}
	return list.Contains(ip)
}

var challengeIPList ChallengeIPList

// SetChallengeIPList sets the challenge IP list for routing.
func SetChallengeIPList(list ChallengeIPList) {
	challengeIPList = list
}

// GetChallengeIPList returns the current challenge IP list (for AutoBlockIPs skip check).
func GetChallengeIPList() ChallengeIPList {
	return challengeIPList
}

// challengePasses returns remembered passes and their retention cutoff,
// or nil and zero when the list keeps no passes.
func challengePasses() (map[string]time.Time, time.Time) {
	if list, ok := challengeIPList.(interface {
		Passes() (map[string]time.Time, time.Time)
	}); ok {
		return list.Passes()
	}
	return nil, time.Time{}
}

func isChallengeableCheck(check string) bool {
	return checkpolicy.ResponsePolicyFor(check).ChallengeFirst
}

// Auto-response actions a challengeable check can resolve to.
const (
	responseChallenge = "challenge"
	responseBlock     = "block"
)

// responseActionForCheck returns the effective auto-response for a check:
// "challenge" to route the IP to the PoW gate, or "block" to hard-block it.
// Challengeable checks default to "challenge" only while challenge routing is
// enabled; otherwise they fall through to "block". An operator-selectable
// override (currently only http_scanner_profile via
// auto_response.http_scanner_action) forces "block". Non-challengeable checks
// always resolve to "block". This is the single source of truth for the
// challenge-vs-block decision, shared by ChallengeRouteIPs and AutoBlockIPs so
// the two cannot diverge.
func responseActionForCheck(cfg *config.Config, check string) string {
	if !cfg.Challenge.Enabled || !challengeRoutesCheck(cfg, check) {
		return responseBlock
	}
	return responseChallenge
}

// challengeRoutesCheck is the challenge-vs-block policy for a check with
// challenge routing assumed on.
func challengeRoutesCheck(cfg *config.Config, check string) bool {
	if !isChallengeableCheck(check) {
		return false
	}
	return check != "http_scanner_profile" || cfg.AutoResponse.HTTPScannerAction != responseBlock
}

// responseActionForFinding narrows responseActionForCheck for one finding.
// ip_reputation grades its sighting severity by detection vector
// (reputationSightingSeverity: HTTP and cPanel access are High, every
// other vector Critical), so a Critical reputation sighting came from a
// browserless channel (SMTP, IMAP, FTP, SSH) where nothing can ever
// answer the PoW page -- challenge-routing it just leaves the attacker
// unblocked, retrying daily. Those resolve to a hard block.
func responseActionForFinding(cfg *config.Config, f alert.Finding) string {
	if !cfg.Challenge.Enabled || !challengeRoutesFinding(cfg, f) {
		return responseBlock
	}
	return responseChallenge
}

// challengeRoutesFinding narrows challengeRoutesCheck for one finding, with
// challenge routing assumed on.
func challengeRoutesFinding(cfg *config.Config, f alert.Finding) bool {
	if f.Check == "ip_reputation" && f.Severity == alert.Critical {
		return false
	}
	return challengeRoutesCheck(cfg, f.Check)
}

// challengeSelected reports whether challenge routing answers f instead of
// a block: routing serves, and the policy routes the finding.
func challengeSelected(cfg *config.Config, f alert.Finding) bool {
	return cfg.Challenge.Enabled && challengeIPList != nil && !isHardBlockCheck(f.Check) && responseActionForFinding(cfg, f) == responseChallenge
}

// isHardBlockCheck reports whether a check must never be routed to the
// challenge: its registry policy says so, or it is a runtime-built name the
// prefix contract covers.
func isHardBlockCheck(check string) bool {
	return checkpolicy.ResponsePolicyFor(check).NeverChallenge || checkpolicy.NeverChallengeDynamicName(check)
}

// ChallengeDuration is how long a routed address stays challenged.
const ChallengeDuration = 30 * time.Minute

// ChallengeThenBlock runs the two IP-disposition stages in their required
// order -- challenge routing first so an eligible IP is on the challenge list
// before AutoBlockIPs checks membership, then hard-blocking -- and returns both
// action sets. Auto-response call sites use this single helper instead of
// hand-ordering the two calls, so the "challenge before block" invariant cannot
// be silently broken by reordering in one path. Both stages run on the same
// finding set (the full/repeat-offender set); callers append the returned
// actions wherever their pipeline expects them.
//
// Both stages skip findings an earlier pass evaluated, and this pass marks
// every finding it was given, so a scan finding the runner evaluated is not
// acted on or handed to admission again when it is dispatched.
func ChallengeThenBlock(cfg *config.Config, findings []alert.Finding) (challengeActions, blockActions []alert.Finding) {
	challengeActions = ChallengeRouteIPs(cfg, findings)
	blockActions = AutoBlockIPs(cfg, findings)
	for i := range findings {
		findings[i].AutoIPResponseEvaluated = true
	}
	return challengeActions, blockActions
}

// A challenge timeout can block, so local routing must honor the same
// authentication opt-in as direct blocking. An address haproxy took from
// someone else is not the visitor's to answer for.
func eligibleLocalChallenge(cfg *config.Config, f alert.Finding) bool {
	return !f.AutoIPResponseEvaluated && f.Observation.Producer != string(checkpolicy.ProducerHAProxyRewritten) && CheckResponseEnabled(cfg, f.Check) &&
		(checkpolicy.ResponsePolicyFor(f.Check).Block != checkpolicy.BlockWithCpanelLogins || cfg.AutoResponse.BlockCpanelLogins) &&
		!isHardBlockCheck(f.Check) && challengeRoutesFinding(cfg, f)
}

func nonEscalatingChallenge(f alert.Finding) bool {
	return f.ProxiedClient || f.Check == "http_claimed_bot_unverified"
}

// ChallengeRouteIPs processes findings and routes eligible IPs to the challenge
// list instead of hard-blocking them. Must be called BEFORE AutoBlockIPs so
// that AutoBlockIPs can see which local challenges already cover a finding.
func ChallengeRouteIPs(cfg *config.Config, findings []alert.Finding) []alert.Finding {
	if !cfg.Challenge.Enabled || challengeIPList == nil {
		return nil
	}

	var actions []alert.Finding
	routed := make(map[string]bool)
	// A challenge can end in a block, so skip what the firewall refuses to
	// block: both infra lists, and from a running engine also resolved infra
	// hostnames and the host's own addresses.
	infra := config.EffectiveFirewallConfig(cfg).InfraIPs
	protector, _ := getIPBlocker().(blockProtector)
	// A direct finding anywhere in the batch keeps its address escalating,
	// whichever of its findings is listed first.
	escalates := make(map[string]bool)
	for _, f := range findings {
		if !nonEscalatingChallenge(f) && eligibleLocalChallenge(cfg, f) {
			if ip := extractIPFromFinding(f); ip != "" {
				escalates[ip] = true
			}
		}
	}

	for _, f := range findings {
		if !eligibleLocalChallenge(cfg, f) {
			continue
		}

		ip := extractIPFromFinding(f)
		if ip == "" {
			continue
		}

		if isInfraIP(ip, infra) || ip == "127.0.0.1" || (protector != nil && protector.BlockProtected(ip)) || IsTrustedProxy(ip, cfg) {
			continue
		}

		// Admission judges existing effects itself; the list's state is
		// the legacy path's. A refusal is kept for the timeout to answer.
		root, rootErr := PrepareAdmissionRoot(f)
		AnswerPreparedRoot(admission.KindChallenge, ip, root, 0, f, rootErr, 0)

		// When a direct finding also qualifies, its own evidence must
		// accompany the timeout block regardless of batch order.
		nonEscalating := nonEscalatingChallenge(f)
		if routed[ip] || nonEscalating && escalates[ip] {
			continue
		}
		if !routeChallengeIP(f.Check, ip, f.Message, ChallengeDuration, alert.FindingID(f), root, rootErr, nonEscalating) {
			continue
		}
		routed[ip] = true
		observeChallengeRouted(f.Check)
		recordChallengeRouteStat(ip, f.Check, time.Now())

		fmt.Fprintf(os.Stderr, "[%s] CHALLENGE: %s routed to challenge (check: %s)\n",
			time.Now().Format("2006-01-02 15:04:05"), ip, f.Check)

		actions = append(actions, alert.Finding{
			Severity:  alert.Warning,
			Check:     "challenge_route",
			SourceIP:  ip,
			Message:   fmt.Sprintf("CHALLENGE: %s sent to PoW challenge (expires in %s)", ip, ChallengeDuration),
			Details:   fmt.Sprintf("Reason: %s", f.Message),
			Timestamp: time.Now(),
		})
	}

	return actions
}

func routeChallengeIP(check, ip, reason string, duration time.Duration, findingID string, root admission.Evidence, rootErr error, nonEscalating bool) bool {
	if list, ok := challengeIPList.(interface {
		RouteLocal(string, string, time.Duration, string, string, admission.Evidence, error, bool) bool
	}); ok {
		return list.RouteLocal(ip, reason, duration, findingID, check, root, rootErr, nonEscalating)
	}
	if localChallengeCovered(challengeIPList, ip, time.Time{}) {
		return false
	}
	if nonEscalating {
		challengeIPList.AddNonEscalating(ip, reason, duration)
		return true
	}
	if list, ok := challengeIPList.(interface {
		AddWithRoot(string, string, time.Duration, string, string, admission.Evidence, error)
	}); ok {
		list.AddWithRoot(ip, reason, duration, findingID, check, root, rootErr)
		return true
	}
	if list, ok := challengeIPList.(interface {
		AddWithFindingID(string, string, time.Duration, string)
	}); ok {
		list.AddWithFindingID(ip, reason, duration, findingID)
		return true
	}
	challengeIPList.Add(ip, reason, duration)
	return true
}

func removeChallengeIP(ip string) {
	if challengeIPList == nil {
		return
	}
	challengeIPList.Remove(ip)
}
