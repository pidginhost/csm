package daemon

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/eximlog"
	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/store"
)

// --- Cloud-relay compromise detection -----------------------------------
//
// Detects the pattern where a mailbox's SMTP AUTH credentials are being
// abused from a rented botnet of cloud VMs. Characteristic signature:
// multiple authenticated sends in a short window, from several distinct
// cloud-provider IPs (Google Cloud, AWS, Azure, etc.), for the SAME
// mailbox user.
//
// A normal user on a residential/ISP IP never matches (cloud-PTR check).
// A legitimate self-hosted script on a single VPS won't match either
// (requires ≥2 distinct source IPs within the window). Credential abuse
// from a rotating fleet trips the detector within minutes of the first
// distinct IPs showing up.
//
// Action: one Critical finding per user per window. Customer-impacting
// response actions follow the configured auto-response and dry-run settings.
// The finding message embeds a source IP so autoblock can evaluate it.

// cloudProviderPTRSuffixes is an intentionally-conservative list of
// hostname suffixes that strongly indicate a cloud-VM source. Adding to
// this list increases detection coverage; removing reduces it. Keep
// entries specific enough to avoid catching ISP-transit ASNs.
var cloudProviderPTRSuffixes = []string{
	// Google Cloud Platform
	".googleusercontent.com",
	".gce.internal",
	// AWS EC2 — public PTRs only. `.compute.internal` is intentionally
	// excluded: it is an AWS VPC-internal PTR but also appears on
	// corporate VPN and self-hosted lab networks that have nothing to
	// do with AWS, so matching it would risk suspending mailboxes
	// that just happen to have an internal-looking reverse DNS.
	".compute.amazonaws.com",
	".compute-1.amazonaws.com",
	// Microsoft Azure
	".cloudapp.net",
	".cloudapp.azure.com",
	// Oracle Cloud
	".oraclecloud.com",
	".oraclevcn.com",
	// DigitalOcean
	".digitalocean.com",
	".digitaloceanspaces.com",
	// Linode / Akamai Cloud
	".members.linode.com",
	".linodeusercontent.com",
	// Vultr
	".vultr.com",
	".vultrusercontent.com",
	// Hetzner
	".hetzner.com",
	".your-server.de",
	// OVH / OVHcloud
	".ovh.net",
	".ovhcloud.com",
	".ovh.ca",
	".ovh.us",
	// Contabo
	".contabo.net",
	".contabo.host",
	".contaboserver.net",
}

// isCloudRelayAllowed reports whether the AUTH user is opted out of the
// email_cloud_relay_abuse detector via the operator-managed allowlists.
// users matches whole mailboxes; domains matches the domain part. Both
// comparisons are case-insensitive. An empty user is never considered
// allowed (defense against malformed log lines).
func isCloudRelayAllowed(user string, users, domains []string) bool {
	if user == "" {
		return false
	}
	for _, u := range users {
		if strings.EqualFold(user, u) {
			return true
		}
	}
	if len(domains) == 0 {
		return false
	}
	at := strings.LastIndexByte(user, '@')
	if at < 0 || at >= len(user)-1 {
		return false
	}
	dom := user[at+1:]
	for _, d := range domains {
		if strings.EqualFold(dom, d) {
			return true
		}
	}
	return false
}

// isCloudProviderPTR reports whether the given PTR hostname belongs to a
// recognized public-cloud provider. Case-insensitive suffix match.
func isCloudProviderPTR(ptr string) bool {
	if ptr == "" {
		return false
	}
	p := strings.ToLower(ptr)
	for _, suffix := range cloudProviderPTRSuffixes {
		if strings.HasSuffix(p, suffix) {
			return true
		}
	}
	return false
}

// extractEximHostname parses the H=<hostname> field from an exim log line.
// The field often looks like "H=hostname.example (helo.string) [IP]:port"
// — we want the PTR-derived hostname before the HELO-in-parens.
func extractEximHostname(line string) string {
	idx, ok := eximlog.HFieldStart(line)
	if !ok {
		return ""
	}
	rest := line[idx:]
	// Terminate at first space, tab, or opening paren (HELO string).
	end := len(rest)
	for i, r := range rest {
		if r == ' ' || r == '\t' || r == '(' {
			end = i
			break
		}
	}
	return strings.TrimSpace(rest[:end])
}

// cloudRelayWindow tracks authenticated sends from cloud IPs for one user.
// Bounded so memory can't grow unbounded from a misbehaving log stream.
type cloudRelayWindow struct {
	mu        sync.Mutex
	replay    mailReplay
	events    []cloudRelayEvent
	firedAt   time.Time // last Critical emission; dedup guard
	response  *sendResponse
	lastEvent time.Time // last append — used to garbage-collect idle entries
}

type cloudRelayEvent struct {
	at  time.Time
	ip  string
	ptr string
}

// cloudRelayWindows tracks per-user cloud-relay activity.
var cloudRelayWindows sync.Map // map[string]*cloudRelayWindow

func lockCloudRelayWindowForUpdate(user string, now time.Time) *cloudRelayWindow {
	for {
		val, _ := cloudRelayWindows.LoadOrStore(user, &cloudRelayWindow{lastEvent: now})
		w, ok := val.(*cloudRelayWindow)
		if !ok {
			cloudRelayWindows.Delete(user)
			continue
		}

		w.mu.Lock()
		// Re-check while holding w.mu so the eviction sweep cannot delete
		// a stale entry and orphan a parser update made through that pointer.
		current, ok := cloudRelayWindows.Load(user)
		currentWindow, currentOK := current.(*cloudRelayWindow)
		if ok && currentOK && currentWindow == w {
			return w
		}
		w.mu.Unlock()
	}
}

// Detection thresholds. Two OR-combined signals within the same 60-min
// sliding window:
//
//	A. Multi-IP burst: ≥ cloudRelayMinEvents sends from ≥ cloudRelayMinDistinctIP
//	   distinct cloud IPs. Catches rented-fleet abuse rotating IPs per-send
//	   (the typical credential-stuffing spam pattern).
//
//	B. Volume burst:   ≥ cloudRelayHighVolumeEvents sends regardless of
//	   distinct-IP count. Catches paced attacks that deliberately use one
//	   cloud IP per day to evade signal A. Threshold sits well above any
//	   legitimate SaaS integration seen on production (SmartBill ~2/hr,
//	   Nylas ~2/hr, WP transactional ≤3/hr).
//
// Tuning rationale: these values were chosen from the Apr 2026 incident
// analysis. A single-mailbox user with a legit single-VPS cron averaging
// ≤14 mails/hr stays silent; anything above that is either a compromised
// relay or a SaaS integration that should be added to
// `email_protection.high_volume_senders`.
const (
	cloudRelayWindow_          = 60 * time.Minute
	cloudRelayMinEvents        = 3
	cloudRelayMinDistinctIP    = 2
	cloudRelayHighVolumeEvents = 15
	cloudRelayDedupCooldown    = 60 * time.Minute
	cloudRelayMaxEvents        = 256 // per-user cap; prevents unbounded growth
)

// parseCloudRelayFinding evaluates an Exim acceptance line without acting
// while the detector holds the mailbox lock.
func parseCloudRelayFinding(line string, cfg *config.Config, now time.Time) (detection sendDetection) {
	// Only care about authenticated outbound acceptance lines.
	if !strings.Contains(line, " <= ") || !strings.Contains(line, "A=dovecot_") {
		return detection
	}
	return cloudRelayObserve(cfg, extractAuthUser(line), eximlog.ClientIP(line), extractEximHostname(line), now)
}

// cloudRelayObserve evaluates one authenticated send by user from ip, whose
// reverse DNS name is ptr, for the cloud-relay compromise pattern.
func cloudRelayObserve(cfg *config.Config, user, ip, ptr string, now time.Time) (detection sendDetection) {
	if user == "" {
		return detection
	}
	if isHighVolumeSender(user, cfg.EmailProtection.HighVolumeSenders) {
		return detection
	}
	if isCloudRelayAllowed(user, cfg.EmailProtection.CloudRelay.AllowUsers, cfg.EmailProtection.CloudRelay.AllowDomains) {
		return detection
	}
	if !isCloudProviderPTR(ptr) {
		return detection
	}
	if ip == "" {
		// Without an IP we can't dedup distinct sources; bail silently
		// so we don't count half-parsed records toward the threshold.
		return detection
	}

	// Registered before the unlock defer so owner I/O runs after it.
	defer func() { stampMailAccountOwner(detection.findings, user) }()
	unlock := lockMailResponse(evidenceAddressLock(activeMailBackend.name(), user))
	defer unlock()
	w := lockCloudRelayWindowForUpdate(user, now)
	defer w.mu.Unlock()
	if logReplaying() && !detection.acceptReplay(&w.replay, user, now) {
		return detection
	}

	// Prune anything older than the window.
	cutoff := now.Add(-cloudRelayWindow_)
	kept := w.events[:0]
	for _, e := range w.events {
		if e.at.After(cutoff) {
			kept = append(kept, e)
		}
	}
	w.events = kept

	// Append this event. At the cap the oldest leaves, so the finding names
	// the address of the line it fires on.
	if len(w.events) >= cloudRelayMaxEvents {
		w.events = append(w.events[:0], w.events[len(w.events)-cloudRelayMaxEvents+1:]...)
	}
	w.events = append(w.events, cloudRelayEvent{at: now, ip: ip, ptr: ptr})
	w.lastEvent = now

	// A muted send still has to meet the thresholds on retry.
	recent := !w.firedAt.IsZero() && now.Sub(w.firedAt) < cloudRelayDedupCooldown
	if recent && (w.response == nil || !w.response.muted.Load()) {
		return detection
	}

	// Evaluate thresholds.
	distinctIPs := make(map[string]struct{}, len(w.events))
	for _, e := range w.events {
		distinctIPs[e.ip] = struct{}{}
	}
	multiIPBurst := len(w.events) >= cloudRelayMinEvents && len(distinctIPs) >= cloudRelayMinDistinctIP
	volumeBurst := len(w.events) >= cloudRelayHighVolumeEvents
	if !multiIPBurst && !volumeBurst {
		return detection
	}

	if recent {
		detection.response = w.response
		return detection
	}
	w.firedAt = now
	w.response = &sendResponse{subject: user, check: cloudRelayCheck, reason: cloudRelayReason}
	detection.response = w.response

	// Build an IP list for the details (newest first, deduped).
	seen := make(map[string]struct{}, len(w.events))
	ips := make([]string, 0, len(distinctIPs))
	for i := len(w.events) - 1; i >= 0; i-- {
		e := w.events[i]
		if _, dup := seen[e.ip]; dup {
			continue
		}
		seen[e.ip] = struct{}{}
		ips = append(ips, e.ip)
	}

	// The block source is carried in the structured SourceIP field below; the
	// IP is included in the message only for operator-facing readability.
	message := fmt.Sprintf(
		"Email account %s sent %d authenticated messages from %d cloud-provider IPs in %d minutes - credentials compromised - from %s",
		user, len(w.events), len(distinctIPs), int(cloudRelayWindow_.Minutes()), ips[0],
	)
	details := fmt.Sprintf(
		"Authenticated SMTP submissions for %s in the last %d minutes:\n"+
			"  total sends: %d\n"+
			"  distinct source IPs: %d\n"+
			"  most recent PTR: %s\n"+
			"  recent IPs: %s\n\n"+
			"Legitimate users do not send mail from rented cloud VMs. "+
			"This pattern is characteristic of credential abuse by a bulk "+
			"phishing operator. Outgoing mail hold and source-IP blocking "+
			"follow the configured auto-response and dry-run settings.",
		user,
		int(cloudRelayWindow_.Minutes()),
		len(w.events),
		len(distinctIPs),
		ptr,
		strings.Join(truncateIPList(ips, 8), ", "),
	)

	mailbox, domain, _ := splitMailAccount(user)
	detection.findings = []alert.Finding{{
		Severity:  alert.Critical,
		Check:     cloudRelayCheck,
		Message:   message,
		Details:   truncateDaemon(details, 800),
		SourceIP:  ips[0],
		Timestamp: now,
		// Exim's H=... [ip] of the authenticated session.
		Attribution:  admission.AttributionPeer,
		Mailbox:      mailbox,
		Domain:       domain,
		LoginAccount: user,
	}}
	return detection
}

const (
	cloudRelayCheck  = "email_cloud_relay_abuse"
	cloudRelayReason = "authenticated sends from several cloud-provider addresses"
)

func handleCloudRelayCredentialAbuse(cfg *config.Config, authUser string, at time.Time) {
	respondToMailboxCompromise(cfg, authUser, cloudRelayCheck, cloudRelayReason, at)
}

// retroCloudRelayResponse responds to a startup-scan finding as of the logged
// time of its newest send, so a send from before a release cannot suspend the
// released mailbox again.
func retroCloudRelayResponse(cfg *config.Config, f alert.Finding) {
	if sender := extractSenderFromCloudRelayMessage(f.Message); sender != "" {
		c := mailboxCompromise{Subject: sender, Check: cloudRelayCheck, Reason: cloudRelayReason,
			Evidence: evidenceSending, At: f.LastSendAt, replay: mailReplay{at: f.Timestamp, release: f.MailReleaseKey}}
		c.respondToSend(cfg)
	}
}

// forgetCloudRelayEvidence drops a released mailbox's cloud-relay window so
// sends from before the release cannot trigger again.
func forgetCloudRelayEvidence(user string) {
	mailbox := store.MailboxEvidenceKey(user)
	cloudRelayWindows.Range(func(key, val any) bool {
		if store.MailboxEvidenceKey(key.(string)) == mailbox {
			w := val.(*cloudRelayWindow)
			w.mu.Lock()
			cloudRelayWindows.CompareAndDelete(key, val)
			w.mu.Unlock()
		}
		return true
	})
}

func truncateIPList(ips []string, n int) []string {
	if len(ips) <= n {
		return ips
	}
	return ips[:n]
}

// cloudRelayEvictWindow is how long a per-user cloudRelayWindow can stay
// idle before it is evicted. Picked at 2x cloudRelayWindow_ so a user who
// just barely cleared the threshold does not lose their entry before the
// dedup cooldown can suppress a repeat.
const cloudRelayEvictWindow = 2 * cloudRelayWindow_

// StartCloudRelayEviction periodically prunes per-user cloud-relay
// windows that have not seen activity in cloudRelayEvictWindow. Without
// this sweep the cloudRelayWindows sync.Map grows linearly with every
// distinct authenticated sender ever seen, including users deleted by
// the operator. Pairs with the firedAt dedup guard so repeat alerts on
// long-lived attackers still pass.
func StartCloudRelayEviction(stopCh <-chan struct{}) {
	obs.Go("cloud-relay-eviction", func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case now := <-ticker.C:
				evictCloudRelayWindows(now)
			}
		}
	})
}

// evictCloudRelayWindows deletes per-user entries whose lastEvent is
// older than cloudRelayEvictWindow. Safe to call from tests.
func evictCloudRelayWindows(now time.Time) {
	cutoff := now.Add(-cloudRelayEvictWindow)
	cloudRelayWindows.Range(func(key, val any) bool {
		w, ok := val.(*cloudRelayWindow)
		if !ok {
			cloudRelayWindows.Delete(key)
			return true
		}
		w.mu.Lock()
		if w.lastEvent.Before(cutoff) {
			cloudRelayWindows.CompareAndDelete(key, val)
		}
		w.mu.Unlock()
		return true
	})
}
