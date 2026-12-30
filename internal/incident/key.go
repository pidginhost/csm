package incident

import (
	"strings"

	"github.com/pidginhost/csm/internal/alert"
)

// Key is the correlation key derived from a Finding. Empty fields mean
// "not provided"; the correlator uses the most specific non-empty fields.
// Host is the synthetic local-host actor for findings whose blast radius
// is the machine itself rather than one tenant, process, or remote IP.
type Key struct {
	Host     string `json:"host,omitempty"`
	Account  string `json:"account,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Mailbox  string `json:"mailbox,omitempty"`
	UID      int    `json:"uid,omitempty"`
	PID      int    `json:"pid,omitempty"`
	RemoteIP string `json:"remote_ip,omitempty"`
}

// excludedFromIncidents reports whether a finding records posture, a response,
// or degraded visibility rather than an event that needs containment.
func excludedFromIncidents(check string) bool {
	switch check {
	case "vulnerable_plugins", "outdated_plugins", "plugin_advisories", "dependency_advisories", "java_runtime_exposure", "hardening_regression",
		"os_security_updates", "kernel_reboot_pending":
		// An installed weakness is not evidence that anyone entered the host.
		return true
	case "email_unlocated_network":
		// The owner's own travel or mail app looks the same.
		return true
	case "auto_block", "auto_block_withheld_customer", "auto_response", "auto_response_paused", "challenge_route",
		"reputation_quota_exhausted", "threat_feed_stale", "shared_senders_stale",
		"wp_core_unverified", "wp_plugin_inventory_unverified", "site_dropped",
		"os_security_updates_unknown":
		// CSM output must not re-enter the incident response path. In
		// particular, response findings may gain attacker attribution later.
		return true
	default:
		return false
	}
}

// IsEmpty reports whether the key has nothing to correlate on. Such
// findings are emitted normally but do not join an incident.
func (k Key) IsEmpty() bool {
	return k.Host == "" && k.Account == "" && k.Domain == "" && k.Mailbox == "" && k.UID == 0 && k.PID == 0 && k.RemoteIP == ""
}

// KeyFor extracts a correlation key from a Finding. Host-integrity
// findings are keyed to the local host so unattributed root/system events
// still become incidents. TenantID, Process.Account, CPUser, and a
// /home[N]/<account>/ heuristic provide account attribution. Domain and
// Mailbox come directly from the finding. Process UID/PID and SourceIP are
// fallback identities: they should not split account/domain/mailbox
// incidents.
//
// Mailbox + Domain are canonicalised so emitters that set either the
// full local@domain form or the split (Mailbox=local, Domain=site)
// form land on the same key. Without that, two findings about the
// same mailbox split into two incidents whenever the emitters use
// different conventions.
func KeyFor(f alert.Finding) Key {
	// A WAF request names its target site. Without the source address it
	// cannot join an attack or establish a compromise of that site's owner.
	if alert.IsModSecLogFinding(f.Check) && strings.TrimSpace(f.SourceIP) == "" {
		return Key{}
	}
	// A rewritten address cannot join or raise the severity of a direct
	// peer's incident, even if another finding already attests that peer.
	if f.Observation.Producer == "haproxy_rewritten" || excludedFromIncidents(f.Check) {
		return Key{}
	}
	switch ClassifyKind(f) {
	case KindHostIntegrityRisk:
		return Key{Host: "host"}
	case KindWebAttack, KindMailboxBruteforce:
		// Inbound attacks correlate on the attacker IP; the victim
		// domain/account/mailbox is the target, not the key. This
		// collapses one attacker's hits across many victims into a single
		// incident. ClassifyKind only returns these kinds when a source IP
		// is present.
		return Key{RemoteIP: alert.AttackerAddress(f)}
	}

	mailbox, domain := canonicalizeMailboxDomain(f.Mailbox, f.Domain)
	k := Key{
		Account: f.TenantID,
		Domain:  domain,
		Mailbox: mailbox,
	}
	if f.Process != nil && f.Process.Account != "" && k.Account == "" {
		k.Account = f.Process.Account
	}
	if k.Account == "" && f.CPUser != "" {
		k.Account = f.CPUser
	}
	if k.Account == "" {
		k.Account = accountFromHomePath(f.FilePath)
	}
	if f.Process != nil && !hasStableActor(k) {
		if f.Process.UID != 0 {
			k.UID = f.Process.UID
		}
		if k.UID == 0 {
			k.PID = f.Process.PID
		}
	}
	if k.Account == "" && k.Domain == "" && k.Mailbox == "" && k.UID == 0 && k.PID == 0 {
		k.RemoteIP = f.SourceIP
	}
	return k
}

func hasStableActor(k Key) bool {
	return k.Account != "" || k.Domain != "" || k.Mailbox != ""
}

// canonicalizeMailboxDomain merges Mailbox+Domain into a stable
// (Mailbox, Domain) key pair regardless of which emit convention the
// caller used. Rules:
//
//   - If Mailbox already contains "@", treat it as authoritative;
//     drop Domain to avoid double-keying on conflicting site.
//   - If Mailbox lacks "@" and Domain is set, splice them into the
//     full form. Domain is then dropped from the key (it's already
//     encoded in Mailbox).
//   - Domain-only findings (no Mailbox) keep the domain as the key.
//
// Domain names are case-insensitive, so only the domain component is
// lower-cased. The local part is left intact.
func canonicalizeMailboxDomain(mailbox, domain string) (string, string) {
	mailbox = strings.TrimSpace(mailbox)
	domain = normalizeDomainForKey(domain)
	if mailbox == "" {
		return "", domain
	}
	if local, mailboxDomain := splitMailboxForKey(mailbox); mailboxDomain != "" {
		return local + "@" + mailboxDomain, ""
	}
	if strings.Contains(mailbox, "@") {
		return mailbox, ""
	}
	if domain == "" {
		return mailbox, ""
	}
	return mailbox + "@" + domain, ""
}

func canonicalizeKey(k Key) Key {
	k.Mailbox, k.Domain = canonicalizeMailboxDomain(k.Mailbox, k.Domain)
	return k
}

func displayMailboxDomain(mailbox, domain string) (string, string) {
	mailbox = strings.TrimSpace(mailbox)
	domain = strings.TrimSpace(domain)
	if mailbox == "" {
		return "", domain
	}
	if local, mailboxDomain := splitMailboxForKey(mailbox); mailboxDomain != "" {
		return local + "@" + mailboxDomain, mailboxDomain
	}
	if domain == "" {
		return mailbox, ""
	}
	if strings.Contains(mailbox, "@") {
		return mailbox, domain
	}
	normalizedDomain := normalizeDomainForKey(domain)
	return mailbox + "@" + normalizedDomain, normalizedDomain
}

func splitMailboxForKey(mailbox string) (string, string) {
	at := strings.LastIndexByte(mailbox, '@')
	if at <= 0 || at == len(mailbox)-1 {
		return "", ""
	}
	return mailbox[:at], normalizeDomainForKey(mailbox[at+1:])
}

func normalizeDomainForKey(domain string) string {
	return strings.ToLower(strings.TrimSpace(domain))
}

// accountFromHomePath parses /home[N]/<account>/... paths. Returns the
// account segment or "" if the path does not match the cPanel-style home
// layout. Pure string parsing; does not walk the filesystem.
func accountFromHomePath(p string) string {
	if p == "" {
		return ""
	}
	parts := strings.SplitN(p, "/", 4)
	if len(parts) < 3 {
		return ""
	}
	if parts[0] != "" {
		return ""
	}
	if !strings.HasPrefix(parts[1], "home") {
		return ""
	}
	for _, ch := range parts[1][len("home"):] {
		if ch < '0' || ch > '9' {
			return ""
		}
	}
	return parts[2]
}
