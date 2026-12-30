package reporting

import (
	"net"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

// Class is the public abuse classification sent on the wire. It is a closed set
// matching the central database's accepted classes.
type Class string

const (
	ClassBruteforce Class = "bruteforce"
	// ClassPHPRelay stays a valid class, but no check maps to it: a relay
	// finding takes its address from a mail header a local account can forge.
	ClassPHPRelay Class = "php_relay"
	// #nosec G101 -- abuse-class label, not a credential.
	ClassCredentialStuffing Class = "credential_stuffing"
	ClassBadASNEgress       Class = "bad_asn_egress"
	ClassSpam               Class = "spam"
	ClassWebAttack          Class = "web_attack"
)

// reportRule is the class a check reports as and the least severe finding of
// it that is reported.
type reportRule struct {
	class Class
	min   alert.Severity
}

// reportRules maps a CSM finding check name to its public abuse class. Only
// confirmed-abuse checks that carry a source IP appear here; anything absent
// is never reported. A minimum below Critical is for a check whose confirmed
// finding is High; the others raise doubtful sources as High.
// (host_takeover is an incident Kind, not a finding check, and is added when
// the gate also taps incidents.)
var reportRules = map[string]reportRule{
	"pam_bruteforce":           {ClassBruteforce, alert.Critical},
	"wp_login_bruteforce":      {ClassBruteforce, alert.Critical},
	"xmlrpc_abuse":             {ClassBruteforce, alert.Critical},
	"ftp_bruteforce":           {ClassBruteforce, alert.High},
	"smtp_bruteforce":          {ClassBruteforce, alert.Critical},
	"mail_bruteforce":          {ClassBruteforce, alert.Critical},
	"mail_account_compromised": {ClassBruteforce, alert.Critical},
	"stalwart_ban":             {ClassBruteforce, alert.Critical},
	"webmail_bruteforce":       {ClassBruteforce, alert.High},
	"admin_panel_bruteforce":   {ClassBruteforce, alert.Critical},
	"credential_stuffing":      {ClassCredentialStuffing, alert.High},
	"bad_asn_outbound":         {ClassBadASNEgress, alert.High},
	"mail_spam_source":         {ClassSpam, alert.High},

	"modsec_block_escalation":     {ClassWebAttack, alert.Critical},
	"modsec_csm_block_escalation": {ClassWebAttack, alert.Critical},
	"waf_attack_blocked":          {ClassWebAttack, alert.High},
}

// Classify returns the abuse class for a check name, if it is reportable.
func Classify(check string) (Class, bool) {
	r, ok := reportRules[check]
	return r.class, ok
}

// Report is the minimized payload sent for a confirmed-abuse IP. It carries no
// hostnames, accounts, mailboxes, or paths. The JSON shape matches the central
// ingest contract exactly.
type Report struct {
	IP        string    `json:"ip"`
	Class     Class     `json:"class"`
	Count     int       `json:"count"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Gate decides whether a finding is reportable and, if so, the minimized report
// to send. Only findings at or above their check's minimum severity whose check
// is an enabled abuse class and that carry a usable source IP are reported.
type Gate struct {
	// Enabled is the set of classes the operator has turned on. Empty means
	// none are reported.
	Enabled map[Class]bool
	// Protected is the firebreak: addresses that must never be reported as
	// attackers (private and documentation space, infrastructure, Cloudflare
	// edges, verified crawlers). The daemon supplies the same predicate it
	// uses before acting on central intelligence. Nil protects nothing.
	Protected func(net.IP) bool
	// SharedSenders reports whether an address belongs to a shared mail
	// service, which sends for many customers and must never be reported as
	// a spam source. Only the spam class consults it, and while it is nil
	// spam is refused. It runs on the alert path, so it must not do network
	// I/O.
	SharedSenders func(net.IP) bool
}

// Consider returns the minimized report for f, or ok=false when f must not be
// reported. The minimizer is deny-by-default: it copies only the IP, class,
// count, and timestamps, never tenant/domain/mailbox/path/process fields.
func (g Gate) Consider(f alert.Finding) (Report, bool) {
	rule, ok := reportRules[f.Check]
	class := rule.class
	if !ok || !g.Enabled[class] {
		return Report{}, false
	}
	// Severity values grow more severe as they increase (Warning < High < Critical).
	if f.Severity < rule.min {
		return Report{}, false
	}
	ip := net.ParseIP(f.SourceIP)
	if ip == nil {
		return Report{}, false
	}
	if g.Protected != nil && g.Protected(ip) {
		return Report{}, false
	}
	if class == ClassSpam && (g.SharedSenders == nil || g.SharedSenders(ip)) {
		return Report{}, false
	}
	ts := f.Timestamp
	if ts.IsZero() {
		return Report{}, false
	}
	// A scan stamps its own time on evidence that may be days old.
	if at := f.Observation.ObservedAt; !at.IsZero() && at.Before(ts) {
		ts = at
	}
	return Report{
		IP:        ip.String(),
		Class:     class,
		Count:     1,
		FirstSeen: ts.UTC(),
		LastSeen:  ts.UTC(),
	}, true
}

// Reporter accepts minimized reports for later delivery, returning an error
// when persistence is incomplete. Call it outside the scan/alert hot path.
type Reporter interface {
	Enqueue(Report) error
}

// Noop is the default Reporter; it discards reports. Used when reporting is
// disabled so call sites stay unconditional.
type Noop struct{}

// Enqueue discards r.
func (Noop) Enqueue(Report) error { return nil }
