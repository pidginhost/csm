package daemon

import (
	"fmt"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
)

// mailProto is the login protocol a spray verdict came from.
type mailProto uint8

const (
	protoSMTP mailProto = iota
	protoMail
)

func (p mailProto) String() string {
	if p == protoSMTP {
		return "SMTP"
	}
	return "IMAP/POP"
}

// sprayFinding turns a mailSpray verdict into a finding under the existing
// check names. The missing-mailbox, breadth and repeat rules block only in
// enforce mode; observe mode, and a verdict that spares a customer's
// address, report them as mail_bruteforce_suspected. A
// compromise is Critical only when the verdict blocks in enforce mode. Every
// other verdict is a High advisory. Only the enforce mode blocks carry the
// verdict's block length.
func sprayFinding(proto mailProto, ip string, v *sprayVerdict, mode sprayMode, now time.Time) alert.Finding {
	enforce := mode == sprayEnforce
	observe := ""
	if !enforce {
		observe = " Observe mode: reported only, not blocked."
	}
	targets := strings.TrimSpace(formatSprayTargets(v.Targets, v.Extra) + " " + sprayScope(ip))

	switch v.Rule {
	case sprayRuleMissingMailbox, sprayRuleBreadth, sprayRuleRepeat:
		reason := fmt.Sprintf("failed logins on %d mailboxes it has no trusted login for", len(v.Targets)+v.Extra)
		details := "Long-memory spray detection: failed logins on several mailboxes this address has no trusted login for."
		switch v.Rule {
		case sprayRuleMissingMailbox:
			reason = fmt.Sprintf("failed login to missing mailbox %s, tried by %d networks", sprayMailboxText(v.Mailbox), v.Networks)
			details = "Long-memory spray detection: a failed login to a mailbox that does not exist, which several networks also tried."
		case sprayRuleRepeat:
			reason = "failed login by an address blocked earlier for login spraying"
			details = "Long-memory spray detection: a failed login by an address blocked earlier for login spraying, so it is blocked again."
		}
		check, severity := "mail_bruteforce_suspected", alert.High
		outcome := "observe mode, not blocked"
		if !v.Block {
			outcome = "customer address, not blocked"
			observe = " A customer logged in from this address in the last 30 days, so these are likely old saved passwords. Correct them on the devices there. Brute-force detection can still block the address."
		}
		message := fmt.Sprintf("Suspected %s password spray from %s: %s (%s)", proto, ip, reason, outcome)
		var ttl time.Duration
		switch {
		case !enforce || !v.Block:
		case proto == protoSMTP:
			check, severity, ttl = "smtp_bruteforce", alert.Critical, v.BlockTTL
			message = fmt.Sprintf("SMTP brute force from %s: %s", ip, reason)
		default:
			check, severity, ttl = "mail_bruteforce", alert.Critical, v.BlockTTL
			message = fmt.Sprintf("Mail auth brute force from %s: %s", ip, reason)
		}
		return alert.Finding{
			Severity:    severity,
			Check:       check,
			Message:     message,
			Details:     strings.TrimSpace(details + observe + " " + targets),
			Timestamp:   now,
			SourceIP:    ip,
			Attribution: admission.AttributionPeer,
			BlockTTL:    ttl,
		}
	}

	severity := alert.High
	mailbox := sprayMailboxText(v.Mailbox)
	var message, details string
	var ttl time.Duration
	switch v.Rule {
	case sprayRuleCompromise:
		message = fmt.Sprintf("Mail account compromise: successful %s login for %s from %s after failed logins on other mailboxes", proto, mailbox, ip)
		details = "The address logged in after failing on other mailboxes, one of them a missing mailbox that several networks tried. Rotate the password and revoke sessions."
		switch {
		case !v.Block:
			message += " (established multi-mailbox source)"
			details = "The address also holds trusted logins to several other mailboxes, so this may be a shared office device. Verify with the mailbox owner; not auto-blocked."
		case enforce:
			severity, ttl = alert.Critical, v.BlockTTL
		default:
			message += " (observe mode, not blocked)"
			details += observe
		}
	case sprayRuleWeakCompromise:
		message = fmt.Sprintf("Possible mail account compromise: successful %s login for %s from %s after failed logins on other mailboxes", proto, mailbox, ip)
		details = "The address failed on other mailboxes before this login. Verify with the mailbox owner; not auto-blocked."
	default:
		message = fmt.Sprintf("Mail login after repeated failures: successful %s login for %s from %s after failures on the same mailbox", proto, mailbox, ip)
		details = "Repeated failures on this mailbox, the first at least an hour before this successful login, usually mean a saved password was fixed. Verify with the mailbox owner; not auto-blocked."
	}
	_, domain := alert.SplitEmail(v.Mailbox)
	return alert.Finding{
		Severity:    severity,
		Check:       "mail_account_compromised",
		Message:     message,
		Details:     strings.TrimSpace(details + " " + targets),
		Timestamp:   now,
		SourceIP:    ip,
		Attribution: admission.AttributionPeer,
		Domain:      domain,
		Mailbox:     v.Mailbox,
		BlockTTL:    ttl,
	}
}

// sprayScope says that an IPv6 source's targets and failure history are
// those of its /64, while a block names only the source address.
func sprayScope(ip string) string {
	key := sprayEvidenceKey(ip)
	if !strings.Contains(key, "/") {
		return ""
	}
	return fmt.Sprintf("Targets and failure history cover %s; any block applies to %s only.", key, ip)
}

// sprayMailboxText renders a client-chosen mailbox name for a finding.
func sprayMailboxText(name string) string {
	if name == "" {
		return "(no mailbox)"
	}
	return formatMailFailTargetAccount(name)
}

// formatSprayTargets lists a verdict's untrusted names, the rest collapsed
// into "(+N more)".
func formatSprayTargets(targets []string, extra int) string {
	if len(targets) == 0 {
		return ""
	}
	names := make([]string, len(targets))
	for i, name := range targets {
		names[i] = sprayMailboxText(name)
	}
	s := "Targets: " + strings.Join(names, ", ")
	if extra > 0 {
		s += fmt.Sprintf(" (+%d more)", extra)
	}
	return s + "."
}
