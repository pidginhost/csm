package daemon

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/antispam/dovecot"
	"github.com/pidginhost/csm/internal/platform"
)

// maxSprayMailboxBytes is the longest mailbox name kept as a spray key. It
// matches the longest address SMTP allows.
const maxSprayMailboxBytes = 254

// normalizeSprayMailbox is the one spelling of a mailbox name for both failed
// and successful logins, so trust earned by a login matches the failures
// logged for that mailbox. Names are client-chosen, so the key is bounded.
// It is idempotent: a cut that lands after a space drops that space.
func normalizeSprayMailbox(s string) string {
	s = normalizeMailAuthAccount(s)
	if len(s) > maxSprayMailboxBytes {
		n := maxSprayMailboxBytes
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = strings.TrimRightFunc(s[:n], unicode.IsSpace)
	}
	// The resolver drops a domain's final dot. Login trust and restored
	// evidence must use that same key, even when no lookup is available.
	if local, domain, ok := strings.Cut(s, "@"); ok && strings.HasSuffix(domain, ".") &&
		dovecot.ValidMailbox(local) && dovecot.ValidDomain(strings.TrimSuffix(domain, ".")) {
		s = strings.TrimSuffix(s, ".")
	}
	return s
}

// accountSprayKey takes an ASCII-folded login. Short names can be shared
// across domains. Never truncate this key like spray memory does, since
// the domain may be the only part that distinguishes two long logins.
func accountSprayKey(account string) string {
	mailbox := loginMailbox(account)
	_, domain := alert.SplitEmail(mailbox)
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" || strings.HasSuffix(domain, ".") {
		return ""
	}
	// An explicit @ also covers unusual login realms. The default backend
	// understands cPanel aliases even on hosts without cPanel.
	if mailbox != account && (!dovecot.ValidDomain(domain) || !platform.Detect().IsCPanel()) {
		return ""
	}
	return strings.TrimSuffix(mailbox, ".")
}
