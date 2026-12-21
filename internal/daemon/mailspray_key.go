package daemon

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/antispam/dovecot"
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

// namesOneMailbox reports whether a login name carries its domain. The mail
// server logs the name as typed, so customers of different domains who leave
// the domain out share one short name, and it cannot stand for a mailbox.
// cPanel also takes + or % in place of the @.
func namesOneMailbox(account string) bool {
	if _, domain := alert.SplitEmail(account); domain != "" {
		return true
	}
	i := strings.LastIndexAny(account, "+%")
	return i > 0 && dovecot.ValidDomain(account[i+1:])
}
