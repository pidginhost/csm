package state

import (
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

func TestIsSuppressedMailboxAndDomain(t *testing.T) {
	const compromised = "email_compromised_account"
	alice := alert.Finding{Check: compromised, Mailbox: "alice@example.com", Domain: "example.com"}
	outbreak := alert.Finding{Check: "email_spam_outbreak", Domain: "example.com"}
	filter := alert.Finding{Check: "email_filter_exfil", Mailbox: "alice@example.com", Domain: "example.com", FilePath: "/home/a/etc/filter"}
	for _, tc := range []struct {
		name    string
		f       alert.Finding
		pattern string
		want    bool
	}{
		{"mailbox", alice, "alice@example.com", true},
		{"letter case", alice, "Alice@Example.COM", true},
		{"other mailbox", alice, "bob@example.com", false},
		{"mailbox glob", alice, "*@example.com", true},
		{"domain", alice, "example.com", true},
		{"domain without a stored domain", alert.Finding{Check: compromised, Mailbox: "alice@example.com"}, "example.com", true},
		{"other domain", alice, "example.net", false},
		{"subdomain", alice, "mail.example.com", false},
		{"domain finding", outbreak, "example.com", true},
		{"mailbox rule on a domain finding", outbreak, "alice@example.com", false},
		{"mailbox with a file", filter, "alice@example.com", true},
		{"file of a mailbox", filter, "/home/a/etc/*", true},
		// Such a rule matched no mail finding before. An upgrade must not
		// turn it into one for every mailbox.
		{"lone star", alice, "*", false},
		{"no mailbox named", alert.Finding{Check: compromised, Message: "alice@example.com"}, "alice@example.com", false},
		{"other subsystem", alert.Finding{Check: "webshell", Domain: "example.com", FilePath: "/home/a/x.php"}, "example.com", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Store{}
			if got := s.IsSuppressed(tc.f, []SuppressionRule{{Check: tc.f.Check, PathPattern: tc.pattern}}); got != tc.want {
				t.Errorf("pattern %q on %+v = %t, want %t", tc.pattern, tc.f, got, tc.want)
			}
		})
	}
}
