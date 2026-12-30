package state

import (
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/platform"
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
		{"unrelated Unicode login", alice, "al\u0130ce@example.com", false},
		{"unrelated Unicode domain", alert.Finding{Check: compromised, Domain: "\u212A.example"}, "k.example", false},
		{"domain follows last separator", alert.Finding{Check: compromised, Mailbox: "a@b@example.com"}, "example.com", true},
		{"domain of a mailbox with a slash", alert.Finding{Check: compromised, Mailbox: "a/b@example.com"}, "example.com", true},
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

func TestMailRuleTargetMatchesTheNamedAccount(t *testing.T) {
	for _, tc := range []struct {
		panel platform.Panel
		login string
		want  string
	}{
		{platform.PanelCPanel, "alice+example.com", "alice@example.com"},
		{platform.PanelCPanel, "alice%example.com", "alice@example.com"},
		{platform.PanelCPanel, "alice+tag@example.com", "alice+tag@example.com"},
		{platform.PanelCPanel, "cpuser", ""},
		{platform.PanelNone, "alice+example.com", ""},
		{platform.PanelNone, "example.com", ""},
		{platform.PanelNone, "alice@example.com", "alice@example.com"},
	} {
		t.Run(tc.login, func(t *testing.T) {
			platform.ResetForTest()
			t.Cleanup(platform.ResetForTest)
			platform.SetOverrides(platform.Overrides{Panel: &tc.panel})
			f := alert.Finding{Check: "mail_account_compromised", Mailbox: tc.login}
			if got, _ := MailRuleTargets(f); got != tc.want {
				t.Errorf("target = %q, want %q", got, tc.want)
			}
			for _, pattern := range []string{"example.com", "alice@example.com"} {
				want := tc.want != "" && (pattern == "example.com" || pattern == tc.want)
				if got := (&Store{}).IsSuppressed(f, []SuppressionRule{{Check: f.Check, PathPattern: pattern}}); got != want {
					t.Errorf("pattern %q matched = %v, want %v", pattern, got, want)
				}
			}
		})
	}
}

func TestMailRuleTargetNeedsAnExactPattern(t *testing.T) {
	for _, name := range []string{"alice@example.com\n", "/alice@example.com", " alice@example.com", "al\rice@example.com", "\ufeffalice@example.com"} {
		if got, domain := MailRuleTargets(alert.Finding{Check: "email_compromised_account", Mailbox: name, Domain: "example.com"}); got != "" || domain != "example.com" {
			t.Errorf("proposed %q, domain %q for %q", got, domain, name)
		}
	}
	if got, domain := MailRuleTargets(alert.Finding{Check: "email_spam_outbreak", Domain: "example.com\ufeff"}); got != "" || domain != "" {
		t.Errorf("proposed %q, domain %q despite the form trimming the name", got, domain)
	}
}
