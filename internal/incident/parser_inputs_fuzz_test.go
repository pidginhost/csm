package incident

import (
	"strings"
	"testing"
)

func FuzzMailboxKey(f *testing.F) {
	for _, mailbox := range []string{"info@Site.Example", "a@b@site.example ", "a@ ", "@site.example", "a@", "info", ""} {
		f.Add(mailbox)
	}
	f.Fuzz(func(t *testing.T, mailbox string) {
		key := canonicalizeKey(Key{Mailbox: mailbox})
		if again := canonicalizeKey(key); again != key {
			t.Fatalf("%q gives key %+v, then %+v", mailbox, key, again)
		}
		local, domain := splitMailboxForKey(mailbox)
		if domain == "" {
			return
		}
		if local == "" || !strings.HasPrefix(mailbox, local+"@") {
			t.Fatalf("local part %q of %q", local, mailbox)
		}
		// Another spelling of the domain is the same mailbox.
		for _, same := range []string{domain, " " + strings.Map(asciiUpper, domain) + " "} {
			if l, d := splitMailboxForKey(local + "@" + same); l != local || d != domain {
				t.Fatalf("%q splits into %q and %q, want %q and %q", local+"@"+same, l, d, local, domain)
			}
		}
	})
}

func asciiUpper(r rune) rune {
	if r >= 'a' && r <= 'z' {
		return r - 'a' + 'A'
	}
	return r
}
