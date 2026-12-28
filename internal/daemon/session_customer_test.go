package daemon

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
)

// A webmail or cPanel login follows the rule of a mail login: an address
// that guessed mail passwords first and logged in later is no customer. One
// stale device does not count as guessing, and standing the address already
// had is renewed.
func TestSessionLoginAfterMailGuessesEarnsNoStanding(t *testing.T) {
	resetPurgeTrackerState()
	t.Cleanup(resetPurgeTrackerState)
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	const ip, own = "203.0.113.70", "own@example.com"
	type failure struct {
		mailbox string
		exist   mailboxExistence
	}
	two := []failure{{"a@example.com", mailboxExists}, {"b@example.com", mailboxExists}}
	for _, tc := range []struct {
		name             string
		failed           []failure
		standing         bool
		webmail, account bool
	}{
		{name: "no failures", webmail: true, account: true},
		{name: "one stale device", failed: two[:1], webmail: true, account: true},
		{name: "two mailboxes", failed: two},
		{name: "a missing mailbox", failed: []failure{{"nobody@example.com", mailboxMissing}}},
		{name: "no mailbox named", failed: []failure{{"", mailboxExistenceUnknown}}},
		{name: "its own mailbox", failed: []failure{{own, mailboxExists}}, account: true},
		{name: "standing before the failures", failed: two, standing: true, webmail: true, account: true},
	} {
		for service, want := range map[string]bool{"webmaild": tc.webmail, "cpaneld": tc.account} {
			t.Run(tc.name+"/"+service, func(t *testing.T) {
				cfg := sprayTestConfig("enforce")
				d := New(cfg, nil, nil, "")
				at := time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC)
				d.knownCustomers.now = func() time.Time { return at.Add(time.Hour) }
				if tc.standing {
					d.knownCustomers.NoteTrusted(ip, knownCustomerWebmail, own, at.Add(-24*time.Hour), serviceLog)
				}
				for _, f := range tc.failed {
					d.mailSpray.Failure(ip, f.mailbox, f.exist)
				}
				name := own
				if service == "cpaneld" {
					name = "alice"
				}
				r, addr, ok := parseSessionNew(sessionNewLine(service, ip, name))
				if !ok {
					t.Fatal("setup: the session line was not read")
				}
				d.noteSessionCustomer(r, addr, cfg)
				if got := d.knownCustomers.hasStanding(ip); got != want {
					t.Errorf("standing = %v, want %v", got, want)
				}
				if hit, found := d.knownCustomers.Lookup(ip); !found || !hit.At.Equal(at) {
					t.Errorf("block summaries lost the login: %+v, %v", hit, found)
				}
				if got := d.trustedMailLoginSince(ip, at); got != want {
					t.Errorf("login renewed the trusted history = %v, want %v", got, want)
				}
			})
		}
	}
}

// Everyone behind a shared proxy would get the standing of one webmail user.
func TestWebmailLoginThroughTrustedProxyEarnsNoStanding(t *testing.T) {
	resetPurgeTrackerState()
	t.Cleanup(resetPurgeTrackerState)
	const proxy = "198.51.100.8"
	cfg := &config.Config{}
	cfg.WebServer.TrustedProxies = []string{proxy}
	d := New(cfg, nil, nil, "")
	t.Cleanup(func() { checks.SetCustomerStanding(nil) })
	d.knownCustomers.now = func() time.Time { return time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC) }
	r, ip, _ := parseSessionNew(sessionNewLine("webmaild", proxy, "own@example.com"))
	d.noteSessionCustomer(r, ip, cfg)
	if d.knownCustomers.hasStanding(proxy) {
		t.Error("a proxy address has customer standing")
	}
	if _, ok := d.knownCustomers.Lookup(proxy); !ok {
		t.Error("block summaries lost the login")
	}
}
