package inventory

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
)

func TestClassifyProvider(t *testing.T) {
	local := map[string]bool{"example.test": true, "hosted.test": true}
	cases := []struct {
		addr string
		want ProviderClass
	}{
		{"user@example.test", ProviderLocal},
		{"user@hosted.test", ProviderLocal},
		{"a@gmail.com", ProviderGmail},
		{"a@googlemail.com", ProviderGmail},
		{"a@yahoo.com", ProviderYahoo},
		{"a@yahoo.co.uk", ProviderYahoo},
		{"a@ymail.com", ProviderYahoo},
		{"a@outlook.com", ProviderOutlook},
		{"a@hotmail.com", ProviderOutlook},
		{"a@hotmail.co.uk", ProviderOutlook},
		{"a@live.ro", ProviderOutlook},
		{"a@outlook.de", ProviderOutlook},
		{"a@somecorp.example", ProviderExternal},
		{"a@yahoo.fanclub.example", ProviderExternal},
		{"a@live.mycorp.test", ProviderExternal},
		{"a@live.ly", ProviderExternal},
		{"a@livestream.com", ProviderExternal},
		{"a@liverpool.com", ProviderExternal},
		{"A@GMAIL.COM", ProviderGmail}, // case-insensitive
	}
	for _, c := range cases {
		if got := classifyProvider(c.addr, local); got != c.want {
			t.Errorf("classifyProvider(%q) = %q, want %q", c.addr, got, c.want)
		}
	}
}

// parseForwarderLine runs one line through the reader the inventory uses.
func parseForwarderLine(domain, line string, localDomains map[string]bool) (fwd Forwarder, ok bool) {
	_ = checks.ReadValiases(strings.NewReader(line), func(key, rawDest string) error {
		fwd, ok = parseForwarder(domain, key, rawDest, localDomains)
		return nil
	})
	return fwd, ok
}

func TestParseForwarderLine(t *testing.T) {
	local := map[string]bool{"psihologa.test": true}

	t.Run("forward-only to free provider", func(t *testing.T) {
		fwd, ok := parseForwarderLine("psihologa.test", "contact: psi@yahoo.com", local)
		if !ok {
			t.Fatal("expected a forwarder")
		}
		if fwd.Source != "contact@psihologa.test" {
			t.Errorf("source = %q", fwd.Source)
		}
		if len(fwd.Destinations) != 1 || fwd.Destinations[0].Provider != ProviderYahoo {
			t.Errorf("destinations = %+v", fwd.Destinations)
		}
		if !fwd.ForwardOnly || fwd.KeepLocal {
			t.Errorf("want forward-only, got ForwardOnly=%v KeepLocal=%v", fwd.ForwardOnly, fwd.KeepLocal)
		}
	})

	t.Run("keep-local copy plus external forward", func(t *testing.T) {
		fwd, ok := parseForwarderLine("psihologa.test", "owner: owner@psihologa.test, ext@gmail.com", local)
		if !ok {
			t.Fatal("expected a forwarder")
		}
		if !fwd.KeepLocal || fwd.ForwardOnly {
			t.Errorf("want keep-local, got KeepLocal=%v ForwardOnly=%v", fwd.KeepLocal, fwd.ForwardOnly)
		}
		if len(fwd.Destinations) != 2 {
			t.Fatalf("want 2 destinations, got %d", len(fwd.Destinations))
		}
	})

	t.Run("pipe, blackhole, fail, comment, blank are not forwarders", func(t *testing.T) {
		for _, line := range []string{
			"app: |/usr/local/bin/script",
			"void: :blackhole:",
			"nouser: :fail: No Such User Here",
			"sink: /dev/null",
			"# a comment",
			"   ",
			"malformed-no-colon",
		} {
			if _, ok := parseForwarderLine("psihologa.test", line, local); ok {
				t.Errorf("line %q should not be a forwarder", line)
			}
		}
	})

	t.Run("local-only alias is not an external-relevant forwarder", func(t *testing.T) {
		fwd, ok := parseForwarderLine("psihologa.test", "team: a@psihologa.test, b@psihologa.test", local)
		if !ok {
			t.Fatal("expected a forwarder record")
		}
		if fwd.ForwardOnly {
			t.Error("local-only alias must not be forward-only")
		}
		if fwd.HasExternal() {
			t.Error("local-only alias must report no external destinations")
		}
	})

	t.Run("bare local part keeps local copy when mixed with external", func(t *testing.T) {
		fwd, ok := parseForwarderLine("psihologa.test", "owner: owner, ext@gmail.com", local)
		if !ok {
			t.Fatal("expected a forwarder")
		}
		if !fwd.KeepLocal || fwd.ForwardOnly {
			t.Errorf("bare local part must keep local copy, got KeepLocal=%v ForwardOnly=%v", fwd.KeepLocal, fwd.ForwardOnly)
		}
		if got := fwd.Destinations[0].Provider; got != ProviderLocal {
			t.Errorf("bare local part provider = %q, want %q", got, ProviderLocal)
		}
		if !fwd.HasExternal() {
			t.Error("mixed local and external destinations must report external")
		}
	})

	t.Run("quoted mailbox addresses are classified", func(t *testing.T) {
		fwd, ok := parseForwarderLine("psihologa.test", "owner: \"quoted-address@outlook.com\", \"sales team\"@gmail.com", local)
		if !ok {
			t.Fatal("expected a forwarder")
		}
		if len(fwd.Destinations) != 2 {
			t.Fatalf("want 2 destinations, got %d", len(fwd.Destinations))
		}
		if got := fwd.Destinations[0]; got.Address != "quoted-address@outlook.com" || got.Provider != ProviderOutlook {
			t.Errorf("whole-quoted destination = %+v, want canonical Outlook address", got)
		}
		if got := fwd.Destinations[1]; got.Address != "\"sales team\"@gmail.com" || got.Provider != ProviderGmail {
			t.Errorf("quoted local-part destination = %+v, want Gmail address", got)
		}
	})

	t.Run("hosting domain is normalized", func(t *testing.T) {
		fwd, ok := parseForwarderLine("PSIHOLOGA.TEST.", "contact: ext@gmail.com", local)
		if !ok {
			t.Fatal("expected a forwarder")
		}
		if fwd.Source != "contact@psihologa.test" || fwd.Domain != "psihologa.test" {
			t.Errorf("forwarder domain not normalized: %+v", fwd)
		}
	})

	// cPanel writes the whole address as the key; the domain must not be
	// appended a second time.
	t.Run("full address key", func(t *testing.T) {
		fwd, ok := parseForwarderLine("psihologa.test", "contact@PSIHOLOGA.test: ext@gmail.com", local)
		if !ok {
			t.Fatal("expected a forwarder")
		}
		if fwd.Source != "contact@psihologa.test" || fwd.Domain != "psihologa.test" {
			t.Errorf("source = %q domain = %q, want contact@psihologa.test", fwd.Source, fwd.Domain)
		}
	})
}

// isAddressDestination reports whether the inventory lists a destination.
func isAddressDestination(dest string) bool {
	for range checks.ValiasAddresses(dest) {
		return true
	}
	return false
}

func TestIsAddressDestination_BounceAndTaggedAddresses(t *testing.T) {
	for _, dest := range []string{
		"SRS0=HHH=TT=sender.example=alice@yahoo.com@forwarder.test",
		"list-owner+bob=example.com@gmail.com",
		"sales+vip@outlook.com",
		"\"sales team\"@gmail.com",
		"\"quoted-address@outlook.com\"",
		"\"unterminated@gmail.com", // refused by Exim, listed to be safe
	} {
		if !isAddressDestination(dest) {
			t.Errorf("isAddressDestination(%q) = false, want true", dest)
		}
	}
}

func TestIsAddressDestination_QuotedDirectives(t *testing.T) {
	for _, dest := range []string{
		"\"|/usr/local/cpanel/bin/autorespond\"",
		"\"/dev/null\"",
		"\":fail: No Such User Here\"",
	} {
		if isAddressDestination(dest) {
			t.Errorf("isAddressDestination(%q) = true, want false", dest)
		}
	}
}

func TestForwarderHasExternal(t *testing.T) {
	f := Forwarder{Destinations: []Destination{
		{Provider: ProviderLocal},
		{Provider: ProviderGmail},
	}}
	if !f.HasExternal() {
		t.Error("forwarder with a gmail dest must report external")
	}
	if !f.HasFreeProvider() {
		t.Error("gmail dest must count as a free provider")
	}
}

// Exim ignores comments in an address, and a comma inside one ends nothing. An
// address with a comment is listed as outside: where it leads is not certain.
func TestParseForwarderReadsDestinationsAsEximDoes(t *testing.T) {
	local := map[string]bool{"example.com": true}
	for line, want := range map[string][]Destination{
		"bob@example.com: ext@gmail.com (@example.com": {
			{Address: "ext@gmail.com (@example.com", Provider: ProviderExternal},
		},
		"bob@example.com: bob@example.com (a, b), ext@gmail.com": {
			{Address: "bob@example.com (a, b)", Provider: ProviderExternal},
			{Address: "ext@gmail.com", Domain: "gmail.com", Provider: ProviderGmail},
		},
		`bob@example.com: "|/usr/local/cpanel/bin/boxtrapper x"@drop.example`: {
			{Address: `"|/usr/local/cpanel/bin/boxtrapper x"@drop.example`, Domain: "drop.example", Provider: ProviderExternal},
		},
		`bob@example.com: "a,b"@drop.example (@example.com`: {
			{Address: `"a,b"@drop.example (@example.com`, Provider: ProviderExternal},
		},
		"bob@example.com: Bob <ext@gmail.com>": {
			{Address: "Bob <ext@gmail.com>", Domain: "gmail.com", Provider: ProviderGmail},
		},
		`bob@example.com: "a,b"@example.net, "|/usr/bin/x a,b@example.net", (note)`: {
			{Address: `"a,b"@example.net`, Domain: "example.net", Provider: ProviderExternal},
		},
	} {
		fwd, ok := parseForwarderLine("example.com", line, local)
		if !ok || !slices.Equal(fwd.Destinations, want) {
			t.Errorf("%s: destinations = %+v, want %+v", line, fwd.Destinations, want)
		}
	}
}

// The same lists as the alias and forward list checks, as exim -bt reads them.
func TestInventoryAgreesWithExim(t *testing.T) {
	data, err := os.ReadFile("../../checks/testdata/forward_addresses.json")
	if err != nil {
		t.Fatal(err)
	}
	var lists []struct {
		List    string
		Outside bool
	}
	if err := json.Unmarshal(data, &lists); err != nil || len(lists) == 0 {
		t.Fatalf("%d lists, err = %v", len(lists), err)
	}
	for _, tc := range lists {
		fwd, _ := parseForwarderLine("h.example", "bob@h.example: "+tc.List, map[string]bool{"h.example": true})
		if fwd.HasExternal() != tc.Outside {
			t.Errorf("%s: destinations = %+v, want outside %v", tc.List, fwd.Destinations, tc.Outside)
		}
	}
}

// An address after a broken item or a rejection may never get the mail.
func TestInventoryCountsOnlyACertainLocalCopy(t *testing.T) {
	for list, want := range map[string]bool{
		`evil@drop.example, bob@h.example`:                                               true,
		`"|/usr/local/cpanel/bin/autorespond bob@h.example /home/bob/.x", bob@h.example`: true,
		`Evil <evil@drop.example>, bob@h.example`:                                        true,
		`evil@drop.example, :fail: x, bob@h.example`:                                     false,
		`evil@drop.example, #x, bob@h.example`:                                           false,
		`<sam@h.example, bob@h.example, x>, evil@drop.example`:                           false,
		`evil@drop.example, <x, bob@h.example, y>`:                                       false,
		`@h.example, bob@h.example, evil@drop.example`:                                   false,
	} {
		if fwd, _ := parseForwarderLine("h.example", "bob@h.example: "+list, map[string]bool{"h.example": true}); fwd.KeepLocal != want || fwd.ForwardOnly == want {
			t.Errorf("%s: keep local = %v, want %v", list, fwd.KeepLocal, want)
		}
	}
}

// Exim delivers to each of these as an address, although it looks like a pipe.
func TestInventoryListsPipesThatAreAddresses(t *testing.T) {
	for _, dest := range []string{
		`|/x@drop.example`,
		`|/x\ y@drop.example`,
		`"|/x\ y@drop.example"`,
		`"|/x\"y@drop.example"`,
		`|/x .y@drop.example`,
		`|/x <evil@drop.example>`,
		`"|/x \"y\" <evil@drop.example>"`,
	} {
		fwd, _ := parseForwarderLine("h.example", "bob@h.example: "+dest, map[string]bool{"h.example": true})
		if !fwd.HasExternal() {
			t.Errorf("%s: destinations = %+v, want an outside address", dest, fwd.Destinations)
		}
	}
	for _, dest := range []string{`|/x a@drop.example`, `"|/x \"y\" a@drop.example"`, `"|/usr/bin/php -q /home/bob/pipe.php --to=bob@h.example"`} {
		if fwd, ok := parseForwarderLine("h.example", "bob@h.example: "+dest, nil); ok {
			t.Errorf("%s: destinations = %+v, want none", dest, fwd.Destinations)
		}
	}
}
