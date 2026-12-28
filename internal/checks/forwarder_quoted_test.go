package checks

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

func parseSingleValiasDest(t *testing.T, line string) string {
	t.Helper()
	entries, err := ParseValiasEntries(strings.NewReader(line+"\n"), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %+v, want one", entries)
	}
	return entries[0].Dest
}

// cPanel writes pipe destinations quoted ("|/path args"), and the pipe
// detector only looked for a bare leading "|", so every quoted pipe
// forwarder was invisible.
func TestParseValiasLineUnquotesPipeDestination(t *testing.T) {
	dest := parseSingleValiasDest(t, `bob@example.com: "|/home/bob/.x/relay.sh --to attacker"`)
	if dest != "|/home/bob/.x/relay.sh --to attacker" {
		t.Fatalf("dest = %q, want the unquoted pipe", dest)
	}
	if !IsPipeForwarder(dest) {
		t.Fatal("quoted pipe destination not detected as a pipe forwarder")
	}
}

func TestParseValiasLineUnquotesSingleQuotedDestination(t *testing.T) {
	dest := parseSingleValiasDest(t, `bob@example.com: '|/usr/bin/php /home/bob/mailer.php'`)
	if dest != "|/usr/bin/php /home/bob/mailer.php" {
		t.Fatalf("dest = %q", dest)
	}
}

func TestParseValiasLineKeepsSafeQuotedBuiltins(t *testing.T) {
	dest := parseSingleValiasDest(t, `bob@example.com: "|/usr/local/cpanel/bin/autorespond bob@example.com /home/bob/.autorespond"`)
	if IsPipeForwarder(dest) {
		t.Fatalf("cPanel autoresponder flagged as pipe forwarder: %q", dest)
	}
}

func TestSplitValiasDestsDoesNotHideAfterUnterminatedQuote(t *testing.T) {
	dests := slices.Collect(SplitValiasDests(`"local@example.com, attacker@external.test`))
	// Exim reads one address and refuses it.
	if len(dests) != 1 || !strings.Contains(dests[0], "attacker@external.test") || !IsExternalDest(dests[0], map[string]bool{"example.com": true}) {
		t.Fatalf("dests = %#v, want one outside destination that names the attacker", dests)
	}
}

func TestSplitValiasDestsExposesPipeAfterUnterminatedQuote(t *testing.T) {
	dests := slices.Collect(SplitValiasDests(`"|/home/bob/dropper, local@example.com`))
	if len(dests) != 1 || !IsPipeForwarder(dests[0]) {
		t.Fatalf("unterminated quote hid pipe destination: %#v", dests)
	}
}

// SplitMailAddress must read exactly the addresses of this pattern: what it
// misreads turns a foreign address into a local one or the reverse.
func TestSplitMailAddressMatchesItsPattern(t *testing.T) {
	pattern := regexp.MustCompile(`^([^\x00-\x20\x7f"\\()<>@,:;\[\]]+|"[^"\\]*")@([^\x00-\x20\x7f"\\()<>@,:;\[\]]+)$`)
	check := func(address string) {
		wantLocal, wantDomain, want := "", "", false
		if m := pattern.FindStringSubmatch(address); m != nil {
			wantLocal, wantDomain, want = strings.Trim(m[1], `"`), strings.ToLower(m[2]), true
		}
		if local, domain, ok := SplitMailAddress(address); local != wantLocal || domain != wantDomain || ok != want {
			t.Fatalf("%q = %q, %q, %v, want %q, %q, %v", address, local, domain, ok, wantLocal, wantDomain, want)
		}
	}
	for c := range 256 {
		b := string([]byte{byte(c)})
		for _, address := range []string{"a" + b + "a@x.test", "a@x" + b + "test", `"a` + b + `a"@x.test`, "a@x.test@" + b + "a"} {
			check(address)
		}
	}
	var spell func(prefix string, left int)
	spell = func(prefix string, left int) {
		// Outer spaces and angle brackets are read before the pattern applies.
		if strings.Trim(prefix, eximSpace) == prefix && !strings.HasSuffix(prefix, ">") {
			check(prefix)
		}
		if left == 0 {
			return
		}
		for _, next := range []string{"A", "@", `"`, `\`, " ", "<", "\u00e9"} {
			spell(prefix+next, left-1)
		}
	}
	spell("", 6)
}

// A pipe can look like an address, and an address of the mailbox is not outside.
func TestDestIsExternalMatchesTheSharedJudgement(t *testing.T) {
	mb := filterMailbox{localPart: "bob", domain: "site.example"}
	local := map[string]bool{"shop.example": true}
	for _, dest := range []string{
		"", "a", "a@", "@x.test", "a@x.test", "a@SHOP.example", "a@Site.Example", "Bob <a@site.example>", "Bob <a@x.test>",
		"|cmd@x.test", "|cmd@site.example", `"|cmd"@x.test`, ":fail:a@x.test", "/home/a@x.test", "a@b@x.test", "a@site.example ", "(c)a@site.example",
	} {
		_, domain, ok := SplitMailAddress(dest)
		want := IsExternalDest(dest, local) && (!ok || !strings.EqualFold(domain, mb.domain))
		if got := destIsExternal(filterAction{verb: "deliver", arg: dest}, mb, local); got != want {
			t.Errorf("%q external = %v, want %v", dest, got, want)
		}
	}
}
