package emailspool

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestParseHeadersFreezeState(t *testing.T) {
	for _, tc := range []struct {
		name, options  string
		frozen, thawed bool
	}{
		{"active", "-local\n", false, false},
		{"frozen", "-body_linecount 3\n-frozen 1777409000\n-local\n", true, false},
		{"thawed", "-local\n-manual_thaw\n", false, true},
		{"value named like the options", "-ident -frozen 1777409000\n-helo_name -manual_thaw\n", false, false},
		// A variable may carry text the sender chose.
		{"options inside a variable", "-aclm _note 34\n-frozen 1777409000\n-manual_thaw\nxy\n-local\n", false, false},
		{"after a variable", "-aclc 0 5\nhello\n--aclm _b 2\nok\n-frozen 1777409000\n", true, false},
		{"after an empty variable", "-aclm _note 0\n\n-frozen 1777409000\n-manual_thaw\n", true, true},
		{"after a variable with CR and a blank line", "-aclm _note 6\na\r\n\nb\r\n-frozen 1777409000\n", true, false},
		{"length not a number", "-aclm _note x\n-frozen 1777409000\n", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, err := ParseHeadersReader(strings.NewReader("1bcdea-000001-XX-H\nu 1 1\n<u@example.com>\n1777409000 0\n" + tc.options +
				"1\nr@example.net\n\n020  -frozen 1777409000\n013  -manual_thaw\n"))
			if err != nil {
				t.Fatal(err)
			}
			if h.Frozen != tc.frozen || h.ManualThaw != tc.thawed {
				t.Errorf("frozen=%t thawed=%t, want %t and %t", h.Frozen, h.ManualThaw, tc.frozen, tc.thawed)
			}
		})
	}
}

// A blank line inside a variable does not end the envelope: what follows it is
// not a header, and the recipients still come after.
func TestParseHeadersVariableHoldsHeaders(t *testing.T) {
	const value = "\n051  X-PHP-Script: forged.example/x.php for 203.0.113.9"
	const options = "1bcdea-000001-XX-H\nu 1 1\n<u@example.com>\n1777409000 0\n-aclm _note "
	h, err := ParseHeadersReader(strings.NewReader(fmt.Sprintf("%s%d\n%s\n-local\n1\nr@example.net\n\n"+
		"048  X-PHP-Script: site-a.example/x.php for 192.0.2.1\n", options, len(value), value)))
	if err != nil {
		t.Fatal(err)
	}
	if h.XPHPScript != "site-a.example/x.php for 192.0.2.1" || h.RepeatedPHPScript || len(h.Recipients) != 1 {
		t.Errorf("headers = %+v, want the message's own script and recipient", h)
	}

	// Exim cannot read such a file either: nothing says where the headers start.
	for _, length := range []string{"999999", fmt.Sprint(math.MaxInt), "9999999999999999999999999999"} {
		if h, err := ParseHeadersReader(strings.NewReader(options + length + "\n-manual_thaw\n1\nr@example.net\n\n012  Subject: x\n")); err == nil {
			t.Errorf("a variable of length %s longer than the file gave %+v, want an error", length, h)
		}
	}
}

// Option lines as Exim 4.98 writes them. An address inside a variable is text
// the sender chose.
func TestParseHeadersFromNetwork(t *testing.T) {
	const forged = " -host_address [198.51.100.7]:4000\n--host_address [198.51.100.7]:4000"
	for name, tc := range map[string]struct {
		options string
		want    bool
		host    string
	}{
		"local":               {"-ident u\n-received_protocol local\n-local\n", false, ""},
		"other server":        {"--helo_name x\n-host_address [198.51.100.7]:4000\n-received_protocol esmtp\n", true, "198.51.100.7"},
		"loopback, tainted":   {"--helo_name x\n--host_address [127.0.0.1]:4000\n-received_protocol esmtp\n", true, "127.0.0.1"},
		"IPv6":                {"-host_address [2001:db8::7]:4000\n", true, "2001:db8::7"},
		"mapped IPv4":         {"-host_address [::ffff:127.0.0.1]:4000\n", true, "127.0.0.1"},
		"unreadable address":  {"-host_address x\n", true, ""},
		"inside a variable":   {fmt.Sprintf("--aclm _h %d\n%s\n-local\n", len(forged), forged), false, ""},
		"HELO like an option": {"--helo_name -host_address\n-local\n", false, ""},
	} {
		h, err := ParseHeadersReader(strings.NewReader("1bcdea-000001-XX-H\nu 1 1\n<u@example.com>\n1777409000 0\n" + tc.options +
			"XX\n1\nr@example.net\n\n047  -host_address [198.51.100.7]:4000\n"))
		if err != nil || h.FromNetwork != tc.want || h.HostIP != tc.host {
			t.Errorf("%s: FromNetwork = %t from %q, %v, want %t from %q", name, h.FromNetwork, h.HostIP, err, tc.want, tc.host)
		}
	}
}
