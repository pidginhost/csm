package webui

import (
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

func TestTimelineSearchSeparatesNames(t *testing.T) {
	for _, tc := range []struct{ term, message string }{
		{"web", "mail for admin@web"},
		{"web", "found in other.web"},
		{"web@example.org", "mail for sales.web@example.org"},
		{"web@example.org", "mail for sales+web@example.org"},
		{"example.org", "mail for admin@shop.example.org"},
	} {
		if newTimelineQuery("", tc.term, nil).matches(alert.Finding{Message: tc.message}) {
			t.Errorf("%q matched %q", tc.term, tc.message)
		}
	}
}

func TestTimelineSearchMatchesEquivalentAddresses(t *testing.T) {
	q := newTimelineQuery("2001:db8::1", "", nil)
	for _, f := range []alert.Finding{
		{SourceIP: "2001:0DB8:0:0:0:0:0:1"},
		{Message: "from [2001:DB8::1]:443"},
		{Details: "source:2001:0db8::1"},
	} {
		if !q.matches(f) {
			t.Errorf("missing event: %+v", f)
		}
	}
}

func TestTimelineSearchAddressPunctuation(t *testing.T) {
	for _, tc := range []struct{ ip, text string }{
		{"::ffff:192.0.2.1", "from 192.0.2.1"},
		{"2001:db8::", "source:2001:db8::."},
	} {
		if !newTimelineQuery(tc.ip, "", nil).textNamesIP(tc.text) {
			t.Errorf("%s missing from %q", tc.ip, tc.text)
		}
	}
}
