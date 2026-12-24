package intel

import (
	"net"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzDeliveryOutcome(f *testing.F) {
	for _, line := range []string{
		yahooTSS04, gmailRate, spamhausBlock, greylistNoHost, failureLine, deliveryLine,
		"2026-06-07 10:00:00 +0300 [12] 1uXc00-000333-44 ** a@shop.example H=mx.shop.example [2001:db8::1]: 550 5.7.1 [192.0.2.1] blocked",
		"2026-06-07 10:00:00 1uXc00-000333-44 ** <@shop.example> H=x [999.0.2.1]: \xff 421",
		"2026-06-07 10:00:00 1uXc00-000333-44 **",
		"",
	} {
		f.Add(line)
	}
	f.Fuzz(func(t *testing.T, line string) {
		got, ok := ParseOutcome(line)
		deferral, deferred := parseDeferralLine(line)
		if deferred && !ok {
			t.Fatalf("a deferral is no outcome: %q", line)
		}
		if !ok {
			if got != (Deferral{}) {
				t.Fatalf("%+v from a refused line", got)
			}
			return
		}
		if deferred {
			// Each parse points at its own zone, so != would tell them apart.
			sameTime := got.Time.Equal(deferral.Time)
			got.Time = deferral.Time
			if !sameTime || got != deferral {
				t.Fatalf("outcome %+v, deferral %+v", got, deferral)
			}
		} else if !strings.Contains(line, "**") {
			t.Fatalf("an outcome without its marker: %q", line)
		}
		if !strings.Contains(line, got.Recipient) || got.Domain == "" || !strings.Contains(line, got.RemoteHost) || !strings.Contains(line, got.SMTPCode) {
			t.Fatalf("%+v is not in %q", got, line)
		}
		for _, ip := range []string{got.RemoteIP, got.OutboundIP} {
			if ip != "" && net.ParseIP(ip) == nil {
				t.Fatalf("address %q from %q", ip, line)
			}
		}
		if len(got.Recipient) > maxAddressLen || len(got.Domain) > maxDomainLen || len(got.RemoteHost) > maxHostLen || len(got.Text) > maxTextLen || !utf8.ValidString(got.Text) {
			t.Fatalf("a field is out of bounds: %+v", got)
		}
	})
}
