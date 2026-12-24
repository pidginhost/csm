package alert

import "testing"

func FuzzFindingMessageIP(f *testing.F) {
	f.Add("Known malicious IP accessing server: 192.0.2.7 (AbuseIPDB score: 100/100)")
	f.Add("blocked ip=[2001:db8::7]:443, reason='x'")
	f.Add("login by \"a=b=198.51.100.7\"; <203.0.113.7>:")
	f.Add("([{<`'\"=,;:")
	f.Add("999.0.2.1 ::ffff:192.0.2.7 fe80::1%eth0")
	f.Add("")
	f.Fuzz(func(t *testing.T, msg string) {
		if ip := extractIPFromFindingMessage(msg); ip != nil && normalizeFindingIP(ip.String()) != ip.String() {
			t.Fatalf("address %q from %q", ip, msg)
		}
		// The first address wins, and text without one cannot hide the next.
		if ip := extractIPFromFindingMessage("192.0.2.1: " + msg); ip.String() != "192.0.2.1" {
			t.Fatalf("address %q, want the first one, before %q", ip, msg)
		}
		if ip := extractIPFromFindingMessage(msg + " (ip=192.0.2.1)"); ip == nil {
			t.Fatalf("no address after %q", msg)
		}
	})
}
