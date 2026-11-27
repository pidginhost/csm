package threatintel

import (
	"net"
	"testing"
)

// IPInAnyVerifiedBotRange is the IP-only lookup the firewall auto-block guard
// uses: it must recognise a published-crawler address (built-in/auto-updated
// snapshot) or an operator-configured IP-range bot without needing the UA.
func TestIPInAnyVerifiedBotRange(t *testing.T) {
	t.Cleanup(func() { SetOperatorBots(nil) })

	// Built-in snapshot: a published GPTBot address.
	if !IPInAnyVerifiedBotRange(net.ParseIP("74.7.241.37")) {
		t.Error("a published GPTBot IP should be a verified-bot range")
	}

	// Operator-configured IP-range bot (published PerplexityBot CIDR).
	SetOperatorBots([]BotEntry{{
		Name:         "perplexitybot",
		UASubstrings: []string{"perplexitybot"},
		IPRanges:     []string{"18.97.9.96/29"},
	}})
	if !IPInAnyVerifiedBotRange(net.ParseIP("18.97.9.100")) {
		t.Error("an operator-configured verified-bot IP should match")
	}
	if IPInAnyVerifiedBotRange(net.ParseIP("18.97.9.200")) {
		t.Error("an IP outside every verified-bot range must not match")
	}

	// Unrelated address and nil are never verified-bot ranges.
	if IPInAnyVerifiedBotRange(net.ParseIP("203.0.113.7")) {
		t.Error("an unrelated IP must not be a verified-bot range")
	}
	if IPInAnyVerifiedBotRange(nil) {
		t.Error("nil IP must not be a verified-bot range")
	}
}

// CIDRIntersectsAnyVerifiedBotRange is the subnet form of the guard: a subnet
// block that would cover any published-crawler or operator bot address must
// match, whether the subnet sits inside the bot range or contains it.
func TestCIDRIntersectsAnyVerifiedBotRange(t *testing.T) {
	previous := operatorNets.Swap(nil)
	t.Cleanup(func() { operatorNets.Store(previous) })
	cidr := func(s string) *net.IPNet {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	if !CIDRIntersectsAnyVerifiedBotRange(cidr("66.249.66.0/24")) {
		t.Error("a /24 inside the published Googlebot range should match")
	}
	if !CIDRIntersectsAnyVerifiedBotRange(cidr("66.249.0.0/16")) {
		t.Error("a /16 containing the published Googlebot range should match")
	}

	// Exercise the parsed operator index directly: config rejects documentation
	// space, and a published address can enter the embedded snapshot later.
	if CIDRIntersectsAnyVerifiedBotRange(cidr("192.0.2.0/24")) {
		t.Fatal("unexpected bot range before installing the operator entry")
	}
	operatorNets.Store(newBotRanges(map[string][]*net.IPNet{"crawler": {cidr("192.0.2.80/29")}}))
	if !CIDRIntersectsAnyVerifiedBotRange(cidr("192.0.2.0/24")) {
		t.Error("a /24 containing an operator bot range should match")
	}

	if CIDRIntersectsAnyVerifiedBotRange(cidr("203.0.113.0/24")) {
		t.Error("an unrelated subnet must not match")
	}
	if CIDRIntersectsAnyVerifiedBotRange(cidr("2001:db8::/64")) {
		t.Error("an unrelated IPv6 subnet must not match")
	}
	if CIDRIntersectsAnyVerifiedBotRange(nil) {
		t.Error("nil subnet must not match")
	}
}

// Nested and duplicate feed entries can surround a lookup in sorted order.
func TestVerifiedBotOverlapTracksOverlayReplacement(t *testing.T) {
	t.Cleanup(func() { PublishFetchedRanges(nil) })
	network := func(raw string) *net.IPNet {
		_, n, err := net.ParseCIDR(raw)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	parent := network("2001:db8:1::/64")
	child := network("2001:db8:1::/96")
	PublishFetchedRanges(map[string][]*net.IPNet{"crawler": {child, parent, parent, network("192.0.2.16/28")}})
	for cidr, want := range map[string]bool{
		"2001:db8:1::ffff:0:0/96": true, "2001:db8:2::/64": false,
		"192.0.2.0/24": true, "192.0.2.32/28": false, "::ffff:192.0.2.16/124": true,
	} {
		if got := CIDRIntersectsAnyVerifiedBotRange(network(cidr)); got != want {
			t.Errorf("overlap(%s) = %t, want %t", cidr, got, want)
		}
	}
	PublishFetchedRanges(map[string][]*net.IPNet{"crawler": {network("198.51.100.0/28")}})
	if CIDRIntersectsAnyVerifiedBotRange(parent) || !CIDRIntersectsAnyVerifiedBotRange(network("198.51.100.0/24")) {
		t.Error("overlap lookup did not switch to the replacement feed")
	}
}
