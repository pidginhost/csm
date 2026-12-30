package daemon

import (
	"net/netip"
	"slices"

	"github.com/pidginhost/csm/internal/geoip"
)

// unlocatedASNs are satellite and in-flight networks. Their addresses belong
// to a gateway that can be in another country than the person, and it changes
// while they stay in one place. Each entry also hides a thief's country, so
// ordinary carriers that merely sell satellite links stay out.
// Source: the satellite tag at bgp.tools and the registry entry of each number.
var unlocatedASNs = []uint{
	800,    // OneWeb
	14593,  // Starlink
	31515,  // Inmarsat
	45700,  // Starlink Indonesia
	64294,  // Panasonic Avionics
	206433, // SITA
}

// exchangeOnlineRanges are where Microsoft's Outlook servers fetch a mailbox
// from on behalf of its owner. They are the blocks of the published Exchange
// Online list (endpoints.office.com, sets 1 and 2) that hold no address of the
// AzureCloud service tag: the rest is shared with servers anyone can rent.
var exchangeOnlineRanges = []netip.Prefix{
	netip.MustParsePrefix("40.99.0.0/16"),
	netip.MustParsePrefix("40.103.0.0/16"),
	netip.MustParsePrefix("40.104.0.0/15"),
	netip.MustParsePrefix("52.97.0.0/16"),
	netip.MustParsePrefix("52.98.0.0/15"),
}

// mailboxLocation looks up where a mailbox is used from. The result is empty
// and hidden is true when the network does not tell where the person is.
// Without a network database only the Exchange Online ranges are recognized.
func mailboxLocation(ip string) (info geoip.Info, hidden bool) {
	info = geoLookup(ip)
	addr, err := netip.ParseAddr(ip)
	if slices.Contains(unlocatedASNs, info.ASN) || err == nil && slices.ContainsFunc(exchangeOnlineRanges, func(p netip.Prefix) bool {
		return p.Contains(addr.Unmap())
	}) {
		return geoip.Info{}, true
	}
	return info, false
}
