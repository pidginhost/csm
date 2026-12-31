package daemon

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/store"
)

// Kinds of network that hide where a mailbox is used from.
const (
	networkSatellite = "satellite"
	networkOutlook   = "outlook"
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
// and network names the kind when it does not tell where the person is.
// Without a network database only the Exchange Online ranges are recognized.
func mailboxLocation(ip string) (info geoip.Info, network string) {
	return mailboxPlace(ip, geoLookup(ip))
}

func mailboxPlace(ip string, info geoip.Info) (geoip.Info, string) {
	if info.Unavailable {
		info = geoip.Info{Unavailable: true}
	}
	if slices.Contains(unlocatedASNs, info.ASN) {
		return geoip.Info{}, networkSatellite
	}
	addr, err := netip.ParseAddr(ip)
	if err == nil && slices.ContainsFunc(exchangeOnlineRanges, func(p netip.Prefix) bool {
		return p.Contains(addr.Unmap())
	}) {
		return geoip.Info{}, networkOutlook
	}
	return info, ""
}

// The two kinds have independent clocks. Expiring one when the other
// arrives would lose the comparison point for a delayed login or send.
func noteNetwork(h *store.GeoHistory, network string, at time.Time) bool {
	if h.Networks == nil {
		h.Networks = make(map[string]int64)
	}
	stamp := at.Unix()
	seen, known := h.Networks[network]
	if known && stamp <= seen {
		return false
	}
	h.Networks[network] = stamp
	return h.LoginCount >= geoMinLoginCount && (!known || seen < stamp-geoHistoryMaxAge)
}

// observeSendNetwork reports the first direct send through a network that
// hides the country. A webmail send was reported by its login.
func observeSendNetwork(user, ip, network string, at time.Time) []alert.Finding {
	db := store.Global()
	if db == nil || network == "" {
		return nil
	}
	// Skip a write only when this second is already covered. A login
	// can advance the clock before the write, so noteNetwork rechecks.
	h, _ := db.GetGeoHistory(user)
	if seen, ok := h.Networks[network]; ok && at.Unix() <= seen {
		return nil
	}
	var first bool
	if _, err := db.UpdateGeoLogin(user, at, 0, func(h *store.GeoHistory) bool {
		first = noteNetwork(h, network, at)
		return false
	}); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] Warning: failed to record mail network for %s: %v\n", ts(), user, err)
		return nil
	}
	if !first {
		return nil
	}
	return unlocatedNetworkFinding(user, ip, network, "send", logNow())
}

// unlocatedNetworkFinding is a notice only: it is no evidence, so it can
// neither suspend a mailbox nor open an incident.
func unlocatedNetworkFinding(user, ip, network, use string, readAt time.Time) []alert.Finding {
	name, advice := "a satellite or in-flight network", "been travelling or using satellite internet"
	if network == networkOutlook {
		name, advice = "Microsoft's Outlook servers", "added it to an Outlook app"
	}
	mailbox, domain, _ := splitMailAccount(user)
	findings := []alert.Finding{{
		Severity: alert.Warning,
		Check:    "email_unlocated_network",
		Message:  fmt.Sprintf("Mailbox %s: first recent %s through %s (%s)", user, use, name, ip),
		Details: fmt.Sprintf("This network does not show which country the mailbox is used from, so CSM cannot check it for a new country.\n"+
			"This notice cannot suspend a mailbox or block an address. If the owner has not %s, change the mailbox password.", advice),
		SourceIP:  ip,
		Mailbox:   mailbox,
		Domain:    domain,
		Timestamp: readAt,
	}}
	stampMailAccountOwner(findings, user)
	return findings
}
