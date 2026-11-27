package threatintel

import (
	"hash/fnv"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/pidginhost/csm/internal/netutil"
)

// BotEntry is an operator-configured verified bot: claimed-UA substrings
// mapped to the rDNS suffixes or IP ranges that confirm it. These are additive
// on top of the built-in allowlist (BotDomains / the ClaimedBotFromUA switch /
// the embedded static IP ranges); operators extend coverage for crawlers CSM
// does not ship without a code change.
type BotEntry struct {
	Name         string
	UASubstrings []string
	RDNSSuffixes []string
	// IPRanges are CIDRs (or single IPs) for bots that verify by address
	// rather than reverse DNS -- AI agents that publish ranges and have no
	// crawler-domain rDNS. Membership is checked synchronously on the scan
	// path, so these need no async PTR lookup.
	IPRanges []string
}

// operatorBots holds the active operator list. Swapped wholesale on reload;
// readers run on the scan hot path so the pointer load must stay lock-free.
var operatorBots atomic.Pointer[[]BotEntry]

// operatorNets is the parsed IP-range index (bot name -> CIDRs), kept in sync
// with operatorBots. Stored before operatorBots on update so a reader that
// sees a new bot name already finds its ranges.
var operatorNets atomic.Pointer[map[string][]*net.IPNet]

// SetOperatorBots installs the operator-configured bot list. Names,
// substrings, and suffixes are lower-cased and trimmed (leading dots on
// suffixes dropped) so matching is case-insensitive and consistent with the
// built-in tables. Entries without a name or any UA substring are skipped:
// the UA substring is what links a request to the identity.
func SetOperatorBots(entries []BotEntry) {
	norm := normalizeBotEntries(entries, true)
	nets := make(map[string][]*net.IPNet)
	for _, e := range norm {
		for _, r := range e.IPRanges {
			if n := netutil.ParseCIDROrIP(r); n != nil && operatorBotIPRangeAllowed(n) {
				nets[e.Name] = append(nets[e.Name], n)
			}
		}
	}
	operatorNets.Store(&nets)
	operatorBots.Store(&norm)
}

// operatorBotIPRangeAllowed rejects ranges too broad to be a real crawler fleet
// and any non-public address space, so the allowlist cannot be turned into a
// blanket detection bypass. The public-space test is shared with the config
// validator via internal/netutil.
func operatorBotIPRangeAllowed(n *net.IPNet) bool {
	ones, bits := n.Mask.Size()
	if bits == 32 && ones < 16 {
		return false
	}
	if bits == 128 && ones < 32 {
		return false
	}
	return netutil.IsPublicIP(n.IP)
}

// IPInAnyVerifiedBotRange reports whether ip belongs to any verified-bot IP
// range: the built-in/auto-updated crawler snapshots plus operator
// reputation.verified_bots IP-range entries. Unlike the UA-keyed lookups it
// needs only an address, so the firewall auto-block guard can recognise a
// published crawler from the finding IP alone. rDNS-only bots have no range
// here and are handled on the request path, not by this address check.
func IPInAnyVerifiedBotRange(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return anyVerifiedBotNet(func(n *net.IPNet) bool { return n.Contains(ip) })
}

// CIDRIntersectsAnyVerifiedBotRange reports whether subnet overlaps any
// verified-bot IP range, so a subnet block never covers a published crawler.
func CIDRIntersectsAnyVerifiedBotRange(subnet *net.IPNet) bool {
	if subnet == nil {
		return false
	}
	// CIDR networks either nest or are disjoint, so overlap is containment of
	// one network address by the other network.
	return anyVerifiedBotNet(func(n *net.IPNet) bool {
		return n.Contains(subnet.IP) || subnet.Contains(n.IP)
	})
}

// anyVerifiedBotNet reports whether match holds for any built-in, fetched or
// operator-configured verified-bot range.
func anyVerifiedBotNet(match func(*net.IPNet) bool) bool {
	if DefaultRanges().anyNet(match) {
		return true
	}
	p := operatorNets.Load()
	if p == nil {
		return false
	}
	for _, nets := range *p {
		for _, n := range nets {
			if match(n) {
				return true
			}
		}
	}
	return false
}

// OperatorBotIPVerified reports whether ip falls in any IP range configured
// for the named operator bot. Synchronous; no DNS. This is how AI agents that
// publish address ranges (PerplexityBot, GPTBot, ClaudeBot) are confirmed.
func OperatorBotIPVerified(name string, ip net.IP) bool {
	if name == "" || ip == nil {
		return false
	}
	p := operatorNets.Load()
	if p == nil {
		return false
	}
	for _, n := range (*p)[name] {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func normalizeBotEntries(entries []BotEntry, requireUA bool) []BotEntry {
	norm := make([]BotEntry, 0, len(entries))
	for _, e := range entries {
		ne := BotEntry{Name: normalizeBotName(e.Name)}
		seenUA := map[string]struct{}{}
		for _, raw := range e.UASubstrings {
			s := normalizeUASubstring(raw)
			if s == "" {
				continue
			}
			if _, ok := seenUA[s]; ok {
				continue
			}
			seenUA[s] = struct{}{}
			ne.UASubstrings = append(ne.UASubstrings, s)
		}
		seenSuffix := map[string]struct{}{}
		for _, raw := range e.RDNSSuffixes {
			d := normalizeSuffix(raw)
			if d == "" {
				continue
			}
			if _, ok := seenSuffix[d]; ok {
				continue
			}
			seenSuffix[d] = struct{}{}
			ne.RDNSSuffixes = append(ne.RDNSSuffixes, d)
		}
		seenRange := map[string]struct{}{}
		for _, raw := range e.IPRanges {
			n := netutil.ParseCIDROrIP(raw)
			if n == nil {
				continue
			}
			r := n.String()
			if _, ok := seenRange[r]; ok {
				continue
			}
			seenRange[r] = struct{}{}
			ne.IPRanges = append(ne.IPRanges, r)
		}
		if ne.Name == "" || (requireUA && len(ne.UASubstrings) == 0) {
			continue
		}
		norm = append(norm, ne)
	}
	return norm
}

func normalizeBotName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func normalizeUASubstring(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func normalizeSuffix(d string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), ".")
}

func operatorBotEntries() []BotEntry {
	p := operatorBots.Load()
	if p == nil {
		return nil
	}
	return *p
}

// OperatorBotFromUA returns the operator bot identity whose UA substring
// matches ua, or "" if none. Built-in identities are checked first by
// ClaimedBotFromUA; this is the fallback.
func OperatorBotFromUA(lowUA string) string {
	lowUA = strings.ToLower(lowUA)
	for _, e := range operatorBotEntries() {
		for _, s := range e.UASubstrings {
			if strings.Contains(lowUA, s) {
				return e.Name
			}
		}
	}
	return ""
}

func operatorDomains(name string) []string {
	for _, e := range operatorBotEntries() {
		if e.Name == name {
			return e.RDNSSuffixes
		}
	}
	return nil
}

// OperatorBotsCacheVersion folds the operator bot list into the base cache
// logic version. Changing verified_bots therefore changes the stamp the
// daemon hands EnsureBotVerifyLogicVersion, which drops the PTR-verdict cache
// so a previously-spoofed IP is re-checked under the new suffixes instead of
// staying pinned for the cache TTL. The hash is order-independent so the same
// set in a different file order yields the same stamp.
func OperatorBotsCacheVersion(base int, entries []BotEntry) int {
	entries = normalizeBotEntries(entries, false)
	lines := make([]string, 0, len(entries))
	for _, e := range entries {
		subs := append([]string(nil), e.UASubstrings...)
		sufs := append([]string(nil), e.RDNSSuffixes...)
		rngs := append([]string(nil), e.IPRanges...)
		sort.Strings(subs)
		sort.Strings(sufs)
		sort.Strings(rngs)
		lines = append(lines, e.Name+
			"\x00"+strings.Join(subs, ",")+
			"\x00"+strings.Join(sufs, ",")+
			"\x00"+strings.Join(rngs, ","))
	}
	sort.Strings(lines)
	h := fnv.New64a()
	_, _ = h.Write([]byte(strconv.Itoa(base)))
	for _, l := range lines {
		_, _ = h.Write([]byte{0x01})
		_, _ = h.Write([]byte(l))
	}
	return int(h.Sum64() & 0x7fffffff)
}
