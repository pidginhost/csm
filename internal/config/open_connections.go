package config

import (
	"bufio"
	"cmp"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/netutil"
)

// procNetPath holds the socket tables the open-connection probe reads. It is
// a test hook, not an operator setting.
var procNetPath = "/proc/net"

// SetProcNetPath points the open-connection probe at another directory and
// returns a func restoring the previous one. Tests use it to stay hermetic.
func SetProcNetPath(path string) func() {
	previous := procNetPath
	procNetPath = path
	return func() { procNetPath = previous }
}

// maxOpenConnectionWarnings bounds the per-port warnings; a host dialing
// hundreds of ports gets a count for the rest.
const maxOpenConnectionWarnings = 10

type tcpSocket struct {
	local, remote netip.AddrPort
	uid           uint32
	inbound       bool
}

// A mapped IPv4 socket belongs to the tcp6 listener table even though the
// firewall applies IPv4 policy. Match listeners before combining the tables.
func readTCPTable(name string) []tcpSocket {
	// #nosec G304 -- fixed file names under /proc/net.
	f, err := os.Open(filepath.Join(procNetPath, name))
	if err != nil {
		return nil
	}
	defer f.Close()
	wildcard := make(map[uint16]bool)
	mappedOnly := make(map[uint16]bool)
	bound := make(map[netip.AddrPort]bool)
	var sockets []tcpSocket
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 8 || (fields[3] != "01" && fields[3] != "0A") {
			continue
		}
		local, err := netutil.ParseProcSocketAddress(fields[1])
		if err != nil || local.Port() == 0 {
			continue
		}
		if fields[3] == "0A" {
			switch {
			case name == "tcp6" && local.Addr() == netip.IPv4Unspecified():
				mappedOnly[local.Port()] = true
			case local.Addr().IsUnspecified():
				wildcard[local.Port()] = true
			default:
				bound[local] = true
			}
			continue
		}
		remote, err := netutil.ParseProcSocketAddress(fields[2])
		if err != nil || remote.Port() == 0 || remote.Addr().IsUnspecified() || local.Addr().Is4() != remote.Addr().Is4() {
			continue
		}
		uid, err := strconv.ParseUint(fields[7], 10, 32)
		if err != nil {
			continue
		}
		sockets = append(sockets, tcpSocket{local: local, remote: remote, uid: uint32(uid)})
	}
	if scanner.Err() != nil {
		return nil
	}
	for i, s := range sockets {
		sockets[i].inbound = wildcard[s.local.Port()] || bound[s.local] ||
			s.local.Addr().Is4() && mappedOnly[s.local.Port()]
	}
	return sockets
}

// Index by prefix length so checking a peer does not scan every range in
// the country database or saved subnet list.
type connPrefixes map[int]map[netip.Prefix]bool

func (set connPrefixes) add(network *net.IPNet) {
	addr, _ := netip.AddrFromSlice(network.IP)
	ones, _ := network.Mask.Size()
	if addr.Is4In6() {
		addr = addr.Unmap()
		ones -= 96
	}
	prefix, _ := addr.Prefix(ones)
	if set[ones] == nil {
		set[ones] = make(map[netip.Prefix]bool)
	}
	set[ones][prefix] = true
}

func (set connPrefixes) contains(ip netip.Addr) bool {
	for bits, prefixes := range set {
		if prefix, err := ip.Prefix(bits); err == nil && prefixes[prefix] {
			return true
		}
	}
	return false
}

// Country files and Cloudflare cache sections accept CIDRs of their own
// family only. A bare address is valid in infra_ips but not in these lists.
func (set connPrefixes) addCIDR(raw string, ipv6 bool) {
	if !strings.Contains(raw, "/") {
		return
	}
	network, err := firewall.ParseOutAllowDst(raw)
	if err == nil && (network.IP.To4() == nil) == ipv6 {
		set.add(network)
	}
}

func (set connPrefixes) loadCountry(path string, ipv6 bool) {
	// #nosec G304 -- validated country code under the configured country directory.
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		set.addCIDR(strings.TrimSpace(line), ipv6)
	}
}

// connPolicy follows the input chain's verdict order for a new connection.
type connPolicy struct {
	fw                *firewall.FirewallConfig
	infra, cloudflare connPrefixes
	onPort            map[int]connPrefixes
	blocked           map[netip.Addr]bool
	subnets           connPrefixes
	allowed           map[netip.Addr]bool
	portAllowed       map[netip.AddrPort]bool
	countries         connPrefixes
	rowsErr           error // why the saved blocks and allows are unknown
}

func newConnPolicy(cfg *Config) *connPolicy {
	p := &connPolicy{
		fw:          EffectiveFirewallConfig(cfg),
		infra:       make(connPrefixes),
		cloudflare:  make(connPrefixes),
		onPort:      make(map[int]connPrefixes),
		blocked:     make(map[netip.Addr]bool),
		subnets:     make(connPrefixes),
		allowed:     make(map[netip.Addr]bool),
		portAllowed: make(map[netip.AddrPort]bool),
		countries:   make(connPrefixes),
	}
	for _, entry := range p.fw.InfraIPs {
		if network, err := firewall.ParseOutAllowDst(entry); err == nil {
			p.infra.add(network)
		}
	}
	for _, r := range p.fw.TCPInAllow {
		if p.onPort[r.Port] == nil {
			p.onPort[r.Port] = make(connPrefixes)
		}
		for _, network := range r.Networks(p.fw.IPv6) {
			p.onPort[r.Port].add(network)
		}
	}
	if cfg.Cloudflare.Enabled {
		v4, v6 := firewall.LoadCFState(cfg.StatePath)
		for _, cidr := range v4 {
			p.cloudflare.addCIDR(cidr, false)
		}
		for _, cidr := range v6 {
			p.cloudflare.addCIDR(cidr, true)
		}
	}
	state, err := firewall.LoadState(cfg.StatePath)
	if err == nil {
		p.loadState(state)
	}
	p.rowsErr = err
	dir := firewall.CountryDBDir(p.fw, cfg.StatePath)
	for _, code := range p.fw.CountryBlock {
		if !validCountryCode(code) {
			continue
		}
		base := filepath.Join(dir, strings.ToUpper(code))
		p.countries.loadCountry(base+".cidr", false)
		if p.fw.IPv6 {
			p.countries.loadCountry(base+".cidr6", true)
		}
	}
	return p
}

func (p *connPolicy) loadState(state *firewall.FirewallState) {
	for _, b := range state.Blocked {
		if ip, err := netip.ParseAddr(b.IP); err == nil {
			p.blocked[ip.Unmap()] = true
		}
	}
	for _, b := range state.BlockedNet {
		_, network, err := net.ParseCIDR(b.CIDR)
		if err != nil {
			continue
		}
		if ones, _ := network.Mask.Size(); ones == 0 {
			continue // the engine never restores a default route
		}
		p.subnets.add(network)
	}
	// The engine seeds the address set without a port, including resolved
	// infra and DynDNS hosts. Only PortAllowed creates port-specific rules.
	for _, a := range state.Allowed {
		if ip, err := netip.ParseAddr(a.IP); err == nil {
			p.allowed[ip.Unmap()] = true
		}
	}
	for _, a := range state.PortAllowed {
		if a.Proto == "udp" || a.Port < 1 || a.Port > 65535 {
			continue
		}
		if ip, err := netip.ParseAddr(a.IP); err == nil {
			p.portAllowed[netip.AddrPortFrom(ip.Unmap(), uint16(a.Port))] = true
		}
	}
}

// inboundRefusal returns the setting that refuses a new connection from ip to
// a local port, or "" when the connection is accepted or ip is blocked.
func (p *connPolicy) inboundRefusal(ip netip.Addr, localPort uint16) string {
	port := int(localPort)
	if ip.Is6() && !p.fw.IPv6 || p.infra.contains(ip) || p.onPort[port].contains(ip) ||
		(port == 80 || port == 443) && p.cloudflare.contains(ip) {
		return ""
	}
	// A block is deliberate, and a blocked peer's sockets stay open until
	// they time out: reporting them would warn on every host under attack.
	if p.blocked[ip] || p.subnets.contains(ip) {
		return ""
	}
	if p.allowed[ip] || p.portAllowed[netip.AddrPortFrom(ip, localPort)] {
		return ""
	}
	if p.countries.contains(ip) {
		return "country_block"
	}
	if publicTCPPortOpen(p.fw, port, p.inPorts(ip.Is6())) {
		return ""
	}
	if containsPort(p.fw.RestrictedTCP, port) {
		return "restricted_tcp"
	}
	if ip.Is6() && len(p.fw.TCP6In) > 0 {
		return "tcp6_in"
	}
	return "tcp_in"
}

func (p *connPolicy) inPorts(ipv6 bool) []int {
	if ipv6 && len(p.fw.TCP6In) > 0 {
		return p.fw.TCP6In
	}
	return p.fw.TCPIn
}

// outboundRefuses reports whether a new connection from this host to ip on
// port is rejected by the output chain.
func (p *connPolicy) outboundRefuses(ip net.IP, port int) bool {
	return p.outboundFamilyRefuses(ip, port, ip.To4() == nil)
}

// For an unresolved destination, any matching rule in the family may allow it.
func (p *connPolicy) outboundFamilyRefuses(ip net.IP, port int, ipv6 bool) bool {
	ipv4Filtered, ipv6Filtered, tcp6Out := egressFilter(p.fw)
	if (ipv6 && !ipv6Filtered) || (!ipv6 && !ipv4Filtered) {
		return false
	}
	// smtp_block decides mail ports per user; probeSMTPBlock judges those.
	if p.fw.SMTPBlock && containsPort(p.fw.SMTPPorts, port) {
		return false
	}
	for _, r := range p.fw.TCPOutAllow {
		if network := outAllowNetworkForPort(p.fw, r, port, ipv6); network != nil && (ip == nil || network.Contains(ip)) {
			return false
		}
	}
	if ipv6 {
		return !containsPort(tcp6Out, port)
	}
	return !containsPort(p.fw.TCPOut, port)
}

// connGroup is the open connections one warning reports: one direction, one
// port, one policy key to edit.
type connGroup struct {
	inbound bool
	port    int
	key     string
}

// probeOpenConnections warns about TCP connections open right now that the
// configured policy would refuse as new ones. It covers what the config
// cannot name: a proxy's listen ports, a container reaching a host service,
// this host dialing its backends.
//
// An existing connection can outlive the policy that let it open. A reverse
// proxy without traffic is judged by the ports its configuration names.
func probeOpenConnections(cfg *Config) []ValidationResult {
	if cfg.Firewall == nil || !cfg.Firewall.Enabled {
		return nil
	}
	sockets := append(readTCPTable("tcp"), readTCPTable("tcp6")...)
	var proxy ProxyPorts
	if proxyPortsProbe != nil {
		proxy = proxyPortsProbe()
	}
	if len(sockets) == 0 && len(proxy.Listen) == 0 && len(proxy.Backends) == 0 {
		return nil
	}

	// Passive data listeners close after accept. A web client at the same
	// peer, or a control session on another interface, is not FTP evidence.
	type ftpPair struct{ local, peer netip.Addr }
	ftp := make(map[ftpPair]bool)
	for _, s := range sockets {
		if s.inbound && (s.local.Port() == 21 || s.local.Port() == 990) {
			ftp[ftpPair{s.local.Addr(), s.remote.Addr()}] = true
		}
	}

	policy := newConnPolicy(cfg)
	fw := policy.fw
	counts := make(map[connGroup]int)
	peers := make(map[connGroup]map[netip.Addr]bool)
	record := func(g connGroup, peer netip.Addr) {
		counts[g]++
		if peers[g] == nil {
			peers[g] = make(map[netip.Addr]bool)
		}
		peers[g][peer] = true
	}
	for _, s := range sockets {
		peer := s.remote.Addr()
		ip := net.IP(peer.AsSlice())
		// Traffic between two addresses of this host crosses the loopback
		// device, which both chains accept ahead of any port rule.
		if local, _ := netutil.IsHostLocal(ip); local {
			continue
		}
		ipv6 := peer.Is6()
		localPort, remotePort := int(s.local.Port()), int(s.remote.Port())
		ftpClient := ftp[ftpPair{s.local.Addr(), peer}]
		switch {
		case s.inbound || ftpClient && inPassiveFTPRange(fw, localPort):
			if key := policy.inboundRefusal(peer, s.local.Port()); key != "" {
				record(connGroup{inbound: true, port: localPort, key: key}, peer)
			}
		case ftpClient && policy.inboundRefusal(peer, s.local.Port()) == "":
			// Operators can allow the data port separately from the passive range.
			continue
		case policy.outboundRefuses(ip, remotePort):
			key := "tcp_out"
			if ipv6 && len(fw.TCP6Out) > 0 {
				key = "tcp6_out"
			}
			record(connGroup{port: remotePort, key: key}, peer)
		}
	}

	groups := make([]connGroup, 0, len(counts))
	for g := range counts {
		groups = append(groups, g)
	}
	slices.SortFunc(groups, func(a, b connGroup) int {
		if a.inbound != b.inbound {
			if a.inbound {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(a.port, b.port), cmp.Compare(a.key, b.key))
	})

	var results []ValidationResult
	if policy.rowsErr != nil {
		results = append(results, ValidationResult{"warn", "firewall",
			fmt.Sprintf("saved blocks and allows are not available, so open connections were checked without them: %v", policy.rowsErr)})
	}
	for i, g := range groups {
		if i == maxOpenConnectionWarnings {
			// A port may have different reasons or settings for each family.
			var omitted int
			for j := i; j < len(groups); j++ {
				if j == i || groups[j].port != groups[j-1].port || groups[j].inbound != groups[j-1].inbound {
					omitted++
				}
			}
			summary := fmt.Sprintf("%d more ports have", omitted)
			if omitted == 1 {
				summary = "1 more port has"
			}
			results = append(results, ValidationResult{"warn", "firewall",
				summary + " open connections the firewall policy would refuse"})
			break
		}
		results = append(results, ValidationResult{"warn", "firewall." + g.key, openConnectionMessage(g, counts[g], slices.Collect(maps.Keys(peers[g])))})
	}
	named := groups[:min(len(groups), maxOpenConnectionWarnings)]
	return append(results, proxyPortResults(policy, proxy, named)...)
}

func openConnectionMessage(g connGroup, count int, peers []netip.Addr) string {
	slices.SortFunc(peers, netip.Addr.Compare)
	const shown = 3
	names := make([]string, 0, shown)
	for _, peer := range peers[:min(len(peers), shown)] {
		names = append(names, peer.String())
	}
	list := strings.Join(names, ", ")
	if len(peers) > shown {
		list += fmt.Sprintf(" and %d more", len(peers)-shown)
	}

	open := "1 connection is open"
	if count != 1 {
		open = fmt.Sprintf("%d connections are open", count)
	}
	const refused = ". The firewall refuses new connections. "
	switch {
	case g.key == "country_block":
		return fmt.Sprintf("%s to port %d from %s, but country_block refuses new connections. Review the country policy.", open, g.port, list)
	case g.key == "restricted_tcp":
		return fmt.Sprintf("%s to port %d from %s, but restricted_tcp excludes the port from public access%sCheck tcp_in_allow or infra_ips.",
			open, g.port, list, refused)
	case g.inbound:
		return fmt.Sprintf("%s to port %d from %s, but %s does not allow the port%sList it there, or in tcp_in_allow for chosen sources.",
			open, g.port, list, g.key, refused)
	default:
		return fmt.Sprintf("%s from this host to port %d at %s, but %s does not allow the port%sList it there, or in tcp_out_allow for chosen destinations.",
			open, g.port, list, g.key, refused)
	}
}
