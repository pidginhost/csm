package config

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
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
	listen        bool
}

// readTCPSockets returns the listening and established TCP sockets of this
// network namespace. A table that cannot be read contributes nothing.
func readTCPSockets() []tcpSocket {
	var sockets []tcpSocket
	for _, name := range []string{"tcp", "tcp6"} {
		// #nosec G304 -- fixed file names under /proc/net.
		data, err := os.ReadFile(filepath.Join(procNetPath, name))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) < 4 || (f[3] != "01" && f[3] != "0A") { // established, listening
				continue
			}
			local, err := netutil.ParseProcSocketAddress(f[1])
			if err != nil {
				continue
			}
			remote, err := netutil.ParseProcSocketAddress(f[2])
			if err != nil {
				continue
			}
			sockets = append(sockets, tcpSocket{local: local, remote: remote, listen: f[3] == "0A"})
		}
	}
	return sockets
}

// connPolicy answers what the engine's input and output chains do with a new
// TCP connection. It mirrors createInputChain and createOutputChain.
type connPolicy struct {
	fw      *firewall.FirewallConfig
	anyPort []*net.IPNet         // sources accepted on every port
	onPort  map[int][]*net.IPNet // sources accepted on one port
}

func newConnPolicy(cfg *Config) *connPolicy {
	p := &connPolicy{fw: EffectiveFirewallConfig(cfg), onPort: make(map[int][]*net.IPNet)}
	add := func(port int, entry string) {
		network, err := firewall.ParseOutAllowDst(strings.TrimSpace(entry))
		if err != nil {
			return // a hostname; its addresses are in the saved allows
		}
		if port == 0 {
			p.anyPort = append(p.anyPort, network)
		} else {
			p.onPort[port] = append(p.onPort[port], network)
		}
	}
	for _, entry := range p.fw.InfraIPs {
		add(0, entry)
	}
	for _, r := range p.fw.TCPInAllow {
		p.onPort[r.Port] = append(p.onPort[r.Port], r.Networks(p.fw.IPv6)...)
	}

	// Saved allows carry `csm firewall allow` and the addresses resolved for
	// infra and DynDNS hostnames. An unreadable file restores none of them.
	if state, err := firewall.LoadState(cfg.StatePath); err == nil {
		for _, a := range state.Allowed {
			add(a.Port, a.IP)
		}
		for _, a := range state.PortAllowed {
			if a.Proto != "udp" {
				add(a.Port, a.IP)
			}
		}
	}
	if cfg.Cloudflare.Enabled {
		v4, v6 := firewall.LoadCFState(cfg.StatePath)
		for _, entry := range append(v4, v6...) {
			add(80, entry)
			add(443, entry)
		}
	}
	return p
}

func containsIP(networks []*net.IPNet, ip net.IP) bool {
	for _, network := range networks {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// inboundAccepts reports whether a new connection from ip to a local port
// passes the input chain.
func (p *connPolicy) inboundAccepts(ip net.IP, port int) bool {
	ipv6 := ip.To4() == nil
	if ipv6 && !p.fw.IPv6 {
		return true
	}
	if containsIP(p.anyPort, ip) || containsIP(p.onPort[port], ip) {
		return true
	}
	return publicTCPPortOpen(p.fw, port, p.inPorts(ipv6))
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
	ipv6 := ip.To4() == nil
	ipv4Filtered, ipv6Filtered, tcp6Out := egressFilter(p.fw)
	if (ipv6 && !ipv6Filtered) || (!ipv6 && !ipv4Filtered) {
		return false
	}
	// smtp_block decides mail ports per user, which this table cannot judge.
	if p.fw.SMTPBlock && containsPort(p.fw.SMTPPorts, port) {
		return false
	}
	for _, r := range p.fw.TCPOutAllow {
		if network := outAllowNetworkForPort(p.fw, r, port, ipv6); network != nil && network.Contains(ip) {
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
// It reads the host, so it is a deep probe like probeSSHLockout. A host whose
// firewall already enforces the same policy has no such connection.
func probeOpenConnections(cfg *Config) []ValidationResult {
	if cfg.Firewall == nil || !cfg.Firewall.Enabled {
		return nil
	}
	sockets := readTCPSockets()
	if len(sockets) == 0 {
		return nil
	}

	wildcard := make(map[uint16]bool)
	bound := make(map[netip.AddrPort]bool)
	for _, s := range sockets {
		if !s.listen {
			continue
		}
		if s.local.Addr().IsUnspecified() {
			wildcard[s.local.Port()] = true
		} else {
			bound[s.local] = true
		}
	}
	served := func(s tcpSocket) bool { return wildcard[s.local.Port()] || bound[s.local] }
	clients := make(map[netip.Addr]bool)
	for _, s := range sockets {
		if !s.listen && served(s) {
			clients[s.remote.Addr()] = true
		}
	}

	policy := newConnPolicy(cfg)
	fw := policy.fw
	counts := make(map[connGroup]int)
	peers := make(map[connGroup][]netip.Addr)
	record := func(g connGroup, peer netip.Addr) {
		counts[g]++
		if !slices.Contains(peers[g], peer) {
			peers[g] = append(peers[g], peer)
		}
	}
	for _, s := range sockets {
		if s.listen {
			continue
		}
		peer := s.remote.Addr()
		ip := net.IP(peer.AsSlice())
		// Traffic between two addresses of this host crosses the loopback
		// device, which both chains accept ahead of any port rule.
		if local, _ := netutil.IsHostLocal(ip); local {
			continue
		}
		ipv6 := peer.Is6()
		localPort, remotePort := int(s.local.Port()), int(s.remote.Port())
		switch {
		case served(s):
			if policy.inboundAccepts(ip, localPort) {
				continue
			}
			key := "tcp_in"
			if containsPort(policy.inPorts(ipv6), localPort) {
				key = "restricted_tcp"
			} else if ipv6 && len(fw.TCP6In) > 0 {
				key = "tcp6_in"
			}
			record(connGroup{inbound: true, port: localPort, key: key}, peer)
		case clients[peer] && policy.inboundAccepts(ip, localPort):
			// A data connection of a served client (passive FTP) has no
			// listener left. It is not a dial to the client's random port.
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
	for i, g := range groups {
		if i == maxOpenConnectionWarnings {
			results = append(results, ValidationResult{"warn", "firewall",
				fmt.Sprintf("%d more ports have open connections the firewall policy would refuse", len(groups)-i)})
			break
		}
		results = append(results, ValidationResult{"warn", "firewall." + g.key, openConnectionMessage(g, counts[g], peers[g])})
	}
	return results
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
	const refused = "; the firewall refuses the next ones. "
	switch {
	case g.key == "restricted_tcp":
		return fmt.Sprintf("%s to port %d from %s, but restricted_tcp limits the port to infra_ips%sAdd the sources to infra_ips or tcp_in_allow.",
			open, g.port, list, refused)
	case g.inbound:
		return fmt.Sprintf("%s to port %d from %s, but %s does not allow the port%sList it there, or in tcp_in_allow for chosen sources.",
			open, g.port, list, g.key, refused)
	default:
		return fmt.Sprintf("%s from this host to port %d at %s, but %s does not allow the port%sList it there, or in tcp_out_allow for chosen destinations.",
			open, g.port, list, g.key, refused)
	}
}
