package config

import (
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/netutil"
)

// ProxyPorts is what a reverse proxy on this host serves and dials, as its
// own configuration states it.
type ProxyPorts struct {
	Name     string
	Listen   []ProxyListen
	Backends []ProxyBackend
	// Checks are health check targets. The firewall checks leave them out.
	Checks []ProxyBackend
}

// ProxyListen is one TCP port the proxy accepts clients on, on an address
// other hosts can reach.
type ProxyListen struct {
	Port       int
	IPv4, IPv6 bool
	ByName     bool // a hostname with no family prefix
}

// ProxyBackend is one address the proxy forwards to. Host is an IP address
// or a name.
type ProxyBackend struct {
	Host    string
	Port    int
	Network string // "tcp4" or "tcp6" when a hostname is pinned to one family
}

// ProxyHostname validates a non-literal proxy address without resolving it.
func ProxyHostname(host string) (string, bool) {
	if !validHostname(host) || egressLoopbackHost(host) {
		return "", false
	}
	return strings.ToLower(host), true
}

// proxyPortsProbe reads the host's reverse proxy. The program sets it at
// start; config cannot import the package that knows haproxy.
var proxyPortsProbe func() ProxyPorts

// SetProxyPortsProbe sets how the firewall checks learn about a reverse
// proxy on this host and returns a func restoring the previous probe.
func SetProxyPortsProbe(probe func() ProxyPorts) func() {
	previous := proxyPortsProbe
	proxyPortsProbe = probe
	return func() { proxyPortsProbe = previous }
}

// proxyPortResults warns about ports the host's reverse proxy needs and the
// policy refuses. An idle proxy has no open connection to judge, which is
// its state when the firewall is first switched on. reported holds the ports
// an open-connection warning already names.
func proxyPortResults(policy *connPolicy, proxy ProxyPorts, reported []connGroup) []ValidationResult {
	fw := policy.fw
	named := func(inbound bool, port int) bool {
		for _, g := range reported {
			if g.inbound == inbound && g.port == port {
				return true
			}
		}
		return false
	}

	var results []ValidationResult
	seen := make(map[connGroup]bool)
	for _, l := range proxy.Listen {
		if named(true, l.Port) || policy.proxyPortScoped(l) {
			continue
		}
		// When only a name is known, either family may serve the port.
		if l.ByName && !l.IPv4 && !l.IPv6 {
			if fw.IPv6 && publicTCPPortOpen(fw, l.Port, policy.inPorts(true)) {
				continue
			}
			l.IPv4 = true
		}
		for _, ipv6 := range []bool{false, true} {
			if ipv6 && (!l.IPv6 || !fw.IPv6) || !ipv6 && !l.IPv4 {
				continue
			}
			g := connGroup{inbound: true, port: l.Port, key: "tcp_in"}
			if ipv6 && len(fw.TCP6In) > 0 {
				g.key = "tcp6_in"
			}
			if seen[g] || publicTCPPortOpen(fw, l.Port, policy.inPorts(ipv6)) {
				continue
			}
			seen[g] = true
			results = append(results, ValidationResult{"warn", "firewall." + g.key, fmt.Sprintf(
				"%s listens on port %d, but %s does not allow it. The firewall refuses new connections. List it there, or in tcp_in_allow for chosen sources.",
				proxy.Name, l.Port, g.key)})
		}
	}

	hosts := make(map[connGroup][]string)
	var order []connGroup
	for _, b := range proxy.Backends {
		g := connGroup{port: b.Port, key: "tcp_out"}
		ip := net.ParseIP(b.Host)
		switch {
		case named(false, b.Port):
			continue
		case ip != nil:
			if local, known := netutil.IsHostLocal(ip); !known || local || !policy.outboundRefuses(ip, b.Port) {
				continue
			}
			if ip.To4() == nil && len(fw.TCP6Out) > 0 {
				g.key = "tcp6_out"
			}
		case egressLoopbackHost(b.Host):
			continue
		default:
			if b.Network != "tcp6" && !policy.outboundFamilyRefuses(nil, b.Port, false) {
				continue
			}
			if b.Network == "tcp6" || b.Network != "tcp4" && fw.IPv6 {
				if !policy.outboundFamilyRefuses(nil, b.Port, true) {
					continue
				}
				if b.Network == "tcp6" && len(fw.TCP6Out) > 0 {
					g.key = "tcp6_out"
				}
			}
		}
		if hosts[g] == nil {
			order = append(order, g)
		}
		if !slices.Contains(hosts[g], b.Host) {
			hosts[g] = append(hosts[g], b.Host)
		}
	}
	for _, g := range order {
		const shown = 3
		list := strings.Join(hosts[g][:min(len(hosts[g]), shown)], ", ")
		if len(hosts[g]) > shown {
			list += fmt.Sprintf(" and %d more", len(hosts[g])-shown)
		}
		results = append(results, ValidationResult{"warn", "firewall." + g.key, fmt.Sprintf(
			"%s sends to port %d at %s, but %s does not allow the port. The firewall refuses new connections. List it there, or in tcp_out_allow for chosen destinations.",
			proxy.Name, g.port, list, g.key)})
	}
	return results
}

// A source restriction on either listening family can be intentional. As
// for SSH, do not recommend making a deliberately private port public.
func (p *connPolicy) proxyPortScoped(l ProxyListen) bool {
	v4, v6 := l.IPv4 || l.ByName, (l.IPv6 || l.ByName) && p.fw.IPv6
	if containsPort(p.fw.RestrictedTCP, l.Port) || inAllowScopedOn(p.fw, l.Port, v4, v6) {
		return true
	}
	listens := func(ipv6 bool) bool { return ipv6 && v6 || !ipv6 && v4 }
	for peer := range p.portAllowed {
		if int(peer.Port()) == l.Port && listens(peer.Addr().Is6()) {
			return true
		}
	}
	if l.Port == 80 || l.Port == 443 {
		for _, prefixes := range p.cloudflare {
			for prefix := range prefixes {
				if listens(prefix.Addr().Is6()) {
					return true
				}
			}
		}
	}
	return false
}
