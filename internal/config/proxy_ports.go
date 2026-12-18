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
}

// ProxyListen is one TCP port the proxy accepts clients on, on an address
// other hosts can reach.
type ProxyListen struct {
	Port       int
	IPv4, IPv6 bool
}

// ProxyBackend is one address the proxy forwards to. Host is an IP address
// or a name.
type ProxyBackend struct {
	Host string
	Port int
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
func proxyPortResults(policy *connPolicy, reported map[connGroup]int) []ValidationResult {
	if proxyPortsProbe == nil {
		return nil
	}
	proxy := proxyPortsProbe()
	fw := policy.fw
	named := func(inbound bool, port int) bool {
		for g := range reported {
			if g.inbound == inbound && g.port == port {
				return true
			}
		}
		return false
	}

	var results []ValidationResult
	seen := make(map[connGroup]bool)
	for _, l := range proxy.Listen {
		for _, ipv6 := range []bool{false, true} {
			if ipv6 && (!l.IPv6 || !fw.IPv6) || !ipv6 && !l.IPv4 {
				continue
			}
			g := connGroup{inbound: true, port: l.Port, key: "tcp_in"}
			if ipv6 && len(fw.TCP6In) > 0 {
				g.key = "tcp6_in"
			}
			// restricted_tcp is the operator keeping the port private.
			if publicTCPPortOpen(fw, l.Port, policy.inPorts(ipv6)) || containsPort(fw.RestrictedTCP, l.Port) ||
				inAllowScopedOn(fw, l.Port, !ipv6, ipv6) || named(true, l.Port) || seen[g] {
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
			if local, _ := netutil.IsHostLocal(ip); local || !policy.outboundRefuses(ip, b.Port) {
				continue
			}
			if ip.To4() == nil && len(fw.TCP6Out) > 0 {
				g.key = "tcp6_out"
			}
		case strings.EqualFold(b.Host, "localhost") || !policy.outboundPortRefused(b.Port):
			continue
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

// outboundPortRefused judges a backend known only by name. Its address
// cannot be matched against a destination rule, so any rule for the port
// leaves it alone.
func (p *connPolicy) outboundPortRefused(port int) bool {
	ipv4Filtered, _, _ := egressFilter(p.fw)
	if !ipv4Filtered || containsPort(p.fw.TCPOut, port) || p.fw.SMTPBlock && containsPort(p.fw.SMTPPorts, port) {
		return false
	}
	for _, r := range p.fw.TCPOutAllow {
		if port >= r.PortStart && port <= r.PortEnd {
			return false
		}
	}
	return true
}
