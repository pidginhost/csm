package checks

import (
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/pidginhost/csm/internal/config"
)

// haproxyMaxBindRange is the widest bind port range listed port by port.
// shortcut: a wider range is not checked against the firewall; judge ranges
// as ranges if anyone binds one.
const haproxyMaxBindRange = 64

// HAProxyPorts reads which TCP ports the packaged haproxy serves and which
// backends it dials, for the firewall checks. A haproxy that is not running,
// or runs in a container, gives nothing.
func HAProxyPorts() config.ProxyPorts {
	host := DetectHAProxy()
	if !host.Running {
		return config.ProxyPorts{}
	}
	var text strings.Builder
	for _, path := range host.Configs {
		if data, err := readSensitiveRegularFile(path); err == nil {
			text.Write(data)
			text.WriteByte('\n')
		}
	}
	return haproxyConfigPorts(text.String())
}

// haproxyConfigPorts lists the bind and server addresses in a haproxy
// configuration. An address it cannot pin to a TCP port is left out: an
// environment variable, a socket file, a port relative to the client's.
func haproxyConfigPorts(text string) config.ProxyPorts {
	ports := config.ProxyPorts{Name: "haproxy"}
	listen := make(map[int]int) // port -> index in ports.Listen
	backends := make(map[config.ProxyBackend]bool)
	for line := range strings.SplitSeq(text, "\n") {
		words, ok := haproxyWords(line)
		if !ok || len(words) < 2 || words[0].env {
			continue
		}
		address := 0
		switch words[0].text {
		case "bind":
			if words[1].env {
				continue
			}
			v6only := slices.Contains(words[2:], haproxyWord{text: "v6only"})
			for _, item := range strings.Split(words[1].text, ",") {
				first, last, v4, v6, valid := haproxyBind(item, v6only)
				for port := first; valid && port <= last; port++ {
					i, known := listen[port]
					if !known {
						i = len(ports.Listen)
						listen[port] = i
						ports.Listen = append(ports.Listen, config.ProxyListen{Port: port})
					}
					ports.Listen[i].IPv4 = ports.Listen[i].IPv4 || v4
					ports.Listen[i].IPv6 = ports.Listen[i].IPv6 || v6
				}
			}
			continue
		case "server":
			address = 2
		case "server-template":
			address = 3
		}
		if address == 0 || len(words) <= address || words[address].env {
			continue
		}
		host, port, ok := haproxyAddress(words[address].text)
		if !ok || strings.ContainsAny(port, "+-") {
			continue
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			continue
		}
		b := config.ProxyBackend{Host: strings.Trim(host, "[]"), Port: n}
		if b.Host != "" && !backends[b] {
			backends[b] = true
			ports.Backends = append(ports.Backends, b)
		}
	}
	return ports
}

// haproxyAddress splits a haproxy address into host and port, the port being
// what follows the last colon. Addresses that are not TCP are refused.
func haproxyAddress(raw string) (host, port string, ok bool) {
	family, rest, prefixed := strings.Cut(raw, "@")
	if !prefixed {
		rest = raw
	} else if family != "ipv4" && family != "ipv6" && family != "tcp" && family != "tcp4" && family != "tcp6" {
		return "", "", false
	}
	colon := strings.LastIndexByte(rest, ':')
	if colon < 0 || strings.HasPrefix(rest, "/") {
		return "", "", false
	}
	return rest[:colon], rest[colon+1:], true
}

// haproxyBind reads one address of a bind line: the port range and which
// address families can reach it from another host.
func haproxyBind(item string, v6only bool) (first, last int, v4, v6, ok bool) {
	host, port, ok := haproxyAddress(item)
	if !ok {
		return 0, 0, false, false, false
	}
	low, high, ranged := strings.Cut(port, "-")
	if !ranged {
		high = low
	}
	first, errFirst := strconv.Atoi(low)
	last, errLast := strconv.Atoi(high)
	if errFirst != nil || errLast != nil || first < 1 || last > 65535 || last < first || last-first >= haproxyMaxBindRange {
		return 0, 0, false, false, false
	}
	wildcard6 := host == "::" || host == "[::]"
	switch ip := net.ParseIP(strings.Trim(host, "[]")); {
	case strings.HasPrefix(item, "ipv6@") || strings.HasPrefix(item, "tcp6@"):
		v6 = true
	case host == "" || host == "*":
		v4 = true
	case wildcard6:
		// The IPv6 wildcard also takes IPv4 clients unless told not to.
		v4, v6 = !v6only, true
	case ip == nil:
		v4 = !strings.EqualFold(host, "localhost")
	case ip.IsLoopback():
	case ip.To4() != nil:
		v4 = true
	default:
		v6 = true
	}
	return first, last, v4, v6, v4 || v6
}
