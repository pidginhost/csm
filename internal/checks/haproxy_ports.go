package checks

import (
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/pidginhost/csm/internal/config"
)

// haproxyMaxBindRange is the widest bind port range listed port by port.
const haproxyMaxBindRange = 64

// HAProxyPorts reads which TCP ports the packaged haproxy serves and which
// backends it dials, for the firewall checks. A haproxy that is not running,
// or runs in a container, gives nothing.
func HAProxyPorts() config.ProxyPorts {
	host := findHAProxy()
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

// runningHAProxyPorts reads what the running service was started with.
// All fragments matter: a missing one can change inherited defaults. An edit
// on disk is not evidence that the service uses it, so until a worker newer
// than the files exists the answer is unknown and known is false.
func runningHAProxyPorts() (proxyDials, bool) {
	// Even an empty -f directory influences the loaded configuration.
	in := siteConfigInput()
	host := findHAProxyFrom(in)
	if !host.Running || host.Rewrite != "" {
		return proxyDials{}, true
	}
	var text strings.Builder
	for _, path := range host.Configs {
		before, err := in.Stat(path)
		if err != nil {
			return proxyDials{}, true
		}
		data, err := in.ReadFile(path)
		if err != nil {
			return proxyDials{}, true
		}
		info, err := in.Stat(path)
		if err != nil || !sameFileSnapshot(before, info) {
			return proxyDials{}, true
		}
		if info.ModTime().After(host.changed) {
			host.changed = info.ModTime()
		}
		text.Write(data)
		text.WriteByte('\n')
	}
	workers := maps.Clone(host.workers)
	host.retainCurrentWorkers()
	if len(host.workers) == 0 {
		return proxyDials{workers: workers}, len(workers) == 0
	}
	ports, complete := parseHAProxyPorts(text.String())
	if !complete {
		return proxyDials{}, true
	}
	return proxyDials{workers: host.workers, backends: slices.Concat(ports.Backends, ports.Checks)}, true
}

var (
	haproxyPortsRead = runningHAProxyPorts
	haproxyBackends  proxyBackends
)

// haproxyBackend reports whether the packaged haproxy is configured to send
// to ip on port. A proxy dials the ports its operator chose, so those
// connections are not an account phoning home. A hosting account that
// happens to share the name is not the service.
func haproxyBackend(uid uint32, user string, ip net.IP, port uint16) bool {
	return scanConnections.haproxyBackend(uid, user, ip, port)
}

func (mode connectionMode) haproxyBackend(uid uint32, user string, ip net.IP, port uint16) bool {
	if uid == 0 || uid >= 1000 || user != "haproxy" {
		return false
	}
	return haproxyBackends.has(uid, ip, port, func() (proxyDials, bool) {
		dials, known := haproxyPortsRead()
		dials.anyUID = true
		return dials, known
	}, bool(mode))
}

// haproxyConfigPorts lists the bind and server addresses in a haproxy
// configuration. An address it cannot pin to a TCP port is left out: an
// environment variable, a socket file, a port relative to the client's.
func haproxyConfigPorts(text string) config.ProxyPorts {
	ports, _ := parseHAProxyPorts(text)
	return ports
}

// A partial parse can warn about a firewall conflict but cannot justify
// suppressing an outbound alert.
func parseHAProxyPorts(text string) (config.ProxyPorts, bool) {
	ports := config.ProxyPorts{Name: "haproxy"}
	listen := make(map[int]int) // port -> index in ports.Listen
	backends := make(map[config.ProxyBackend]bool)
	// IPv6 wildcard sockets inherit this default unless the bind overrides it.
	// If unreadable, only an explicit v4v6 proves IPv4 reachability.
	setting, _ := osFS.ReadFile(filepath.Join(haproxyProcPath, "sys/net/ipv6/bindv6only"))
	lines, complete := haproxyPortLines(text, strings.TrimSpace(string(setting)) != "0")
	for _, line := range lines {
		if line.bind {
			for item := range strings.SplitSeq(line.address, ",") {
				bound, last, valid := haproxyBind(item, line.v6only)
				for port := bound.Port; valid && port <= last; port++ {
					i, known := listen[port]
					if !known {
						i = len(ports.Listen)
						listen[port] = i
						ports.Listen = append(ports.Listen, config.ProxyListen{Port: port})
					}
					l := &ports.Listen[i]
					l.IPv4 = l.IPv4 || bound.IPv4
					l.IPv6 = l.IPv6 || bound.IPv6
					l.ByName = l.ByName || bound.ByName
				}
			}
			continue
		}
		if addr, ok := haproxyAddress(line.address); ok {
			if b, fixed := addr.backend(); fixed && !backends[b] {
				backends[b] = true
				ports.Backends = append(ports.Backends, b)
			}
		}
		if addr, ok := line.server.checkAddress(line.address); ok {
			if b, fixed := addr.backend(); fixed {
				ports.Checks = append(ports.Checks, b)
			}
		}
	}
	return ports, complete
}

type haproxyPortLine struct {
	address      string
	bind, v6only bool
	server       haproxyServer
}

// haproxyServer is what server and default-server options say about whether
// a server is in use and where its health check connects.
type haproxyServer struct {
	disabled, check bool
	port, addr      string
}

func (s haproxyServer) with(options []haproxyWord) haproxyServer {
	for i := 0; i < len(options); i++ {
		switch key := options[i].text; {
		case key == "disabled", key == "enabled":
			s.disabled = key == "disabled"
		case key == "check", key == "no-check":
			s.check = key == "check"
		case i+1 == len(options):
		case key == "port":
			i++
			s.port = options[i].text
		case key == "addr":
			i++
			s.addr = options[i].text
		case haproxyOptionNamed(key):
			i++
		}
	}
	return s
}

// checkAddress is where the health check of a server at address connects.
// Without a port option it uses the port in addr, then the server's own. An
// environment variable keeps its $ and is neither an address nor a port.
func (s haproxyServer) checkAddress(address string) (haproxyEndpoint, bool) {
	if !s.check {
		return haproxyEndpoint{}, false
	}
	// The server's port is optional here: the check need not use it.
	parse := func(raw string) (haproxyEndpoint, bool) {
		if i := strings.LastIndexAny(raw, ":]"); i < 0 || raw[i] == ']' {
			raw += ":"
		}
		return haproxyAddress(raw)
	}
	target, ok := parse(address)
	if s.addr != "" {
		port := target.port
		if target, ok = parse(s.addr); target.port == "" {
			target.port = port
		}
	}
	if s.port != "" {
		target.port = s.port
	}
	return target, ok
}

// A disabled directive may follow the binds and servers it disables.
// Keep the start of each section so it can be withdrawn as a whole.
func haproxyPortLines(text string, defaultV6Only bool) ([]haproxyPortLine, bool) {
	complete := true
	type settings struct {
		disabled bool
		server   haproxyServer
	}
	var defaults, current settings
	named := make(map[string]settings)
	var lines []haproxyPortLine
	start, depth := 0, 0
	inDefaults, name := false, ""
	finish := func() {
		if inDefaults {
			defaults = current
			if name != "" {
				named[name] = current
			}
		}
		if current.disabled || inDefaults {
			lines = lines[:start]
		}
		start = len(lines)
	}
	for line := range strings.SplitSeq(text, "\n") {
		words, ok := haproxyWords(line)
		if !ok {
			complete = false
			continue
		}
		if len(words) == 0 || words[0].env {
			continue
		}
		key := words[0].text
		// The service's environment and build options are unknown.
		switch key {
		case ".if":
			depth++
		case ".endif":
			if depth == 0 {
				complete = false
			}
			depth = max(0, depth-1)
		}
		if depth != 0 {
			continue
		}
		switch key {
		case "defaults", "frontend", "backend", "listen", "peers", "ring", "log-forward":
			finish()
			inDefaults, name = key == "defaults", ""
			current = settings{}
			if inDefaults && len(words) > 1 {
				name = words[1].text
			}
			if key == "frontend" || key == "backend" || key == "listen" {
				current = defaults
			}
			if len(words) >= 4 && words[2].text == "from" {
				current = named[words[3].text]
			}
		case "disabled", "enabled":
			current.disabled = key == "disabled"
		case "default-server":
			current.server = current.server.with(words[1:])
		case "bind":
			if len(words) < 2 || words[1].env {
				continue
			}
			v6only := haproxyOption(words[2:], "v6only") || defaultV6Only && !haproxyOption(words[2:], "v4v6")
			lines = append(lines, haproxyPortLine{address: words[1].text, bind: true, v6only: v6only})
		case "server", "server-template":
			address := 2
			if key == "server-template" {
				if len(words) < 4 || !haproxyTemplateRange(words[2].text) {
					continue
				}
				address++
			}
			if len(words) <= address || words[address].env {
				continue
			}
			server := current.server.with(words[address+1:])
			if server.disabled {
				continue
			}
			lines = append(lines, haproxyPortLine{address: words[address].text, server: server})
		}
	}
	finish()
	return lines, complete && depth == 0
}

func haproxyOption(words []haproxyWord, option string) bool {
	for i := 0; i < len(words); i++ {
		if words[i].text == option {
			return true
		}
		if haproxyOptionNamed(words[i].text) {
			i++
		}
	}
	return false
}

// haproxyOptionNamed reports whether a bind or server option takes a value
// the operator chooses freely, which can spell another option.
func haproxyOptionNamed(option string) bool {
	switch option {
	case "name", "cookie", "id", "track", "crt", "interface", "resolvers", "ca-file", "crl-file",
		"sni", "check-sni", "verifyhost", "agent-send", "namespace", "guid":
		return true
	}
	return false
}

func haproxyTemplateRange(raw string) bool {
	low, high, ranged := strings.Cut(raw, "-")
	if !ranged {
		low, high = "1", low
	}
	first, errFirst := strconv.ParseUint(low, 10, 31)
	last, errLast := strconv.ParseUint(high, 10, 31)
	return errFirst == nil && errLast == nil && first <= last
}

type haproxyEndpoint struct {
	host, port string
	ip         netip.Addr
	network    string
}

// backend is the endpoint as a fixed destination, when it is one.
func (e haproxyEndpoint) backend() (config.ProxyBackend, bool) {
	n, err := strconv.ParseUint(e.port, 10, 16)
	return config.ProxyBackend{Host: e.host, Port: int(n), Network: e.network},
		err == nil && n != 0 && e.host != "" && e.host != "*"
}

// HAProxy uses the last colon as the separator even for unbracketed IPv6.
// Validate the whole host so a trailing hextet cannot become a port on a
// malformed hostname. Only stream IP addresses carry TCP traffic.
func haproxyAddress(raw string) (haproxyEndpoint, bool) {
	var addr haproxyEndpoint
	if prefix, rest, ok := strings.Cut(raw, "@"); ok {
		switch prefix {
		case "ip", "stream+ip", "tcp", "mptcp":
		case "ipv4", "stream+ipv4", "tcp4", "mptcp4":
			addr.network = "tcp4"
		case "ipv6", "stream+ipv6", "tcp6", "mptcp6":
			addr.network = "tcp6"
		default:
			return addr, false
		}
		raw = rest
	}
	colon := strings.LastIndexByte(raw, ':')
	if colon < 0 {
		return addr, false
	}
	addr.host, addr.port = raw[:colon], raw[colon+1:]
	if addr.host == "" || addr.host == "*" {
		return addr, true
	}
	bracketed := strings.HasPrefix(addr.host, "[") && strings.HasSuffix(addr.host, "]")
	if bracketed {
		addr.host = addr.host[1 : len(addr.host)-1]
	}
	ip, err := netip.ParseAddr(addr.host)
	if err != nil {
		name, ok := config.ProxyHostname(addr.host)
		addr.host = name
		return addr, !bracketed && ok
	}
	if ip.Zone() != "" || bracketed && ip.Is4() || addr.network == "tcp4" && ip.Is6() || addr.network == "tcp6" && ip.Is4() {
		return addr, false
	}
	addr.ip = ip.Unmap()
	addr.host = addr.ip.String()
	addr.network = ""
	return addr, true
}

// haproxyBind reads one address of a bind line: the port range and which
// address families can reach it from another host.
func haproxyBind(item string, v6only bool) (config.ProxyListen, int, bool) {
	addr, ok := haproxyAddress(item)
	if !ok || addr.ip.IsLoopback() {
		return config.ProxyListen{}, 0, false
	}
	low, high, ranged := strings.Cut(addr.port, "-")
	if !ranged {
		high = low
	}
	start, errFirst := strconv.ParseUint(low, 10, 16)
	end, errLast := strconv.ParseUint(high, 10, 16)
	if errFirst != nil || errLast != nil || start == 0 || end < start || end-start >= haproxyMaxBindRange {
		return config.ProxyListen{}, 0, false
	}
	bound := config.ProxyListen{Port: int(start)}
	wildcard := addr.ip.IsUnspecified() || addr.host == "" || addr.host == "*"
	switch {
	case addr.ip.Is6() || addr.network == "tcp6":
		bound.IPv6, bound.IPv4 = true, wildcard && !v6only
	case addr.ip.Is4() || addr.network == "tcp4" || wildcard:
		bound.IPv4 = true
	default:
		bound.ByName = true
	}
	return bound, int(end), true
}
