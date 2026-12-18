package checks

import (
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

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
func runningHAProxyPorts() (ports config.ProxyPorts, known bool) {
	host := findHAProxy()
	if !host.Running || host.Rewrite != "" {
		return config.ProxyPorts{}, true
	}
	var text strings.Builder
	for _, path := range host.Configs {
		before, err := osFS.Stat(path)
		if err != nil {
			return config.ProxyPorts{}, true
		}
		data, err := readSensitiveRegularFile(path)
		if err != nil {
			return config.ProxyPorts{}, true
		}
		info, err := osFS.Stat(path)
		if err != nil || !sameFileSnapshot(before, info) {
			return config.ProxyPorts{}, false
		}
		if info.ModTime().After(host.changed) {
			host.changed = info.ModTime()
		}
		text.Write(data)
		text.WriteByte('\n')
	}
	host.retainCurrentWorkers()
	if len(host.workers) == 0 {
		return config.ProxyPorts{}, false
	}
	return haproxyConfigPorts(text.String()), true
}

var (
	haproxyPortsRead = runningHAProxyPorts
	haproxyBackends  struct {
		sync.Mutex
		read    time.Time
		set     map[netip.AddrPort]bool
		refresh sync.Mutex // one process scan at a time, cache lock not held
	}
)

// haproxyBackend reports whether the packaged haproxy is configured to send
// to ip on port. A proxy dials the ports its operator chose, so those
// connections are not an account phoning home. A hosting account that
// happens to share the name is not the service.
func haproxyBackend(uid uint32, user string, ip net.IP, port uint16) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if uid >= 1000 || user != "haproxy" || !ok {
		return false
	}
	key := netip.AddrPortFrom(addr.Unmap(), port)
	b := &haproxyBackends
	// A hit stays usable for a minute. A miss reads the configuration
	// again, since a reload can add a backend, but not for every connection.
	cached := func() (hit, fresh bool) {
		b.Lock()
		defer b.Unlock()
		age := haproxyClock().Sub(b.read)
		hit = b.set[key]
		return hit, b.set != nil && age < time.Minute && (hit || age < 5*time.Second)
	}
	if hit, fresh := cached(); fresh {
		return hit
	}
	b.refresh.Lock()
	defer b.refresh.Unlock()
	// Another caller may have read it while this one waited.
	if hit, fresh := cached(); fresh {
		return hit
	}
	b.Lock()
	set := b.set
	b.Unlock()

	// With an edit waiting for a reload, the service still runs what was
	// read before, so that answer stands.
	if ports, known := haproxyPortsRead(); known {
		set = make(map[netip.AddrPort]bool)
		for _, backend := range ports.Backends {
			ip, err := netip.ParseAddr(backend.Host)
			if err == nil && ip.Zone() == "" && backend.Port > 0 && backend.Port <= 65535 {
				set[netip.AddrPortFrom(ip.Unmap(), uint16(backend.Port))] = true
			}
		}
	}
	b.Lock()
	b.read, b.set = haproxyClock(), set
	b.Unlock()
	return set[key]
}

// haproxyConfigPorts lists the bind and server addresses in a haproxy
// configuration. An address it cannot pin to a TCP port is left out: an
// environment variable, a socket file, a port relative to the client's.
func haproxyConfigPorts(text string) config.ProxyPorts {
	ports := config.ProxyPorts{Name: "haproxy"}
	listen := make(map[int]int) // port -> index in ports.Listen
	backends := make(map[config.ProxyBackend]bool)
	// IPv6 wildcard sockets inherit this default unless the bind overrides it.
	// If unreadable, only an explicit v4v6 proves IPv4 reachability.
	setting, _ := osFS.ReadFile(filepath.Join(haproxyProcPath, "sys/net/ipv6/bindv6only"))
	for _, line := range haproxyPortLines(text, strings.TrimSpace(string(setting)) != "0") {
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
		addr, ok := haproxyAddress(line.address)
		if !ok || addr.host == "" || addr.host == "*" {
			continue
		}
		n, err := strconv.ParseUint(addr.port, 10, 16)
		if err != nil || n == 0 {
			continue
		}
		b := config.ProxyBackend{Host: addr.host, Port: int(n), Network: addr.network}
		if !backends[b] {
			backends[b] = true
			ports.Backends = append(ports.Backends, b)
		}
	}
	return ports
}

type haproxyPortLine struct {
	address      string
	bind, v6only bool
}

// A disabled directive may follow the binds and servers it disables.
// Keep the start of each section so it can be withdrawn as a whole.
func haproxyPortLines(text string, defaultV6Only bool) []haproxyPortLine {
	type settings struct{ disabled, serverDisabled bool }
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
		if !ok || len(words) == 0 || words[0].env {
			continue
		}
		key := words[0].text
		// The service's environment and build options are unknown.
		switch key {
		case ".if":
			depth++
		case ".endif":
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
			current.serverDisabled = haproxyServerDisabled(words[1:], current.serverDisabled)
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
			if len(words) <= address || words[address].env || haproxyServerDisabled(words[address+1:], current.serverDisabled) {
				continue
			}
			lines = append(lines, haproxyPortLine{address: words[address].text})
		}
	}
	finish()
	return lines
}

func haproxyOption(words []haproxyWord, option string) bool {
	for i := 0; i < len(words); i++ {
		switch words[i].text {
		case "name", "cookie", "id", "track", "crt", "interface":
			i++ // A name can spell an option.
		case option:
			return true
		}
	}
	return false
}

func haproxyServerDisabled(words []haproxyWord, disabled bool) bool {
	if haproxyOption(words, "enabled") {
		return false
	}
	return disabled || haproxyOption(words, "disabled")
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
