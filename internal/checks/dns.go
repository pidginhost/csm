package checks

import (
	"bufio"
	"context"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// System accounts of DNS servers that legitimately connect to many resolvers
// (e.g. BIND doing recursive resolution on a cPanel server).
var dnsServerUsers = map[string]bool{
	"named":           true, // BIND
	"bind":            true, // BIND on Debian and Ubuntu
	"knot":            true, // Knot DNS
	"unbound":         true, // Unbound
	"knot-resolver":   true, // Knot Resolver
	"pdns":            true, // PowerDNS
	"pdns-recursor":   true, // PowerDNS Recursor on Red Hat systems
	"systemd-resolve": true, // systemd-resolved forwarding to its upstreams
	"dnsmasq":         true, // dnsmasq forwarding to its upstreams
}

// resolvedUpstreamsPath lists the real upstreams when /etc/resolv.conf only
// names the systemd-resolved stub.
const resolvedUpstreamsPath = "/run/systemd/resolve/resolv.conf"

const (
	dnsmasqConfigPath = "/etc/dnsmasq.conf"
	dnsmasqConfigGlob = "/etc/dnsmasq.d/*.conf"
)

// CheckDNSConnections looks for established connections to port 53 on
// DNS servers that are NOT in /etc/resolv.conf. This catches DNS
// tunneling, GSocket relay discovery, and malware using hardcoded resolvers.
// Connections owned by known DNS server processes (e.g. named) are skipped.
func CheckDNSConnections(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
	var findings []alert.Finding

	// Parse configured resolvers
	resolvers, err := parseResolvers()
	if err != nil {
		// Part of the list would report the resolvers left out of it.
		markCheckIncomplete(ctx, "dns_connections")
		return nil
	}
	if len(resolvers) == 0 {
		return nil
	}

	// Also allow infra IPs and localhost
	allowed := make(map[string]bool)
	allowed["127.0.0.1"] = true
	allowed["0.0.0.0"] = true
	allowed["::1"] = true
	allowed["::"] = true
	for _, r := range resolvers {
		allowed[canonicalIP(r)] = true
	}

	// Build a set of UIDs belonging to DNS server processes (named, unbound,
	// etc.) so we can skip their connections without reading /etc/passwd
	// on every loop iteration.
	dnsServerUIDs := resolveDNSServerUIDs()
	serverAccount := make(map[string]alert.Finding) // by socket inode

	// Parse /proc/net/tcp and tcp6 for connections to port 53
	data, err := osFS.ReadFile("/proc/net/tcp")
	if err != nil {
		markCheckIncomplete(ctx, "dns_connections")
		return nil
	}

	// A host with IPv6 turned off has no tcp6 file.
	data6, err := osFS.ReadFile("/proc/net/tcp6")
	markScanReadError(ctx, "dns_connections", err)

	lines := strings.Split(string(data), "\n")
	for i, line := range slices.Concat(lines, strings.Split(string(data6), "\n")) {
		ipv6 := i >= len(lines)
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[0] == "sl" {
			continue
		}

		// State 01 = ESTABLISHED
		if fields[3] != "01" {
			continue
		}

		remoteIP, remotePort := procSocketAddr(fields[2], ipv6)
		if remotePort != 53 {
			continue
		}

		if allowed[remoteIP] {
			continue
		}

		// Check if it's an infra IP
		if isInfraIP(remoteIP, cfg.InfraIPs) {
			continue
		}

		_, localPort := procSocketAddr(fields[1], ipv6)
		finding := alert.Finding{
			Severity: alert.High,
			Check:    "dns_connection",
			Message:  fmt.Sprintf("DNS connection to non-configured resolver: %s", remoteIP),
			Details:  fmt.Sprintf("Local port: %d, Remote: %s\nConfigured resolvers: %s", localPort, net.JoinHostPort(remoteIP, "53"), strings.Join(resolvers, ", ")),
		}
		if dnsServerUIDs[fields[7]] {
			serverAccount[fields[9]] = finding
			continue
		}
		findings = append(findings, finding)
	}

	// Skip connections owned by DNS server processes (e.g. named doing
	// recursive resolution talks to many different servers), but not those
	// that another program running under the same account holds.
	if len(serverAccount) > 0 {
		for _, inode := range socketsOfOtherPrograms(ctx, dnsServerUIDs, serverAccount) {
			findings = append(findings, serverAccount[inode])
		}
	}
	return findings
}

// resolveDNSServerUIDs returns a set of UIDs that belong to known DNS
// server users (named, unbound, pdns) by reading /etc/passwd once. A hosting
// account can have such a name, but not a system UID.
func resolveDNSServerUIDs() map[string]bool {
	uids := make(map[string]bool)
	data, err := osFS.ReadFile("/etc/passwd")
	if err != nil {
		return uids
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 3 || !dnsServerUsers[fields[0]] {
			continue
		}
		if uid, err := strconv.ParseUint(fields[2], 10, 32); err == nil && uid > 0 && uid < 1000 {
			uids[fields[2]] = true
		}
	}
	return uids
}

// socketsOfOtherPrograms returns the given sockets that a process of these UIDs
// holds without being a DNS server, also when a server holds them too. One that
// has closed since it was listed is not among them.
func socketsOfOtherPrograms(ctx context.Context, uids map[string]bool, sockets map[string]alert.Finding) []string {
	held := make(map[string]bool)
	for _, pid := range processIDs(ctx, "dns_connections") {
		if ctx.Err() != nil {
			break
		}
		status, ok := readProcessFile(ctx, "dns_connections", pid, "status")
		if !ok {
			continue
		}
		// The real UID identifies the account even when the program kept
		// privileged credentials. The process termination policy is stricter.
		uid, ok := processStatusUID(status)
		if !ok {
			markCheckIncomplete(ctx, "dns_connections")
			continue
		}
		if !uids[strconv.Itoa(uid)] || runsDNSServer(pid) {
			continue
		}
		for _, inode := range heldSockets(ctx, "dns_connections", pid, sockets) {
			held[inode] = true
		}
	}
	if ctx.Err() != nil {
		markCheckIncomplete(ctx, "dns_connections")
	}
	return slices.Sorted(maps.Keys(held))
}

// runsDNSServer judges the executable, not the title the process gave itself.
// Only root's copy counts: the account can write a file with the same name.
func runsDNSServer(pid string) bool {
	// Server utilities share the daemon's prefix. Only an exact daemon
	// name counts, including the kernel suffix after a package upgrade.
	exe := getProcessExe(pid)
	switch strings.TrimSuffix(filepath.Base(exe), " (deleted)") {
	case "named", "named-sdb", "named-pkcs11", "knotd", "kresd", "unbound", "pdns_server", "pdns_recursor", "systemd-resolved", "dnsmasq":
	default:
		return false
	}
	info, err := osFS.Stat(filepath.Join("/proc", pid, "exe"))
	if err != nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	// A socket can survive an exec between the name and owner lookups.
	return ok && st.Uid == 0 && getProcessExe(pid) == exe
}

// parseResolvers returns the configured nameservers. When /etc/resolv.conf
// points at a loopback stub (systemd-resolved's 127.0.0.53, a local
// dnsmasq) the upstreams behind it are configured resolvers too: clients
// never reach them directly, but the stub does, and nothing else on the
// host is expected to.
// The error is that of /etc/resolv.conf. Losing one of the others can only add
// findings.
func parseResolvers() ([]string, error) {
	resolvers, err := parseResolverFile("/etc/resolv.conf")
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	loopback := false
	for _, r := range resolvers {
		if ip := net.ParseIP(r); ip != nil && ip.IsLoopback() {
			loopback = true
			break
		}
	}
	if loopback {
		upstreams, _ := parseResolverFile(resolvedUpstreamsPath)
		resolvers = append(resolvers, upstreams...)
		resolvers = append(resolvers, parseDNSMasqServerFile(dnsmasqConfigPath)...)
		paths, _ := osFS.Glob(dnsmasqConfigGlob)
		for _, path := range paths {
			resolvers = append(resolvers, parseDNSMasqServerFile(path)...)
		}
	}
	seen := make(map[string]bool, len(resolvers))
	unique := resolvers[:0]
	for _, resolver := range resolvers {
		if !seen[resolver] {
			seen[resolver] = true
			unique = append(unique, resolver)
		}
	}
	return unique, nil
}

func parseResolverFile(path string) ([]string, error) {
	f, err := osFS.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var resolvers []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if fields := strings.Fields(scanner.Text()); len(fields) > 1 && fields[0] == "nameserver" {
			resolvers = append(resolvers, fields[1])
		}
	}
	return resolvers, scanner.Err()
}

func parseDNSMasqServerFile(path string) []string {
	f, err := osFS.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	var resolvers []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "server" {
			continue
		}
		if fields := strings.Fields(value); len(fields) > 0 {
			if ip := dnsmasqServerIP(fields[0]); ip != "" {
				resolvers = append(resolvers, ip)
			}
		}
	}
	return resolvers
}

func dnsmasqServerIP(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "/") {
		if slash := strings.LastIndexByte(value, '/'); slash >= 0 {
			value = value[slash+1:]
		}
	}
	if at := strings.IndexByte(value, '@'); at >= 0 {
		value = value[:at]
	}
	if strings.HasPrefix(value, "[") {
		if close := strings.IndexByte(value, ']'); close > 1 {
			value = value[1:close]
		}
	} else if hash := strings.LastIndexByte(value, '#'); hash > 0 {
		value = value[:hash]
	}
	if ip := net.ParseIP(value); ip != nil {
		return ip.String()
	}
	return ""
}
