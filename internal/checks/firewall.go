package checks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/state"
)

// firewallHostIPv6Addrs is the host's global-unicast IPv6 address source;
// swapped in tests.
var firewallHostIPv6Addrs = hostGlobalIPv6Addrs

// hostGlobalIPv6Addrs returns the host's global-unicast IPv6 addresses.
// Loopback, link-local, ULA, and IPv4 do not count: only globally routable
// IPv6 makes the unmanaged-family bypass reachable from the internet.
func hostGlobalIPv6Addrs() ([]string, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("enumerate interface addresses: %w", err)
	}
	var out []string
	for _, a := range addrs {
		if ip := globalUnicastIPv6FromCIDR(a.String()); ip != "" {
			out = append(out, ip)
		}
	}
	return out, nil
}

func globalUnicastIPv6FromCIDR(cidr string) string {
	addrText, prefixText, hasPrefix := strings.Cut(cidr, "/")
	ip, err := netip.ParseAddr(addrText)
	if err != nil {
		return ""
	}
	if hasPrefix {
		bits, err := strconv.Atoi(prefixText)
		if err != nil || bits < 0 || bits > ip.BitLen() {
			return ""
		}
	}
	if ip.Is4() || ip.Is4In6() {
		return ""
	}
	ip = ip.WithZone("")
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return ""
	}
	return ip.String()
}

func CheckFirewall(ctx context.Context, cfg *config.Config, store *state.Store) []alert.Finding {
	var findings []alert.Finding

	if !cfg.Firewall.Enabled {
		// Firewall not managed by CSM - skip nftables checks
		return findings
	}

	// When firewall.ipv6 is false the engine inserts a blanket NFPROTO
	// ipv6 accept ahead of the blocked sets and every port rule, so on a
	// dual-stack host the entire IPv6 attack surface bypasses the
	// DROP-policy firewall. That trade-off must never be silent.
	if !cfg.Firewall.IPv6 {
		addrs, err := firewallHostIPv6Addrs()
		if err != nil {
			markCheckIncomplete(ctx, "firewall")
			findings = append(findings, alert.Finding{
				Severity:  alert.Warning,
				Check:     "firewall_ipv6_unmanaged",
				Message:   "Unable to inspect host IPv6 addresses while firewall.ipv6 is disabled; CSM cannot determine whether the unmanaged IPv6 path exposes this host",
				Timestamp: time.Now(),
			})
		} else if len(addrs) > 0 {
			findings = append(findings, alert.Finding{
				Severity:  alert.High,
				Check:     "firewall_ipv6_unmanaged",
				Message:   "IPv6 traffic bypasses the CSM firewall: firewall.ipv6 is disabled but this host has a global IPv6 address; all IPv6 traffic is accepted unfiltered - set firewall.ipv6: true",
				Timestamp: time.Now(),
			})
		}
	}

	// The running engine pairs live rules with its applied baseline. Standalone
	// checks have no engine and inspect the existing table through cmdExec.
	var out []byte
	var applied string
	blockForwarded := cfg.Firewall.BlockForwarded
	var err error
	monitor, managed := getIPBlocker().(interface {
		RulesetSnapshot() (firewall.RulesetStatus, error)
	})
	if managed {
		var snapshot firewall.RulesetStatus
		snapshot, err = monitor.RulesetSnapshot()
		out, applied = []byte(snapshot.Current), snapshot.Applied
		blockForwarded = snapshot.BlockGateRequired
	} else {
		// The listing the engine baselines: counters are traffic, not structure.
		out, err = cmdExec.RunContextStdout(ctx, "nft", "-s", "-t", "list", "table", "inet", "csm")
		// A missing table is an answer. Permission and netlink errors
		// also exit nonzero and must not establish an empty baseline.
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() > 0 && strings.Contains(string(exit.Stderr), "No such file or directory") {
			err = nil
		}
	}
	if err != nil {
		markCheckIncomplete(ctx, "firewall")
		findings = append(findings, alert.Finding{
			Severity:  alert.Critical,
			Check:     "firewall",
			Message:   "CSM firewall table not found in nftables - rules may not be active",
			Timestamp: time.Now(),
		})
		return findings
	}

	output := string(out)
	required := []string{"chain input", "chain output", "set blocked_ips", "set allowed_ips", "set infra_ips"}
	dropIPv4Options := cfg.Firewall.DropIPv4Options
	if applied != "" {
		// Restart and rollback can change the engine without replacing the
		// daemon's startup config. Use the same applied snapshot as the hash
		// check so a concurrent re-apply cannot split the expected policy.
		dropIPv4Options = nftHasComponent(applied, "chain prerouting")
	}
	if dropIPv4Options {
		required = append(required, "chain prerouting")
	}
	if blockForwarded {
		required = append(required, "chain preblock", "chain blockgate")
	}
	for _, component := range required {
		if !nftHasComponent(output, component) {
			findings = append(findings, alert.Finding{
				Severity:  alert.High,
				Check:     "firewall",
				Message:   fmt.Sprintf("Firewall missing expected component: %s", component),
				Timestamp: time.Now(),
			})
		}
	}

	// Hash the rule structure, excluding dynamic set members which change on
	// every block/unblock.
	hash := nftRulesetStructureHash(out)

	// Only a successful engine Apply establishes a ruleset baseline. The
	// unkeyed digest in csm.yaml can change without any firewall
	// transaction, including when SIGHUP defers restart-required settings.
	prev, exists := store.GetRaw("_nftables_rules_hash")
	if applied != "" {
		prev, exists = nftRulesetStructureHash([]byte(applied)), true
	} else if managed {
		findings = append(findings, alert.Finding{
			Severity: alert.Warning, Check: "firewall", Timestamp: time.Now(),
			Message: "Firewall integrity baseline unavailable after applying rules; re-apply the firewall to restore monitoring",
		})
	}
	if exists && prev != hash {
		findings = append(findings, alert.Finding{
			Severity: alert.High,
			Check:    "firewall",
			Message:  "nftables ruleset modified outside of CSM",
			// A dismissal or baseline accepts these rules, not the next edit.
			ContentSHA256: hash,
			Timestamp:     time.Now(),
		})
	}
	// Retain the trusted baseline while a mismatch persists so acknowledging
	// one finding cannot make the next check treat the modified rules as clean.
	if applied != "" {
		store.SetRaw("_nftables_rules_hash", prev)
	} else if !exists {
		store.SetRaw("_nftables_rules_hash", hash)
	}

	// Check for dangerous ports in config
	findings = append(findings, checkDangerousPorts(cfg)...)

	return findings
}

// nft prints each chain or set declaration on its own line. A rule comment
// or a component with a longer name does not establish that it exists.
func nftHasComponent(listing, component string) bool {
	for line := range strings.Lines(listing) {
		rest, found := strings.CutPrefix(strings.TrimSpace(line), component)
		if found && strings.HasPrefix(strings.TrimSpace(rest), "{") {
			return true
		}
	}
	return false
}

func nftRulesetStructureHash(out []byte) string {
	out = []byte(firewall.StableRuleset(string(out)))
	var stableLines []byte
	inElements := false
	elementBraceDepth := 0
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if inElements {
			elementBraceDepth += nftBraceDelta(trimmed)
			if elementBraceDepth <= 0 {
				inElements = false
				elementBraceDepth = 0
			}
			continue
		}
		if depth, ok := nftElementsBlockDepth(trimmed); ok {
			if depth > 0 {
				inElements = true
				elementBraceDepth = depth
			}
			continue
		}
		stableLines = append(stableLines, line...)
		stableLines = append(stableLines, '\n')
	}

	return hashBytes(stableLines)
}

func nftElementsBlockDepth(line string) (int, bool) {
	const key = "elements"
	if !strings.HasPrefix(line, key) {
		return 0, false
	}
	rest := line[len(key):]
	if rest != "" && rest[0] != '=' && rest[0] != ' ' && rest[0] != '\t' {
		return 0, false
	}
	rest = strings.TrimSpace(rest)
	if !strings.HasPrefix(rest, "=") {
		return 0, false
	}
	rest = strings.TrimSpace(rest[1:])
	if !strings.HasPrefix(rest, "{") {
		return 0, false
	}
	return nftBraceDelta(rest), true
}

func nftBraceDelta(line string) int {
	depth := 0
	inQuote := false
	escaped := false
	for _, r := range line {
		if inQuote {
			if escaped {
				escaped = false
				continue
			}
			switch r {
			case '\\':
				escaped = true
			case '"':
				inQuote = false
			}
			continue
		}
		switch r {
		case '"':
			inQuote = true
		case '#':
			return depth
		case '{':
			depth++
		case '}':
			depth--
		}
	}
	return depth
}

func checkDangerousPorts(cfg *config.Config) []alert.Finding {
	var findings []alert.Finding

	dangerousPorts := make(map[int]bool)
	for _, p := range cfg.BackdoorPorts {
		dangerousPorts[p] = true
	}

	restricted := make(map[int]bool)
	for _, p := range cfg.Firewall.RestrictedTCP {
		restricted[p] = true
	}

	for _, port := range cfg.Firewall.TCPIn {
		if dangerousPorts[port] {
			findings = append(findings, alert.Finding{
				Severity:  alert.High,
				Check:     "firewall_ports",
				Message:   fmt.Sprintf("Known backdoor port %d is open in firewall TCP_IN", port),
				Timestamp: time.Now(),
			})
		}
		if restricted[port] {
			findings = append(findings, alert.Finding{
				Severity:  alert.High,
				Check:     "firewall_ports",
				Message:   fmt.Sprintf("Restricted port %d found in public TCP_IN - should be infra-only", port),
				Timestamp: time.Now(),
			})
		}
	}

	return findings
}
