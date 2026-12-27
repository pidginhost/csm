package daemon

import (
	"bufio"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/netutil"
	"github.com/pidginhost/csm/internal/platform"
)

// BPFEnforcementPolicy is the userspace-derived state to be loaded into
// the BPF policy, protected_ports and infra_dests maps. Pure data; no IO.
type BPFEnforcementPolicy struct {
	Enforce uint32
	DryRun  uint32
	Ports   []uint16
	Infra   map[infraDest]bool
}

// infraDest mirrors struct infra_dest, the infra_dests key of the BPF
// program. PrefixLen counts the 32 family bits plus the address bits.
type infraDest struct {
	PrefixLen uint32
	Family    uint32   // AF_INET=2, AF_INET6=10
	Addr      [16]byte // network order; IPv4 uses the first 4 bytes
}

// infraDests returns the ranges of the infra_ips entries the finding logic
// matches. Hostnames are not among them.
func infraDests(entries []string) map[infraDest]bool {
	out := map[infraDest]bool{}
	for _, entry := range entries {
		n := netutil.ParseCIDROrIP(entry)
		if n == nil {
			continue
		}
		d := infraDest{Family: 10}
		if len(n.IP) == net.IPv4len {
			d.Family = 2
		}
		copy(d.Addr[:], n.IP)
		ones, _ := n.Mask.Size()
		d.PrefixLen = 32 + uint32(ones) // #nosec G115 -- a parsed mask has 0 to 128 bits
		out[d] = true
	}
	return out
}

// BuildBPFEnforcementPolicy translates config into the policy struct
// the BPF program consumes. Disabled config returns zero policy
// (Enforce=0); the in-kernel program then short-circuits to allow.
func BuildBPFEnforcementPolicy(cfg *config.Config) BPFEnforcementPolicy {
	if cfg == nil || !cfg.BPFEnforcement.Enabled {
		return BPFEnforcementPolicy{}
	}
	if !connectionTrackerAllowsBPF(cfg) {
		return BPFEnforcementPolicy{}
	}
	p := BPFEnforcementPolicy{Enforce: 1}
	if cfg.BPFEnforcementDryRunEnabled() {
		p.DryRun = 1
	}
	if cfg.BPFEnforcement.DirectSMTPEgress && checks.DirectSMTPEgressBackendEnabled(cfg, "bpf") {
		ports, _ := cfg.SMTPEnforcePorts()
		for _, port := range ports {
			if port > 0 && port <= 65535 {
				p.Ports = append(p.Ports, uint16(port))
			}
		}
	}
	if len(p.Ports) == 0 {
		return BPFEnforcementPolicy{}
	}
	p.Infra = infraDests(cfg.InfraIPs)
	return p
}

func connectionTrackerAllowsBPF(cfg *config.Config) bool {
	switch strings.ToLower(strings.TrimSpace(cfg.Detection.ConnectionTrackerBackend)) {
	case "", "auto", "bpf":
		return true
	default:
		return false
	}
}

// safeUIDsFromPasswd returns a map of UIDs that should be exempt from
// in-kernel deny: UID 0 (root), UIDs <1000 (system accounts), any
// platform-known MTA users that happen to live above 1000 on some
// distros, and accounts listed in firewall.smtp_allow_users. Other hosted
// account UIDs (>=1000) are NOT in the safe map; their connections will be
// evaluated by the in-kernel deny path when enforcement is active.
//
// Caller passes a /etc/passwd path; production wiring uses /etc/passwd.
func safeUIDsFromPasswd(path string, cfg *config.Config) (map[uint32]bool, error) {
	f, err := os.Open(path) // #nosec G304 -- caller-controlled; production passes /etc/passwd
	if err != nil {
		return nil, err
	}
	defer f.Close()

	mta := platform.LocalMTAIdentities(platform.Detect())
	out := map[uint32]bool{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			continue
		}
		user := fields[0]
		uid64, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			continue
		}
		uid := uint32(uid64)
		// UID 0 always safe.
		if uid == 0 {
			out[uid] = true
			continue
		}
		// System UIDs (<1000): always safe. Daemons, services,
		// distro-managed users.
		if uid < 1000 {
			out[uid] = true
			continue
		}
		// Hosted UIDs (>=1000): NOT safe by default. Exceptions:
		// platform-known MTA users on distros that put them above 1000,
		// and accounts the operator allows to send direct SMTP.
		if mta.IsMTAUser(user, uid) || checks.SMTPAllowedUser(cfg, user) {
			out[uid] = true
		}
	}
	if err := scanner.Err(); err != nil {
		return out, err
	}
	return out, nil
}
