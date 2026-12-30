package checks

import (
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// CheckResponseEnabled applies detector response modes to retained findings
// as well as new ones. Passing this gate does not grant response authority;
// callers must still apply the registry policy and their action switches.
func CheckResponseEnabled(cfg *config.Config, check string) bool {
	switch config.CanonicalCheckName(check) {
	case "email_php_form_relay_observed":
		return false
	case "email_php_form_relay":
		return cfg != nil && cfg.EmailProtection.PHPRelay.IPRecipientMode == "enforce"
	default:
		return true
	}
}

// c2Listed reports whether ip is on c2_blocklist: where local processes
// connect, never a source of attacks, so its blocks are never escalation
// evidence, whatever finding asked for them.
func c2Listed(cfg *config.Config, ip string) bool {
	addr := net.ParseIP(ip)
	if cfg == nil || addr == nil {
		return false
	}
	for _, listed := range cfg.C2Blocklist {
		if l := net.ParseIP(listed); l != nil && l.Equal(addr) {
			return true
		}
	}
	return false
}

// C2Listed is c2Listed for an admission address.
func C2Listed(cfg *config.Config, addr netip.Addr) bool { return c2Listed(cfg, addr.String()) }

// customerStanding covers both single addresses and subnet blocks.
var customerStanding atomic.Pointer[func(target string) bool]

// SetCustomerStanding installs the customer standing lookup. It runs under
// other locks, so it must be quick and must not do I/O.
func SetCustomerStanding(fn func(target string) bool) { customerStanding.Store(&fn) }

// CustomerStanding reports whether the address or prefix covers a
// customer with a trusted login.
func CustomerStanding(target string) bool {
	fn := customerStanding.Load()
	return fn != nil && *fn != nil && (*fn)(target)
}

// IsRetiredThreatScoreFinding reports a finding of local_threat_score, which
// nothing produces any more: neither the retired score scan nor the
// database-session response, whose addresses are now reported, not blocked.
// Findings stored by older builds still carry it.
func IsRetiredThreatScoreFinding(f alert.Finding) bool {
	return f.Check == "local_threat_score"
}
