package checks

import (
	"fmt"
	"net"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/netutil"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/processctx"
)

// DirectSMTPEgressInput is the input to the evaluator. The caller
// (BPF connection consumer or legacy poller) builds it from the live
// event and passes the platform-resolved MTA allowlist as MTA.
//
// Process is optional; when present the resulting finding includes the
// full process-ancestry tree. UID/User/PID/Comm/Exe are the live event
// fields used in finding details and account attribution.
type DirectSMTPEgressInput struct {
	UID     uint32
	User    string
	PID     uint32
	Comm    string
	Exe     string
	DstIP   net.IP
	DstPort uint16
	MTA     platform.MTAIdents
	Process *processctx.ProcessContext
	// Domain is an optional rDNS-resolved name for DstIP. When set, it
	// is included in the finding details. Populating it is the caller's
	// responsibility.
	Domain string
}

// EvaluateDirectSMTPEgress returns a populated finding when the input
// represents a non-MTA local process opening an outbound SMTP connection.
// Owner resolution uses the shared passwd cache. Detector-disabled config
// returns (zero, false) without inspecting the input.
func EvaluateDirectSMTPEgress(cfg *config.Config, in DirectSMTPEgressInput) (alert.Finding, bool) {
	if cfg == nil || !cfg.Detection.DirectSMTPEgress.Enabled || directSMTPEgressBackend(cfg) == "none" {
		return alert.Finding{}, false
	}
	if in.UID == 0 {
		return alert.Finding{}, false
	}
	if in.DstIP == nil || in.DstIP.IsLoopback() || in.DstIP.IsUnspecified() {
		return alert.Finding{}, false
	}
	if !portInList(in.DstPort, cfg.Detection.DirectSMTPEgress.Ports) {
		return alert.Finding{}, false
	}
	// Match the BPF relay list. The inbound Cloudflare guard in isInfraIP
	// does not grant permission to send mail to those addresses.
	for _, entry := range cfg.InfraIPs {
		if network := netutil.ParseCIDROrIP(entry); network != nil && network.Contains(in.DstIP) {
			return alert.Finding{}, false
		}
	}
	if in.MTA.IsMTAUser(in.User, in.UID) || SMTPAllowedUser(cfg, in.User) {
		return alert.Finding{}, false
	}

	dst := in.DstIP.String()
	if in.DstIP.To4() == nil {
		dst = "[" + dst + "]"
	}
	details := fmt.Sprintf("UID: %d (%s), Process: %s, PID: %d, Destination: %s:%d",
		in.UID, in.User, in.Comm, in.PID, dst, in.DstPort)
	if in.Domain != "" {
		details += ", Domain: " + in.Domain
	}
	return alert.Finding{
		Severity: alert.High,
		Check:    "direct_smtp_egress",
		Message:  fmt.Sprintf("Non-MTA process opened outbound SMTP connection to %s:%d", dst, in.DstPort),
		Details:  details,
		TenantID: directSMTPTenant(in),
		Process:  in.Process,
	}, true
}

// SMTPAllowedUser reports whether the operator lets user send through the
// firewall's smtp_block, so its connections are neither direct egress nor
// blocked by BPF enforcement.
func SMTPAllowedUser(cfg *config.Config, user string) bool {
	if user == "" || cfg == nil || cfg.Firewall == nil {
		return false
	}
	for _, allowed := range cfg.Firewall.SMTPAllowUsers {
		if allowed == user {
			return true
		}
	}
	return false
}

func DirectSMTPEgressBackendEnabled(cfg *config.Config, backend string) bool {
	if cfg == nil || !cfg.Detection.DirectSMTPEgress.Enabled {
		return false
	}
	choice := directSMTPEgressBackend(cfg)
	switch choice {
	case "auto":
		return true
	case "bpf", "legacy":
		return backend == choice
	default:
		return false
	}
}

func directSMTPEgressBackend(cfg *config.Config) string {
	backend := strings.ToLower(strings.TrimSpace(cfg.Detection.DirectSMTPEgress.Backend))
	if backend == "" {
		return "auto"
	}
	return backend
}

func directSMTPTenant(in DirectSMTPEgressInput) string {
	if in.Process != nil && in.Process.Account != "" {
		return HostingAccountForUser(in.Process.Account)
	}
	return HostingAccountForUser(in.User)
}

func portInList(p uint16, list []int) bool {
	for _, q := range list {
		if q <= 0 || q > 65535 {
			continue
		}
		if q == int(p) {
			return true
		}
	}
	return false
}
