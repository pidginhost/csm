package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// Read-only firewall handlers: no state mutation, just surface what
// firewall.LoadState already has.

// fmtPortsSlice converts a slice of int ports into a slice of strings,
// one entry per port. Mirrors the atomic rendering the wire schema
// expects — the CLI joins them with commas for display. Empty input
// returns nil so the JSON wire form is `null` / omitted rather than an
// empty array carrying a placeholder.
func fmtPortsSlice(ports []int) []string {
	if len(ports) == 0 {
		return nil
	}
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = strconv.Itoa(p)
	}
	return out
}

func (c *ControlListener) firewallReadConfig(cfg *config.Config) *firewall.FirewallConfig {
	// Re-apply changes only the engine snapshot. Wait for its transaction
	// (including recovery on failure) before reporting that policy.
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	if c.d.fwEngine != nil {
		if live := c.d.fwEngine.Config(); live != nil {
			return live
		}
	}
	return config.EffectiveFirewallConfig(cfg)
}

var firewallTablePresent = firewall.TablePresent

// firewallTablesPossible is replaced by tests.
var firewallTablesPossible = firewall.TablesPossible

// firewallRulesLeft reports whether rules of an earlier run still enforce
// while the firewall is off, or why it cannot tell. The daemon never removes
// them by itself: opening the host is the operator's decision.
func (d *Daemon) firewallRulesLeft(enabled bool) (left bool, unknown string) {
	if enabled || d.fwEngine != nil {
		return false, ""
	}
	left, err := firewallTablePresent()
	if err != nil {
		return false, err.Error()
	}
	return left, ""
}

// handleFirewallState asks the store and not LoadRows: a command replaces the
// source of LoadRows with a question to this handler.
func (c *ControlListener) handleFirewallState(_ json.RawMessage) (any, error) {
	statePath := c.d.currentCfg().StatePath
	state, err := store.ReadFirewallRows(statePath)
	fresh := errors.Is(err, firewall.ErrStateUninitialized)
	if err != nil && !fresh {
		return nil, fmt.Errorf("loading firewall state: %w", err)
	}
	return control.FirewallStateResult{StatePath: statePath, Fresh: fresh, State: state}, nil
}

func (c *ControlListener) handleFirewallStatus(_ json.RawMessage) (any, error) {
	cfg := c.d.currentCfg()

	fwCfg := c.firewallReadConfig(cfg)

	result := control.FirewallStatusResult{
		Enabled:         fwCfg.Enabled,
		TCPIn:           fmtPortsSlice(fwCfg.TCPIn),
		TCPOut:          fmtPortsSlice(fwCfg.TCPOut),
		UDPIn:           fmtPortsSlice(fwCfg.UDPIn),
		UDPOut:          fmtPortsSlice(fwCfg.UDPOut),
		Restricted:      fmtPortsSlice(fwCfg.RestrictedTCP),
		PassiveFTPStart: fwCfg.PassiveFTPStart,
		PassiveFTPEnd:   fwCfg.PassiveFTPEnd,
		TCPOutAllow:     fmtOutAllow(fwCfg.TCPOutAllow),
		ProtocolAllow:   fmtProtocolAllow(fwCfg.ProtocolAllow),
		TCPInAllow:      fmtInAllow(fwCfg.TCPInAllow),
		InfraIPCount:    len(fwCfg.InfraIPs),
		SYNFlood:        fwCfg.SYNFloodProtection,
		ConnRateLimit:   fwCfg.ConnRateLimit,
		LogDropped:      fwCfg.LogDropped,
		LogRate:         fwCfg.LogRate,
	}

	result.RulesLeft, result.RulesLeftError = c.d.firewallRulesLeft(fwCfg.Enabled)

	// A corrupt saved list says nothing about a disabled firewall's
	// kernel table. Keep its warning visible even without the counts.
	state, err := firewall.LoadState(cfg.StatePath)
	if err != nil {
		if result.Enabled {
			return nil, fmt.Errorf("loading firewall state: %w", err)
		}
		result.StateError = err.Error()
		return result, nil
	}
	result.BlockedCount = len(state.Blocked)
	result.BlockedNetCount = len(state.BlockedNet)
	result.AllowedCount = len(state.Allowed)

	// Recent blocked: last 10, newest-first, matching cmd/csm/firewall.go:fwStatus.
	// Time values emitted as RFC3339 so the wire schema is not tied to
	// Go's time.Time encoding; the CLI renders "N ago" on receive.
	shown := 0
	for i := len(state.Blocked) - 1; i >= 0 && shown < 10; i-- {
		b := state.Blocked[i]
		entry := control.FirewallBlockedEntry{
			IP:        b.IP,
			Reason:    b.Reason,
			BlockedAt: b.BlockedAt.UTC().Format(time.RFC3339),
		}
		if !b.ExpiresAt.IsZero() {
			entry.ExpiresAt = b.ExpiresAt.UTC().Format(time.RFC3339)
		}
		result.RecentBlocked = append(result.RecentBlocked, entry)
		shown++
	}
	return result, nil
}

func (c *ControlListener) handleFirewallPorts(_ json.RawMessage) (any, error) {
	cfg := c.d.currentCfg()
	var lines []string
	fwCfg := c.firewallReadConfig(cfg)

	lines = append(lines, "TCP Inbound (public):")
	lines = append(lines, "  "+joinPorts(fwCfg.TCPIn))
	lines = append(lines, "")

	if len(fwCfg.RestrictedTCP) > 0 {
		lines = append(lines, "TCP Restricted (infra only):")
		lines = append(lines, "  "+joinPorts(fwCfg.RestrictedTCP))
		lines = append(lines, "")
	}

	lines = append(lines, "TCP Outbound:")
	lines = append(lines, "  "+joinPorts(fwCfg.TCPOut))
	lines = append(lines, "")
	lines = append(lines, "UDP Inbound:")
	lines = append(lines, "  "+joinPorts(fwCfg.UDPIn))
	lines = append(lines, "")
	lines = append(lines, "UDP Outbound:")
	lines = append(lines, "  "+joinPorts(fwCfg.UDPOut))
	lines = append(lines, "")

	if fwCfg.PassiveFTPStart > 0 {
		lines = append(lines, "Passive FTP:")
		lines = append(lines, fmt.Sprintf("  %d-%d", fwCfg.PassiveFTPStart, fwCfg.PassiveFTPEnd))
	}

	if out := fmtOutAllow(fwCfg.TCPOutAllow); len(out) > 0 {
		lines = append(lines, "")
		lines = append(lines, "TCP Outbound (destination-scoped):")
		for _, line := range out {
			lines = append(lines, "  "+line)
		}
	}

	if allows := fmtProtocolAllow(fwCfg.ProtocolAllow); len(allows) > 0 {
		lines = append(lines, "")
		lines = append(lines, "Protocols (peer-scoped, in and out):")
		for _, line := range allows {
			lines = append(lines, "  "+line)
		}
	}

	if allows := fmtInAllow(fwCfg.TCPInAllow); len(allows) > 0 {
		lines = append(lines, "")
		lines = append(lines, "TCP Inbound (source-scoped, ahead of blocks):")
		for _, line := range allows {
			lines = append(lines, "  "+line)
		}
	}

	return control.FirewallListResult{Lines: lines}, nil
}

// fmtInAllow renders tcp_in_allow one entry per line: the port, then the
// sources that reach it.
func fmtInAllow(rules []firewall.InAllowRule) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, fmt.Sprintf("tcp %d from %s", r.Port, strings.Join(r.Sources, ", ")))
	}
	return out
}

// fmtProtocolAllow renders protocol_allow one entry per line: the protocol,
// then its peers.
func fmtProtocolAllow(rules []firewall.ProtocolAllowRule) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.Protocol+" "+strings.Join(r.Peers, ", "))
	}
	return out
}

// fmtOutAllow renders tcp_out_allow one rule per line. A single-port range
// prints as the bare port so the common case does not read as "49152-49152".
func fmtOutAllow(rules []firewall.OutAllowRule) []string {
	if len(rules) == 0 {
		return nil
	}
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		ports := fmt.Sprintf("%d-%d", r.PortStart, r.PortEnd)
		if r.PortStart == r.PortEnd {
			ports = strconv.Itoa(r.PortStart)
		}
		out = append(out, fmt.Sprintf("%s tcp %s", r.Dst, ports))
	}
	return out
}

// joinPorts returns a comma-separated rendering of ports matching
// cmd/csm/firewall.go:fmtPortsWrap's behaviour for the ports handler.
// Wrapping stays client-side; the wire payload keeps the full CSV so
// the CLI can format for whatever terminal width it runs in.
func joinPorts(ports []int) string {
	if len(ports) == 0 {
		return "(none)"
	}
	strs := make([]string, len(ports))
	for i, p := range ports {
		strs[i] = strconv.Itoa(p)
	}
	return strings.Join(strs, ", ")
}

func (c *ControlListener) handleFirewallGrep(argsRaw json.RawMessage) (any, error) {
	var args control.FirewallGrepArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}

	cfg := c.d.currentCfg()

	// Empty pattern matches nothing — the CLI used to require a
	// positional arg and exit with usage; mirror that by returning an
	// empty result rather than dumping everything.
	if args.Pattern == "" {
		return control.FirewallListResult{}, nil
	}
	pattern := strings.ToLower(args.Pattern)

	state, err := firewall.LoadState(cfg.StatePath)
	if err != nil {
		return nil, fmt.Errorf("loading firewall state: %w", err)
	}

	var lines []string
	now := time.Now()

	for _, b := range state.Blocked {
		if strings.Contains(strings.ToLower(b.IP), pattern) ||
			strings.Contains(strings.ToLower(b.Reason), pattern) {
			ago := now.Sub(b.BlockedAt).Truncate(time.Minute)
			expires := "permanent"
			if !b.ExpiresAt.IsZero() {
				remaining := b.ExpiresAt.Sub(now).Truncate(time.Minute)
				expires = fmt.Sprintf("%s left", remaining)
			}
			lines = append(lines, fmt.Sprintf("BLOCKED  %-18s (%s ago, %s)  %s",
				b.IP, ago, expires, b.Reason))
		}
	}

	for _, a := range state.Allowed {
		if strings.Contains(strings.ToLower(a.IP), pattern) ||
			strings.Contains(strings.ToLower(a.Reason), pattern) {
			port := ""
			if a.Port > 0 {
				port = fmt.Sprintf(" port:%d", a.Port)
			}
			lines = append(lines, fmt.Sprintf("ALLOWED  %-18s%s  %s",
				a.IP, port, a.Reason))
		}
	}

	for _, s := range state.BlockedNet {
		if strings.Contains(strings.ToLower(s.CIDR), pattern) ||
			strings.Contains(strings.ToLower(s.Reason), pattern) {
			ago := now.Sub(s.BlockedAt).Truncate(time.Minute)
			lines = append(lines, fmt.Sprintf("SUBNET   %-18s (%s ago)  %s",
				s.CIDR, ago, s.Reason))
		}
	}

	for _, ip := range config.EffectiveFirewallConfig(cfg).InfraIPs {
		if strings.Contains(strings.ToLower(ip), pattern) {
			lines = append(lines, fmt.Sprintf("INFRA    %s", ip))
		}
	}

	return control.FirewallListResult{Lines: lines}, nil
}

func (c *ControlListener) handleFirewallAudit(argsRaw json.RawMessage) (any, error) {
	var args control.FirewallAuditArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}

	limit := args.Limit
	if limit <= 0 {
		limit = 50
	}

	cfg := c.d.currentCfg()
	entries := firewall.ReadAuditLog(cfg.StatePath, limit)

	lines := make([]string, 0, len(entries))
	for _, e := range entries {
		ts := e.Timestamp.Format("2006-01-02 15:04:05")
		dur := ""
		if e.Duration != "" {
			dur = fmt.Sprintf(" (%s)", e.Duration)
		}
		reason := ""
		if e.Reason != "" {
			reason = fmt.Sprintf("  %s", e.Reason)
		}
		lines = append(lines, fmt.Sprintf("%s  %-13s %-18s%s%s",
			ts, e.Action, e.IP, dur, reason))
	}

	return control.FirewallListResult{Lines: lines}, nil
}
