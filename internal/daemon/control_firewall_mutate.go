package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
	csmlog "github.com/pidginhost/csm/internal/log"
)

// Single-IP firewall mutation handlers. Blocks and unblocks go through
// blockop, shared with the Web UI. The rest validate args, guard on
// c.d.fwEngine != nil and call the matching engine method. Each returns a
// FirewallAckResult with a human-readable message the CLI prints verbatim.

// runOperatorAction runs one block or unblock in turn with the Web UI's and
// words refusals for the CLI. verb introduces what the firewall itself said.
func (c *ControlListener) runOperatorAction(verb, ip string, run func(*blockop.Action) (blockop.Result, error)) (blockop.Result, error) {
	action := blockop.Begin(c.d.operatorFW, nil)
	defer action.End()
	res, err := run(action)
	action.End()
	var invalid *blockop.InvalidRequestError
	switch {
	case errors.As(err, &invalid):
		return res, err
	case errors.Is(err, blockop.ErrUnavailable):
		return res, errors.New("firewall disabled in csm.yaml")
	case err != nil:
		return res, fmt.Errorf("%s %s: %w", verb, ip, err)
	}
	for _, failure := range res.Failures {
		csmlog.Warn("operator firewall change applied, but a record failed", "ip", res.IP, "err", failure)
	}
	return res, nil
}

// blockSuffix adds what the operator must know about a live block.
func blockSuffix(res blockop.Result) string {
	if warnings := res.Warnings(); len(warnings) > 0 {
		return " (warning: " + strings.Join(warnings, "; ") + ")"
	}
	return ""
}

// auditSuffix warns that a change is live but not logged yet.
func auditSuffix(pending firewall.PendingAudit, warning string) string {
	if pending {
		return " (warning: " + warning + ")"
	}
	return ""
}

func (c *ControlListener) handleFirewallBlock(argsRaw json.RawMessage) (any, error) {
	var args control.FirewallIPArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	reason := args.Reason
	if reason == "" {
		reason = "Blocked via CLI"
	}
	res, err := c.runOperatorAction("block", args.IP, func(a *blockop.Action) (blockop.Result, error) {
		return a.BlockAddress(blockop.BlockRequest{IP: args.IP, Reason: reason, Source: firewall.SourceCLI})
	})
	if err != nil {
		return nil, err
	}
	return control.FirewallAckResult{Message: fmt.Sprintf("Blocked %s - %s", args.IP, reason) + blockSuffix(res)}, nil
}

func (c *ControlListener) handleFirewallUnblock(argsRaw json.RawMessage) (any, error) {
	var args control.FirewallIPArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	res, err := c.runOperatorAction("unblock", args.IP, func(a *blockop.Action) (blockop.Result, error) {
		return a.UnblockAddress(blockop.UnblockRequest{IP: args.IP, Source: firewall.SourceCLI})
	})
	if err != nil {
		return nil, err
	}
	msg := fmt.Sprintf("Unblocked %s", args.IP)
	if warnings := res.Warnings(); len(warnings) > 0 {
		msg += " (" + strings.Join(warnings, "; ") + ")"
	}
	return control.FirewallAckResult{Message: msg}, nil
}

func (c *ControlListener) handleFirewallAllow(argsRaw json.RawMessage) (any, error) {
	var args control.FirewallIPArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	if net.ParseIP(args.IP) == nil {
		return nil, fmt.Errorf("invalid ip: %q", args.IP)
	}
	if c.d.fwEngine == nil {
		return nil, fmt.Errorf("firewall disabled in csm.yaml")
	}
	reason := args.Reason
	if reason == "" {
		reason = "Allowed via CLI"
	}
	var pending firewall.PendingAudit
	if err := pending.Settle(c.d.fwEngine.AllowIP(args.IP, reason, firewall.SourceCLI)); err != nil {
		return nil, fmt.Errorf("allow %s: %w", args.IP, err)
	}
	msg := fmt.Sprintf("Allowed %s - %s", args.IP, reason) + auditSuffix(pending, blockop.AuditPendingWarning)
	if cidr, covered := c.d.fwEngine.BlockedSubnetCovering(args.IP); covered {
		msg += fmt.Sprintf(" (WARNING: still dropped by blocked subnet %s; unblock the subnet for this allow to take effect)", cidr)
	}
	return control.FirewallAckResult{Message: msg}, nil
}

func (c *ControlListener) handleFirewallRemoveAllow(argsRaw json.RawMessage) (any, error) {
	var args control.FirewallIPArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	if net.ParseIP(args.IP) == nil {
		return nil, fmt.Errorf("invalid ip: %q", args.IP)
	}
	if c.d.fwEngine == nil {
		return nil, fmt.Errorf("firewall disabled in csm.yaml")
	}
	var pending firewall.PendingAudit
	if err := pending.Settle(c.d.fwEngine.RemoveAllowIP(args.IP)); err != nil {
		return nil, fmt.Errorf("remove-allow %s: %w", args.IP, err)
	}
	return control.FirewallAckResult{Message: fmt.Sprintf("Removed %s from allow list", args.IP) + auditSuffix(pending, blockop.AuditPendingWarning)}, nil
}

func (c *ControlListener) handleFirewallAllowPort(argsRaw json.RawMessage) (any, error) {
	var args control.FirewallPortArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	if net.ParseIP(args.IP) == nil {
		return nil, fmt.Errorf("invalid ip: %q", args.IP)
	}
	if args.Port <= 0 || args.Port > 65535 {
		return nil, fmt.Errorf("invalid port: %d", args.Port)
	}
	proto := args.Proto
	if proto == "" {
		proto = "tcp"
	}
	if proto != "tcp" && proto != "udp" {
		return nil, fmt.Errorf("invalid proto: %q (want tcp or udp)", args.Proto)
	}
	if c.d.fwEngine == nil {
		return nil, fmt.Errorf("firewall disabled in csm.yaml")
	}
	reason := args.Reason
	if reason == "" {
		reason = "Port-allowed via CLI"
	}
	var pending firewall.PendingAudit
	if err := pending.Settle(c.d.fwEngine.AllowIPPort(args.IP, args.Port, proto, reason, firewall.SourceCLI)); err != nil {
		return nil, fmt.Errorf("allow-port %s %s:%d: %w", args.IP, proto, args.Port, err)
	}
	return control.FirewallAckResult{
		Message: fmt.Sprintf("Saved allow for %s on %s:%d - %s; takes effect after firewall reload", args.IP, proto, args.Port, reason) + auditSuffix(pending, blockop.AuditPendingWarning),
	}, nil
}

func (c *ControlListener) handleFirewallRemovePort(argsRaw json.RawMessage) (any, error) {
	var args control.FirewallPortArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	if net.ParseIP(args.IP) == nil {
		return nil, fmt.Errorf("invalid ip: %q", args.IP)
	}
	if args.Port <= 0 || args.Port > 65535 {
		return nil, fmt.Errorf("invalid port: %d", args.Port)
	}
	proto := args.Proto
	if proto == "" {
		proto = "tcp"
	}
	if proto != "tcp" && proto != "udp" {
		return nil, fmt.Errorf("invalid proto: %q (want tcp or udp)", args.Proto)
	}
	if c.d.fwEngine == nil {
		return nil, fmt.Errorf("firewall disabled in csm.yaml")
	}
	var pending firewall.PendingAudit
	if err := pending.Settle(c.d.fwEngine.RemoveAllowIPPort(args.IP, args.Port, proto)); err != nil {
		return nil, fmt.Errorf("remove-port %s %s:%d: %w", args.IP, proto, args.Port, err)
	}
	return control.FirewallAckResult{
		Message: fmt.Sprintf("Saved port-allow removal for %s on %s:%d; takes effect after firewall reload", args.IP, proto, args.Port) + auditSuffix(pending, blockop.AuditPendingWarning),
	}, nil
}

func (c *ControlListener) handleFirewallTempBan(argsRaw json.RawMessage) (any, error) {
	var args control.FirewallIPArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	// Parse timeout FIRST so callers get a duration-parse error before
	// the engine-nil check (the unit test depends on this ordering).
	if args.Timeout == "" {
		return nil, fmt.Errorf("tempban requires timeout")
	}
	timeout, err := time.ParseDuration(args.Timeout)
	if err != nil {
		return nil, fmt.Errorf("parsing duration %q: %w", args.Timeout, err)
	}
	// The engine reads zero as permanent.
	if timeout <= 0 {
		return nil, fmt.Errorf("duration %q must be longer than zero", args.Timeout)
	}
	reason := args.Reason
	if reason == "" {
		reason = "Temp-banned via CLI"
	}
	res, err := c.runOperatorAction("tempban", args.IP, func(a *blockop.Action) (blockop.Result, error) {
		return a.BlockAddress(blockop.BlockRequest{IP: args.IP, Reason: reason, Source: firewall.SourceCLI, TTL: timeout})
	})
	if err != nil {
		return nil, err
	}
	return control.FirewallAckResult{Message: fmt.Sprintf("Temp-banned %s for %s - %s", args.IP, timeout, reason) + blockSuffix(res)}, nil
}

func (c *ControlListener) handleFirewallTempAllow(argsRaw json.RawMessage) (any, error) {
	var args control.FirewallIPArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	if args.Timeout == "" {
		return nil, fmt.Errorf("tempallow requires timeout")
	}
	timeout, err := time.ParseDuration(args.Timeout)
	if err != nil {
		return nil, fmt.Errorf("parsing duration %q: %w", args.Timeout, err)
	}
	// The engine reads zero as permanent.
	if timeout <= 0 {
		return nil, fmt.Errorf("duration %q must be longer than zero", args.Timeout)
	}
	if net.ParseIP(args.IP) == nil {
		return nil, fmt.Errorf("invalid ip: %q", args.IP)
	}
	if c.d.fwEngine == nil {
		return nil, fmt.Errorf("firewall disabled in csm.yaml")
	}
	reason := args.Reason
	if reason == "" {
		reason = "Temp-allowed via CLI"
	}
	var pending firewall.PendingAudit
	if err := pending.Settle(c.d.fwEngine.TempAllowIP(args.IP, reason, firewall.SourceCLI, timeout)); err != nil {
		return nil, fmt.Errorf("tempallow %s: %w", args.IP, err)
	}
	return control.FirewallAckResult{
		Message: fmt.Sprintf("Temp-allowed %s for %s - %s", args.IP, timeout, reason) + auditSuffix(pending, blockop.AuditPendingWarning),
	}, nil
}
