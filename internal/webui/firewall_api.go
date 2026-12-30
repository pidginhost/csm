package webui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/platform"
)

type firewallAllowView struct {
	IP     string `json:"ip"`
	Reason string `json:"reason"`
	Source string `json:"source"`
	// ExpiresAt is left out for a permanent rule.
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

type firewallPortAllowView struct {
	IP     string `json:"ip"`
	Port   int    `json:"port"`
	Proto  string `json:"proto"`
	Reason string `json:"reason"`
	Source string `json:"source"`
}

const cphulkFirewallCheckTimeout = 8 * time.Second

// cphulkFlushTimeout is a variable so tests can shorten it.
var cphulkFlushTimeout = 30 * time.Second

var firewallCheckCommandOutput = func(ctx context.Context, name string, args ...string) ([]byte, error) {
	// #nosec G204 -- command names are fixed by trusted call sites; HTTP input
	// is parsed as an IP and passed as an execve argument without shell expansion.
	return exec.CommandContext(ctx, name, args...).Output()
}

// apiFirewallStatus returns the firewall engine configuration and state summary.
func (s *Server) apiFirewallStatus(w http.ResponseWriter, _ *http.Request) {
	cfg := config.EffectiveFirewallConfig(s.liveCfg())
	state, err := firewall.LoadState(s.cfg.StatePath)
	if err != nil {
		writeJSONError(w, "firewall state unavailable (corrupt state file)", http.StatusInternalServerError)
		return
	}
	now := time.Now()

	blockedPermanent := 0
	blockedTemporary := 0
	for _, entry := range state.Blocked {
		if entry.ExpiresAt.IsZero() {
			blockedPermanent++
			continue
		}
		if now.Before(entry.ExpiresAt) {
			blockedTemporary++
		}
	}

	allowPermanent := 0
	allowTemporary := 0
	for _, entry := range state.Allowed {
		if entry.ExpiresAt.IsZero() {
			allowPermanent++
			continue
		}
		if now.Before(entry.ExpiresAt) {
			allowTemporary++
		}
	}

	portAllowCount := len(state.PortAllowed)
	for _, rule := range cfg.TCPInAllow {
		portAllowCount += len(rule.Sources)
	}

	result := map[string]interface{}{
		"enabled":              cfg.Enabled,
		"ipv6":                 cfg.IPv6,
		"tcp_in":               cfg.TCPIn,
		"tcp_out":              cfg.TCPOut,
		"udp_in":               cfg.UDPIn,
		"udp_out":              cfg.UDPOut,
		"restricted_tcp":       cfg.RestrictedTCP,
		"passive_ftp":          [2]int{cfg.PassiveFTPStart, cfg.PassiveFTPEnd},
		"conn_rate_limit":      cfg.ConnRateLimit,
		"conn_limit":           cfg.ConnLimit,
		"syn_flood_protection": cfg.SYNFloodProtection,
		"udp_flood":            cfg.UDPFlood,
		"smtp_block":           cfg.SMTPBlock,
		"log_dropped":          cfg.LogDropped,
		"deny_ip_limit":        cfg.DenyIPLimit,
		"blocked_count":        blockedPermanent + blockedTemporary,
		"blocked_net_count":    len(state.BlockedNet),
		"blocked_permanent":    blockedPermanent,
		"blocked_temporary":    blockedTemporary,
		"allowed_count":        allowPermanent + allowTemporary,
		"allow_permanent":      allowPermanent,
		"allow_temporary":      allowTemporary,
		"port_allow_count":     portAllowCount,
		"infra_ips":            cfg.InfraIPs,
		"infra_count":          len(cfg.InfraIPs),
		"port_flood_rules":     len(cfg.PortFlood),
		"country_block":        cfg.CountryBlock,
		"dyndns_hosts":         cfg.DynDNSHosts,
	}
	writeJSON(w, result)
}

// apiFirewallAllowed returns active firewall allow rules and port exceptions.
func (s *Server) apiFirewallAllowed(w http.ResponseWriter, _ *http.Request) {
	state, err := firewall.LoadState(s.cfg.StatePath)
	if err != nil {
		writeJSONError(w, "firewall state unavailable (corrupt state file)", http.StatusInternalServerError)
		return
	}
	now := time.Now()

	allowed := make([]firewallAllowView, 0, len(state.Allowed))
	for _, entry := range state.Allowed {
		if !entry.ExpiresAt.IsZero() && !now.Before(entry.ExpiresAt) {
			continue
		}
		view := firewallAllowView{
			IP:        entry.IP,
			Reason:    entry.Reason,
			Source:    entry.Source,
			ExpiresAt: entry.ExpiresAt.UTC(),
		}
		if view.Source == "" {
			view.Source = firewall.InferProvenance("allow", entry.Reason)
		}
		allowed = append(allowed, view)
	}
	sort.Slice(allowed, func(i, j int) bool {
		return allowed[i].IP < allowed[j].IP
	})

	portAllowed := make([]firewallPortAllowView, 0, len(state.PortAllowed))
	for _, entry := range state.PortAllowed {
		portAllowed = append(portAllowed, firewallPortAllowView{
			IP:     entry.IP,
			Port:   entry.Port,
			Proto:  entry.Proto,
			Reason: entry.Reason,
			Source: entry.Source,
		})
		if portAllowed[len(portAllowed)-1].Source == "" {
			portAllowed[len(portAllowed)-1].Source = firewall.InferProvenance("allow_port", entry.Reason)
		}
	}
	// Ports opened from config are exceptions too; state holds only the
	// ones added with `csm firewall allow-port`.
	for _, rule := range config.EffectiveFirewallConfig(s.liveCfg()).TCPInAllow {
		for _, source := range rule.Sources {
			portAllowed = append(portAllowed, firewallPortAllowView{
				IP:     source,
				Port:   rule.Port,
				Proto:  "tcp",
				Reason: "Declared in firewall.tcp_in_allow",
				Source: firewall.SourceConfig,
			})
		}
	}
	sort.Slice(portAllowed, func(i, j int) bool {
		if portAllowed[i].IP != portAllowed[j].IP {
			return portAllowed[i].IP < portAllowed[j].IP
		}
		if portAllowed[i].Port != portAllowed[j].Port {
			return portAllowed[i].Port < portAllowed[j].Port
		}
		return portAllowed[i].Proto < portAllowed[j].Proto
	})

	writeJSON(w, map[string]interface{}{
		"allowed":      allowed,
		"port_allowed": portAllowed,
	})
}

// apiFirewallAllowIP adds a firewall allow rule, temporary when duration > 0.
func (s *Server) apiFirewallAllowIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		IP       string `json:"ip"`
		Reason   string `json:"reason"`
		Duration string `json:"duration"`
	}
	if err := decodeJSONBodyLimited(w, r, 64*1024, &req); err != nil || req.IP == "" {
		writeJSONError(w, "IP is required", http.StatusBadRequest)
		return
	}
	parsedIP, err := parseAllowIP(req.IP)
	if err != nil {
		writeJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Audit, incident and threat records key on the canonical spelling.
	req.IP = parsedIP.String()
	if req.Reason == "" {
		req.Reason = "Allowed via CSM Web UI"
	}

	dur, err := parseDuration(req.Duration)
	if err != nil {
		writeJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}
	unlock := s.lockThreatActions()
	defer unlock()
	detail := "permanent allow: " + req.Reason
	var pending firewall.PendingAudit
	if dur > 0 {
		allower, ok := s.blocker.(ipTempAllower)
		if !ok || allower == nil {
			unlock()
			writeJSONError(w, "Firewall allow rules are not available", http.StatusServiceUnavailable)
			return
		}
		err = pending.Settle(allower.TempAllowIP(req.IP, req.Reason, firewall.SourceWebUI, dur))
		detail = fmt.Sprintf("temporary allow %s: %s", dur, req.Reason)
	} else {
		allower, ok := s.blocker.(ipAllower)
		if !ok || allower == nil {
			unlock()
			writeJSONError(w, "Firewall allow rules are not available", http.StatusServiceUnavailable)
			return
		}
		err = pending.Settle(allower.AllowIP(req.IP, req.Reason, firewall.SourceWebUI))
	}
	if err != nil {
		unlock()
		writeJSONError(w, fmt.Sprintf("Allow failed: %v", err), http.StatusInternalServerError)
		return
	}
	undoErr := invalidateIPUndo(req.IP)
	unlock()
	logRecordFailures(undoErr)
	s.auditLog(r, "firewall_allow", req.IP, detail)
	writeOK(w, withAuditWarning(map[string]interface{}{"ip": req.IP, "temporary": dur > 0}, pending))
}

// apiFirewallRemoveAllow removes a firewall allow rule.
func (s *Server) apiFirewallRemoveAllow(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		IP string `json:"ip"`
	}
	if err := decodeJSONBodyLimited(w, r, 64*1024, &req); err != nil || req.IP == "" {
		writeJSONError(w, "IP is required", http.StatusBadRequest)
		return
	}
	parsedIP, err := parseRecordedIP(req.IP)
	if err != nil {
		writeJSONError(w, fmt.Sprintf("invalid IP address: %s", req.IP), http.StatusBadRequest)
		return
	}
	// Audit, incident and threat records key on the canonical spelling.
	req.IP = parsedIP.String()

	unlock := s.lockThreatActions()
	defer unlock()
	allower, ok := s.blocker.(allowRemover)
	if !ok || allower == nil {
		unlock()
		writeJSONError(w, "Firewall allow rules are not available", http.StatusServiceUnavailable)
		return
	}
	var pending firewall.PendingAudit
	if err := pending.Settle(allower.RemoveAllowIP(req.IP)); err != nil {
		unlock()
		writeJSONError(w, fmt.Sprintf("Remove failed: %v", err), http.StatusInternalServerError)
		return
	}
	undoErr := invalidateIPUndo(req.IP)
	unlock()
	logRecordFailures(undoErr)
	s.auditLog(r, "firewall_remove_allow", req.IP, "removed allow rule")
	writeOK(w, withAuditWarning(map[string]interface{}{"ip": req.IP}, pending))
}

// withAuditWarning tells the page that a change is live but not logged yet.
func withAuditWarning(fields map[string]interface{}, pending firewall.PendingAudit) map[string]interface{} {
	if pending {
		fields["warning"] = blockop.AuditPendingWarning
	}
	return fields
}

// A later step can fail after a firewall change took effect.
func writeFirewallActionError(w http.ResponseWriter, message string, pending firewall.PendingAudit) {
	writeJSONStatus(w, http.StatusInternalServerError, withAuditWarning(map[string]interface{}{"error": message}, pending))
}

// auditDurationLabel matches the compact lifetime shown by CSM.formatDuration.
func auditDurationLabel(seconds int64) string {
	units := [...]struct {
		size  int64
		label string
	}{{86400, "d"}, {3600, "h"}, {60, "m"}, {1, "s"}}
	for i, unit := range units {
		if n := seconds / unit.size; n > 0 {
			label := fmt.Sprintf("%d%s", n, unit.label)
			if i+1 < len(units) {
				next := units[i+1] // #nosec G602 -- guarded by i+1 < len(units) on a fixed array
				if rest := seconds % unit.size / next.size; rest > 0 {
					label += fmt.Sprintf(" %d%s", rest, next.label)
				}
			}
			return label
		}
	}
	return "0s"
}

// apiFirewallAudit returns recent firewall audit log entries.
func (s *Server) apiFirewallAudit(w http.ResponseWriter, r *http.Request) {
	limit := queryInt(r, "limit", 100)

	// Filters apply to the whole log and the limit to what they matched, so a
	// search reaches entries older than the newest page.
	entries := firewall.ReadAuditLog(s.cfg.StatePath, 0)

	type auditView struct {
		Timestamp time.Time `json:"timestamp"`
		Action    string    `json:"action"`
		IP        string    `json:"ip"`
		Reason    string    `json:"reason"`
		Source    string    `json:"source"`
		// DurationSeconds is the block or allow lifetime; left out when
		// the action had none.
		DurationSeconds float64 `json:"duration_seconds,omitempty"`
	}

	search := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("search")))
	actionFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("action")))
	sourceFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("source")))

	var result []auditView
	for _, e := range entries {
		source := e.Source
		if source == "" {
			source = firewall.InferProvenance(e.Action, e.Reason)
		}
		if actionFilter != "" && strings.ToLower(e.Action) != actionFilter {
			continue
		}
		if sourceFilter != "" && strings.ToLower(source) != sourceFilter {
			continue
		}
		seconds, hasDuration := durationSeconds(e.Duration)
		if search != "" {
			label := ""
			if hasDuration && seconds > 0 {
				label = auditDurationLabel(int64(seconds))
			}
			// The page shows "deny_subnet" as "deny subnet", "web_ui" as
			// "Web UI" and "auto_response" as "Auto-response"; match those too.
			haystack := strings.ToLower(strings.Join([]string{
				e.Action, strings.ReplaceAll(e.Action, "_", " "),
				e.IP, e.Reason, e.Duration, label,
				source, strings.ReplaceAll(source, "_", " "), strings.ReplaceAll(source, "_", "-"),
			}, " "))
			if !strings.Contains(haystack, search) {
				continue
			}
		}
		view := auditView{
			Timestamp: e.Timestamp.UTC(),
			Action:    e.Action,
			IP:        e.IP,
			Reason:    e.Reason,
			Source:    source,
		}
		// The log stores the lifetime as Go duration text such as "24h0m0s".
		if hasDuration {
			view.DurationSeconds = seconds
		}
		result = append(result, view)
	}
	if limit == 0 {
		writeAll(w, result)
		return
	}
	// The newest entries are last in the log.
	total := len(result)
	if total > limit {
		result = result[total-limit:]
	}
	writeCapped(w, result, total, limit, nil)
}

// apiFirewallSubnets returns currently blocked subnets.
func (s *Server) apiFirewallSubnets(w http.ResponseWriter, _ *http.Request) {
	state, err := firewall.LoadState(s.cfg.StatePath)
	if err != nil {
		writeJSONError(w, "firewall state unavailable (corrupt state file)", http.StatusInternalServerError)
		return
	}

	type subnetView struct {
		CIDR      string    `json:"cidr"`
		Reason    string    `json:"reason"`
		Source    string    `json:"source"`
		BlockedAt time.Time `json:"blocked_at,omitzero"`
		// ExpiresAt is left out for a permanent block.
		ExpiresAt time.Time `json:"expires_at,omitzero"`
	}

	var result []subnetView
	for _, sn := range state.BlockedNet {
		v := subnetView{
			CIDR:      sn.CIDR,
			Reason:    sn.Reason,
			Source:    sn.Source,
			BlockedAt: sn.BlockedAt.UTC(),
			ExpiresAt: sn.ExpiresAt.UTC(),
		}
		if v.Source == "" {
			v.Source = firewall.InferProvenance("block_subnet", sn.Reason)
		}
		result = append(result, v)
	}
	writeAll(w, result)
}

// apiFirewallDenySubnet blocks a subnet via the firewall engine.
func (s *Server) apiFirewallDenySubnet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		CIDR     string `json:"cidr"`
		Reason   string `json:"reason"`
		Duration string `json:"duration"`
	}
	if err := decodeJSONBodyLimited(w, r, 64*1024, &req); err != nil || req.CIDR == "" {
		writeJSONError(w, "CIDR is required", http.StatusBadRequest)
		return
	}
	if _, err := validateCIDR(req.CIDR); err != nil {
		writeJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Reason == "" {
		req.Reason = "Blocked via CSM Web UI"
	}

	dur, err := parseDuration(req.Duration)
	if err != nil {
		writeJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}

	sb, ok := s.blocker.(subnetBlocker)
	if !ok || sb == nil {
		writeJSONError(w, "Firewall engine not available", http.StatusServiceUnavailable)
		return
	}

	var pending firewall.PendingAudit
	if err := pending.Settle(sb.BlockSubnetRequest(firewall.ActionRequest{Target: req.CIDR, Reason: req.Reason, TTL: dur, Source: firewall.SourceWebUI}, nil)); err != nil {
		writeJSONError(w, fmt.Sprintf("Block failed: %v", err), http.StatusInternalServerError)
		return
	}
	lifetime := "permanent"
	if dur > 0 {
		lifetime = dur.String()
	}
	s.auditLog(r, "firewall_deny_subnet", req.CIDR, lifetime+": "+req.Reason)
	writeOK(w, withAuditWarning(map[string]interface{}{"cidr": req.CIDR}, pending))
}

// apiFirewallRemoveSubnet removes a subnet block.
func (s *Server) apiFirewallRemoveSubnet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		CIDR string `json:"cidr"`
	}
	if err := decodeJSONBodyLimited(w, r, 64*1024, &req); err != nil || req.CIDR == "" {
		writeJSONError(w, "CIDR is required", http.StatusBadRequest)
		return
	}
	if _, _, err := net.ParseCIDR(req.CIDR); err != nil {
		writeJSONError(w, "Invalid CIDR notation", http.StatusBadRequest)
		return
	}

	sb, ok := s.blocker.(subnetUnblocker)
	if !ok || sb == nil {
		writeJSONError(w, "Firewall engine not available", http.StatusServiceUnavailable)
		return
	}

	var pending firewall.PendingAudit
	if err := pending.Settle(sb.UnblockSubnet(req.CIDR)); err != nil {
		writeJSONError(w, fmt.Sprintf("Remove failed: %v", err), http.StatusInternalServerError)
		return
	}
	s.auditLog(r, "firewall_remove_subnet", req.CIDR, "removed subnet block")
	writeOK(w, withAuditWarning(map[string]interface{}{"cidr": req.CIDR}, pending))
}

// apiFirewallFlush clears all blocked IPs.
func (s *Server) apiFirewallFlush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	fb, ok := s.blocker.(blockFlusher)
	if !ok || fb == nil {
		writeJSONError(w, "Firewall engine not available", http.StatusServiceUnavailable)
		return
	}

	unlock := s.lockThreatActions()
	defer unlock()
	result, err := checks.FlushAutoBlockState(s.cfg.StatePath, fb.FlushBlocked)
	unlock()
	if result.SnapshotErr != nil {
		csmlog.Warn("web firewall flush could not snapshot persisted blocks", "err", result.SnapshotErr)
	}
	if err != nil {
		if result.Flushed {
			writeFirewallActionError(w, fmt.Sprintf("Firewall flushed but auto-block cleanup failed: %v", err), result.AuditPending)
		} else {
			writeJSONError(w, fmt.Sprintf("Flush failed: %v", err), http.StatusInternalServerError)
		}
		return
	}
	s.auditLog(r, "firewall_flush", "blocked set", fmt.Sprintf("flushed: %v", result.Flushed))
	writeOK(w, withAuditWarning(map[string]interface{}{}, result.AuditPending))
}

// apiFirewallFlushCphulk clears cPHulk login history for one IP without touching firewall state.
func (s *Server) apiFirewallFlushCphulk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		IP string `json:"ip"`
	}
	if err := decodeJSONBodyLimited(w, r, 64*1024, &req); err != nil || req.IP == "" {
		writeJSONError(w, "IP is required", http.StatusBadRequest)
		return
	}
	parsedIP, err := parseRecordedIP(req.IP)
	if err != nil {
		writeJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Audit, incident and threat records key on the canonical spelling.
	req.IP = parsedIP.String()

	if err := flushCphulk(req.IP); err != nil {
		writeJSONError(w, "Could not clear cPHulk login history: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.auditLog(r, "cphulk_clear", req.IP, "cleared cPHulk login history")
	writeOK(w, map[string]interface{}{"ip": req.IP})
}

// apiFirewallCheck checks if an IP is blocked in CSM or cphulk.
// GET /api/v1/firewall/check?ip=1.2.3.4
// phclient calls this route and reads success, permanent, temporary and
// cphulk (the cpanel-service shape it replaced), so the body keeps
// "success": true next to the fields; it is a deprecated alias:
//
//	{"success": true, "ip": "1.2.3.4", "permanent": "reason or null", "temporary": "reason or null", "cphulk": true/false}
//
// Failures are error statuses like every other route; phclient treats any
// non-2xx as a failed call.
func (s *Server) apiFirewallCheck(w http.ResponseWriter, r *http.Request) {
	ip := r.URL.Query().Get("ip")
	if ip == "" || net.ParseIP(ip) == nil {
		writeJSONError(w, "The ip is not valid or it was not set.", http.StatusBadRequest)
		return
	}

	result := map[string]interface{}{
		"success":   true,
		"ip":        ip,
		"permanent": nil,
		"temporary": nil,
		"cphulk":    false,
	}

	// Check CSM firewall state
	state, err := firewall.LoadState(s.cfg.StatePath)
	if err != nil {
		// A corrupt state file means we cannot tell whether the IP is
		// blocked; report failure rather than a misleading "not blocked".
		writeJSONError(w, "Firewall state unavailable", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	// Compare as parsed addresses: an IPv6 block saved in one spelling
	// must be found when queried in another.
	queried := net.ParseIP(ip)
	var tempUntil time.Time
	for _, b := range state.Blocked {
		if entryIP := net.ParseIP(b.IP); entryIP != nil && entryIP.Equal(queried) {
			if b.ExpiresAt.IsZero() {
				result["permanent"] = b.Reason
			} else if now.Before(b.ExpiresAt) {
				// temporary keeps its text form for existing callers;
				// expires_at is the instant.
				result["temporary"] = fmt.Sprintf("%s (expires in %s)", b.Reason,
					time.Until(b.ExpiresAt).Truncate(time.Minute))
				result["expires_at"] = b.ExpiresAt.UTC()
				tempUntil = b.ExpiresAt
			}
		}
	}

	// A covering subnet fills only an empty slot, so the address's own
	// block reason stays visible. A temporary subnet that outlasts the
	// current temporary block is appended, since the drop lasts until then.
	for _, sn := range state.BlockedNet {
		_, network, err := net.ParseCIDR(sn.CIDR)
		if err != nil || !network.Contains(queried) {
			continue
		}
		text := fmt.Sprintf("Subnet block: %s - %s", sn.CIDR, sn.Reason)
		if sn.ExpiresAt.IsZero() {
			if result["permanent"] == nil {
				result["permanent"] = text
			}
		} else if sn.ExpiresAt.After(tempUntil) {
			text = fmt.Sprintf("%s (expires in %s)", text, time.Until(sn.ExpiresAt).Truncate(time.Minute))
			if prev, ok := result["temporary"].(string); ok {
				text = prev + "; " + text
			}
			result["temporary"] = text
			result["expires_at"] = sn.ExpiresAt.UTC()
			tempUntil = sn.ExpiresAt
		}
	}

	// Check cphulk (cPanel brute force detector) - read-only check.
	if platform.Detect().IsCPanel() && cphulkTempBanContainsIP(r.Context(), ip) {
		result["cphulk"] = true
	} else {
		cphulkOut, cphulkErr := runFirewallCheckCommand(r.Context(), "whmapi1", "read_cphulk_records",
			"list_name=black", "--output=json")
		if cphulkErr == nil && cphulkBlocksIP(cphulkOut, ip) {
			result["cphulk"] = true
		}
	}

	writeJSON(w, result)
}

// cphulkBlocksIP scopes the match to cPHulk record IP fields. A raw token
// search would still match unrelated strings such as operator notes.
func cphulkBlocksIP(jsonOut []byte, ip string) bool {
	if ip == "" {
		return false
	}
	var payload struct {
		Data struct {
			Records []map[string]json.RawMessage `json:"records"`
		} `json:"data"`
	}
	if err := json.Unmarshal(jsonOut, &payload); err != nil {
		return false
	}
	for _, record := range payload.Data.Records {
		for key, raw := range record {
			if !isCphulkRecordIPField(key) {
				continue
			}
			var value string
			if err := json.Unmarshal(raw, &value); err != nil {
				continue
			}
			if value == ip {
				return true
			}
		}
	}
	return false
}

func isCphulkRecordIPField(key string) bool {
	switch strings.ToLower(key) {
	case "ip", "ip_address":
		return true
	default:
		return false
	}
}

func runFirewallCheckCommand(parent context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, cphulkFirewallCheckTimeout)
	defer cancel()
	return firewallCheckCommandOutput(ctx, name, args...)
}

// cPHulk brute-force temp bans live in the cphulk-TempBan nftables set, not in
// read_cphulk_records, so ask nftables for exact element membership instead of
// scanning a textual set dump where one IP could match unrelated text.
func cphulkTempBanContainsIP(parent context.Context, ip string) bool {
	lookupIP, ok := cphulkTempBanLookupIP(ip)
	if !ok {
		return false
	}
	_, err := runFirewallCheckCommand(parent, "nft", "get", "element",
		"inet", "filter", "cphulk-TempBan", "{", lookupIP, "}")
	return err == nil
}

func cphulkTempBanLookupIP(ip string) (string, bool) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return "", false
	}
	if ip4 := parsed.To4(); ip4 != nil {
		return net.IP(ip4).String(), true
	}
	return parsed.String(), true
}

// apiFirewallUnban unblocks an IP from CSM + cphulk in one call.
// POST /api/v1/firewall/unban  body: {"ip": "1.2.3.4"}
func (s *Server) apiFirewallUnban(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		IP string `json:"ip"`
	}
	if err := decodeJSONBodyLimited(w, r, 64*1024, &req); err != nil || req.IP == "" {
		writeJSONError(w, "The ip is not valid or it was not set.", http.StatusBadRequest)
		return
	}
	parsedIP, err := parseRecordedIP(req.IP)
	if err != nil {
		writeJSONError(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Audit, incident and threat records key on the canonical spelling.
	req.IP = parsedIP.String()

	// 1. Unblock from CSM firewall (individual IP). An unban-scope token is
	// a hosting panel's self-service unban: it lifts the block but keeps the
	// address's mail failure history, so renewed spraying is blocked again.
	// Only an admin credential makes this an operator release.
	admin := s.adminCredential(r)
	action := s.beginOperatorAction()
	defer action.End()
	res, err := action.UnblockAddress(blockop.UnblockRequest{IP: req.IP, Source: firewall.SourceWebUI, SelfService: !admin})
	switch {
	case errors.Is(err, blockop.ErrUnavailable):
		// Nothing is blocked while the firewall is off; the stale automatic
		// record still goes.
		if cleanupErr := checks.RemoveAutoBlockThreatRow(req.IP, nil); cleanupErr != nil {
			res.Failures = append(res.Failures, fmt.Errorf("drop automatic threat record of %s: %w", req.IP, cleanupErr))
		}
	case errors.Is(err, blockop.ErrSelfServiceUnsupported):
		action.End()
		writeJSONError(w, "Self-service unban is not supported", http.StatusNotImplemented)
		return
	case err != nil:
		action.End()
		writeJSONError(w, "Failed to unblock IP: "+err.Error(), http.StatusInternalServerError)
		return
	}
	subnetFailure := func(message string, status int) {
		action.End()
		logRecordFailures(res.Failures...)
		if res.AuditPending {
			message = "IP unblocked. A release audit record is pending. " + message
		}
		writeJSONError(w, message, status)
	}

	// 2. Also remove covering subnet blocks that CSM added automatically:
	// a legacy automatic row, or a range admission applied and confirmed.
	// A subnet an operator blocked, or whose automatic ownership is
	// unproven, stays: one address's unban must not reopen it, whoever
	// asks. An unconfirmed admission range stays for its owner to settle.
	// A self-service unban keeps a confirmed admission range too: it stands
	// in for the member blocks it replaced.
	var removed, kept, released []string
	for _, sn := range s.unbanSubnetRows() {
		_, network, err := net.ParseCIDR(sn.CIDR)
		if err != nil || !network.Contains(parsedIP) {
			continue
		}
		if !sn.ConfirmedAutomatic() || (sn.ActionID != "" && !admin) {
			if !slices.Contains(kept, sn.CIDR) {
				kept = append(kept, sn.CIDR)
			}
			continue
		}
		sb, ok := s.blocker.(conditionalSubnetUnblocker)
		if !ok {
			subnetFailure("Safe subnet removal is not supported: "+sn.CIDR, http.StatusNotImplemented)
			return
		}
		if err := res.AuditPending.Settle(sb.UnblockSubnetIfUnchanged(sn)); err != nil {
			message := "Failed to remove subnet " + sn.CIDR + ": " + err.Error()
			if errors.Is(err, firewall.ErrBlockChanged) {
				message = "Subnet " + sn.CIDR + " changed during unban"
				if !res.AuditPending {
					message += "; retry the request"
				}
			}
			subnetFailure(message, http.StatusInternalServerError)
			return
		}
		removed = append(removed, sn.CIDR)
	}
	action.End()
	logRecordFailures(res.Failures...)
	// Removing a row does not lift the range if a sibling still holds it.
	for _, cidr := range removed {
		if !slices.Contains(kept, cidr) && !slices.Contains(released, cidr) {
			released = append(released, cidr)
		}
	}

	// "success" is the deprecated alias phclient reads; see apiFirewallCheck.
	result := map[string]interface{}{"ok": true, "success": true, "ip": req.IP}
	details := "unblock, clear auto-block state, flush cPHulk"
	if res.AuditPending {
		result["warning"] = blockop.AuditPendingWarning
	}
	if len(released) > 0 {
		result["subnet_removed"], result["subnets_removed"] = released[0], released
	}
	if len(kept) > 0 {
		result["subnet_kept"], result["subnets_kept"] = kept[0], kept
	}
	for _, cidr := range released {
		details += ", removed subnet " + cidr
	}
	for _, cidr := range kept {
		details += ", kept subnet " + cidr
	}
	s.auditLog(r, "firewall_unban", req.IP, details)
	_ = flushCphulk(req.IP) // best effort: the unblock is what was asked
	writeJSON(w, result)
}

// The live engine applies its lease clock and pending recovery marks. A
// file-only view has neither and can report a range the engine has retired.
func (s *Server) unbanSubnetRows() []firewall.SubnetEntry {
	if reader, ok := s.blocker.(subnetReader); ok {
		return reader.BlockedSubnets()
	}
	state, err := firewall.LoadState(s.cfg.StatePath)
	if err != nil {
		// The IP release already succeeded. Skip the offline subnet sweep.
		return nil
	}
	return state.BlockedNet
}
