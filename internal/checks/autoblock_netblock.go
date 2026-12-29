package checks

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
)

const netblockHistoryFile = "netblock_history.json"

// netblockHistoryPruneEvery bounds how often aged entries are rewritten out of
// the history file. Counting ignores them either way, and the file would
// otherwise be rewritten on nearly every cycle as entries cross the window.
const netblockHistoryPruneEvery = time.Hour

// netblockHistory remembers when each address was last seen blocked, so a
// subnet that rotates through addresses one block at a time still reaches
// the netblock threshold. Subnets records when each subnet was last blocked:
// only offenders seen after that count toward the next subnet block.
type netblockHistory struct {
	IPs     map[string]time.Time `json:"ips"`
	Active  map[string]bool      `json:"active"`
	Subnets map[string]time.Time `json:"subnets,omitempty"`
	// Spray marks the IPv4 addresses in IPs whose only evidence is a mail
	// spray block. They never block a customer's /24 on their own.
	Spray map[string]bool `json:"spray,omitempty"`
	// A replay of an applied admission range can arrive while the firewall
	// still holds it, even after its offenders leave the counting window.
	AdmissionUntil map[string]time.Time `json:"admission_until,omitempty"`
	PrunedAt       time.Time            `json:"pruned_at,omitempty"`
}

func loadNetblockHistory(statePath string) (*netblockHistory, error) {
	h := &netblockHistory{}
	path := filepath.Join(statePath, netblockHistoryFile)
	data, err := osFS.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if err == nil {
		if err := json.Unmarshal(data, h); err != nil {
			return nil, fmt.Errorf("decode %s: %w", path, err)
		}
	}
	if h.IPs == nil {
		h.IPs = make(map[string]time.Time)
	}
	if h.Subnets == nil {
		h.Subnets = make(map[string]time.Time)
	}
	// Older trackers could contribute several spellings of the same address.
	for raw, at := range h.IPs {
		if ip := canonicalBlockIP(raw); ip != raw {
			if prev, found := h.IPs[ip]; !found || at.After(prev) {
				h.IPs[ip] = at
			}
			delete(h.IPs, raw)
		}
	}
	for raw, active := range h.Active {
		if ip := canonicalBlockIP(raw); ip != raw {
			h.Active[ip] = h.Active[ip] || active
			delete(h.Active, raw)
		}
	}
	return h, nil
}

func (h *netblockHistory) forget(ip string) {
	delete(h.IPs, ip)
	delete(h.Active, ip)
	delete(h.Spray, ip)
}

func saveNetblockHistory(statePath string, h *netblockHistory) error {
	path := filepath.Join(statePath, netblockHistoryFile)
	if err := atomicio.AtomicWriteJSON(path, 0o600, h); err != nil {
		return fmt.Errorf("persist %s: %w", path, err)
	}
	return nil
}

// ForgetNetblockHistory serializes the operator's firewall/database mutation
// and history removal with auto-block cycles. clear may be nil for history-only
// cleanup. Return false to keep history when a release was refused.
// The callback must not call another auto-block state operation.
func ForgetNetblockHistory(statePath, ip string, clear func() bool) error {
	work := autoBlockQueues.acquire()
	defer work.finish()
	work.progress()
	if clear != nil && !clear() {
		work.complete()
		return nil
	}
	h, err := loadNetblockHistory(statePath)
	if err == nil {
		ip = canonicalBlockIP(ip)
		if _, ok := h.IPs[ip]; ok {
			h.forget(ip)
			err = saveNetblockHistory(statePath, h)
		}
	}
	work.observe(err)
	work.complete()
	return err
}

// netblockWindow resolves the legacy counting window. It keeps the configured
// value; only admission clamps it to its history (config.NetBlockWindowDuration).
// Load fills the default and validation rejects anything unparseable, so the
// fallback only covers a Config assembled in code.
func netblockWindow(cfg *config.Config) time.Duration {
	return parseExpiryWithDefault(cfg.AutoResponse.NetBlockWindow, config.DefaultNetBlockWindow)
}

// NetBlockThreshold is the configured netblock threshold. Load fills the
// default and validation rejects anything lower, so the fallback only
// covers a Config assembled in code.
func NetBlockThreshold(cfg *config.Config) int {
	if cfg.AutoResponse.NetBlockThreshold < config.MinBlockEscalationCount {
		return config.DefaultNetBlockThreshold
	}
	return cfg.AutoResponse.NetBlockThreshold
}

// reconcileBlockRows checks ownership against the current firewall rows.
// The returned rows include untracked blocks for subnet escalation only.
func reconcileBlockRows(cfg *config.Config, blocker IPBlocker, state *blockState, claims *centralBlocks, live firewall.LiveBlockedSnapshot, useLive bool, pending map[string]bool, progress func()) ([]blockedIP, error) {
	var entries []firewall.BlockedEntry
	var err error
	if lister, ok := blocker.(interface {
		BlockedEntries() ([]firewall.BlockedEntry, error)
	}); ok && (cfg.AutoResponse.NetBlock || len(claims.IPs) != 0) {
		progress()
		entries, err = lister.BlockedEntries()
	}
	if err != nil {
		claims.prune(state, autoBlockNow())
		return state.IPs, err
	}
	byIP := make(map[string]firewall.BlockedEntry, len(entries))
	for _, entry := range entries {
		entry.IP = normalizeBlockIP(entry.IP)
		byIP[entry.IP] = entry
	}
	replaced := claims.dropReplacements(state, byIP)
	// Check replacements before pruning, even when the central lease expired.
	for ip, row := range claims.prune(state, autoBlockNow()) {
		c := claims.IPs[ip]
		if c.Admission && c.Local != nil {
			claims.settleLocalBlock(cfg, blocker, row, c, c.Local.Cause, nil, progress)
		}
	}
	if len(entries) == 0 {
		return state.IPs, nil
	}
	claims.reconcileAdmission(cfg, blocker, state.IPs, byIP, pending, progress)
	if !cfg.AutoResponse.NetBlock {
		return nil, nil
	}
	tracked := state.IPs
	rows := make([]blockedIP, 0, len(tracked)+len(entries))
	seen := make(map[string]bool, len(tracked))
	for _, row := range tracked {
		row.IP = normalizeBlockIP(row.IP)
		if entry, found := byIP[row.IP]; found {
			if row.LoginSpray != entry.LoginSpray {
				// A replacement block cannot inherit the old spray finding.
				row.FindingID = ""
				row.BlockedAt, row.ExpiresAt = entry.BlockedAt, entry.ExpiresAt
			}
			row.LoginSpray = entry.LoginSpray
		}
		// The tracker keeps admission's delivery identity, but the subnet
		// window starts with the local claim.
		if c := claims.IPs[row.IP]; c.Admission && c.settled && row.BlockedAt.Equal(c.BlockedAt) {
			row.BlockedAt = c.Local.At
		}
		rows = append(rows, row)
		seen[row.IP] = true
	}
	for _, entry := range byIP {
		// A replacement has its own block time and no inherited finding.
		// Saved metadata cannot revive a block absent from the kernel.
		if (entry.LoginSpray || replaced[entry.IP]) && !seen[entry.IP] && blockedLiveOrCached(blocker, live, useLive, entry.IP) {
			rows = append(rows, blockedIP{IP: entry.IP, BlockedAt: entry.BlockedAt, ExpiresAt: entry.ExpiresAt, LoginSpray: entry.LoginSpray})
		}
	}
	return rows, nil
}

func (claims *centralBlocks) reconcileAdmission(cfg *config.Config, blocker IPBlocker, tracked []blockedIP, byIP map[string]firewall.BlockedEntry, pending map[string]bool, progress func()) {
	reader, ok := getResponseAdmission().(interface {
		AdmissionBlockOwnership(map[string]firewall.BlockedEntry, map[string]bool, map[string]bool) error
	})
	if !ok {
		return
	}
	// Read ownership for actions awaiting delivery and for recorded central
	// actions whose candidate a later local arrival may have claimed.
	actions := make(map[string]firewall.BlockedEntry)
	for ip, e := range byIP {
		if e.ActionID != "" && !e.Automatic {
			actions[ip] = e
		}
	}
	for _, row := range tracked {
		ip := normalizeBlockIP(row.IP)
		if e, ok := actions[ip]; ok && !claims.IPs[ip].Admission && row.BlockedAt.Equal(e.BlockedAt) && row.ExpiresAt.Equal(e.ExpiresAt) {
			delete(actions, ip)
		}
	}
	if len(actions) == 0 {
		return
	}
	local := make(map[string]bool)
	if err := reader.AdmissionBlockOwnership(actions, pending, local); err != nil {
		fmt.Fprintf(os.Stderr, "autoblock: reading admission block ownership: %v\n", err)
	}
	for i := range tracked {
		row := tracked[i]
		ip := normalizeBlockIP(row.IP)
		if c := claims.IPs[ip]; local[ip] && c.Admission && !c.settled && row.BlockedAt.Equal(c.BlockedAt) && row.ExpiresAt.Equal(c.ExpiresAt) {
			claims.settleLocalBlock(cfg, blocker, &tracked[i], c, nil, nil, progress)
		}
	}
}

// recordNetblockHistory notes every address blocked right now: tracker
// entries with their block times, and addresses only the live kernel set
// knows (operator and permanent blocks), stamped when first seen. It reports
// whether the history changed.
func recordNetblockHistory(h *netblockHistory, tracked []blockedIP, current map[string]bool, blocker IPBlocker, now time.Time, window time.Duration) bool {
	changed := false
	// Persist membership transitions, not per-cycle timestamps: an operator
	// re-block is fresh evidence, but a long-lived block must not churn the file.
	if h.Active == nil {
		h.Active = make(map[string]bool)
		for ip := range h.IPs {
			h.Active[ip] = true
		}
		changed = true
	}
	if allow, ok := blocker.(allowChecker); ok {
		for ip := range current {
			if allow.IsAllowed(ip) {
				delete(current, ip)
			}
		}
		for ip := range h.IPs {
			if allow.IsAllowed(ip) {
				h.forget(ip)
				changed = true
			}
		}
	}
	note := func(ip string, at time.Time) {
		if prev, ok := h.IPs[ip]; !ok || at.After(prev) {
			h.IPs[ip] = at
			changed = true
		}
	}
	inTracker := make(map[string]bool, len(tracked))
	for _, b := range tracked {
		inTracker[b.IP] = true
		if current[b.IP] {
			prev, seen := h.IPs[b.IP]
			switch {
			case !sprayOnly(b):
				if h.Spray[b.IP] {
					delete(h.Spray, b.IP)
					changed = true
				}
			case !h.Spray[b.IP] && (!seen || now.Sub(prev) > window):
				// Other evidence inside the window still counts as such.
				if h.Spray == nil {
					h.Spray = make(map[string]bool)
				}
				h.Spray[b.IP] = true
				changed = true
			}
			note(b.IP, b.BlockedAt)
		}
	}
	for ip := range current {
		if !inTracker[ip] {
			if _, ok := h.IPs[ip]; !ok || !h.Active[ip] {
				delete(h.Spray, ip)
				note(ip, now)
			}
		}
	}
	for ip := range h.Active {
		if !current[ip] {
			delete(h.Active, ip)
			changed = true
		}
	}
	for ip := range current {
		if !h.Active[ip] {
			h.Active[ip] = true
			changed = true
		}
	}
	if now.Sub(h.PrunedAt) >= netblockHistoryPruneEvery {
		for ip, at := range h.IPs {
			if !current[ip] && now.Sub(at) > window {
				h.forget(ip)
			}
		}
		h.pruneSubnets(now, window)
		h.PrunedAt = now
		changed = true
	}
	return changed
}

func (h *netblockHistory) pruneSubnets(now time.Time, window time.Duration) bool {
	subnets, expiries := len(h.Subnets), len(h.AdmissionUntil)
	for cidr, at := range h.Subnets {
		if now.Before(h.AdmissionUntil[cidr]) {
			continue
		}
		delete(h.AdmissionUntil, cidr)
		if now.Sub(at) > window {
			delete(h.Subnets, cidr)
		}
	}
	return len(h.Subnets) != subnets || len(h.AdmissionUntil) != expiries
}

// sprayOnly reports a mail spray block of an IPv4 address. An IPv6 /64 is
// one actor, so its spray blocks need no customer check of their own.
func sprayOnly(b blockedIP) bool {
	return b.LoginSpray && net.ParseIP(b.IP).To4() != nil
}

// currentlyBlocked is every address blocked right now, from the tracker and
// from the live kernel set when the engine can list it. An address central
// intelligence alone holds is left out: such blocks neither enter the history
// nor count, while history the address earned before still counts.
func currentlyBlocked(tracked []blockedIP, live firewall.LiveBlockedSnapshot, useLive bool, h *netblockHistory, blocker IPBlocker, centralOnly map[string]bool) map[string]bool {
	current := make(map[string]bool, len(tracked)+len(live.V4)+len(live.V6))
	for _, b := range tracked {
		if !centralOnly[normalizeBlockIP(b.IP)] {
			current[b.IP] = true
		}
	}
	if useLive {
		for _, set := range []map[string]struct{}{live.V4, live.V6} {
			for ip := range set {
				if !centralOnly[normalizeBlockIP(ip)] {
					current[ip] = true
				}
			}
		}
	}
	// A missing family snapshot is unknown, not evidence that an operator's
	// permanent block ended. Use the same cached fallback as tracker reconciliation.
	for ip := range h.IPs {
		if current[ip] || centralOnly[normalizeBlockIP(ip)] {
			continue
		}
		if _, known := live.Contains(ip); useLive && known {
			continue
		}
		if blocker.IsBlocked(ip) {
			current[ip] = true
		}
	}
	return current
}

// netblockCounts groups addresses by subnet: every address blocked now, and
// every address whose block ended inside the window. A block that is still in
// place counts however long ago it began. Addresses the firewall now allows
// are no longer evidence. sprays is the part of each count that only mail
// spray blocks support.
func netblockCounts(cfg *config.Config, h *netblockHistory, current map[string]bool, blocker IPBlocker, now time.Time, window time.Duration) (counts, sprays map[string]int) {
	allow, _ := blocker.(allowChecker)
	counts, sprays = make(map[string]int), make(map[string]int)
	for ip, at := range h.IPs {
		if !current[ip] && now.Sub(at) > window {
			continue
		}
		cidr := subnetEscalationCIDR(ip)
		// Exempt IPs do not contribute toward the netblock threshold so that
		// a cluster of blocked addresses inside an operator-declared DoS-exempt
		// range cannot inadvertently auto-block that range as a subnet.
		if cidr == "" || cidrIntersectsDOSExempt(cfg, cidr) || c2Listed(cfg, ip) {
			continue
		}
		// Ended blocks that an earlier subnet block already answered must
		// not re-block the subnet for the rest of the window. Blocks still
		// in place count as before.
		if last, ok := h.Subnets[cidr]; ok && !current[ip] && !at.After(last) {
			continue
		}
		if allow != nil && allow.IsAllowed(ip) {
			continue
		}
		counts[cidr]++
		if h.Spray[ip] {
			sprays[cidr]++
		}
	}
	return counts, sprays
}
