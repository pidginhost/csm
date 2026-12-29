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
	// A later spray advances IPs but cannot extend the window of an
	// ordinary block. Only addresses with both kinds need a second time.
	BeforeSpray map[string]time.Time `json:"before_spray,omitempty"`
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
	for raw, active := range h.Active {
		if ip := canonicalBlockIP(raw); ip != raw {
			h.Active[ip] = h.Active[ip] || active
			delete(h.Active, raw)
		}
	}
	for raw, at := range h.IPs {
		ip := canonicalBlockIP(raw)
		if ip == raw {
			continue
		}
		// Merge the two start times independently, regardless of map order.
		ordinary, found := h.ordinaryStart(raw)
		if prev, ok := h.ordinaryStart(ip); ok && (!found || prev.After(ordinary)) {
			ordinary, found = prev, true
		}
		if prev, ok := h.IPs[ip]; ok && prev.After(at) {
			at = prev
		}
		// Equal starts can still represent different blocks.
		latestSpray := h.wasSpray(raw) && h.IPs[raw].Equal(at) || h.wasSpray(ip) && h.IPs[ip].Equal(at)
		h.forget(raw)
		h.IPs[ip] = at
		delete(h.Spray, ip)
		delete(h.BeforeSpray, ip)
		if !found {
			h.markSprayOnly(ip)
		} else if latestSpray {
			h.rememberOrdinary(ip, ordinary)
		}
	}
	return h, nil
}

func (h *netblockHistory) forget(ip string) {
	delete(h.IPs, ip)
	delete(h.Active, ip)
	delete(h.Spray, ip)
	delete(h.BeforeSpray, ip)
}

func (h *netblockHistory) markSprayOnly(ip string) {
	delete(h.BeforeSpray, ip)
	if h.Spray == nil {
		h.Spray = make(map[string]bool)
	}
	h.Spray[ip] = true
}

// Unmarked entries in older files always represent ordinary blocks.
func (h *netblockHistory) ordinaryStart(ip string) (time.Time, bool) {
	if at, mixed := h.BeforeSpray[ip]; mixed {
		return at, true
	}
	at, seen := h.IPs[ip]
	return at, seen && !h.Spray[ip]
}

func (h *netblockHistory) rememberOrdinary(ip string, at time.Time) {
	if h.BeforeSpray == nil {
		h.BeforeSpray = make(map[string]time.Time)
	}
	h.BeforeSpray[ip] = at
}

func (h *netblockHistory) wasSpray(ip string) bool {
	_, mixed := h.BeforeSpray[ip]
	return h.Spray[ip] || mixed
}

// The live row establishes the current block kind even when the
// firewall's lease clock and the tracker's wall clock disagree.
func (h *netblockHistory) note(ip string, at time.Time, spray bool) bool {
	last, seen := h.IPs[ip]
	newer := !seen || at.After(last)
	if newer {
		h.IPs[ip] = at
	}
	if spray == h.wasSpray(ip) {
		return newer
	}
	switch {
	case !spray:
		delete(h.Spray, ip)
		delete(h.BeforeSpray, ip)
	case seen:
		h.rememberOrdinary(ip, last)
	default:
		h.markSprayOnly(ip)
	}
	return true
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

type blockSnapshot struct {
	live   firewall.LiveBlockedSnapshot
	listed bool
	byIP   map[string]firewall.BlockedEntry
	err    error
}

// Read the tags alongside the kernel membership. A new block in this
// scan can evict a spray row before the subnet count runs.
func snapshotBlocks(blocker IPBlocker, needRows bool, progress func()) blockSnapshot {
	var s blockSnapshot
	if blocker == nil {
		return s
	}
	progress()
	s.live, s.listed = liveBlockedSnapshot(blocker)
	if needRows {
		s.readRows(blocker, progress)
	}
	return s
}

func (s *blockSnapshot) readRows(blocker IPBlocker, progress func()) {
	lister, ok := blocker.(interface {
		BlockedEntries() ([]firewall.BlockedEntry, error)
	})
	if !ok {
		return
	}
	progress()
	entries, err := lister.BlockedEntries()
	if err != nil {
		s.err = err
		return
	}
	s.byIP = make(map[string]firewall.BlockedEntry, len(entries))
	for _, entry := range entries {
		entry.IP = normalizeBlockIP(entry.IP)
		// Check even the cached fallback before a scan can evict the row.
		if entry.LoginSpray && !s.contains(blocker, entry.IP) {
			continue
		}
		s.byIP[entry.IP] = entry
	}
}

// reconcileBlockRows checks ownership against the current firewall rows.
// The returned rows include untracked blocks for subnet escalation only.
func (s blockSnapshot) reconcileBlockRows(cfg *config.Config, blocker IPBlocker, state *blockState, claims *centralBlocks, history *netblockHistory, pending map[string]bool, progress func()) []blockedIP {
	if s.err != nil {
		claims.prune(state, autoBlockNow())
		return nil
	}
	replaced := claims.dropReplacements(state, s.byIP)
	// Check replacements before pruning, even when the central lease expired.
	for ip, row := range claims.prune(state, autoBlockNow()) {
		c := claims.IPs[ip]
		if c.Admission && c.Local != nil {
			claims.settleLocalBlock(cfg, blocker, row, c, c.Local.Cause, nil, progress)
		}
	}
	if len(s.byIP) != 0 {
		claims.reconcileAdmission(cfg, blocker, state.IPs, s.byIP, pending, progress)
	}
	if history == nil {
		return nil
	}
	if len(s.byIP) == 0 && len(history.Spray) == 0 && len(history.BeforeSpray) == 0 {
		return state.IPs
	}
	tracked := state.IPs
	rows := make([]blockedIP, 0, len(tracked)+len(s.byIP))
	seen := make(map[string]bool, len(tracked))
	for _, row := range tracked {
		row.IP = normalizeBlockIP(row.IP)
		if entry, found := s.byIP[row.IP]; found {
			// A tracker saved before a crash can still describe a
			// previous spray that ended before this one started.
			laterSpray := entry.LoginSpray && !row.ExpiresAt.IsZero() && !entry.BlockedAt.Before(row.ExpiresAt)
			if row.LoginSpray != entry.LoginSpray || laterSpray {
				row.FindingID = ""
				row.BlockedAt, row.ExpiresAt = entry.BlockedAt, entry.ExpiresAt
			}
			row.LoginSpray = entry.LoginSpray
		} else if !row.LoginSpray && history.Active[row.IP] && history.wasSpray(row.IP) && !row.BlockedAt.After(history.IPs[row.IP]) {
			// A stale tracker is still stale if the firewall stops
			// returning the tag while the same block is live.
			row = blockedIP{IP: row.IP, BlockedAt: history.IPs[row.IP], LoginSpray: true}
		}
		// The tracker keeps admission's delivery identity, but the subnet
		// window starts with the local claim.
		if c := claims.IPs[row.IP]; c.Admission && c.settled && row.BlockedAt.Equal(c.BlockedAt) {
			row.BlockedAt = c.Local.At
		}
		rows = append(rows, row)
		seen[row.IP] = true
	}
	for ip, entry := range s.byIP {
		if seen[ip] {
			continue
		}
		if !entry.LoginSpray {
			// Only a replacement between scans needs an explicit row.
			// After a gap, operator blocks start when first observed.
			replacesSpray := history.Active[ip] && history.wasSpray(ip)
			if (!replaced[ip] && !replacesSpray) || !s.contains(blocker, ip) {
				continue
			}
		}
		rows = append(rows, blockedIP{IP: ip, BlockedAt: entry.BlockedAt, ExpiresAt: entry.ExpiresAt, LoginSpray: entry.LoginSpray})
	}
	return rows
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
	inTracker := make(map[string]bool, len(tracked))
	for _, b := range tracked {
		inTracker[b.IP] = true
		if current[b.IP] && h.note(b.IP, b.BlockedAt, sprayOnly(b)) {
			changed = true
		}
	}
	for ip := range current {
		_, seen := h.IPs[ip]
		if !inTracker[ip] && (!seen || !h.Active[ip]) && h.note(ip, now, false) {
			changed = true
		}
	}
	// The ordinary block has ended even if the spray remains live. Check
	// between prunes and after eviction, when no tracker row remains.
	for ip, at := range h.BeforeSpray {
		if now.Sub(at) > window || !at.After(h.Subnets[subnetEscalationCIDR(ip)]) {
			h.markSprayOnly(ip)
			changed = true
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
