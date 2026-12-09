package checks

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
)

// centralBlocksFile names the blocks central intelligence alone placed. It
// sits beside the tracker rather than in it: older builds read the tracker
// strictly and would refuse a new field.
const centralBlocksFile = "central_blocks.json"

// centralBlock is one central-only block as its tracker row recorded it.
// Reason is the engine reason it was applied with. Admission marks a block
// the admission owner applied, whose claims the ledger settles.
type centralBlock struct {
	Reason    string           `json:"reason"`
	BlockedAt time.Time        `json:"blocked_at"`
	ExpiresAt time.Time        `json:"expires_at"`
	Admission bool             `json:"admission,omitempty"`
	ActionID  string           `json:"action_id,omitempty"`
	Local     *localBlockClaim `json:"local,omitempty"`
	settled   bool
}

// A local request survives a restart between its strike and the tracker write.
// Its timestamp identifies that strike and fixes the deadline on replay.
type localBlockClaim struct {
	EngineStart time.Time    `json:"engine_start,omitzero"`
	At          time.Time    `json:"at"`
	Cause       *alert.Cause `json:"cause,omitempty"`
}

// Admission copies the firewall timestamps. Legacy records its start after
// the kernel call returns, so its tracker and firewall timestamps can differ.
func (c centralBlock) matches(entry firewall.BlockedEntry) bool {
	if c.Admission {
		return entry.ActionID != "" && (c.ActionID == "" || c.ActionID == entry.ActionID) &&
			c.Reason == entry.Reason && entry.BlockedAt.Equal(c.BlockedAt) && entry.ExpiresAt.Equal(c.ExpiresAt)
	}
	return c.legacyRow(entry)
}

// legacyRow reports whether r is still the automatic legacy block c records,
// including the extension an interrupted local claim already applied.
func (c centralBlock) legacyRow(r firewall.BlockedEntry) bool {
	if !r.Automatic || r.ActionID != "" || r.Unverified {
		return false
	}
	// The engine uses its lease clock. Compare only stamps from that clock.
	if c.Local != nil && !c.Local.EngineStart.IsZero() && !r.BlockedAt.Equal(c.Local.EngineStart) {
		return false
	}
	return r.Reason == c.Reason || c.extendedRow(r)
}

func (c centralBlock) extendedRow(r firewall.BlockedEntry) bool {
	return c.Local != nil && !c.Local.EngineStart.IsZero() && r.BlockedAt.Equal(c.Local.EngineStart) &&
		r.Reason != c.Reason && strings.HasPrefix(r.Reason, "PERMBLOCK: ")
}

// centralBlocks is read and written only while the autoBlockQueues work is
// held, the tracker's own lock.
type centralBlocks struct {
	IPs   map[string]centralBlock `json:"ips"`
	dirty bool
}

// loadCentralBlocks never fails a caller: a missing or damaged file holds no
// claims, so every block counts as local, as blocks placed before claims
// existed do.
func loadCentralBlocks(statePath string) *centralBlocks {
	cb := &centralBlocks{IPs: make(map[string]centralBlock)}
	path := filepath.Join(statePath, centralBlocksFile)
	data, err := osFS.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "autoblock: reading %s: %v; counting every block as local\n", path, err)
		}
		return cb
	}
	var disk centralBlocks
	err = json.Unmarshal(data, &disk)
	if err == nil {
		for raw, c := range disk.IPs {
			ip := net.ParseIP(raw)
			if ip == nil || c.BlockedAt.IsZero() || !c.ExpiresAt.After(c.BlockedAt) || (c.Local != nil && c.Local.At.IsZero()) {
				err = errors.New("invalid central block")
				break
			}
			key := ip.String()
			if _, duplicate := cb.IPs[key]; duplicate {
				err = errors.New("duplicate central block address")
				break
			}
			cb.IPs[key] = c
			cb.dirty = cb.dirty || key != raw
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "autoblock: reading %s: %v; counting every block as local\n", path, err)
		return &centralBlocks{IPs: make(map[string]centralBlock), dirty: true}
	}
	return cb
}

func saveCentralBlocks(statePath string, cb *centralBlocks) error {
	if err := atomicio.AtomicWriteJSON(filepath.Join(statePath, centralBlocksFile), 0o600, cb); err != nil {
		return err
	}
	cb.dirty = false
	return nil
}

// saveIfChanged writes only after a change, so blocks without claims never
// create the file.
func (cb *centralBlocks) saveIfChanged(statePath string) error {
	if !cb.dirty {
		return nil
	}
	if err := saveCentralBlocks(statePath, cb); err != nil {
		fmt.Fprintf(os.Stderr, "autoblock: persist %s failed: %v\n", filepath.Join(statePath, centralBlocksFile), err)
		return err
	}
	return nil
}

// Claims are keyed by the canonical spelling of their address.
func (cb *centralBlocks) put(ip string, b centralBlock) {
	cb.IPs[normalizeBlockIP(ip)] = b
	cb.dirty = true
}

func (cb *centralBlocks) drop(ip string) {
	ip = normalizeBlockIP(ip)
	if _, ok := cb.IPs[ip]; ok {
		delete(cb.IPs, ip)
		cb.dirty = true
	}
}

func (cb *centralBlocks) hasLegacy(ip string) bool {
	c, ok := cb.IPs[normalizeBlockIP(ip)]
	return ok && !c.Admission
}

// Keep an interrupted claim while its verified extension could still be live.
func (c centralBlock) expired(now time.Time) bool {
	return !now.Before(c.ExpiresAt) && (c.Local == nil || !now.Before(c.Local.At.Add(admission.LongLifetime)))
}

// A live address can change owners between scans. Retire obsolete rows
// so a later subnet block cannot cite the finding for the former block.
func (cb *centralBlocks) dropReplacements(state *blockState, entries map[string]firewall.BlockedEntry) map[string]bool {
	replaced := make(map[string]bool)
	for ip, c := range cb.IPs {
		if e, ok := entries[ip]; ok && !c.matches(e) {
			replaced[ip] = true
		}
	}
	if len(replaced) != 0 {
		state.IPs = slices.DeleteFunc(state.IPs, func(row blockedIP) bool {
			ip := normalizeBlockIP(row.IP)
			if !replaced[ip] {
				return false
			}
			c := cb.IPs[ip]
			return !row.BlockedAt.After(c.BlockedAt) || (c.Local != nil && row.BlockedAt.Equal(c.Local.At))
		})
		for ip := range replaced {
			cb.drop(ip)
		}
	}
	return replaced
}

// prune keeps a claim only while the matching tracker row stands unexpired.
// An interrupted local claim stands until its extension could have ended.
func (cb *centralBlocks) prune(state *blockState, now time.Time) {
	if len(cb.IPs) == 0 {
		return
	}
	standing := make(map[string]bool, len(cb.IPs))
	// Admission delivery can lag a replacement, so start times decide
	// ownership independently of the order the rows reached the tracker.
	for _, row := range state.IPs {
		ip := normalizeBlockIP(row.IP)
		c, ok := cb.IPs[ip]
		if !ok || c.settled {
			continue
		}
		if row.BlockedAt.After(c.BlockedAt) {
			cb.drop(ip)
		} else if row.BlockedAt.Equal(c.BlockedAt) && !c.expired(now) && (c.Local != nil || now.Before(row.ExpiresAt)) {
			standing[ip] = true
		}
	}
	for ip, c := range cb.IPs {
		// Its replay record retires only after the tracker commit.
		if !c.settled && !standing[ip] {
			cb.drop(ip)
		}
	}
}

// saveClaimedState retires completed requests only after the tracker contains
// their local evidence and final deadline. A failed write leaves them replayable.
func (w *autoBlockStateWork) saveClaimedState(path string, state *blockState, claims *centralBlocks) {
	w.progress()
	if err := w.writeState(path, state); err != nil {
		logBlockStateFailure(path, err)
		return
	}
	for ip, c := range claims.IPs {
		if c.settled {
			claims.drop(ip)
		}
	}
	w.observe(claims.saveIfChanged(path))
}

// claimLocalBlock runs with the block state lock held. Admission-owned blocks
// are settled in the admission ledger.
func claimLocalBlock(cfg *config.Config, blocker IPBlocker, state *blockState, claims *centralBlocks, ip string, cause *alert.Cause, progress func()) []alert.Finding {
	ip = normalizeBlockIP(ip)
	c, ok := claims.IPs[ip]
	now := autoBlockNow()
	if !ok || c.Admission || c.settled || blocker == nil || !isAutoResponseActive(cfg) || c.expired(now) {
		return nil
	}
	if isInfraIP(ip, config.EffectiveFirewallConfig(cfg).InfraIPs) || IsTrustedProxy(ip, cfg) {
		return nil
	}
	if p, ok := blocker.(blockProtector); ok && p.BlockProtected(ip) {
		return nil
	}
	if a, ok := blocker.(allowChecker); ok && a.IsAllowed(ip) {
		return nil
	}
	if a, ok := blocker.(interface{ AutoBlockSoftAllowed(string) bool }); ok && a.AutoBlockSoftAllowed(ip) {
		return nil
	}
	var row *blockedIP
	for i := range state.IPs {
		r := &state.IPs[i]
		if normalizeBlockIP(r.IP) != ip {
			continue
		}
		if r.BlockedAt.After(c.BlockedAt) {
			return nil
		}
		if r.BlockedAt.Equal(c.BlockedAt) && (c.Local != nil || now.Before(r.ExpiresAt)) {
			row = r
		}
	}
	if row == nil {
		return nil
	}
	expected, current := c.firewallRow(blocker, ip)
	if !current {
		return nil
	}

	return claims.settleLocalBlock(cfg, blocker, row, c, cause, expected, progress)
}

func (claims *centralBlocks) settleLocalBlock(cfg *config.Config, blocker IPBlocker, row *blockedIP, c centralBlock, cause *alert.Cause, expected *firewall.BlockedEntry, progress func()) []alert.Finding {
	ip := normalizeBlockIP(row.IP)
	replay := c.Local != nil
	if !replay {
		c.Local = &localBlockClaim{At: autoBlockNow(), Cause: cause}
		if expected != nil {
			c.Local.EngineStart = expected.BlockedAt
		}
		claims.put(ip, c)
		if err := saveCentralBlocks(cfg.StatePath, claims); err != nil {
			fmt.Fprintf(os.Stderr, "autoblock: deferring local claim: %v\n", err)
			c.Local = nil
			claims.put(ip, c)
			return nil
		}
	}
	expiry, notice, done := settleClaimStrike(cfg, blocker, ip, c, replay, expected, progress)
	if !done {
		return nil
	}
	if expiry.After(c.ExpiresAt) {
		if db := GetThreatDB(); db != nil {
			if err := db.AddTemporaryUntil(ip, row.Reason, expiry); err != nil {
				fmt.Fprintf(os.Stderr, "autoblock: recording claim expiry: %v\n", err)
				return nil
			}
		}
	}
	// Admission redeliveries identify an existing row by its firewall timestamps.
	if !c.Admission {
		row.BlockedAt, row.ExpiresAt = c.Local.At, expiry
	}
	row.FindingID = ""
	if c.Local.Cause != nil {
		row.FindingID = c.Local.Cause.FindingID
	}
	c.settled = true
	claims.put(ip, c)
	if notice != "" {
		f := repeatBlockNotice(ip, notice)
		f.Cause = c.Local.Cause
		return []alert.Finding{f}
	}
	return nil
}

// A tracker row can outlive an operator replacement. Keep the proven firewall
// row for the comparison under the engine lock when extending its lifetime.
func (c centralBlock) firewallRow(b IPBlocker, ip string) (*firewall.BlockedEntry, bool) {
	lister, ok := b.(interface {
		BlockedEntries() ([]firewall.BlockedEntry, error)
	})
	if !ok {
		return nil, true
	}
	rows, err := lister.BlockedEntries()
	if err != nil {
		fmt.Fprintf(os.Stderr, "autoblock: checking local claim: %v\n", err)
		return nil, false
	}
	for i := range rows {
		r := &rows[i]
		if normalizeBlockIP(r.IP) != ip {
			continue
		}
		return r, c.legacyRow(*r)
	}
	return nil, false
}

func settleClaimStrike(cfg *config.Config, blocker IPBlocker, ip string, c centralBlock, replay bool, expected *firewall.BlockedEntry, progress func()) (time.Time, string, bool) {
	end := c.Local.At.Add(admission.LongLifetime)
	enabled := cfg.AutoResponse.PermBlock && !c2Listed(cfg, ip)
	// A policy reload can change whether an extension is due after the
	// kernel accepted it. Recover the committed deadline before reassessing.
	extended := expected != nil && c.extendedRow(*expected) && !expected.ExpiresAt.Before(end)
	if replay && !c.Admission && (!enabled || extended) {
		tracker, err := readPermBlockTracker(cfg.StatePath)
		if err != nil {
			return c.ExpiresAt, "", false
		}
		if tracker.LongEnds[ip].Equal(end) {
			return end, "", true
		}
		if extended {
			return end, "", tracker.saveLongEnd(cfg.StatePath, ip, end) == nil
		}
	}
	if !enabled {
		return c.ExpiresAt, "", true
	}
	count, interval := PermBlockLimits(cfg)
	progress()
	tracker, due, err := recordPermBlockStrike(cfg.StatePath, ip, count, interval, c.Local.At, replay)
	if err != nil {
		return c.ExpiresAt, "", false
	}
	if c.Admission {
		return c.ExpiresAt, "", true
	}
	if replay && tracker.LongEnds[ip].Equal(end) {
		return end, "", true
	}
	if !due {
		return c.ExpiresAt, "", true
	}
	expiry := c.ExpiresAt
	var notice string
	if expiry.Before(end) {
		var findingID string
		if c.Local.Cause != nil {
			findingID = c.Local.Cause.FindingID
		}
		reason, detail := repeatBlockReason(cfg, ip, tracker)
		progress()
		now := autoBlockNow()
		if !now.Before(c.ExpiresAt) || !lengthenRepeatBlock(blocker, ip, reason, findingID, end.Sub(now), expected) {
			return expiry, "", false
		}
		expiry, notice = end, detail
	}
	return expiry, notice, tracker.saveLongEnd(cfg.StatePath, ip, expiry) == nil
}

// central reports a request central intelligence alone made.
func (req ApplyBlockRequest) central() bool { return req.Entry == admission.EntryCentral }
