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
	// Older legacy claims predate the threat writer's exact deadline.
	ThreatExpiry *time.Time   `json:"threat_expiry,omitempty"`
	Withdrawing  *liftCleanup `json:"withdrawing,omitempty"`
	settled      bool
}

// A local request survives a restart between its strike and the tracker write.
// Its timestamp identifies that strike and fixes the deadline on replay.
type localBlockClaim struct {
	EngineStart time.Time    `json:"engine_start,omitzero"`
	At          time.Time    `json:"at"`
	Cause       *alert.Cause `json:"cause,omitempty"`
	Customer    bool         `json:"customer,omitempty"`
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
	IPs map[string]centralBlock `json:"ips"`
	// Cleanup holds the tracker identity of a lifted block until its local
	// records are gone. It cannot authorize a firewall operation.
	Cleanup map[string]liftCleanup `json:"cleanup,omitempty"`
	dirty   bool
	// unread keeps a file that could not be read from being replaced: it
	// may still hold every earlier claim.
	unread      error
	deferred    deferredClaims
	deferredErr error
	// All promotions in this request, including replayed claims, share one warning.
	extensionPending firewall.PendingAudit
}

// loadCentralBlocks never fails a caller: a missing or damaged file holds no
// claims, so every block counts as local, as blocks placed before claims
// existed do.
func loadCentralBlocks(statePath string) *centralBlocks {
	cb, err := readCentralBlocks(statePath)
	if err != nil {
		fallback := "counting every block as local"
		if cb.unread != nil {
			fallback = "deferring ownership writes and counting every block as local"
		}
		fmt.Fprintf(os.Stderr, "autoblock: reading %s: %v; %s\n", filepath.Join(statePath, centralBlocksFile), err, fallback)
	}
	return cb
}

// Inventory and withdrawal must distinguish an empty inventory from a
// failed read so a temporary failure can be retried.
func readCentralInventory(statePath string) (*centralBlocks, error) {
	empty := &centralBlocks{IPs: make(map[string]centralBlock)}
	path := filepath.Join(statePath, centralBlocksFile)
	data, err := osFS.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return empty, nil
	}
	if err != nil {
		empty.unread = err
		// Deferred ownership can be committed only to a claims file. A
		// directory at that path requires the operator to repair the state.
		if info, statErr := osFS.Stat(path); statErr == nil && !info.Mode().IsRegular() {
			empty.deferredErr = fmt.Errorf("%s: %w", centralBlocksFile, errNonRegularFile)
		}
		return empty, err
	}
	empty.dirty = true // A damaged ownership file is replaced on the next bookkeeping write.
	var disk centralBlocks
	if err := json.Unmarshal(data, &disk); err != nil {
		return empty, err
	}
	if disk.IPs == nil {
		return empty, errors.New("missing central block inventory")
	}
	cb := &centralBlocks{IPs: make(map[string]centralBlock), Cleanup: disk.Cleanup}
	for raw, c := range disk.IPs {
		ip := net.ParseIP(raw)
		if ip == nil || c.BlockedAt.IsZero() || !c.ExpiresAt.After(c.BlockedAt) || (c.Local != nil && c.Local.At.IsZero()) {
			return empty, errors.New("invalid central block")
		}
		key := ip.String()
		if c.Withdrawing != nil && (!c.Withdrawing.valid(key) || !c.Withdrawing.Row.BlockedAt.Equal(c.BlockedAt)) {
			return empty, errors.New("invalid central lift intent")
		}
		if _, duplicate := cb.IPs[key]; duplicate {
			return empty, errors.New("duplicate central block address")
		}
		cb.IPs[key] = c
		cb.dirty = cb.dirty || key != raw
	}
	for ip, cleanup := range cb.Cleanup {
		if !cleanup.valid(ip) {
			return empty, errors.New("invalid central lift cleanup")
		}
	}
	return cb, nil
}

func saveCentralBlocks(statePath string, cb *centralBlocks) error {
	if cb.unread != nil {
		return fmt.Errorf("not replacing unread claims: %w", cb.unread)
	}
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
func (cb *centralBlocks) prune(state *blockState, now time.Time) map[string]*blockedIP {
	if len(cb.IPs) == 0 {
		return nil
	}
	standing := make(map[string]*blockedIP, len(cb.IPs))
	// Admission delivery can lag a replacement, so start times decide
	// ownership independently of the order the rows reached the tracker.
	for i := range state.IPs {
		row := &state.IPs[i]
		ip := normalizeBlockIP(row.IP)
		c, ok := cb.IPs[ip]
		if !ok || c.settled {
			continue
		}
		if row.BlockedAt.After(c.BlockedAt) {
			cb.drop(ip)
			delete(standing, ip)
		} else if row.BlockedAt.Equal(c.BlockedAt) && !c.expired(now) && (c.Local != nil || now.Before(row.ExpiresAt)) {
			standing[ip] = row
		}
	}
	for ip, c := range cb.IPs {
		// Its replay record retires only after the tracker commit.
		if !c.settled && standing[ip] == nil {
			cb.drop(ip)
		}
	}
	return standing
}

// saveClaimedState retires completed requests only after the tracker contains
// their local evidence and final deadline. A failed write leaves them replayable.
func (w *autoBlockStateWork) saveClaimedState(path string, state *blockState, claims *centralBlocks) {
	w.progress()
	// A refused inventory write and a failed tracker write can overlap.
	// Keep the request against the original row before attempting either.
	if claims.deferred.dirty {
		w.observe(claims.saveChanges(path))
	}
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
	if blocker == nil || !isAutoResponseActive(cfg) || (claims.unread == nil && (!ok || c.Admission || c.settled || c.expired(now))) {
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
	if claims.unread != nil {
		claims.deferred.claimLegacy(state, blocker, ip, now, cause)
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
	expected, current := legacyFirewallRow(blocker, ip)
	if !current || (expected != nil && !c.legacyRow(*expected)) {
		return nil
	}

	return claims.settleLocalBlock(cfg, blocker, row, c, cause, expected, progress)
}

func (claims *centralBlocks) settleLocalBlock(cfg *config.Config, blocker IPBlocker, row *blockedIP, c centralBlock, cause *alert.Cause, expected *firewall.BlockedEntry, progress func()) []alert.Finding {
	ip := normalizeBlockIP(row.IP)
	previous := c.Local
	replay := previous != nil
	if !replay {
		c.Local = &localBlockClaim{At: autoBlockNow(), Cause: cause, Customer: CustomerStanding(ip)}
		if expected != nil {
			c.Local.EngineStart = expected.BlockedAt
		}
	} else if !previous.Customer && CustomerStanding(ip) {
		// If another write fails, preserve the decision made on this retry.
		claim := *previous
		claim.Customer = true
		c.Local = &claim
	}
	if c.Local != previous {
		claims.put(ip, c)
		if err := saveCentralBlocks(cfg.StatePath, claims); err != nil {
			fmt.Fprintf(os.Stderr, "autoblock: deferring local claim: %v\n", err)
			c.Local = previous
			claims.put(ip, c)
			return nil
		}
	}
	expiry, notice, done := claims.settleClaimStrike(cfg, blocker, ip, c, replay, expected, progress)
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
func legacyFirewallRow(b IPBlocker, ip string) (*firewall.BlockedEntry, bool) {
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
		return r, r.Automatic && r.ActionID == "" && !r.Unverified
	}
	return nil, false
}

func (claims *centralBlocks) settleClaimStrike(cfg *config.Config, blocker IPBlocker, ip string, c centralBlock, replay bool, expected *firewall.BlockedEntry, progress func()) (time.Time, string, bool) {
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
	// A replay can recover an extension above, but losing standing since
	// the claim cannot turn an ordinary strike into a new extension.
	if !due || c.Local.Customer {
		return c.ExpiresAt, "", true
	}
	if CustomerStanding(ip) {
		// A login during the strike write must survive a failed tracker
		// commit too. The saved claim still identifies the same strike.
		c.Local.Customer = true
		claims.put(ip, c)
		return c.ExpiresAt, "", claims.saveIfChanged(cfg.StatePath) == nil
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
		if !now.Before(c.ExpiresAt) || !lengthenRepeatBlock(blocker, ip, reason, findingID, end.Sub(now), expected, &claims.extensionPending) {
			return expiry, "", false
		}
		expiry, notice = end, detail
	}
	return expiry, notice, tracker.saveLongEnd(cfg.StatePath, ip, expiry) == nil
}

// central reports a request central intelligence alone made.
func (req ApplyBlockRequest) central() bool { return req.Entry == admission.EntryCentral }
