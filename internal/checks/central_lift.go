package checks

import (
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// CentralLifter lifts a block the admission owner applied for central
// intelligence alone. True means it removed the block; false means a local
// claim holds it or nothing central stands; an error means ask later.
type CentralLifter interface {
	LiftCentral(target admission.Target) (bool, error)
}

type centralLifterSlot struct{ l CentralLifter }

var centralLifterHolder atomic.Pointer[centralLifterSlot]

// SetCentralLifter wires the admission owner's lift; nil unwires it.
func SetCentralLifter(l CentralLifter) {
	centralLifterHolder.Store(&centralLifterSlot{l: l})
}

func getCentralLifter() CentralLifter {
	if slot := centralLifterHolder.Load(); slot != nil {
		return slot.l
	}
	return nil
}

var (
	errNoCentralLifter = errors.New("no admission owner is wired to lift admission blocks")
	errLiftRowAbsent   = fmt.Errorf("%w: no firewall row", firewall.ErrBlockChanged)
	errNoLiftEngine    = errors.New("the firewall engine cannot lift blocks")
)

// centralLiftEngine is the firewall's compare-and-delete lift, which runs
// no operator release hook.
type centralLiftEngine interface {
	BlockedEntries() ([]firewall.BlockedEntry, error)
	LiftBlockIfUnchanged(expected firewall.BlockedEntry, reason string) error
}

// CentralLiftResult says what a lift removed. Local reports a local claim
// that kept the block.
type CentralLiftResult struct {
	Block, Challenge, Local bool
}

// LiftCentral withdraws what central intelligence alone placed on ip: its
// central-only challenge and its central-only block, with the block's
// tracker, threat and claim records. The result reports applied removals
// even if subsequent bookkeeping fails.
func LiftCentral(cfg *config.Config, ip, cause string) (CentralLiftResult, error) {
	if cfg.ObserveMode() {
		return CentralLiftResult{}, ErrAutoBlockDisabled
	}
	ip = normalizeBlockIP(ip)
	if ip == "" {
		return CentralLiftResult{}, errors.New("central lift needs an IP address")
	}
	var res CentralLiftResult
	work := autoBlockQueues.acquire()
	defer work.finish()
	err := liftCentralBlock(cfg, work, ip, cause, &res)
	if list := GetChallengeIPList(); list != nil && (err == nil || res.Block) {
		res.Challenge = list.LiftCentral(ip)
	}
	if res.Block || res.Challenge {
		actionlog.Write(actionlog.Record{
			Op: "respond.block_ip", Action: "central_lift", Actor: actionlog.Daemon,
			Target: ip, Reason: cause, Result: actionlog.Applied,
		})
	}
	work.observe(err)
	work.complete()
	return res, err
}

func liftCentralBlock(cfg *config.Config, work *autoBlockStateWork, ip, cause string, res *CentralLiftResult) error {
	claims, err := readCentralBlocks(cfg.StatePath)
	if err != nil {
		return err
	}
	_, claimed := claims.IPs[ip]
	_, pending := claims.Cleanup[ip]
	if !claimed && !pending {
		return nil
	}
	state, err := work.readState(cfg.StatePath)
	if err != nil {
		return err
	}
	if pending {
		if err := work.finishLiftCleanup(cfg.StatePath, ip, state, claims); err != nil {
			return err
		}
	}
	standing := claims.prune(state, autoBlockNow())
	if err := work.saveClaims(cfg.StatePath, claims); err != nil {
		return err
	}
	c, ok := claims.IPs[ip]
	if !ok {
		return nil
	}
	if c.Local != nil {
		res.Local = true
		return nil
	}

	// Save the evidence before asking the authority. A retry must compare
	// with this snapshot even if a different threat row has since arrived.
	retrying := c.Withdrawing != nil
	if !retrying {
		cleanup, err := snapshotLiftCleanup(ip, *standing[ip], c)
		if err != nil {
			return err
		}
		c.Withdrawing = &cleanup
		claims.put(ip, c)
	}
	if err := work.saveClaims(cfg.StatePath, claims); err != nil {
		return err
	}
	if c.Admission {
		// The owner commits to its ledger before we can retire the claim.
		// Its next answer would be false even after a successful lift.
		if db := store.Global(); retrying && db != nil && c.ActionID != "" {
			settled, err := store.ReadSettledBlockActions(db, []string{c.ActionID})
			if err != nil {
				return err
			}
			if len(settled) != 0 {
				return work.recordLift(cfg.StatePath, ip, state, claims, *c.Withdrawing)
			}
		}
		lifter := getCentralLifter()
		if lifter == nil {
			return errNoCentralLifter
		}
		target, err := admission.CanonicalAddress(ip, admission.Caps{IPv6: true})
		if err != nil {
			return err
		}
		lifted, err := lifter.LiftCentral(target)
		if err != nil {
			return err
		}
		if !lifted {
			res.Local = true
			claims.drop(ip)
			return work.saveClaims(cfg.StatePath, claims)
		}
	} else {
		err := liftLegacyRow(c, ip, "central lift: "+cause)
		if retrying && errors.Is(err, errLiftRowAbsent) {
			// A stop after the firewall commit can leave just the intent.
			// The missing row authorizes cleanup, never a second removal.
			return work.recordLift(cfg.StatePath, ip, state, claims, *c.Withdrawing)
		}
		if errors.Is(err, firewall.ErrBlockChanged) {
			claims.drop(ip)
			return work.saveClaims(cfg.StatePath, claims)
		}
		if err != nil {
			return err
		}
	}

	res.Block = true
	return work.recordLift(cfg.StatePath, ip, state, claims, *c.Withdrawing)
}

func (work *autoBlockStateWork) recordLift(path, ip string, state *blockState, claims *centralBlocks, cleanup liftCleanup) error {
	claims.drop(ip)
	if claims.Cleanup == nil {
		claims.Cleanup = make(map[string]liftCleanup)
	}
	claims.Cleanup[ip] = cleanup
	if err := work.saveClaims(path, claims); err != nil {
		return err
	}
	return work.finishLiftCleanup(path, ip, state, claims)
}

// A completed lift can leave local writes to retry. Its receipt names only
// the records observed before removal. It never authorizes another lift.
type liftCleanup struct {
	Row          blockedIP                  `json:"row"`
	Stored       *store.PermanentBlockEntry `json:"stored,omitempty"`
	MemoryExpiry time.Time                  `json:"memory_expiry,omitzero"`
}

func (c liftCleanup) valid(ip string) bool {
	return normalizeBlockIP(ip) == ip && ip != "" && canonicalBlockIP(c.Row.IP) == ip &&
		!c.Row.BlockedAt.IsZero() && (c.Stored == nil || (c.Stored.IP == ip && c.Stored.Source == store.ThreatSourceAutoBlock && c.Stored.Reason == c.Row.Reason))
}

func snapshotLiftCleanup(ip string, row blockedIP, claim centralBlock) (liftCleanup, error) {
	c := liftCleanup{Row: row}
	deadline := row.ExpiresAt
	if claim.ThreatExpiry != nil {
		deadline = *claim.ThreatExpiry
		if deadline.IsZero() {
			return c, nil
		}
	}
	tdb := GetThreatDB()
	if tdb != nil {
		tdb.writeMu.Lock()
		defer tdb.writeMu.Unlock()
	}
	if db := store.Global(); db != nil {
		e, found, err := db.ReadPermanentBlock(ip)
		if err != nil {
			return c, err
		}
		// Legacy used a relative TTL in the threat writer. Rows from
		// before the claim cannot be its evidence, even with the same reason.
		oldLegacy := !claim.Admission && claim.ThreatExpiry == nil && !e.BlockedAt.Before(row.BlockedAt) &&
			!e.ExpiresAt.After(e.BlockedAt.Add(row.ExpiresAt.Sub(row.BlockedAt)))
		if found && e.Source == store.ThreatSourceAutoBlock && e.Reason == row.Reason &&
			(e.ExpiresAt.Equal(deadline) || oldLegacy) {
			c.Stored = &e
			deadline = e.ExpiresAt
		}
	}
	if tdb != nil {
		tdb.mu.RLock()
		defer tdb.mu.RUnlock()
		reason, expiry := tdb.badIPs[ip], tdb.badIPExpiry[ip]
		reloaded := reason == "permanent-blocklist" && c.Stored != nil && expiry.Equal(c.Stored.ExpiresAt)
		if expiry.Equal(deadline) && !tdb.operatorTemp[ip] && (reason == row.Reason || reloaded) {
			c.MemoryExpiry = expiry
		}
	}
	return c, nil
}

func (c liftCleanup) removeThreat(ip string) error {
	tdb := GetThreatDB()
	if tdb != nil {
		tdb.writeMu.Lock()
		defer tdb.writeMu.Unlock()
	}
	if c.Stored != nil {
		db := store.Global()
		if db == nil {
			return errors.New("central lift needs the threat store for cleanup")
		}
		if err := db.RemoveAutoBlockIfUnchanged(*c.Stored); err != nil {
			return err
		}
	}
	if tdb != nil {
		tdb.mu.Lock()
		defer tdb.mu.Unlock()
		expiry := tdb.badIPExpiry[ip]
		reason := tdb.badIPs[ip]
		reloaded := reason == "permanent-blocklist" && c.Stored != nil && c.Stored.ExpiresAt.Equal(expiry)
		if !expiry.IsZero() && !tdb.operatorTemp[ip] && (reloaded || (reason == c.Row.Reason && expiry.Equal(c.MemoryExpiry))) {
			tdb.removeTemporaryLocked(ip)
		}
	}
	return nil
}

func (w *autoBlockStateWork) finishLiftCleanup(path, ip string, state *blockState, claims *centralBlocks) error {
	c := claims.Cleanup[ip]
	if err := c.removeThreat(ip); err != nil {
		return err
	}
	n := len(state.IPs)
	state.IPs = slices.DeleteFunc(state.IPs, func(row blockedIP) bool {
		return normalizeBlockIP(row.IP) == ip && row.BlockedAt.Equal(c.Row.BlockedAt) &&
			row.ExpiresAt.Equal(c.Row.ExpiresAt) && row.Reason == c.Row.Reason && row.FindingID == c.Row.FindingID && row.LoginSpray == c.Row.LoginSpray
	})
	if len(state.IPs) != n {
		if err := w.writeState(path, state); err != nil {
			return err
		}
	}
	delete(claims.Cleanup, ip)
	claims.dirty = true
	return w.saveClaims(path, claims)
}

// liftLegacyRow removes the firewall row c records, only while it is still
// that automatic row.
func liftLegacyRow(c centralBlock, ip, reason string) error {
	engine, ok := getIPBlocker().(centralLiftEngine)
	if !ok {
		return errNoLiftEngine
	}
	rows, err := engine.BlockedEntries()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(rows, func(r firewall.BlockedEntry) bool { return normalizeBlockIP(r.IP) == ip })
	if i < 0 {
		return errLiftRowAbsent
	}
	if !c.legacyRow(rows[i]) {
		return firewall.ErrBlockChanged
	}
	var pending firewall.PendingAudit
	err = pending.Settle(engine.LiftBlockIfUnchanged(rows[i], reason))
	warnPendingAutoAudit(pending)
	return err
}

func (w *autoBlockStateWork) saveClaims(statePath string, claims *centralBlocks) error {
	err := claims.saveIfChanged(statePath)
	w.observe(err)
	return err
}

// CentralClaims lists addresses with central-only blocks, challenges or
// unfinished lift cleanup, in sorted order.
func CentralClaims(cfg *config.Config) ([]string, error) {
	work := autoBlockQueues.acquire()
	defer work.finish()
	claims, err := readCentralBlocks(cfg.StatePath)
	if err != nil {
		return nil, err
	}
	var out []string
	if len(claims.IPs) != 0 || len(claims.Cleanup) != 0 {
		state, err := work.readState(cfg.StatePath)
		if err != nil {
			return nil, err
		}
		claims.prune(state, autoBlockNow())
		if err := work.saveClaims(cfg.StatePath, claims); err != nil {
			return nil, err
		}
		for ip := range claims.Cleanup {
			out = append(out, ip)
		}
		for ip, c := range claims.IPs {
			if c.Local == nil {
				out = append(out, ip)
			}
		}
	}
	if list := GetChallengeIPList(); list != nil {
		out = append(out, list.CentralIPs()...)
	}
	work.complete()
	slices.Sort(out)
	return slices.Compact(out), nil
}
