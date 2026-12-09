package checks

import (
	"errors"
	"slices"
	"sync/atomic"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
)

// CentralLifter lifts a block the admission owner applied for central
// intelligence alone. True means it removed the block; false means a local
// claim holds it or nothing central stands; an error means ask later.
type CentralLifter interface {
	LiftCentral(target string) (bool, error)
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
// tracker, threat and claim records. A block a local request claimed
// stays, and a row someone else replaced is left alone. An error means the
// block could not be judged or removed now; its records stay for a retry.
func LiftCentral(cfg *config.Config, ip, cause string) (CentralLiftResult, error) {
	ip = normalizeBlockIP(ip)
	var res CentralLiftResult
	work := autoBlockQueues.acquire()
	defer work.finish()
	if list := GetChallengeIPList(); list != nil {
		res.Challenge = list.LiftCentral(ip)
	}
	err := liftCentralBlock(cfg, work, ip, cause, &res)
	if res.Block || res.Challenge {
		actionlog.Write(actionlog.Record{
			Op: "respond.block_ip", Action: "central_lift", Actor: actionlog.Daemon,
			Target: ip, Reason: cause, Result: actionlog.Applied,
		})
	}
	work.complete()
	return res, err
}

func liftCentralBlock(cfg *config.Config, work *autoBlockStateWork, ip, cause string, res *CentralLiftResult) error {
	claims := loadCentralBlocks(cfg.StatePath)
	if _, ok := claims.IPs[ip]; !ok {
		return nil
	}
	state, err := work.readState(cfg.StatePath)
	if err != nil {
		return err
	}
	// A claim without its standing tracker row names nothing central.
	claims.prune(state, autoBlockNow())
	c, ok := claims.IPs[ip]
	switch {
	case !ok:
		return work.saveClaims(cfg.StatePath, claims)
	case c.Local != nil:
		// An interrupted local claim; its replay owns the block.
		res.Local = true
		return nil
	case c.Admission:
		lifter := getCentralLifter()
		if lifter == nil {
			return errNoCentralLifter
		}
		lifted, err := lifter.LiftCentral(ip)
		if err != nil {
			return err
		}
		if !lifted {
			res.Local = true
			claims.drop(ip)
			return work.saveClaims(cfg.StatePath, claims)
		}
	default:
		err := liftLegacyRow(c, ip, "central lift: "+cause)
		if errors.Is(err, firewall.ErrBlockChanged) {
			// The row belongs to someone else now.
			claims.drop(ip)
			return work.saveClaims(cfg.StatePath, claims)
		}
		if err != nil {
			return err
		}
	}
	res.Block = true
	state.IPs = slices.DeleteFunc(state.IPs, func(r blockedIP) bool { return normalizeBlockIP(r.IP) == ip })
	DropAutoBlockThreatRow(ip)
	claims.drop(ip)
	if err := work.saveClaims(cfg.StatePath, claims); err != nil {
		return err
	}
	return work.writeState(cfg.StatePath, state)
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
	if i < 0 || !c.legacyRow(rows[i]) {
		return firewall.ErrBlockChanged
	}
	return engine.LiftBlockIfUnchanged(rows[i], reason)
}

func (w *autoBlockStateWork) saveClaims(statePath string, claims *centralBlocks) error {
	err := claims.saveIfChanged(statePath)
	w.observe(err)
	return err
}

// CentralClaims lists, sorted, the addresses whose block or challenge rests
// on central intelligence alone.
func CentralClaims(cfg *config.Config) ([]string, error) {
	work := autoBlockQueues.acquire()
	defer work.finish()
	claims := loadCentralBlocks(cfg.StatePath)
	var out []string
	if len(claims.IPs) != 0 {
		state, err := work.readState(cfg.StatePath)
		if err != nil {
			return nil, err
		}
		claims.prune(state, autoBlockNow())
		for ip, c := range claims.IPs {
			if c.Local == nil {
				out = append(out, ip)
			}
		}
	}
	if list, ok := GetChallengeIPList().(interface{ CentralIPs() []string }); ok {
		out = append(out, list.CentralIPs()...)
	}
	work.complete()
	slices.Sort(out)
	return slices.Compact(out), nil
}
