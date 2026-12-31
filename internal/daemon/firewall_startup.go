package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/admissionowner"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/challenge"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/mailranges"
	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/threatintel"
)

type firewallStartupOps struct {
	newEngine func(*firewall.FirewallConfig, string, firewall.StateStore) (*firewall.Engine, error)
	apply     func(*firewall.Engine) error
	// open, when set, replaces openFirewallStore.
	open firewallOpen
	// unproven, when set, replaces readUnprovenBlockActions; settled
	// replaces readSettledBlockActions and removeRows
	// (*firewall.Engine).RemoveBlockActionRows.
	unproven   func([]string) ([]string, error)
	settled    func([]string) ([]string, error)
	removeRows func(*firewall.Engine, []string) (int, error)
	// retime, when set, replaces (*firewall.Engine).RetimeBlocks.
	retime func(*firewall.Engine) error
	// leaseFloor, when set, replaces readFirewallLeaseFloor, and
	// setLeaseFloor replaces (*firewall.Engine).SetLeaseFloor.
	leaseFloor    func() (time.Time, error)
	setLeaseFloor func(*firewall.Engine, time.Time)
	// setBootClock, when set, replaces (*firewall.Engine).SetBootClock.
	setBootClock func(*firewall.Engine, func() (string, time.Duration, error))
	leaseWarning func(error)
	// clockHold, when set, replaces readFirewallClockHold.
	clockHold func() (time.Time, bool)
	delays    []time.Duration
}

func (d *Daemon) startFirewall() {
	d.startFirewallUsing(firewallStartupOps{
		newEngine: firewall.NewEngine,
		apply:     (*firewall.Engine).Apply,
		delays:    []time.Duration{time.Second, 2 * time.Second},
	})
	d.retireChallengeGates()
}

// retirePortGates is replaced by tests.
var retirePortGates = challenge.RetirePortGates

func (d *Daemon) retireChallengeGates() {
	// A pending rollback can still restore a ruleset that opens an old
	// port. Keep its gate through that window and retire it on a later start.
	if firewallConfirmationStatus(d.cfg.StatePath) != nil {
		return
	}
	// Without the new gate an earlier one can be all that guards an open port.
	if d.challengeGateErr != nil {
		return
	}
	if d.fwEngine == nil {
		// The rules of a disabled firewall still accept the port until the
		// operator removes them. After that a gate only keeps it closed.
		if fw := d.cfg.Firewall; fw != nil && fw.Enabled {
			return
		}
		if left, unknown := d.firewallRulesLeft(false); left || unknown != "" {
			return
		}
		// Asking for tables would load the kernel module.
		if possible, _ := firewallTablesPossible(); !possible {
			return
		}
	}
	if err := retirePortGates(d.challengeGatePort); err != nil {
		csmlog.Warn("could not remove old challenge port gates", "err", err)
	}
}

// Retry before publishing the engine or starting its consumers. Each attempt
// gets a fresh netlink transaction; a failed Apply preserves the kernel rules.
func retryFirewallStartup(stop <-chan struct{}, delays []time.Duration, attempt func() (*firewall.Engine, error)) (*firewall.Engine, error) {
	for i := 0; ; i++ {
		select {
		case <-stop:
			return nil, context.Canceled
		default:
		}
		engine, err := attempt()
		if err == nil {
			return engine, nil
		}
		// A fresh engine cannot distinguish a missing file from a rename
		// whose directory sync failed in the previous attempt.
		if errors.Is(err, firewall.ErrStateNotKeptAside) || i == len(delays) {
			return nil, err
		}
		timer := time.NewTimer(delays[i])
		select {
		case <-stop:
			timer.Stop()
			return nil, context.Canceled
		case <-timer.C:
		}
	}
}

func (d *Daemon) startFirewallUsing(ops firewallStartupOps) {
	defer d.firewallStarted.Store(true)
	if err := checks.InitAutoBlockQueueHealth(d.cfg.StatePath); err != nil {
		csmlog.Error("auto-block retry state unreadable", "err", err)
	}
	effectiveFirewall := config.EffectiveFirewallConfig(d.cfg)
	d.reportSMTPBlock(effectiveFirewall)
	if effectiveFirewall == nil || !effectiveFirewall.Enabled {
		d.openUnusedFirewall(ops.open)
		return
	}
	if err := d.attachChallengePortGate(); err != nil {
		csmlog.Error("challenge port-gate install failed; the firewall leaves the challenge port closed", "err", err)
	}
	effectiveFirewall = gatedFirewallConfig(d.cfg, d.challengeGatePort)

	engine, err := retryFirewallStartup(d.stopCh, ops.delays, func() (*firewall.Engine, error) {
		return d.prepareFirewall(effectiveFirewall, ops)
	})
	d.reportFirewallSettled()
	if err != nil {
		d.forgetSMTPNoticeUnlessApplied(nil)
		d.fwStartupError = err.Error()
		csmlog.Error("firewall remains unmanaged after startup attempts", "err", err)
		return
	}
	d.fwStartupError = ""

	// Apply does not consult the verdict callback. Install the shutdown
	// context only after a successful firewall setup so a failed init
	// does not leave behind a stopCh waiter.
	verdictCtx, cancelVerdict := context.WithCancel(context.Background())
	go func() {
		<-d.stopCh
		cancelVerdict()
	}()
	engine.SetShutdownContext(verdictCtx)

	// Read before the owner can see the engine: its own release may fail and
	// must still be repeated here.
	clockHeld := engine.ClockHeld()
	d.setFirewallEngine(engine)
	if clockHeld {
		d.wg.Add(1)
		obs.Go("firewall-clock-hold", func() {
			defer d.wg.Done()
			releaseFirewallClock(d.stopCh, clockHoldPoll, engine.ReleaseClock, ops.readClockHold)
		})
	}
	// A rollback restores the rows of its window's start; they are gated
	// again as they were here, and the restored blocks are retimed.
	retime := ops.retime
	if retime == nil {
		retime = (*firewall.Engine).RetimeBlocks
	}
	setFirewallRestoreHooks(func() error {
		if err := gateFirewallRows(engine, ops); err != nil {
			return err
		}
		d.dynDNSRestored = true
		if d.dynDNS != nil {
			d.dynDNS.Wake()
		}
		return nil
	}, func() {
		if err := retime(engine); err != nil {
			csmlog.Warn("firewall blocks keep the timers of the restored ruleset", "err", err)
		}
	})
	setFirewallRollbackMonitor(engine)

	// Set firewall engine for auto-blocking
	checks.SetIPBlocker(engine)
	// Prune auto-response subnet blocks that now intersect the DoS-exempt set.
	// The mail-provider cache is loaded (initMailRanges ran before startFirewall)
	// and Apply has completed, so the exempt set is current.
	checks.PruneExemptAutoSubnets(d.cfg, engine)
	// Wire the incident firewall hand-off through the ApplyBlock chokepoint
	// so the correlator distinguishes live mutation from dry-run and no-op
	// outcomes AND spray blocks leave the standard evidence trail.
	SetIncidentSprayBlocker(d.applyIncidentBlock)

	var allowed []firewall.AllowedEntry
	if fwState, err := firewall.LoadState(d.cfg.StatePath); err != nil {
		csmlog.Warn("firewall active, block and allow counts unavailable", "err", err)
	} else {
		csmlog.Info("firewall active",
			"blocked_ips", len(fwState.Blocked),
			"allowed_ips", len(fwState.Allowed),
		)
		allowed = fwState.Allowed
	}

	resolver := d.newDynDNSResolver(effectiveFirewall, engine, allowed)
	firewallDeadmanMu.Lock()
	d.dynDNS = resolver
	firewallDeadmanMu.Unlock()
	d.wg.Add(1)
	obs.Go("dyndns-resolver", func() {
		defer d.wg.Done()
		resolver.Run(d.stopCh)
	})

	// Start Cloudflare IP whitelist refresh if configured
	if d.cfg.Cloudflare.Enabled {
		d.wg.Add(1)
		obs.Go("cloudflare-refresh", d.cloudflareRefreshLoop)
		csmlog.Info("cloudflare IP whitelist enabled", "refresh_hours", d.cfg.Cloudflare.RefreshHours)
	}
}

type dynDNSEngine interface {
	AllowIP(ip, reason, source string) error
	RemoveAllowIPBySource(ip, source string) error
	UpdateInfraResolved(host string, ips []string)
	DropInfraResolved(host string)
}

// newDynDNSResolver builds the resolver even without a hostname: a firewall
// restart can add one. The same resolver loop also services hostnames listed
// under infra_ips so they get DNS-refreshed into the engine's infra-block
// guard; otherwise the hostname entries would only protect operators whose IPs
// never move, which defeats the point of listing them by name.
func (d *Daemon) newDynDNSResolver(cfg *firewall.FirewallConfig, engine dynDNSEngine, saved []firewall.AllowedEntry) *firewall.DynDNSResolver {
	hosts, infraHosts := dynDNSHostnames(cfg)
	resolver := firewall.NewDynDNSResolver(nil, engine)
	resolver.SetInfraEngine(engine)
	resolver.SetHosts(hosts, infraHosts)
	resolver.RestoreAllowed(saved)
	if d.fwEngine != nil {
		resolver.SetRefresh(func(apply func()) {
			firewallDeadmanMu.Lock()
			defer firewallDeadmanMu.Unlock()
			// A configuration swap publishes a new immutable pointer.
			// Reuse the host list across answers in the same generation.
			if live := d.fwEngine.Config(); live != cfg && live != nil {
				resolver.SetHosts(dynDNSHostnames(live))
				cfg = live
			}
			if d.dynDNSRestored {
				st, err := firewall.LoadState(d.cfg.StatePath)
				if err != nil {
					csmlog.Warn("restored hostname allows unavailable", "err", err)
					return
				}
				resolver.RestoreAllowed(st.Allowed)
				d.dynDNSRestored = false
			}
			apply()
		})
	}
	resolver.SetFindingSink(func(host string) {
		if !alert.TryEnqueue(d.alertCh, dynDNSUnresolvableFinding(host)) {
			atomic.AddInt64(&d.droppedAlerts, 1)
			fmt.Fprintf(os.Stderr, "[%s] alert channel full, dropping dyndns guard finding: %s\n", ts(), host)
		}
	})
	if len(hosts) > 0 {
		csmlog.Info("DynDNS resolver active", "hosts", len(hosts), "infra_hosts", len(infraHosts))
	}
	return resolver
}

// dynDNSHostnames returns every hostname cfg allows, and those that also feed
// the infra guard.
func dynDNSHostnames(cfg *firewall.FirewallConfig) (hosts, infraHosts []string) {
	infraHosts = infraHostnames(cfg.InfraIPs)
	hosts = append([]string{}, cfg.DynDNSHosts...)
	for _, h := range infraHosts {
		if !containsString(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	return hosts, infraHosts
}

func (d *Daemon) prepareFirewall(effectiveFirewall *firewall.FirewallConfig, ops firewallStartupOps) (*firewall.Engine, error) {
	db, settled, openErr := d.fwJournal.start(d.cfg.StatePath, ops.open)
	// Report what was found even when this attempt fails: the next one finds
	// the files already settled.
	d.noteFirewallSettled(settled, openErr == nil)
	var state firewall.StateStore = db
	if openErr != nil {
		csmlog.Warn("firewall database unavailable", "err", openErr)
		// Without it the attempt fails, but a host that has no rules yet
		// must still get the base rules.
		state = firewall.UnreadableStore(openErr)
	}
	engine, err := ops.newEngine(effectiveFirewall, d.cfg.StatePath, state)
	if err != nil {
		// In particular, a constructor error cannot turn a preservation
		// failure into a retryable start.
		return nil, fmt.Errorf("initializing firewall: %w", errors.Join(openErr, err))
	}
	if from, held := ops.readClockHold(); held && !from.IsZero() {
		csmlog.Warn("system clock is far ahead since boot and not synchronised; temporary blocks count elapsed time until it is")
		engine.HoldClock(from)
	}

	// Wire dry-run + verdict callbacks BEFORE Apply() and before the
	// engine is exposed via d.fwEngine / checks.SetIPBlocker. The
	// auto_response.dry_run safety default is "on": if any code path
	// reaches engine.BlockIP while these callbacks are still nil, the
	// engine treats dry-run as off and the block lands live, defeating
	// the operator's stated intent. Wiring before exposure removes the
	// boot-time race window entirely.
	engine.SetDryRunRecorder(recordLegacyDryRunBlock)
	engine.SetDryRunEnabledFunc(d.autoResponseDryRunEnabled)
	engine.SetVerdictAsker(d.askVerdictCallback)
	// The auto-block path skips published-crawler IPs so a high-volume bot is
	// never re-added to blocked_ips behind the operator allowlist. Built-in and
	// operator verified_bots ranges both flow through this lookup.
	engine.SetSoftAllowChecker(func(ip string) bool {
		parsed := net.ParseIP(ip)
		return parsed != nil && threatintel.IPInAnyVerifiedBotRange(parsed)
	})
	// An operator unblock, allow or flush ends the mail spray history of the
	// released addresses, so a marker or kept evidence does not block them
	// again on their next failed login. A self-service unban ends only the
	// re-block.
	engine.SetOperatorReleaseHook(d.firewallReleased)

	// Push the mail-provider ranges loaded by initMailRanges() into the engine
	// before Apply() so the dos_exempt_nets interval sets are populated in the
	// first nftables transaction. initMailRanges() runs before startFirewall()
	// so ProviderNets() always returns the cached or embedded snapshot here.
	engine.SetDOSExemptProviderNets(mailranges.ProviderNets())

	// The first refresh runs after Apply and waits on the network. The cached
	// ranges keep Cloudflare edges accepted until then.
	if d.cfg.Cloudflare.Enabled {
		engine.SetCloudflareRanges(firewall.LoadCFState(d.cfg.StatePath))
	}

	if openErr != nil {
		if err = ops.apply(engine); !errors.Is(err, openErr) {
			err = errors.Join(openErr, err)
		}
		return nil, fmt.Errorf("applying firewall: %w", err)
	}

	seedFirewallLease(engine, ops)
	// Keep the first verdict: a retried start sees rows this one moved.
	engine.AttachJournal(db)
	if !d.fwCompared {
		d.fwSettlement, err = engine.CompareOpenActions(d.fwRowsLost)
		if err != nil {
			csmlog.Warn("interrupted firewall changes could not be read", "err", err)
		}
		d.fwCompared = true
	}
	if err = gateFirewallRows(engine, ops); err != nil {
		return nil, err
	}

	err = settleFirewallApply(ops.apply(engine))
	if err != nil {
		return nil, fmt.Errorf("applying firewall: %w", err)
	}
	if err := engine.FinishOpenActions(d.fwSettlement); err != nil {
		csmlog.Warn("interrupted firewall changes stay open until the next check", "err", err)
	}
	d.fwSettlement = nil // the running engine owns any remaining outcomes

	return engine, nil
}

// openUnusedFirewall opens the saved rows while the firewall is off: lookups
// and reports still use the lists. It does nothing once they are open.
func (d *Daemon) openUnusedFirewall(open firewallOpen) {
	if d.fwJournal.isOpen() {
		return
	}
	_, settled, err := d.fwJournal.start(d.cfg.StatePath, open)
	if d.noteFirewallSettled(settled, err == nil) {
		d.reportFirewallSettled()
	}
	if err != nil {
		csmlog.Warn("firewall database unavailable", "err", err)
	}
}

// reportFirewallSettled sends what noteFirewallSettled kept.
func (d *Daemon) reportFirewallSettled() {
	d.fwStateAsideMu.RLock()
	found := d.fwSettledFinding
	d.fwStateAsideMu.RUnlock()
	if found != nil {
		findings := []alert.Finding{*found}
		// Startup health owns its delivery, like queue health: the finding
		// queue and routine suppression must not hide missing firewall state.
		if d.store != nil {
			d.store.AppendHistory(findings)
		}
		if dispatchErr := alert.Dispatch(d.currentCfg(), findings); dispatchErr != nil {
			csmlog.Error("firewall state notification failed", "err", dispatchErr)
		}
	}
}

// noteFirewallSettled keeps what an open found until startup reports it.
// A maintenance retry reports only its own finding.
func (d *Daemon) noteFirewallSettled(settled store.FirewallSettled, opened bool) bool {
	d.fwRowsLost = d.fwRowsLost || settled.StartedEmpty
	if opened && settled.Imported {
		csmlog.Info("firewall state taken over from state.json", "rows", settled.Rows)
	}
	if opened && settled.Warning != "" {
		csmlog.Warn(settled.Warning)
	}
	finding, lost := firewallSettledFinding(settled)
	if !opened && finding != nil {
		// The plan identifies a source before the first database write.
		// Report the evidence without claiming it was installed.
		finding.Message = "firewall state recovery did not finish at startup"
		finding.Details = "Check the firewall startup error before relying on the saved blocks and allows."
		if settled.Recovered != nil {
			finding.Details += fmt.Sprintf(" The copy was written at %s (revision %d).", settled.RecoveredAt.UTC().Format(time.RFC3339), settled.Recovered.Revision)
		}
		if len(settled.SetAside) != 0 {
			finding.Details += " Files kept at " + strings.Join(settled.SetAside, ", ") + "."
		}
		if lost != "" {
			finding.Details += " Abuse reports stay paused until CSM restarts."
		}
	}
	d.fwStateAsideMu.Lock()
	defer d.fwStateAsideMu.Unlock()
	if finding != nil {
		d.fwSettledFinding = finding
	}
	if lost != "" {
		d.fwStateAside = lost
	}
	return finding != nil
}

func (d *Daemon) firewallStateSetAside() string {
	d.fwStateAsideMu.RLock()
	defer d.fwStateAsideMu.RUnlock()
	return d.fwStateAside
}

// A later successful read could expire a block before its held
// deadline has moved. Retry here, then let startup or rollback retry.
func settleHeldFirewallRows(engine *firewall.Engine) error {
	if err := engine.SettleHeldRows(); err != nil {
		if retryErr := engine.SettleHeldRows(); retryErr != nil {
			return fmt.Errorf("restoring held block timers: %w", errors.Join(err, retryErr))
		}
	}
	return nil
}

// gateFirewallRows holds back, before Apply restores them, the rows whose
// attempts the ledger has not proven applied. Without a readable ledger
// nothing is proven: the rows are restored as before, the engine never
// evicts them, and status reports why until the next start.
func gateFirewallRows(engine *firewall.Engine, ops firewallStartupOps) error {
	if err := settleHeldFirewallRows(engine); err != nil {
		return err
	}
	ids, stateErr := engine.BlockActionIDsForStartup()
	if stateErr != nil {
		// A later successful read cannot restore rows the ledger never saw.
		return fmt.Errorf("reading saved firewall actions before restore: %w", stateErr)
	}
	read := ops.unproven
	if read == nil {
		read = readUnprovenBlockActions
	}
	unproven, err := read(ids)
	if err != nil {
		engine.SetBlockActionsUnproven(err)
		csmlog.Warn("firewall restores automatic blocks without a readable ledger", "err", err)
		return nil
	}
	if len(unproven) == 0 {
		return nil
	}
	if _, markErr := engine.MarkBlockActionsUnverified(unproven); markErr != nil {
		csmlog.Warn("firewall holds unproven blocks back in memory only", "err", markErr)
	}
	// Settled rows must not return on restore. A range replacement can
	// reach here before the owner has logged or removed its member.
	// The write also carries any marks kept in memory above.
	var settled, replaced []string
	if ops.settled != nil {
		settled, err = ops.settled(unproven)
	} else {
		settled, replaced, err = readSettledBlockActions(unproven)
	}
	if err != nil {
		csmlog.Warn("firewall keeps settled blocks held back until the ledger can be read", "err", err)
		return nil
	}
	if len(settled) == 0 {
		return nil
	}
	if ops.removeRows != nil {
		_, err = ops.removeRows(engine, settled)
	} else {
		_, err = engine.RemoveBlockActionRows(settled, replaced...)
	}
	if err != nil {
		csmlog.Warn("firewall keeps settled blocks held back until their rows can be removed", "err", err)
	}
	return nil
}

// seedFirewallLease gives the engine, before Apply restores timed blocks,
// the lower bound supplied by the saved admission clock. It composes with
// the engine's own checkpoint; an unreadable ledger adds no floor.
func seedFirewallLease(engine *firewall.Engine, ops firewallStartupOps) {
	// The engine's own checkpoint resumes the lease within one boot; the
	// ledger's saved clock bounds it on a new boot.
	setBoot := ops.setBootClock
	if setBoot == nil {
		setBoot = (*firewall.Engine).SetBootClock
	}
	setBoot(engine, readBootClock)
	read, set := ops.leaseFloor, ops.setLeaseFloor
	if read == nil {
		read = readFirewallLeaseFloor
	}
	if set == nil {
		set = (*firewall.Engine).SetLeaseFloor
	}
	floor, err := read()
	if err != nil {
		if ops.leaseWarning != nil {
			ops.leaseWarning(err)
		} else {
			csmlog.Warn("firewall lease clock coverage degraded", "err", err)
		}
	}
	if floor.IsZero() {
		return
	}
	set(engine, floor)
}

// clockHoldPoll is how often a held firewall clock asks whether the system
// clock can be trusted again.
const clockHoldPoll = 5 * time.Second

func (ops firewallStartupOps) readClockHold() (time.Time, bool) {
	if ops.clockHold != nil {
		return ops.clockHold()
	}
	return readFirewallClockHold()
}

// readFirewallClockHold is the saved time the engine's clock must run from
// while a new boot's clock cannot be trusted: the admission owner waits for
// the same thing (admissionowner.TrustedReading). On a read error, keep
// an existing hold but give startup no time to start a new one from.
func readFirewallClockHold() (time.Time, bool) {
	db := store.Global()
	if db == nil {
		return time.Time{}, false
	}
	clock, err := store.ReadAdmissionClock(db)
	if err != nil {
		return time.Time{}, true
	}
	_, err = admissionowner.TrustedReading(clock, admissionowner.ReadClock, admissionowner.ClockSynchronized)
	var held *admissionowner.ClockHeld
	if err != nil && !errors.As(err, &held) {
		return time.Time{}, true
	}
	return clock.Now(), err != nil
}

// releaseFirewallClock ends the hold once the clock can be trusted. A release
// that fails is repeated, and reported once.
func releaseFirewallClock(stop <-chan struct{}, poll time.Duration, release func() error, hold func() (time.Time, bool)) {
	tick := time.NewTicker(poll)
	defer tick.Stop()
	reported := false
	for {
		if _, held := hold(); !held {
			err := release()
			if err == nil {
				return
			}
			if !reported {
				reported = true
				csmlog.Warn("firewall block timers not corrected after the clock was synchronised; retrying", "err", err)
			}
		}
		select {
		case <-stop:
			return
		case <-tick.C:
		}
	}
}

func readBootClock() (string, time.Duration, error) {
	r, err := admissionowner.ReadClock()
	return r.BootID, r.SinceBoot, err
}

func readFirewallLeaseFloor() (time.Time, error) {
	db := store.Global()
	if db == nil {
		return time.Time{}, errors.New("state database unavailable")
	}
	clock, err := store.ReadAdmissionClock(db)
	if err != nil {
		return time.Time{}, err
	}
	reading, err := admissionowner.ReadClock()
	if err != nil {
		return time.Time{}, err
	}
	return provenFirewallLease(clock, reading)
}

func provenFirewallLease(clock admission.Clock, reading admission.ClockReading) (time.Time, error) {
	if !clock.Initialized() {
		return time.Time{}, errors.New("no saved admission clock; no ledger lease floor")
	}
	_, tick, err := clock.Advance(reading)
	if err != nil {
		return time.Time{}, err
	}
	floor := clock.Proven(reading)
	if tick.Degraded {
		return floor, errors.New("host clock disagrees with the saved checkpoint; using its proven floor")
	}
	return floor, nil
}

func readSettledBlockActions(ids []string) ([]string, []string, error) {
	db := store.Global()
	if db == nil {
		return nil, nil, errors.New("state database unavailable")
	}
	return store.ReadBlockSettlements(db, ids)
}

func readUnprovenBlockActions(ids []string) ([]string, error) {
	db := store.Global()
	if db == nil {
		return nil, errors.New("state database unavailable")
	}
	return store.ReadUnprovenBlockActions(db, ids)
}

// firewallSettledFinding reports saved rows that were damaged at startup. lost
// is the kept file whose rows are not in use, empty if none are missing.
func firewallSettledFinding(settled store.FirewallSettled) (found *alert.Finding, lost string) {
	kept := strings.Join(settled.SetAside, ", ")
	f := alert.Finding{Check: "firewall_state_unreadable", Severity: alert.Critical, Timestamp: time.Now()}
	switch {
	case settled.Recovered != nil:
		f.Message = "firewall database was damaged or missing at startup; blocks and allows restored from its copy"
		f.Details = fmt.Sprintf("The copy was written at %s (revision %d) and holds %d entries. Changes made after it are missing.",
			settled.RecoveredAt.UTC().Format(time.RFC3339), settled.Recovered.Revision, settled.Rows)
		if kept != "" {
			f.Details += " The damaged database was kept at " + kept + "."
		}
	case len(settled.SetAside) == 0:
		return nil, ""
	case settled.Imported:
		f.Message = "firewall database was damaged at startup; blocks and allows restored from state.json"
		f.Details = "The damaged database was kept at " + kept + ". The history of earlier firewall changes is missing."
	case settled.StartedEmpty:
		f.Message = "firewall state file could not be read at startup; kept at " + kept
		f.Details = "The blocked and allowed addresses in the kept file could not be restored. Review the kept file and add back the entries that must stay."
		lost = settled.SetAside[0]
	default:
		f.Message = "firewall state file could not be read at startup; kept at " + kept
		f.Details = "The saved blocks and allows are in use. Changes made only in the kept file are not."
		lost = settled.SetAside[0]
	}
	if lost != "" {
		f.Details += " Abuse reports stay paused until CSM restarts, so allowed addresses are not reported."
	}
	return &f, lost
}
