package daemon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/parseworker"
)

// A firewall restart replaces the engine configuration independently of
// the daemon snapshot. Read it outside a prepare/apply/rollback sequence.
func (d *Daemon) countryListConfig() *config.Config {
	if d.fwEngine == nil {
		return d.activeOrStartupCfg()
	}
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	return &config.Config{StatePath: d.cfg.StatePath, Firewall: d.fwEngine.Config()}
}

// managesCountryLists reports whether the daemon keeps the lists of the
// blocked countries current. A folder the operator chose can hold lists of
// their own, so only csm firewall update-geoip writes there.
func managesCountryLists(cfg *config.Config) bool {
	fw := cfg.Firewall
	return fw != nil && fw.Enabled && len(fw.CountryBlock) > 0 && fw.CountryDBPath == ""
}

// stopContext ends when the daemon stops or cancel is called.
func (d *Daemon) stopContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-d.stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// updateCountryLists writes the lists from the installed database and loads
// the changed ones into the firewall.
func (d *Daemon) updateCountryLists(cfg *config.Config, editions []string) {
	if !managesCountryLists(cfg) {
		return // The firewall can change during the download.
	}
	dir := filepath.Join(cfg.StatePath, "geoip")
	db := geoip.CountryDatabase(dir, editions)
	if db == "" {
		return // The failed download is already in the log.
	}
	ctx, cancel := d.stopContext()
	defer cancel()
	got, err := geoip.ReadCountryDatabase(ctx, db, cfg.Firewall.CountryBlock, d.readCountryRanges)
	if err != nil {
		if ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "[%s] country lists: %v\n", ts(), err)
		}
		return
	}

	// Do not hold up firewall changes while the worker runs. Discard its
	// reply if a restart replaced the configuration in the meantime.
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	if d.fwEngine != nil && d.fwEngine.Config() != cfg.Firewall {
		return
	}
	if err = d.countryUpdateAllowedLocked(); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] country lists: %v\n", ts(), err)
		return
	}
	changed, built, err := firewall.WriteCountryLists(dir, cfg.Firewall.CountryBlock, got)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] country lists: %v\n", ts(), err)
	}
	if len(changed) > 0 {
		fmt.Fprintf(os.Stderr, "[%s] country lists: %d updated from %s built %s\n", ts(), len(changed), filepath.Base(db), built.Format("2006-01-02"))
	}
	// Ask even if the files match. A previous refresh may have failed.
	if d.fwEngine == nil || built.IsZero() {
		return
	}
	if err = d.fwEngine.RefreshChangedCountrySets(); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] country lists: firewall refresh failed: %v\n", ts(), err)
	}
}

func (d *Daemon) refreshCountrySets() error {
	if d.fwEngine == nil {
		return nil
	}
	firewallDeadmanMu.Lock()
	defer firewallDeadmanMu.Unlock()
	if err := d.countryUpdateAllowedLocked(); err != nil {
		return err
	}
	return d.fwEngine.RefreshCountrySets()
}

func (d *Daemon) countryUpdateAllowedLocked() error {
	confirmFile, _, _ := firewallRollbackFiles(d.cfg.StatePath)
	return rejectPendingFirewallConfirmation(confirmFile)
}

// readCountryRanges reads one database in a worker started for it.
func (d *Daemon) readCountryRanges(ctx context.Context, db *os.File, codes []string) (geoip.CountryRanges, error) {
	unit := d.parseWorkerUnit(parseWorkerUnitPrefix+"countries0", parseworker.DefaultMemoryLimit, geoip.MaxCountryRangesBytes, parseWorkerHiddenPaths())
	return parseworker.ReadCountryRanges(ctx, parseworker.ListerConfig{
		Launch: countParseWorkerStarts("countries", parseWorkerLauncher(unit)),
		Log:    logParseWorker,
		OnJob:  func(outcome string, memory uint64) { recordParseJob("countries", outcome, memory) },
	}, db, codes)
}
