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

// managesCountryLists reports whether the daemon keeps the lists of the
// blocked countries current. A folder the operator chose can hold lists of
// their own, so only csm firewall update-geoip writes there.
func managesCountryLists(cfg *config.Config) bool {
	fw := cfg.Firewall
	return fw != nil && fw.Enabled && len(fw.CountryBlock) > 0 &&
		filepath.Clean(firewall.CountryDBDir(fw, cfg.StatePath)) == filepath.Join(cfg.StatePath, "geoip")
}

// updateCountryLists writes the lists from the installed database and loads
// the changed ones into the firewall.
func (d *Daemon) updateCountryLists(cfg *config.Config, editions []string) {
	dir := filepath.Join(cfg.StatePath, "geoip")
	db := geoip.CountryDatabase(dir, editions)
	if db == "" {
		return // The failed download is already in the log.
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-d.stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	changed, built, err := firewall.UpdateCountryLists(ctx, dir, cfg.Firewall.CountryBlock, db, d.readCountryRanges)
	if err != nil && ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "[%s] country lists: %v\n", ts(), err)
	}
	if len(changed) == 0 {
		return
	}
	fmt.Fprintf(os.Stderr, "[%s] country lists: %d updated from %s built %s\n", ts(), len(changed), filepath.Base(db), built.Format("2006-01-02"))
	if err := d.refreshCountrySets(); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] country lists: the firewall still uses the previous ones: %v\n", ts(), err)
	}
}

func (d *Daemon) refreshCountrySets() error {
	if d.fwEngine == nil {
		return nil
	}
	return d.fwEngine.RefreshCountrySets()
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
