package daemon

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"time"

	"github.com/pidginhost/csm/internal/advisory"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/parseworker"
	"github.com/pidginhost/csm/internal/signatures"
)

const (
	advisoryFirstDelay = time.Minute
	advisorySpread     = 10 * time.Minute // keeps a fleet from asking the mirror at once
	advisoryInterval   = 24 * time.Hour
	advisoryRetry      = time.Hour
)

// advisoryUpdate is a seam for tests.
var advisoryUpdate = signatures.AdvisoryUpdate

// advisoryUpdater keeps the installed advisory feed current.
func (d *Daemon) advisoryUpdater() {
	defer d.wg.Done()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-d.stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	wait := advisoryFirstDelay + rand.N(advisorySpread) // #nosec G404 -- spreads load, not a secret.
	for {
		select {
		case <-d.stopCh:
			return
		case <-time.After(wait):
		}
		wait = advisoryRetry
		if d.updateAdvisories(ctx) {
			wait = advisoryInterval
		}
	}
}

func (d *Daemon) updateAdvisories(ctx context.Context) bool {
	head, updated, err := advisoryUpdate(ctx, signatures.AdvisoryOptions{
		StatePath:  d.cfg.StatePath,
		URL:        d.cfg.Advisories.URL,
		SigningKey: d.cfg.Advisories.SigningKey,
		Read:       d.readAdvisories,
	})
	if errors.Is(err, signatures.ErrUpdateRollback) {
		d.emitReloadFinding(alert.Critical, "signature_update_rollback",
			fmt.Sprintf("Advisory feed refused by rollback protection: %v", err))
		return false
	}
	if err != nil {
		if ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "[%s] advisories: update failed, keeping the installed data: %v\n", ts(), err)
		}
		return false
	}
	if updated {
		total := 0
		for _, n := range head.Counts {
			total += n
		}
		fmt.Fprintf(os.Stderr, "[%s] advisories: installed %d advisories built %s\n", ts(), total, head.Generated.Format(time.RFC3339))
	}
	return true
}

// readAdvisories parses one downloaded feed in a worker started for it.
func (d *Daemon) readAdvisories(ctx context.Context, f *os.File) ([]byte, advisory.Header, error) {
	unit := d.parseWorkerUnit(parseWorkerUnitPrefix+"advisories0", parseworker.DefaultMemoryLimit, advisory.MaxInstalledBytes, parseWorkerHiddenPaths())
	r, err := parseworker.NewAdvisoryReader(parseworker.ListerConfig{
		Launch: countParseWorkerStarts("advisories", parseWorkerLauncher(unit)),
		Log:    logParseWorker,
		OnJob:  func(outcome string, memory uint64) { recordParseJob("advisories", outcome, memory) },
	})
	if err != nil {
		return nil, advisory.Header{}, err
	}
	defer func() { _ = r.Stop() }()
	return r.Read(ctx, f)
}
