package daemon

import (
	"encoding/json"
	"fmt"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/integrity"
	"github.com/pidginhost/csm/internal/store"
)

// baselineScan runs the baseline sweep; a seam for tests.
var baselineScan = checks.RunAllDryRun

// handleBaseline clears the alert state and captures the current host as
// the new known-good reference. Mirrors the old `csm baseline` flow but
// runs inside the daemon so no external lock coordination is needed.
//
// The daemon serialises baseline requests. Periodic scans keep using
// the live store until the baseline commits.
func (c *ControlListener) handleBaseline(argsRaw json.RawMessage) (any, error) {
	var args control.BaselineArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}

	c.d.baselineMu.Lock()
	defer c.d.baselineMu.Unlock()

	histCount := 0
	if sdb := store.Global(); sdb != nil {
		histCount = sdb.HistoryCount()
	}

	if histCount > 0 && !args.Confirm {
		return control.BaselineResult{
			HistoryCleared: histCount,
			NeedsConfirm:   true,
		}, nil
	}

	cfg := c.d.currentCfg()
	scan := c.d.store.BeginBaseline()
	findings, _ := baselineScan(cfg, scan)
	if err := scan.CommitBaseline(findings); err != nil {
		return nil, fmt.Errorf("saving baseline: %w", err)
	}

	binaryHash, err := integrity.HashFile(c.d.binaryPath)
	if err != nil {
		return nil, fmt.Errorf("hashing binary: %w", err)
	}
	// The scan takes minutes. Settings saved or reloaded during it are the ones
	// to sign and keep live, and their writers hold this lock.
	configMu := integrity.ConfigWriteMutex()
	configMu.Lock()
	defer configMu.Unlock()
	cfg = c.d.currentCfg()
	signed, err := integrity.SignConfigFilePreservingSnapshot(cfg.ConfigFile, cfg.ConfigDir, binaryHash)
	if err != nil {
		return nil, fmt.Errorf("saving integrity: %w", err)
	}
	publishSignedBaselineConfig(cfg, signed)

	return control.BaselineResult{
		Findings:       len(findings),
		HistoryCleared: histCount,
		BinaryHash:     binaryHash,
		ConfigHash:     signed.Integrity.ConfigHash,
	}, nil
}

func publishSignedBaselineConfig(live, signedMain *config.Config) {
	resynced := *live
	resynced.Integrity = signedMain.Integrity
	// confd_hash was selected by the on-disk main config's exemption list.
	// Publish both together without mutating the config other goroutines read.
	resynced.ConfD = signedMain.ConfD
	config.SetActive(&resynced)
}
