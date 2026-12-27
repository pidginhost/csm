package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

func runPreloadWorker() {
	os.Exit(preloadWorker(os.Geteuid(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr, removePreloadWithConfig))
}

// removePreloadWithConfig checks the current configuration again and records
// to the daemon's action log, as removePrivilegeBitsWithConfig does.
func removePreloadWithConfig(req checks.PreloadRequest) (checks.PreloadResult, error) {
	cfg, err := preloadWorkerConfig()
	if err != nil && !req.Finish {
		return checks.PreloadResult{}, err
	}
	if cfg != nil {
		actionlog.SetSink(actionlog.NewFileSink(func() string { return actionLogFileFor(cfg) }, func(err error) { fmt.Fprintf(os.Stderr, "action log write failed: %v\n", err) }), cfg.Hostname)
	}
	if req.Finish {
		return req.FinishEntries(context.Background(), platform.Detect(), err), nil
	}
	if !req.Hold || req.Snapshot == "" {
		return checks.PreloadResult{}, errors.New("preload removal requires a snapshot and independent confirmation")
	}
	return checks.RemoveNewPreloadEntries(context.Background(), platform.Detect(), req, false), nil
}

// preloadWorkerConfig returns the configuration also when it no longer permits
// a removal. Entries that are off the list still have to go back then.
func preloadWorkerConfig() (*config.Config, error) {
	cfg, err := loadHardeningWorkerConfig()
	if err != nil {
		return nil, err
	}
	if !checks.PreloadRemovalEnabled(cfg) || cfg.AutoResponseDryRunEnabled() {
		return cfg, errors.New("current configuration does not permit removing preload entries")
	}
	if err = checks.CheckPreloadState(cfg.StatePath, os.Geteuid()); err != nil {
		return cfg, fmt.Errorf("checking suppression directory: %w", err)
	}
	suppressed, err := state.SuppressedAt(cfg.StatePath, checks.PreloadEntryFinding())
	if err != nil {
		return cfg, fmt.Errorf("reading suppressions: %w", err)
	}
	if suppressed {
		return cfg, errors.New("preload change is suppressed")
	}
	return cfg, nil
}

// preloadWorker handles one request for a root caller and writes the result to
// stdout. The daemon starts it outside its sandbox, which cannot write /etc.
func preloadWorker(euid int, args []string, in io.Reader, out, errOut io.Writer, remove func(checks.PreloadRequest) (checks.PreloadResult, error)) int {
	if euid != 0 || !hardeningWorkerArgs(checks.PreloadWorkerCommand, args) {
		_, _ = fmt.Fprintln(errOut, "preload worker requires root and reads one request from stdin")
		return 1
	}
	if err := checks.HandlePreload(in, out, remove); err != nil {
		_, _ = fmt.Fprintln(errOut, err)
		return 1
	}
	return 0
}
