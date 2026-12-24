package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/platform"
)

func runPreloadWorker() {
	os.Exit(preloadWorker(os.Geteuid(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr, removePreloadWithConfig))
}

// removePreloadWithConfig checks the current configuration again and records
// to the daemon's action log, as removePrivilegeBitsWithConfig does.
func removePreloadWithConfig(req checks.PreloadRequest) (checks.PreloadResult, error) {
	cfg, err := loadHardeningWorkerConfig()
	if err != nil {
		return checks.PreloadResult{}, err
	}
	if !checks.PreloadRemovalEnabled(cfg) || cfg.AutoResponseDryRunEnabled() {
		return checks.PreloadResult{}, errors.New("current configuration does not permit removing preload entries")
	}
	actionlog.SetSink(actionlog.NewFileSink(func() string { return actionLogFileFor(cfg) }, func(err error) { fmt.Fprintf(os.Stderr, "action log write failed: %v\n", err) }), cfg.Hostname)
	return checks.RemoveNewPreloadEntries(context.Background(), platform.Detect(), req, false), nil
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
