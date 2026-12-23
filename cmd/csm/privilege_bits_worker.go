package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/platform"
)

func runPrivilegeBitsWorker() {
	os.Exit(privilegeBitsWorker(os.Geteuid(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr, removePrivilegeBitsWithConfig))
}

// removePrivilegeBitsWithConfig records to the daemon's action log. The unit
// lacks the daemon's environment, so the ordinary load can fail on a secret
// and fall back to another log. Nothing changes without the right one.
func removePrivilegeBitsWithConfig(files []checks.PrivilegeBitsFile) ([]checks.PrivilegeBitsResult, error) {
	cfg, err := loadHardeningWorkerConfig()
	if err != nil {
		return nil, err
	}
	if !checks.PrivilegeBitsEnabled(cfg) || cfg.AutoResponseDryRunEnabled() {
		return nil, fmt.Errorf("current configuration does not permit privilege bit removal")
	}
	actionlog.SetSink(actionlog.NewFileSink(func() string { return actionLogFileFor(cfg) }, func(err error) { fmt.Fprintf(os.Stderr, "action log write failed: %v\n", err) }), cfg.Hostname)
	return checks.RemoveAddedPrivilegeBits(context.Background(), platform.Detect(), files, false), nil
}

// privilegeBitsWorker handles one request for a root caller and writes the
// results to stdout. The daemon starts it outside its sandbox, which leaves
// /usr read-only.
func privilegeBitsWorker(euid int, args []string, in io.Reader, out, errOut io.Writer, remove func([]checks.PrivilegeBitsFile) ([]checks.PrivilegeBitsResult, error)) int {
	if euid != 0 || !hardeningWorkerArgs(checks.PrivilegeBitsWorkerCommand, args) {
		_, _ = fmt.Fprintln(errOut, "privilege bits worker requires root and reads one request from stdin")
		return 1
	}
	if err := checks.HandlePrivilegeBits(in, out, remove); err != nil {
		_, _ = fmt.Fprintln(errOut, err)
		return 1
	}
	return 0
}
