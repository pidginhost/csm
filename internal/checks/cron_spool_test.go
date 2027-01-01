package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/modsec"
)

// The crontab fixtures in this package are written for the cronie layout
// (/var/spool/cron/<user>). Pin the platform seam so the suite does not
// change shape on a Debian-based test host; tests that exercise the Debian
// layout pin it explicitly with withCronSpoolDir.
func TestMain(m *testing.M) {
	cronSpoolDir = func() string { return "/var/spool/cron" }
	SetZipLister(inProcessZipLister{})
	// The test host's web server is not the one a test describes.
	SetHTTPRewrite(HTTPRewrite{State: RewriteNone})
	// Nor are its running web servers and accounts: site discovery on an
	// ambient host reads only the configured roots, all unattributed.
	PinSiteDiscoveryForTest()
	// A PHP fix reloads Apache; never the test host's.
	hardeningReloadApache = func() (bool, error) { return false, nil }
	// Every applied fix writes an undo record; keep them out of the real store.
	undoRoot, err := os.MkdirTemp("", "csm-hardening-undo-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	hardeningUndoDir, hardeningUndoOwner = filepath.Join(undoRoot, "undo"), os.Getuid()
	// A real lswsctrl on the host must never trigger a PHP restart.
	hardeningLSWSCtrl = filepath.Join(undoRoot, "lswsctrl")
	hardeningLSPHPRestartMarker = filepath.Join(undoRoot, ".lsphp_restart.txt")
	code := modsec.RunTestsWithLockDir(m.Run)
	_ = os.RemoveAll(undoRoot)
	os.Exit(code)
}

// parallelWithoutCoverage is for slow tests that change no package state and
// measure no time. Go runs them together after the package's other tests. The
// coverage counters are shared, so there they are faster one at a time.
func parallelWithoutCoverage(t *testing.T) {
	t.Helper()
	if testing.CoverMode() == "" {
		t.Parallel()
	}
}
