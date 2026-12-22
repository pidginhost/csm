package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/platform"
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
	siteRootsPlatform = func() platform.Info {
		info := platform.Detect()
		info.ApacheState, info.NginxState = platform.ServiceInactive, platform.ServiceInactive
		return info
	}
	siteOwner = func(uint32) (string, bool, error) { return "", false, nil }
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
	code := m.Run()
	_ = os.RemoveAll(undoRoot)
	os.Exit(code)
}
