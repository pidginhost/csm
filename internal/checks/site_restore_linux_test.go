//go:build linux

package checks

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/platform"
)

// A refused restore creates no directory, and says why.
func TestRestoreTargetRefusalsCreateNothing(t *testing.T) {
	outside := errors.New("outside the restore roots")
	for name, tc := range map[string]struct {
		target func(t *testing.T, h *siteActionHost) SiteTarget
		want   string
	}{
		"no operator": {func(*testing.T, *siteActionHost) SiteTarget { return SiteTarget{} }, outside.Error()},
		"panel host": {func(t *testing.T, h *siteActionHost) SiteTarget {
			withInventoryPanel(t, platform.PanelCPanel)
			return h.operator(diskBinding(t, h.p("var/www/c"), uidBob))
		}, outside.Error()},
		"no binding": {func(_ *testing.T, h *siteActionHost) SiteTarget { return h.operator(nil) }, "names no site"},
		"read-only site": {func(t *testing.T, h *siteActionHost) SiteTarget {
			withSiteWriteAccess(t, func() error { return syscall.EROFS })
			return h.operator(diskBinding(t, h.p("var/www/c"), uidBob))
		}, "no write access to this site"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSiteActionHost(t)
			site := h.p("var/www/c")
			target, err := tc.target(t, h).OpenRestoreTarget(filepath.Join(site, "sub/x.php"), outside)
			if err == nil {
				target.Close()
				t.Fatal("restore target opened")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q, want %q", err, tc.want)
			}
			if entries, readErr := os.ReadDir(site); readErr != nil || len(entries) != 0 {
				t.Errorf("site holds %v, %v", entries, readErr)
			}
		})
	}
}

// Once the site is checked, a new directory at its path gets nothing.
func TestRestoreTargetStaysInTheCheckedSite(t *testing.T) {
	h := newSiteActionHost(t)
	site := h.p("var/www/c")
	binding := diskBinding(t, site, uidBob)
	withSiteWriteAccess(t, func() error {
		if err := os.Rename(site, site+".old"); err != nil {
			return err
		}
		return os.Mkdir(site, 0o755)
	})
	target, err := h.operator(binding).OpenRestoreTarget(filepath.Join(site, "sub/x.php"), errors.New("outside"))
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	if err := target.Check(); err == nil {
		t.Error("the check passed for a replaced site")
	}
	if entries, err := os.ReadDir(site); err != nil || len(entries) != 0 {
		t.Errorf("new directory holds %v, %v", entries, err)
	}
}
