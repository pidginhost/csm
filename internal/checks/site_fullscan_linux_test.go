//go:build linux

package checks

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/safepath"
)

func siteScanFinding(path string, binding *alert.SiteBinding) alert.Finding {
	return alert.Finding{Check: "webshell", Severity: alert.Critical, Message: "Webshell found: " + path, FilePath: path, Site: binding}
}

// A manual scan with quarantine is started by an operator, so its quarantine
// step reaches found sites. One batch of findings shares one discovery.
func TestScanQuarantineReachesFoundSites(t *testing.T) {
	h := newSiteActionHost(t)
	site := h.p("var/www/c")
	plain := h.plant(t, site, "drop.php")
	second := h.plant(t, filepath.Join(site, "deep"), "drop.php")
	whole := h.plant(t, filepath.Join(site, "wp-content/plugins/shop"), "load.php")
	if err := os.WriteFile(whole, []byte(wholeFileShell), 0o644); err != nil {
		t.Fatal(err)
	}
	h.noDiscovery(t, func() {
		if res, eligible := (SiteTarget{}).QuarantineFindingFile(siteScanFinding(plain, nil)); !eligible || res.Success || !strings.Contains(res.Error, "outside the allowed remediation roots") {
			t.Fatalf("without authority: %+v, %v", res, eligible)
		}
	})
	start := h.detections
	target := h.operator(nil)
	want := diskBinding(t, site, uidBob)
	for _, path := range []string{plain, second, whole} {
		if err := os.RemoveAll(h.quarantine); err != nil {
			t.Fatal(err)
		}
		res, eligible := target.QuarantineFindingFile(siteScanFinding(path, nil))
		if !eligible || !res.Success {
			t.Fatalf("%s: %+v, %v", path, res, eligible)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("%s is still there: %v", path, err)
		}
		if err := os.RemoveAll(filepath.Join(h.quarantine, "pre_clean")); err != nil {
			t.Fatal(err)
		}
		if got := h.recordedSite(t); got == nil || *got != *want {
			t.Errorf("%s recorded with site %+v, want %+v", path, got, want)
		}
	}
	if h.detections != start+1 {
		t.Errorf("%d discoveries for one batch, want 1", h.detections-start)
	}
}

// The owner writes the file between the scan and the move. A rewrite can keep
// the inode, the size and the times, so only the bytes tell.
func TestScanQuarantineKeepsRewrittenWholeFile(t *testing.T) {
	h := newSiteActionHost(t)
	path := h.plant(t, h.p("var/www/c/wp-content/plugins/shop"), "load.php")
	if err := os.WriteFile(path, []byte(wholeFileShell), 0o644); err != nil {
		t.Fatal(err)
	}
	scanned := CleanInfectedFile(path)
	if !scanned.WholeFile {
		t.Fatalf("control: %+v", scanned)
	}
	pin, _, err := h.operator(nil).pin(path, errOutsideFixRoots)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.close()
	rewritten := "<?php echo 'site';" + strings.Repeat(" ", len(wholeFileShell)-len("<?php echo 'site';"))
	if err = os.WriteFile(path, []byte(rewritten), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Model a rewrite within one clock tick of the scan.
	scanned.wholeFileInfo = info
	res := quarantineWholeFile(path, scanned, pin)
	if res.Success || !strings.Contains(res.Error, "changed") {
		t.Errorf("result %+v, want a refusal", res)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != rewritten {
		t.Errorf("file holds %q, %v", data, err)
	}
}

func TestScanQuarantineRefusesAChangedSite(t *testing.T) {
	for _, whole := range []bool{false, true} {
		name := "plain"
		if whole {
			name = "whole file"
		}
		setup := func(t *testing.T) (*siteActionHost, string, *alert.SiteBinding) {
			h := newSiteActionHost(t)
			site := h.p("var/www/c")
			dir := filepath.Join(site, "deep")
			if whole {
				dir = filepath.Join(site, "wp-content/plugins/shop")
			}
			path := h.plant(t, dir, "load.php")
			if whole {
				if err := os.WriteFile(path, []byte(wholeFileShell), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			return h, path, diskBinding(t, site, uidBob)
		}
		// moved lists quarantined items, not the backup every clean makes.
		moved := func(t *testing.T, h *siteActionHost) (n int) {
			for _, path := range h.quarantined(t) {
				if !strings.Contains(path, "/pre_clean/") {
					n++
				}
			}
			return n
		}
		t.Run(name+" other site", func(t *testing.T) {
			h, path, binding := setup(t)
			binding.Ino++
			res, _ := h.operator(nil).QuarantineFindingFile(siteScanFinding(path, nil))
			if !res.Success {
				t.Fatalf("control: %+v", res)
			}
			h, path, binding = setup(t)
			binding.Ino++
			res, eligible := h.operator(binding).QuarantineFindingFile(siteScanFinding(path, binding))
			if !eligible || res.Success || !strings.Contains(res.Error, "was replaced, moved or changed owner") || moved(t, h) != 0 {
				t.Errorf("result %+v, %v, %d moved", res, eligible, moved(t, h))
			}
		})
		t.Run(name+" read-only", func(t *testing.T) {
			h, path, _ := setup(t)
			prev := siteWriteAccess
			t.Cleanup(func() { siteWriteAccess = prev })
			siteWriteAccess = func(*safepath.Dir) error { return syscall.EROFS }
			res, eligible := h.operator(nil).QuarantineFindingFile(siteScanFinding(path, nil))
			if !eligible || res != siteReadOnly || moved(t, h) != 0 {
				t.Errorf("result %+v, %v, %d moved", res, eligible, moved(t, h))
			}
			if _, err := os.Lstat(path); err != nil {
				t.Error(err)
			}
		})
		t.Run(name+" directory moved", func(t *testing.T) {
			h, path, _ := setup(t)
			prev := openSiteParent
			t.Cleanup(func() { openSiteParent = prev })
			openSiteParent = func(dir string) (*safepath.Dir, error) {
				if err := os.Rename(dir, dir+".old"); err != nil {
					t.Error(err)
				}
				return prev(dir)
			}
			res, _ := h.operator(nil).QuarantineFindingFile(siteScanFinding(path, nil))
			if res.Success || !strings.Contains(res.Error, "moved or replaced") || moved(t, h) != 0 {
				t.Errorf("result %+v, %d moved", res, moved(t, h))
			}
			if _, err := os.Lstat(filepath.Join(filepath.Dir(path)+".old", "load.php")); err != nil {
				t.Error(err)
			}
		})
	}
}
