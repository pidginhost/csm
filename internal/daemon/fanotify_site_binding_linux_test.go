//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// Every file finding of the monitor names the watched site it is in, before
// the inline quarantine that copies it into the record.
func TestRealtimeFindingsNameTheirSite(t *testing.T) {
	newPlainSites(t)
	site := siteDirs(t, t.TempDir(), "shop")[0]
	info, err := os.Stat(site)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	want := &alert.SiteBinding{Root: site, Dev: uint64(st.Dev), Ino: st.Ino, UID: st.Uid}
	discoveries := 0
	t.Cleanup(checks.StubSiteDiscoveryForTest(func() checks.SiteRoots {
		discoveries++
		return checks.SiteRoots{Complete: true, Roots: []checks.SiteRoot{{Path: site, Dev: want.Dev, Ino: want.Ino, UID: want.UID,
			Sources: []checks.SiteSource{{Family: platform.WSNginx, Kind: "root", Path: site}}}}}
	}))
	alerts := make(chan alert.Finding, 8)
	fm := newFileMonitorCore(&config.Config{StatePath: t.TempDir()}, alerts)
	discoveries = 0

	var inline *alert.SiteBinding
	prev := inlineQuarantineConfirmedPHP
	t.Cleanup(func() { inlineQuarantineConfirmedPHP = prev })
	inlineQuarantineConfirmedPHP = func(_ *config.Config, f *alert.Finding, _ string, _ []byte, _ os.FileInfo, _ int) (string, bool, *alert.Finding) {
		inline = f.Site
		return "", false, nil
	}
	path := filepath.Join(site, "x.php")
	if err = os.WriteFile(path, []byte("<?php"), 0o644); err != nil {
		t.Fatal(err)
	}
	scanned, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	fm.sendConfirmedPHPFinding(-1, []byte("<?php"), scanned, alert.Finding{
		Severity: alert.Critical, Check: "webshell_content_realtime", Message: "m", FilePath: path,
	})
	if !reflect.DeepEqual(inline, want) {
		t.Errorf("inline quarantine saw site %+v, want %+v", inline, want)
	}
	useRealtimeRules(t, strings.ReplaceAll(realtimeHighRule, "severity: high", "severity: critical"))
	inline = nil
	prevSignature := inlineQuarantineSignature
	t.Cleanup(func() { inlineQuarantineSignature = prevSignature })
	inlineQuarantineSignature = func(_ *config.Config, f *alert.Finding, _ string, _ []byte, _ os.FileInfo) (string, bool, *alert.Finding) {
		inline = f.Site
		return "", false, nil
	}
	if !fm.runSignatureScan([]byte("<?php EVIL_MARKER_A;"), path, ".php", "") || !reflect.DeepEqual(inline, want) {
		t.Errorf("signature quarantine saw site %+v, want %+v", inline, want)
	}
	fm.sendAlertWithPath(alert.Critical, "webshell_realtime", "m", "", path, "")
	fm.sendAlertWithPath(alert.Critical, "webshell_realtime", "m", "", "/home/alice/x.php", "")
	for _, expect := range []*alert.SiteBinding{want, want, want, nil} {
		if f := <-alerts; !reflect.DeepEqual(f.Site, expect) {
			t.Errorf("%s bound to %+v, want %+v", f.FilePath, f.Site, expect)
		}
	}
	if discoveries != 0 {
		t.Errorf("findings started %d discoveries", discoveries)
	}
}
