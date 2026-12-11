//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// Real time reports an .htaccess override only while the Shield is on; the
// injection detectors stay silent on a plugin's own line either way.
func TestCheckHtaccessReportsShieldOverride(t *testing.T) {
	const body = "php_value auto_prepend_file '/home/user/public_html/wordfence-waf.php'\n"
	for _, enabled := range []bool{false, true} {
		fd, path := writeHtaccess(t, body)
		ch := make(chan alert.Finding, 4)
		cfg := &config.Config{}
		cfg.PHPShield.Enabled = enabled
		fm := &FileMonitor{cfg: cfg, alertCh: ch}
		fm.checkHtaccess(fd, path, "pi")
		close(ch)
		var got []string
		for a := range ch {
			got = append(got, a.Check)
		}
		want := []string(nil)
		if enabled {
			want = []string{"php_shield_override"}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("Shield %v: alerts = %v, want %v", enabled, got, want)
		}
	}
}

func TestCheckUserINIShieldOffStaysQuiet(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".user.ini")
	if err := os.WriteFile(path, []byte("auto_prepend_file = none\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fd := openRawFd(t, path)
	ch := make(chan alert.Finding, 4)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch}
	fm.checkUserINI(fd, path, "pi")
	if len(ch) != 0 {
		t.Fatalf("override reported without the Shield: %+v", <-ch)
	}
}
