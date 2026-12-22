package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

func TestCleanHtaccessInFoundSite(t *testing.T) {
	const body = "# keep\nAddHandler cgi-script .alfa\n"
	for _, tc := range []struct {
		name  string
		panel platform.Panel
		// late models platform detection that ran before the settings.
		late, cleaned bool
	}{
		{name: "plain host", panel: platform.PanelNone, cleaned: true},
		{name: "panel host", panel: platform.PanelCPanel},
		{name: "settings not applied", panel: platform.PanelNone, late: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			site := filepath.Join(root, "srv/a")
			if mkErr := os.MkdirAll(site, 0o755); mkErr != nil {
				t.Fatal(mkErr)
			}
			if wErr := os.WriteFile(filepath.Join(root, "nginx.conf"), []byte("http {\n server {\n  root "+site+";\n }\n}\n"), 0o600); wErr != nil {
				t.Fatal(wErr)
			}
			path := filepath.Join(site, ".htaccess")
			if wErr := os.WriteFile(path, []byte(body), 0o644); wErr != nil {
				t.Fatal(wErr)
			}
			t.Cleanup(checks.FakeSiteHostForTest(platform.Info{OS: platform.OSDebian, WebServer: platform.WSNginx, NginxConfigDir: root,
				ApacheState: platform.ServiceInactive, NginxState: platform.ServiceActive}, root))
			setDoctorPanel(t, tc.panel)
			if tc.late {
				install := doctorPlatformOverrides
				doctorPlatformOverrides = func(cfg *config.Config) bool { install(cfg); return false }
			}
			t.Cleanup(checks.SetHtaccessBackupDirForTest(filepath.Join(t.TempDir(), "pre_clean")))
			cfg := writeCleanTarget(t, "csm.yaml", "hostname: site.example.test\n")

			var preview, clean bytes.Buffer
			previewCode := runCleanCommand([]string{path, "--preview", "--config", cfg}, &preview)
			assertUnchanged(t, path, body)
			cleanCode := runCleanCommand([]string{path, "--config", cfg}, &clean)
			if !tc.cleaned {
				for _, out := range []string{preview.String(), clean.String()} {
					if !strings.Contains(out, "outside the allowed remediation roots") {
						t.Errorf("not refused: %s", out)
					}
				}
				if previewCode == 0 || cleanCode == 0 {
					t.Errorf("exit codes %d, %d", previewCode, cleanCode)
				}
				assertUnchanged(t, path, body)
				return
			}
			if previewCode != 0 || !strings.Contains(preview.String(), "\n-AddHandler cgi-script .alfa\n") {
				t.Errorf("preview: %s", preview.String())
			}
			if cleanCode != 0 {
				t.Fatalf("clean: %s", clean.String())
			}
			assertUnchanged(t, path, "# keep\n")
		})
	}
}
