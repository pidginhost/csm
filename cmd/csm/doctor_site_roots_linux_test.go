//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/platform"
)

// The report runs the real discovery over a temporary configuration tree.
// "@" stands for the tree in configurations and wanted text.
func TestDoctorSiteRootsReadsWebServerConfig(t *testing.T) {
	nginx := func(i *platform.Info) { i.WebServer, i.NginxState = platform.WSNginx, platform.ServiceActive }
	apache := func(i *platform.Info) { i.WebServer, i.ApacheState = platform.WSApache, platform.ServiceActive }
	const (
		found   = "web server sites: site directories found: "
		listed  = "web server site: @/"
		access  = "warn web server sites: write access: cannot inspect"
		nginxOK = "http {\n server {\n  root @/srv/a;\n }\n}\n"
	)
	for _, tc := range []struct {
		name, conf string
		set        func(*platform.Info)
		want       []string
	}{
		{"nginx complete", nginxOK, nginx, []string{"ok " + found + "1; discovery complete", access}},
		{"nginx variable root", "http {\n server {\n  root @/srv/a;\n }\n server {\n  root @/srv/$host;\n }\n}\n", nginx,
			[]string{"warn " + found + "1; discovery incomplete", "warn " + listed + "web.conf:6: @/srv/$host: variable-dependent path", access}},
		{"nginx default root", "http {\n server {\n  listen 80;\n }\n}\n", nginx,
			[]string{"warn " + found + "0; discovery incomplete", "warn " + listed + "web.conf:2: html: no root is set and"}},
		{"nginx missing include", nginxOK + "include @/none.conf;\n", nginx,
			[]string{"warn " + found + "1; discovery incomplete", "warn " + listed + "web.conf:6: @/none.conf: unreadable", access}},
		{"nginx proxy only", "http {\n server {\n  location / {\n   proxy_pass http://192.0.2.1;\n  }\n }\n}\n", nginx,
			[]string{"warn " + found + "0; discovery complete"}},
		{"nginx unknown state", nginxOK, func(i *platform.Info) { i.WebServer, i.NginxState = platform.WSNginx, platform.ServiceUnknown },
			[]string{"warn " + found + "0; discovery incomplete", "warn web server site: nginx service state is unknown"}},
		{"apache complete and absent", "DocumentRoot @/srv/a\n<VirtualHost *:80>\nDocumentRoot @/srv/gone\n</VirtualHost>\n", apache,
			[]string{"ok " + found + "1; discovery complete", "warn " + listed + "web.conf:3: @/srv/gone: directory does not exist", access}},
		{"apache refused root", "DocumentRoot @/srv/a\n<VirtualHost *:80>\nDocumentRoot /etc/site\n</VirtualHost>\n", apache,
			[]string{"warn " + found + "1; discovery incomplete", "warn " + listed + "web.conf:3: /etc/site: refused site root", access}},
		{"apache conditional site", "DocumentRoot @/srv/a\n<IfModule ssl_module>\n<VirtualHost *:443>\nDocumentRoot @/srv/b\n</VirtualHost>\n</IfModule>\n", apache,
			[]string{"ok " + found + "2; discovery complete", "warn web server sites: conditional: site directories found only in conditional configuration: 1", access}},
		{"litespeed", "", func(i *platform.Info) { i.WebServer = platform.WSLiteSpeed },
			[]string{"warn " + found + "0; discovery incomplete", "warn web server site: native LiteSpeed configuration is not read yet"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			for _, dir := range []string{"srv/a", "srv/b"} {
				if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for _, main := range []string{"nginx.conf", "apache2.conf"} {
				if err := os.WriteFile(filepath.Join(root, main), []byte(strings.ReplaceAll(tc.conf, "@", root)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			info := platform.Info{OS: platform.OSDebian, ApacheConfigDir: root, NginxConfigDir: root,
				ApacheState: platform.ServiceInactive, NginxState: platform.ServiceInactive}
			tc.set(&info)
			t.Cleanup(checks.FakeSiteHostForTest(info, root))
			setDoctorPanel(t, platform.PanelNone)

			_, sites := buildSiteReport(validDoctorConfig())
			got := strings.NewReplacer(root, "@", "nginx.conf", "web.conf", "apache2.conf", "web.conf").Replace(siteRows(sites))
			rows := strings.Split(got, "\n")
			if len(rows) != len(tc.want) {
				t.Fatalf("checks:\n%s\nwant %d", got, len(tc.want))
			}
			for i, want := range tc.want {
				if !strings.HasPrefix(rows[i], want) {
					t.Errorf("check %d:\n%s\nwant prefix\n%s", i, rows[i], want)
				}
			}
		})
	}
}
