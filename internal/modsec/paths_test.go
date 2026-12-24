package modsec

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/platform"
)

func TestDefaultPaths(t *testing.T) {
	for _, tc := range []struct {
		name            string
		info            platform.Info
		include, rules  string
		reload          string
		unsupportedHost bool
	}{
		{name: "debian apache", info: platform.Info{OS: platform.OSDebian, WebServer: platform.WSApache},
			include: "/etc/apache2/conf-enabled/csm-modsecurity.conf", rules: "/etc/apache2/conf-enabled/csm-modsecurity.conf", reload: "systemctl reload apache2"},
		{name: "rhel apache", info: platform.Info{OS: platform.OSAlma, WebServer: platform.WSApache},
			include: "/etc/httpd/conf.d/csm-modsecurity.conf", rules: "/etc/httpd/conf.d/csm-modsecurity.conf", reload: "systemctl reload httpd"},
		{name: "nginx", info: platform.Info{OS: platform.OSUbuntu, WebServer: platform.WSNginx},
			include: "/etc/nginx/conf.d/csm-modsecurity.conf", rules: "/etc/nginx/conf.d/csm-modsecurity.rules", reload: "systemctl reload nginx"},
		{name: "cpanel", info: platform.Info{OS: platform.OSAlma, Panel: platform.PanelCPanel, WebServer: platform.WSApache},
			include: "/etc/apache2/conf.d/modsec/modsec2.user.conf", rules: "/etc/apache2/conf.d/modsec/modsec2.user.conf", reload: "/usr/sbin/apachectl graceful"},
		{name: "cpanel litespeed", info: platform.Info{OS: platform.OSAlma, Panel: platform.PanelCPanel, WebServer: platform.WSLiteSpeed},
			include: "/etc/apache2/conf.d/modsec/modsec2.user.conf", rules: "/etc/apache2/conf.d/modsec/modsec2.user.conf", reload: "systemctl reload lsws"},
		{name: "plain litespeed", info: platform.Info{OS: platform.OSAlma, WebServer: platform.WSLiteSpeed}, unsupportedHost: true},
		{name: "none", info: platform.Info{OS: platform.OSDebian}, unsupportedHost: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := DefaultPaths(tc.info)
			if ok == tc.unsupportedHost {
				t.Fatalf("ok = %v", ok)
			}
			if tc.unsupportedHost {
				return
			}
			if p.Include != tc.include || p.Rules != tc.rules || p.Reload != tc.reload {
				t.Errorf("paths = %+v", p)
			}
			if !tc.info.IsCPanel() && strings.HasSuffix(p.Overrides, ".conf") {
				t.Errorf("the web server would load %s on its own", p.Overrides)
			}
		})
	}
}

func TestResolvePaths(t *testing.T) {
	nginx := platform.Info{OS: platform.OSDebian, WebServer: platform.WSNginx}
	own, _ := DefaultPaths(nginx)
	for name, tc := range map[string]struct{ rules, overrides, reload, wantRules, wantOverrides, wantReload string }{
		"nothing set":   {"", "", "", own.Rules, own.Overrides, own.Reload},
		"own reload":    {"", "", "nginx -s reload", own.Rules, own.Overrides, "nginx -s reload"},
		"default rules": {own.Rules, "", "", own.Rules, own.Overrides, own.Reload},
		// An operator's rules file does not include CSM's overrides, so a
		// switch in the Web UI would change nothing. Leave the gap visible.
		"own rules":     {"/r.conf", "", "", "/r.conf", "", own.Reload},
		"own overrides": {"", "/o.conf", "", "", "/o.conf", own.Reload},
	} {
		got := Resolve(nginx, tc.rules, tc.overrides, tc.reload)
		if got.Rules != tc.wantRules || got.Overrides != tc.wantOverrides || got.Reload != tc.wantReload {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := Resolve(platform.Info{}, "", "", ""); got != (Paths{}) {
		t.Errorf("no web server: %+v", got)
	}
}
