package checks

import (
	"context"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// The engine mode is what the web server ends up with after it reads every
// included file in order, not what the first file on a list says.
func TestCheckEngineModeFollowsIncludes(t *testing.T) {
	rhel := platform.Info{OS: platform.OSAlma, WebServer: platform.WSApache, ApacheConfigDir: "/etc/httpd"}
	debian := platform.Info{OS: platform.OSDebian, WebServer: platform.WSApache, ApacheConfigDir: "/etc/apache2"}
	nginx := platform.Info{OS: platform.OSDebian, WebServer: platform.WSNginx, NginxConfigDir: "/etc/nginx"}
	const (
		httpdConf  = "ServerRoot \"/etc/httpd\"\nInclude conf.modules.d/*.conf\nIncludeOptional conf.d/*.conf\n"
		moduleConf = "<IfModule mod_security2.c>\n  SecRuleEngine On\n</IfModule>\n"
		apache2    = "ErrorLog ${APACHE_LOG_DIR}/error.log\nIncludeOptional mods-enabled/*.conf\nIncludeOptional conf-enabled/*.conf\nIncludeOptional sites-enabled/*.conf\n"
		security2  = "<IfModule security2_module>\n  IncludeOptional /etc/modsecurity/*.conf\n</IfModule>\n"
		nginxConf  = "events {}\nhttp {\n  modsecurity on;\n  modsecurity_rules_file /etc/nginx/modsec/main.conf;\n  include /etc/nginx/conf.d/*.conf;\n}\n"
	)
	for _, tc := range []struct {
		name  string
		info  platform.Info
		files map[string]string
		want  string
	}{
		{"httpd later file switches it off", rhel, map[string]string{
			"/etc/httpd/conf/httpd.conf":               httpdConf,
			"/etc/httpd/conf.modules.d/10-module.conf": "LoadModule security2_module modules/mod_security2.so\n",
			"/etc/httpd/conf.d/mod_security.conf":      moduleConf,
			"/etc/httpd/conf.d/zz-local.conf":          "SecRuleEngine Off\n",
		}, "off"},
		{"httpd earlier file loses", rhel, map[string]string{
			"/etc/httpd/conf/httpd.conf":               httpdConf,
			"/etc/httpd/conf.modules.d/10-module.conf": "LoadModule security2_module modules/mod_security2.so\n",
			"/etc/httpd/conf.d/00-local.conf":          "SecRuleEngine Off\n",
			"/etc/httpd/conf.d/mod_security.conf":      moduleConf,
		}, "on"},
		{"httpd line after the includes", rhel, map[string]string{
			"/etc/httpd/conf/httpd.conf":          httpdConf + "SecRuleEngine DetectionOnly\n",
			"/etc/httpd/conf.d/mod_security.conf": moduleConf,
		}, "detectiononly"},
		{"httpd file not included", rhel, map[string]string{
			"/etc/httpd/conf/httpd.conf":          httpdConf,
			"/etc/httpd/conf.d/mod_security.conf": moduleConf,
			"/etc/httpd/conf.d/local.conf.off":    "SecRuleEngine Off\n",
		}, "on"},
		{"Debian snippet overrides the package default", debian, map[string]string{
			"/etc/apache2/apache2.conf":                apache2,
			"/etc/apache2/mods-enabled/security2.conf": security2,
			"/etc/modsecurity/modsecurity.conf":        "SecRuleEngine DetectionOnly\n",
			"/etc/apache2/conf-enabled/waf.conf":       "SecRuleEngine On\n",
		}, "on"},
		{"Debian snippet switches it off", debian, map[string]string{
			"/etc/apache2/apache2.conf":                apache2,
			"/etc/apache2/mods-enabled/security2.conf": security2,
			"/etc/modsecurity/modsecurity.conf":        "SecRuleEngine On\n",
			"/etc/apache2/conf-enabled/waf.conf":       "SecRuleEngine Off\n",
		}, "off"},
		{"one site switched off", debian, map[string]string{
			"/etc/apache2/apache2.conf":                apache2,
			"/etc/apache2/mods-enabled/security2.conf": security2,
			"/etc/modsecurity/modsecurity.conf":        "SecRuleEngine On\n",
			"/etc/apache2/sites-enabled/shop.conf":     "<VirtualHost *:80>\nSecRuleEngine Off\n</VirtualHost>\n",
		}, "on"},
		{"unknown condition keeps the package default", debian, map[string]string{
			"/etc/apache2/apache2.conf":                apache2,
			"/etc/apache2/mods-enabled/security2.conf": security2,
			"/etc/modsecurity/modsecurity.conf":        "SecRuleEngine On\n",
			"/etc/apache2/conf-enabled/waf.conf":       "<IfDefine MAINTENANCE>\nSecRuleEngine Off\n</IfDefine>\n",
		}, "on"},
		{"unrelated line CSM cannot parse", debian, map[string]string{
			"/etc/apache2/apache2.conf":                apache2,
			"/etc/apache2/mods-enabled/security2.conf": security2,
			"/etc/modsecurity/modsecurity.conf":        "SecRuleEngine On\n",
			"/etc/apache2/conf-enabled/a.conf":         "Header set X-Note \"open\n",
			"/etc/apache2/conf-enabled/waf.conf":       "SecRuleEngine Off\n",
		}, "off"},
		{"nginx inline rule switches it off", nginx, map[string]string{
			"/etc/nginx/nginx.conf":              nginxConf,
			"/etc/nginx/modsec/main.conf":        "Include /etc/nginx/modsec/modsecurity.conf\n",
			"/etc/nginx/modsec/modsecurity.conf": "SecRuleEngine On\n",
			"/etc/nginx/conf.d/waf.conf":         "modsecurity_rules '\n  SecRuleEngine Off\n';\n",
		}, "off"},
		{"nginx rules file after the include", nginx, map[string]string{
			"/etc/nginx/nginx.conf":              nginxConf,
			"/etc/nginx/modsec/main.conf":        "Include modsecurity.conf\nSecRuleEngine On\n",
			"/etc/nginx/modsec/modsecurity.conf": "SecRuleEngine DetectionOnly\n",
		}, "on"},
		{"nginx one site switched off", nginx, map[string]string{
			"/etc/nginx/nginx.conf":              nginxConf,
			"/etc/nginx/modsec/main.conf":        "Include /etc/nginx/modsec/modsecurity.conf\n",
			"/etc/nginx/modsec/modsecurity.conf": "SecRuleEngine On\n",
			"/etc/nginx/conf.d/site.conf":        "server {\n  modsecurity_rules 'SecRuleEngine Off';\n}\n",
		}, "on"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTrackedHost(t)
			for name, content := range tc.files {
				h.write(name, content)
			}
			if got := checkEngineMode(tc.info, nil); got != tc.want {
				t.Errorf("engine mode = %q, want %q", got, tc.want)
			}
		})
	}
}

// A site's own mode wins over the global one, so a host is only off for
// every site when no site turns the engine on.
func TestCheckWAFStatusNamesHowFarTheEngineIsOff(t *testing.T) {
	delay := wafRulesAssembleRetryDelay
	wafRulesAssembleRetryDelay = 0
	t.Cleanup(func() { wafRulesAssembleRetryDelay = delay })
	apache := platform.Overrides{Panel: ptrPanel(platform.PanelNone), WebServer: ptrWebServer(platform.WSApache), ApacheConfigDir: "/etc/apache2"}
	nginx := platform.Overrides{Panel: ptrPanel(platform.PanelNone), WebServer: ptrWebServer(platform.WSNginx), NginxConfigDir: "/etc/nginx"}
	cpanel := platform.Overrides{Panel: ptrPanel(platform.PanelCPanel), WebServer: ptrWebServer(platform.WSApache), ApacheConfigDir: "/etc/apache2/conf"}
	litespeed := platform.Overrides{Panel: ptrPanel(platform.PanelCPanel), WebServer: ptrWebServer(platform.WSLiteSpeed), ApacheConfigDir: "/etc/apache2/conf"}
	apacheFiles := func(site string) map[string]string {
		const main = "LoadModule security2_module modules/mod_security2.so\nSecRuleEngine Off\nInclude /etc/apache2/sites-enabled/*.conf\n"
		return map[string]string{
			// The main file's name depends on the system the test runs on.
			"/etc/apache2/apache2.conf":               main,
			"/etc/apache2/httpd.conf":                 main,
			"/etc/apache2/conf/httpd.conf":            main,
			"/etc/apache2/sites-enabled/default.conf": "<VirtualHost *:80>\nServerName www.example.com\n</VirtualHost>\n",
			"/etc/apache2/sites-enabled/shop.conf":    site,
		}
	}
	nginxFiles := func(site string) map[string]string {
		return map[string]string{
			"/etc/nginx/nginx.conf":        "events {}\nhttp {\n  modsecurity on;\n  modsecurity_rules 'SecRuleEngine Off';\n  include /etc/nginx/conf.d/*.conf;\n}\n",
			"/etc/nginx/conf.d/shop.conf":  site,
			"/etc/nginx/modsec/shop.conf":  "SecRuleEngine On\n",
			"/etc/nginx/conf.d/other.conf": "server {\n  modsecurity_rules 'SecRuleEngine Off';\n}\n",
		}
	}
	cpanelFiles := func(site string) map[string]string {
		return map[string]string{
			"/etc/apache2/conf/httpd.conf":                                        "<VirtualHost 192.0.2.1:80>\nInclude \"/etc/apache2/conf/userdata/std/2_4/alice/example.com/*.conf\"\n</VirtualHost>\n",
			"/etc/apache2/conf/conf.d/modsec2.conf":                               "LoadModule security2_module modules/mod_security2.so\nSecRuleEngine Off\n",
			"/etc/apache2/conf/userdata/std/2_4/alice/example.com/zz-engine.conf": site,
		}
	}
	for _, tc := range []struct {
		name  string
		over  platform.Overrides
		files map[string]string
		some  bool
	}{
		{"apache, no site", apache, apacheFiles(""), false},
		{"apache, site on", apache, apacheFiles("<VirtualHost *:80>\nSecRuleEngine On\n</VirtualHost>\n"), true},
		{"apache, site only logs", apache, apacheFiles("<VirtualHost *:80>\nSecRuleEngine DetectionOnly\n</VirtualHost>\n"), true},
		{"apache, site on in a condition", apache, apacheFiles("<IfModule mod_ssl.c>\n<VirtualHost *:443>\n<IfModule security2_module>\nSecRuleEngine On\n</IfModule>\n</VirtualHost>\n</IfModule>\n"), true},
		{"apache, site off", apache, apacheFiles("<VirtualHost *:80>\nSecRuleEngine Off\n</VirtualHost>\n"), false},
		{"apache, site on then off", apache, apacheFiles("<VirtualHost *:80>\nSecRuleEngine On\nSecRuleEngine Off\n</VirtualHost>\n"), false},
		{"apache, site without the module", apache, apacheFiles("<VirtualHost *:80>\n<IfModule !security2_module>\nSecRuleEngine On\n</IfModule>\n</VirtualHost>\n"), false},
		{"apache, commented", apache, apacheFiles("<VirtualHost *:80>\n# SecRuleEngine On\n</VirtualHost>\n"), false},
		{"nginx, no site", nginx, nginxFiles("server {\n  listen 80;\n}\n"), false},
		{"nginx, site on", nginx, nginxFiles("server {\n  modsecurity_rules 'SecRuleEngine On';\n}\n"), true},
		{"nginx, site rules file", nginx, nginxFiles("server {\n  modsecurity_rules_file /etc/nginx/modsec/shop.conf;\n}\n"), true},
		{"nginx, site rules file then off", nginx, nginxFiles("server {\n  modsecurity_rules_file /etc/nginx/modsec/shop.conf;\n  modsecurity_rules 'SecRuleEngine Off';\n}\n"), false},
		{"cpanel, no site", cpanel, cpanelFiles(""), false},
		{"cpanel, site on", cpanel, cpanelFiles("SecRuleEngine On\n"), true},
		{"cpanel litespeed, site on", litespeed, cpanelFiles("SecRuleEngine On\n"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			platform.ResetForTest()
			t.Cleanup(platform.ResetForTest)
			platform.SetOverrides(tc.over)
			h := newTrackedHost(t)
			for name, content := range tc.files {
				h.write(name, content)
			}
			h.cfg.Mode = config.ModeObserve
			var got []alert.Finding
			for _, f := range CheckWAFStatus(context.Background(), h.cfg, nil) {
				if f.Check == "waf_status" {
					got = append(got, f)
				}
			}
			severity, message := alert.Critical, "ModSecurity is switched off for the whole server"
			if tc.some {
				severity, message = alert.High, "ModSecurity is switched off except for sites that turn it on"
			}
			if len(got) != 1 || got[0].Severity != severity || got[0].Message != message {
				t.Fatalf("waf_status = %+v, want %v %q", got, severity, message)
			}
		})
	}
}
