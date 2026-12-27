package checks

import (
	"testing"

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
