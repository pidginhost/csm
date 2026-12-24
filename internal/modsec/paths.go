package modsec

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/csm/internal/platform"
)

// Paths are the files that carry CSM's rules on a host and the command that
// makes the web server read them again.
type Paths struct {
	Include   string // file the web server loads; the rules file itself except on Nginx
	Rules     string
	Overrides string // disabled rules
	Reload    string
}

// cpanelRuleDirs hold modsec2.user.conf, in order of preference.
var cpanelRuleDirs = []string{"/etc/apache2/conf.d/modsec", "/usr/local/apache/conf"}

// DefaultPaths returns where CSM keeps its rules on this host. ok is false
// where CSM installs none: LiteSpeed without cPanel, or no web server.
func DefaultPaths(info platform.Info) (p Paths, ok bool) {
	if info.IsCPanel() {
		dir := cpanelRuleDirs[0]
		for _, d := range cpanelRuleDirs {
			if _, err := os.Stat(d); err == nil {
				dir = d
				break
			}
		}
		p = Paths{
			Include:   filepath.Join(dir, "modsec2.user.conf"),
			Rules:     filepath.Join(dir, "modsec2.user.conf"),
			Overrides: filepath.Join(dir, "modsec2.csm-overrides.conf"),
			Reload:    "/usr/sbin/apachectl graceful",
		}
		if info.WebServer == platform.WSLiteSpeed {
			p.Reload = "systemctl reload lsws"
		}
		return p, info.WebServer != platform.WSNone
	}
	var dir, unit string
	switch {
	case info.WebServer == platform.WSNginx:
		dir, unit = "/etc/nginx/conf.d", "nginx"
	case info.WebServer == platform.WSApache && info.IsDebianFamily():
		dir, unit = "/etc/apache2/conf-enabled", "apache2"
	case info.WebServer == platform.WSApache:
		dir, unit = "/etc/httpd/conf.d", "httpd"
	default:
		return Paths{}, false
	}
	// Only the include may end in .conf: the web server loads every .conf file
	// in these directories.
	p = Paths{
		Include:   filepath.Join(dir, "csm-modsecurity.conf"),
		Overrides: filepath.Join(dir, "csm-modsecurity.overrides"),
		Reload:    "systemctl reload " + unit,
	}
	p.Rules = p.Include
	if info.WebServer == platform.WSNginx {
		p.Rules = filepath.Join(dir, "csm-modsecurity.rules")
	}
	return p, true
}

// Resolve fills the settings an operator left empty. A rules file of the
// operator's own does not read CSM's overrides, so the two are only completed
// together; the caller reports what is still missing.
func Resolve(info platform.Info, rules, overrides, reload string) Paths {
	own, ok := DefaultPaths(info)
	p := Paths{Include: own.Include, Rules: rules, Overrides: overrides, Reload: reload}
	if !ok {
		return p
	}
	if (rules == "" || rules == own.Rules) && (overrides == "" || overrides == own.Overrides) {
		p.Rules, p.Overrides = own.Rules, own.Overrides
	} else if rules == own.Rules {
		p.Rules = "" // the managed rules never include a custom overrides file
	}
	if strings.TrimSpace(reload) == "" {
		p.Reload = own.Reload
	}
	return p
}
