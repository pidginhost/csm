package webserver

import (
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/platform"
)

// A stopped Apache must stay stopped, and a running one must never be handed
// a configuration that fails its own test.
func TestReloadApache(t *testing.T) {
	cPanel := platform.Info{Panel: platform.PanelCPanel, OS: platform.OSAlma}
	for _, tc := range []struct {
		name  string
		info  platform.Info
		fail  []string
		calls []string
		ok    bool
		err   string
	}{
		{"cPanel", cPanel, nil,
			[]string{"systemctl is-active --quiet httpd", "apachectl configtest", "apachectl graceful"}, true, ""},
		{"Ubuntu", platform.Info{OS: platform.OSUbuntu}, []string{"systemctl is-active --quiet httpd"},
			[]string{"systemctl is-active --quiet httpd", "systemctl is-active --quiet apache2", "apache2ctl configtest", "systemctl reload apache2"}, true, ""},
		{"stopped", cPanel, []string{"systemctl is-active --quiet httpd", "systemctl is-active --quiet apache2"},
			[]string{"systemctl is-active --quiet httpd", "systemctl is-active --quiet apache2"}, false, ""},
		{"broken configuration", cPanel, []string{"apachectl configtest"},
			[]string{"systemctl is-active --quiet httpd", "apachectl configtest"}, false, "Syntax error on line 1"},
		{"reload fails", cPanel, []string{"apachectl graceful"},
			[]string{"systemctl is-active --quiet httpd", "apachectl configtest", "apachectl graceful"}, false, "apache reload failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &recordingRunner{output: "Syntax error on line 1", failOn: func(argv []string) bool {
				return slices.Contains(tc.fail, strings.Join(argv, " "))
			}}
			ok, err := reloadApache(tc.info, r)
			var calls []string
			for _, argv := range r.calls {
				calls = append(calls, strings.Join(argv, " "))
			}
			if ok != tc.ok || !slices.Equal(calls, tc.calls) {
				t.Errorf("reloaded %v after %q, want %v after %q", ok, calls, tc.ok, tc.calls)
			}
			if (err == nil) != (tc.err == "") || (err != nil && !strings.Contains(err.Error(), tc.err)) {
				t.Errorf("error = %v, want %q", err, tc.err)
			}
		})
	}
}
