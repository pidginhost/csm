package webserver

import (
	"context"
	"errors"
	"fmt"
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
			[]string{"systemctl is-active httpd", "apachectl configtest", "systemctl kill --kill-who=main --signal=SIGUSR1 httpd"}, true, ""},
		{"Ubuntu", platform.Info{OS: platform.OSUbuntu}, nil,
			[]string{"systemctl is-active apache2", "apache2ctl configtest", "systemctl reload apache2"}, true, ""},
		{"RHEL", platform.Info{OS: platform.OSRHEL}, nil,
			[]string{"systemctl is-active httpd", "apachectl configtest", "systemctl reload httpd"}, true, ""},
		{"broken configuration", cPanel, []string{"apachectl configtest"},
			[]string{"systemctl is-active httpd", "apachectl configtest"}, false, "Syntax error on line 1"},
		{"reload fails", cPanel, []string{"systemctl kill --kill-who=main --signal=SIGUSR1 httpd"},
			[]string{"systemctl is-active httpd", "apachectl configtest", "systemctl kill --kill-who=main --signal=SIGUSR1 httpd"}, false, "apache reload failed"},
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

type apacheProbeExit int

func (e apacheProbeExit) Error() string { return fmt.Sprintf("exit status %d", e) }
func (e apacheProbeExit) ExitCode() int { return int(e) }

// Another active service must not authorize a reload. Only a confirmed
// stopped or absent unit can be skipped without warning the operator.
func TestReloadApacheServiceState(t *testing.T) {
	for _, tc := range []struct {
		name     string
		output   string
		probeErr error
		wantErr  bool
	}{
		{"stopped", "inactive\n", apacheProbeExit(3), false},
		{"failed", "failed\n", apacheProbeExit(3), false},
		{"absent", "inactive\n", apacheProbeExit(4), false},
		{"starting", "activating\n", apacheProbeExit(3), true},
		{"bus failure", "Failed to connect to bus", apacheProbeExit(1), true},
		{"timeout", "", context.DeadlineExceeded, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			r := nginxRunnerFunc(func(_ context.Context, name string, args ...string) ([]byte, error) {
				calls = append(calls, name+" "+strings.Join(args, " "))
				if args[0] == "is-active" && args[len(args)-1] == "httpd" {
					return []byte(tc.output), tc.probeErr
				}
				return nil, nil
			})
			ok, err := reloadApache(platform.Info{Panel: platform.PanelCPanel, OS: platform.OSUbuntu}, r)
			if ok || !slices.Equal(calls, []string{"systemctl is-active httpd"}) {
				t.Errorf("reloaded %v after %q", ok, calls)
			}
			if (err != nil) != tc.wantErr || err != nil && (!errors.Is(err, tc.probeErr) || !strings.Contains(err.Error(), strings.TrimSpace(tc.output))) {
				t.Errorf("unexpected probe result: %v", err)
			}
		})
	}
}
