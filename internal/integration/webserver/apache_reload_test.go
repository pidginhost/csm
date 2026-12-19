package webserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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
			ok, err := reloadApache(tc.info, r, t.TempDir())
			var calls []string
			for _, argv := range r.calls {
				calls = append(calls, strings.Join(argv, " "))
			}
			if ok != tc.ok || !slices.Equal(calls, tc.calls) {
				t.Errorf("reloaded %v after %q, want %v after %q", ok, calls, tc.ok, tc.calls)
			}
			if (err == nil) != (tc.err == "") || (err != nil && (!strings.Contains(err.Error(), tc.err) || !strings.HasPrefix(err.Error(), "reload Apache manually: "))) {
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
			ok, err := reloadApache(platform.Info{Panel: platform.PanelCPanel, OS: platform.OSUbuntu}, r, t.TempDir())
			if ok || !slices.Equal(calls, []string{"systemctl is-active httpd"}) {
				t.Errorf("reloaded %v after %q", ok, calls)
			}
			if (err != nil) != tc.wantErr || err != nil && (!errors.Is(err, tc.probeErr) || !strings.Contains(err.Error(), strings.TrimSpace(tc.output))) {
				t.Errorf("unexpected probe result: %v", err)
			}
		})
	}
}

// mod_lsapi can keep PHP running through a reload and even a stop of Apache.
// That PHP has the old settings until its socket is gone.
func TestReloadApacheRetiresLSAPISockets(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail string
		out  string
	}{
		{"reloaded", "", ""},
		{"stopped", "systemctl is-active httpd", "inactive"},
		{"broken configuration", "apachectl configtest", "Syntax error on line 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "ls") // a socket path must stay short
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			listen := func(name string, age time.Duration) {
				l, listenErr := net.Listen("unix", filepath.Join(dir, name))
				if listenErr != nil {
					t.Fatal(listenErr)
				}
				t.Cleanup(func() { _ = l.Close() })
				at := time.Now().Add(-age)
				if timeErr := os.Chtimes(filepath.Join(dir, name), at, at); timeErr != nil {
					t.Fatal(timeErr)
				}
			}
			listen("lsapi_old.sock", time.Minute)
			listen("lsapi_fresh.sock", -time.Minute)
			listen("lsapi_other.sock.bak", time.Minute)
			listen("other.sock", time.Minute)
			if err = os.Symlink("other.sock", filepath.Join(dir, "lsapi_link.sock")); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(dir, "lsapi_file.sock"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			r := nginxRunnerFunc(func(_ context.Context, name string, args ...string) ([]byte, error) {
				if args[0] == "is-active" {
					// A worker started from here on already has the new settings.
					// Filesystem timestamps can round down to before the probe.
					listen("lsapi_new.sock", time.Second)
				}
				if name+" "+strings.Join(args, " ") == tc.fail {
					return []byte(tc.out), apacheProbeExit(3)
				}
				return nil, nil
			})
			ok, err := reloadApache(platform.Info{Panel: platform.PanelCPanel, OS: platform.OSAlma}, r, dir)
			if ok != (tc.fail == "") || (err != nil) != (tc.name == "broken configuration") {
				t.Errorf("reloaded %v, error %v", ok, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			var left []string
			for _, e := range entries {
				left = append(left, e.Name())
			}
			if want := []string{"lsapi_file.sock", "lsapi_fresh.sock", "lsapi_link.sock", "lsapi_new.sock", "lsapi_other.sock.bak", "other.sock"}; !slices.Equal(left, want) {
				t.Errorf("left %q, want %q", left, want)
			}
		})
	}
}

func TestReloadApacheRejectsLinkedSocketDir(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lsapi_a.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "mod_lsapi")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		state               string
		reloaded, reloadErr bool
	}{
		{"active", true, false},
		{"inactive", false, false},
		{"activating", false, true},
	} {
		t.Run(tc.state, func(t *testing.T) {
			r := nginxRunnerFunc(func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if args[0] == "is-active" && tc.state != "active" {
					return []byte(tc.state), apacheProbeExit(3)
				}
				return nil, nil
			})
			reloaded, err := reloadApache(platform.Info{OS: platform.OSAlma}, r, link)
			if reloaded != tc.reloaded || err == nil || !strings.Contains(err.Error(), "stop lsphp manually") ||
				strings.Contains(err.Error(), "reload Apache manually") != tc.reloadErr ||
				errors.Is(err, apacheProbeExit(3)) != tc.reloadErr {
				t.Errorf("reloaded %v, error %v", reloaded, err)
			}
			if _, err := os.Lstat(path); err != nil {
				t.Errorf("outside socket: %v", err)
			}
		})
	}
}

// Most Apache hosts have no mod_lsapi. A socket that stays must be reported,
// since its PHP keeps the old settings.
func TestRetireLSAPISocketsErrors(t *testing.T) {
	if err := retireLSAPISockets(filepath.Join(t.TempDir(), "absent"), time.Now()); err != nil {
		t.Errorf("absent directory: %v", err)
	}
	notDir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := retireLSAPISockets(notDir, time.Now()); err == nil || !strings.Contains(err.Error(), "stop lsphp manually") {
		t.Errorf("unreadable directory: %v", err)
	}
}
