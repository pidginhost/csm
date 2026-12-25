//go:build linux

package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

// A panel account often keeps an old copy whose database is gone. It must
// not hold back the findings of every other site.
func TestPanelDeadDatabaseCopyLetsFindingsClear(t *testing.T) {
	h := newPlainSiteHost(t)
	withInventoryPanel(t, platform.PanelCPanel)
	h.cfg.AccountRoots = []string{h.p("var/www/c")}
	h.wordpress(t, "var/www/c", "live_wp", "")
	h.wordpress(t, "var/www/c/old", "dead_wp", "")
	rows := []string{"_transient_big 5242880"}
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, creds mysqlclient.Creds, _ string, _ ...any) ([]string, error) {
		if creds.DBName == "dead_wp" {
			return nil, errors.New("access denied")
		}
		return rows, nil
	})
	// The server itself answers; without this the test asks the host's own.
	mysqlclient.SetRootQueryForTest(func(context.Context, string, string, ...any) ([]string, error) { return []string{"1"}, nil })
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil); mysqlclient.SetRootQueryForTest(nil) })
	st := errorLogTestStore(t)
	checks := []namedCheck{{"perf_wp_transients", CheckWPTransientBloat}}
	h.cycle(t, st, checks)
	if !containsFindingCheck(st.LatestFindings(), "perf_wp_transients") {
		t.Fatal("live site not reported")
	}
	rows = nil
	if purged := h.cycle(t, st, checks); !purged["perf_wp_transients"] || containsFindingCheck(st.LatestFindings(), "perf_wp_transients") {
		t.Fatalf("fixed finding stayed behind a dead copy: purge=%v", purged)
	}
}

// On a panel host a path that vanished counts as read, and so does a site whose
// own settings are unusable. A path the host fails to read does not: the pass
// replaces the finding set of every site.
func TestPanelPerfChecksKeepCompleteness(t *testing.T) {
	all := map[string]CheckFunc{"perf_wp_config": CheckWPConfig, "perf_wp_transients": CheckWPTransientBloat, "perf_wp_cron": CheckWPCron, "perf_error_logs": CheckErrorLogBloat}
	config, dir := "var/www/c/wp-config.php", "var/www/c/sub"
	for _, tc := range []struct {
		name, db   string
		path       string
		err        error
		incomplete string
	}{
		{name: "unreadable config", path: config, err: syscall.EACCES, incomplete: "perf_wp_cron perf_wp_config perf_wp_transients"},
		{name: "vanished config", path: config, err: os.ErrNotExist},
		{name: "unreadable php settings", path: "var/www/c/.user.ini", err: syscall.EACCES, incomplete: "perf_wp_config"},
		{name: "unreadable directory", path: dir, err: syscall.EACCES, incomplete: "perf_wp_cron perf_error_logs perf_wp_config perf_wp_transients"},
		{name: "vanished directory", path: dir, err: os.ErrNotExist},
		{name: "unsafe database name", db: "c`wp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newPlainSiteHost(t)
			withInventoryPanel(t, platform.PanelCPanel)
			h.cfg.AccountRoots = []string{h.p("var/www/c")}
			db := "c_wp"
			if tc.db != "" {
				db = tc.db
			}
			h.wordpress(t, "var/www/c", db, "")
			h.dir(t, dir)
			h.conf(t, "var/www/c/.user.ini", "display_errors = On\n")
			mysqlclient.SetPerAccountQueryForTest(func(context.Context, mysqlclient.Creds, string, ...any) ([]string, error) { return nil, nil })
			t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
			if tc.path != "" {
				withMockOS(t, failingPathOS{OS: osFS, path: h.p(tc.path), err: tc.err})
			}
			for name, fn := range all {
				ctx, inc := withIncompleteCheckCollector(context.Background())
				ctx, coverage := withCoveragePathCollector(ctx)
				fn(ctx, h.cfg, nil)
				gap := inc.contains(name)
				if name == "perf_wp_cron" || name == "perf_error_logs" {
					if gap {
						t.Errorf("one site leaves the whole of %s incomplete", name)
					}
					gap = coverage.unreadSites(name)[h.p("var/www/c")]
				}
				if want := strings.Contains(tc.incomplete, name); gap != want {
					t.Errorf("%s incomplete=%t, want %t", name, !want, want)
				}
				if name != "perf_error_logs" && len(coverage.completedScopes(name)) != 0 {
					t.Errorf("%s retires findings per root on a panel host: %v", name, coverage.completedScopes(name))
				}
			}
		})
	}
}

func TestUnreadPanelCronConfig(t *testing.T) {
	for _, err := range []error{errAccountFileTooLarge, syscall.EAGAIN} {
		t.Run(err.Error(), func(t *testing.T) {
			h := newPlainSiteHost(t)
			withInventoryPanel(t, platform.PanelCPanel)
			root := h.p("var/www/c")
			h.cfg.AccountRoots = []string{root}
			h.wordpress(t, "var/www/c", "c_wp", "")
			withMockOS(t, failingPathOS{OS: osFS, path: filepath.Join(root, "wp-config.php"), err: err})
			ctx, gaps := withCoveragePathCollector(t.Context())
			CheckWPCron(ctx, h.cfg, nil)
			if !gaps.unreadSites("perf_wp_cron")[root] {
				t.Fatal("an unread config counted as a clean scan")
			}
		})
	}
}

// A capped or resumed WP-Cron pass still replaces the whole finding set on
// a panel host.
func TestPanelWPCronWindowReplacesFindings(t *testing.T) {
	h := newPlainSiteHost(t)
	withInventoryPanel(t, platform.PanelCPanel)
	h.cfg.AccountRoots = []string{h.p("var/www/c")}
	for i := range wpCronFindingLimit + 1 {
		h.wordpress(t, filepath.Join("var/www/c", "s"+string(rune('A'+i))), "c_wp", "")
	}
	st := errorLogTestStore(t)
	checks := []namedCheck{{"perf_wp_cron", func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
		return CheckWPCron(ctx, cfg, st)
	}}}
	for _, want := range []int{wpCronFindingLimit, 1} {
		if purged := h.cycle(t, st, checks); !purged["perf_wp_cron"] || len(st.LatestFindings()) != want {
			t.Fatalf("got %d findings purge=%v, want %d replacing the previous window", len(st.LatestFindings()), purged, want)
		}
	}
}

// failingPathOS fails every read of one path while its parent still lists it.
type failingPathOS struct {
	OS
	path string
	err  error
}

func (o failingPathOS) fail(name string) error {
	if filepath.Clean(name) == o.path {
		return &os.PathError{Op: "open", Path: name, Err: o.err}
	}
	return nil
}

func (o failingPathOS) ReadDir(name string) ([]os.DirEntry, error) {
	if err := o.fail(name); err != nil {
		return nil, err
	}
	return o.OS.ReadDir(name)
}

func (o failingPathOS) ReadFile(name string) ([]byte, error) {
	if err := o.fail(name); err != nil {
		return nil, err
	}
	return o.OS.ReadFile(name)
}

func (o failingPathOS) Open(name string) (*os.File, error) {
	if err := o.fail(name); err != nil {
		return nil, err
	}
	return o.OS.Open(name)
}
