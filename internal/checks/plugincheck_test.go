package checks

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
)

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		installed string
		available string
		wantMajor bool
		wantMinor int
	}{
		{"3.32.5", "4.0.1", true, 0},
		{"6.1.3", "6.4.2", false, 3},
		{"6.1.3", "6.1.5", false, 0},
		{"5.6", "5.6", false, 0},
		{"1.9.9", "1.9.9", false, 0},
		{"6.4.0", "6.5.13", false, 1},
		{"6.4.0", "6.7.0", false, 3},
		{"", "4.0.1", false, 0},
		{"3.0", "", false, 0},
		{"7", "8", true, 0},
		{"7", "7.4", false, 4},
		{"7.4", "7", false, 0},
		{"trunk", "8", false, 0},
		{"7", "8-beta", false, 0},
	}
	for _, tt := range tests {
		gotMajor, gotMinor := compareVersions(tt.installed, tt.available)
		if gotMajor != tt.wantMajor || gotMinor != tt.wantMinor {
			t.Errorf("compareVersions(%q, %q) = (%v, %d), want (%v, %d)",
				tt.installed, tt.available, gotMajor, gotMinor, tt.wantMajor, tt.wantMinor)
		}
	}
}

func TestPluginAlertSeverity(t *testing.T) {
	tests := []struct {
		name      string
		installed string
		available string
		wantSev   string
	}{
		{"major gap", "3.32.5", "4.0.1", "critical"},
		{"3 minor", "6.1.3", "6.4.2", "high"},
		{"1 minor", "6.4.0", "6.5.13", "warning"},
		{"same version", "5.6", "5.6", ""},
		{"patch only", "6.1.3", "6.1.5", "warning"},
		{"installed ahead", "6.5.0", "6.4.9", ""},
		{"installed ahead major", "5.0.0", "4.9.9", ""},
		{"single number major", "7", "8", "critical"},
		{"single number against dotted", "7", "8.0.1", "critical"},
		{"missing parts are zero", "7", "7.0.1", "warning"},
		{"same release written shorter", "7.0", "7", ""},
		{"single number ahead", "8", "7.9", ""},
		{"no number", "trunk", "8.0", ""},
		{"no available number", "7.0", "trunk", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := pluginAlertSeverity(tt.installed, tt.available)
			if got != tt.wantSev {
				t.Errorf("pluginAlertSeverity(%q, %q) = %q, want %q",
					tt.installed, tt.available, got, tt.wantSev)
			}
		})
	}
}

func TestParseWPOrgResponse(t *testing.T) {
	body := `{"name":"Elementor","slug":"elementor","version":"4.0.1","tested":"6.9.4"}`
	info, err := parseWPOrgPluginResponse([]byte(body))
	if err != nil {
		t.Fatalf("parseWPOrgPluginResponse: %v", err)
	}
	if info.LatestVersion != "4.0.1" {
		t.Errorf("LatestVersion = %q, want %q", info.LatestVersion, "4.0.1")
	}
	if info.TestedUpTo != "6.9.4" {
		t.Errorf("TestedUpTo = %q, want %q", info.TestedUpTo, "6.9.4")
	}
}

func TestParseWPOrgResponseNotFound(t *testing.T) {
	body := `{"error":"Plugin not found."}`
	_, err := parseWPOrgPluginResponse([]byte(body))
	if err == nil {
		t.Error("expected error for plugin not found")
	}
}

func TestFailureBreakdown(t *testing.T) {
	if got := failureBreakdown(0, 0, 0); got != "" {
		t.Errorf("no failures should produce empty suffix, got %q", got)
	}
	got := failureBreakdown(3, 1, 2)
	want := " (timeout=3 exec_fail=1 json_fail=2)"
	if got != want {
		t.Errorf("failureBreakdown(3,1,2) = %q, want %q", got, want)
	}
}

// captureStderr redirects os.Stderr while fn runs and returns what fn wrote.
// Used to assert that refreshPluginCache emits exactly one aggregated summary
// line instead of one per broken site.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	fn()
	_ = w.Close()
	os.Stderr = orig
	return <-done
}

// Model the platform roots and their parents independently of the test
// runner's UID. The home itself retains its actual owner.
type wpTestRoots struct {
	OS
	roots []string
}

func (o wpTestRoots) Lstat(name string) (os.FileInfo, error) {
	info, err := o.OS.Lstat(name)
	if err == nil {
		for _, root := range o.roots {
			if isPathWithinOrEqual(root, name) {
				return mockOwnerInfo{FileInfo: info}, nil
			}
		}
	}
	return info, err
}

// The temporary home belongs to the test process. A root-owned home still
// needs a separate, unprivileged login for the mocked command.
func withWPTestLogin(t *testing.T, name string) {
	t.Helper()
	roots := accountHomeRoots()
	for _, root := range roots {
		if isPathWithinOrEqual(root, filepath.Clean(os.TempDir())) {
			withMockOS(t, wpTestRoots{osFS, roots})
			break
		}
	}
	uid := os.Getuid()
	if uid == 0 {
		uid = 10001
	}
	withMockPasswd(t, fmt.Sprintf("%s:x:%d:%d::/home/%s:/bin/sh\n", name, uid, uid, name))
}

// setupPluginStore opens a bbolt store, installs it as the global, and
// returns both the store and a cleanup hook. Mirrors setupBboltGlobal in
// internal/state but kept local to avoid a cross-package test helper.
func setupPluginStore(t *testing.T) *store.DB {
	t.Helper()
	withWPTestLogin(t, "alice")
	sdb, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	prev := store.Global()
	store.SetGlobal(sdb)
	t.Cleanup(func() {
		store.SetGlobal(prev)
		_ = sdb.Close()
	})
	return sdb
}

// TestRefreshPluginCacheTimeoutDoesNotDoubleLog is the regression guard for
// the "Command timed out: su [...]" / "JSON parse failed: unexpected end of
// JSON input" pair that used to fire for the same hung wp-cli call.
//
// With the stdout-only runner surfacing context.DeadlineExceeded, the timeout
// is counted as a timeout, the parser is skipped, and the refresh logs a
// single aggregated summary. Refresh timestamp stays unset because sc == 0.
func TestRefreshPluginCacheTimeoutDoesNotDoubleLog(t *testing.T) {
	sdb := setupPluginStore(t)

	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			// Match findAllWPInstalls(context.Background())'s "/home/*/*/wp-config.php" pattern.
			if pattern == "/home/*/*/wp-config.php" {
				return []string{"/home/alice/www/wp-config.php"}, nil
			}
			return nil, nil
		},
		lstat: func(name string) (os.FileInfo, error) {
			return mockPathInfo(name, []string{"/home/alice/www/wp-config.php"})
		},
	})

	var wpCalls atomic.Int32
	withMockCmd(t, &mockCmd{
		runContextStdout: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			wpCalls.Add(1)
			return nil, context.DeadlineExceeded
		},
	})

	stderr := captureStderr(t, func() {
		refreshPluginCache(context.Background(), sdb)
	})

	if wpCalls.Load() == 0 {
		t.Fatal("expected wp-cli mock to be invoked at least once")
	}
	if strings.Contains(stderr, "unexpected end of JSON input") {
		t.Errorf("timeout leaked into JSON parser: %q", stderr)
	}
	if !strings.Contains(stderr, "refresh failed") {
		t.Errorf("expected aggregated summary, got %q", stderr)
	}
	if !strings.Contains(stderr, "timeout=") {
		t.Errorf("aggregated summary should report timeout count, got %q", stderr)
	}
	if !sdb.GetPluginRefreshTime().IsZero() {
		t.Error("refresh timestamp must not advance when every site timed out")
	}
}

func TestRefreshPluginCacheNoInstallsClearsStaleInventory(t *testing.T) {
	db := setupPluginStore(t)
	if err := db.SetSitePlugins("/home/alice/public_html", store.SitePlugins{
		Domain:  "alice.example",
		Plugins: []store.SitePluginEntry{{Slug: "ultimate-member", InstalledVersion: "2.4.1"}},
	}); err != nil {
		t.Fatal(err)
	}
	withMockOS(t, &mockOS{})

	refreshPluginCache(context.Background(), db)

	if got := db.AllSitePlugins(); len(got) != 0 {
		t.Fatalf("stale inventories survived an empty discovery: %+v", got)
	}
	if !db.GetPluginRefreshTime().IsZero() {
		t.Fatal("empty discovery must remain immediately retryable")
	}
}

func TestRefreshPluginCacheIncompleteDiscoveryKeepsStaleInventory(t *testing.T) {
	db := setupPluginStore(t)
	const wpPath = "/home/alice/public_html"
	if err := db.SetSitePlugins(wpPath, store.SitePlugins{
		Domain:  "alice.example",
		Plugins: []store.SitePluginEntry{{Slug: "ultimate-member", InstalledVersion: "2.4.1"}},
	}); err != nil {
		t.Fatal(err)
	}
	withMockOS(t, &mockOS{
		readFile: func(string) ([]byte, error) { return nil, os.ErrPermission },
		glob:     func(string) ([]string, error) { return nil, nil },
	})

	ctx, _ := withIncompleteCheckCollector(context.Background())
	refreshPluginCache(ctx, db)

	if _, found := db.GetSitePlugins(wpPath); !found {
		t.Fatal("incomplete discovery pruned a site that may still exist")
	}
	if !db.GetPluginRefreshTime().IsZero() {
		t.Fatal("incomplete discovery marked the partial inventory fresh")
	}
}

func TestRefreshPluginCacheFailedInventoryKeepsLastList(t *testing.T) {
	db := setupPluginStore(t)
	wpPath := "/home/alice/public_html"
	if err := db.SetSitePlugins(wpPath, store.SitePlugins{
		Domain:  "alice.example",
		Plugins: []store.SitePluginEntry{{Slug: "ultimate-member", InstalledVersion: "2.4.1"}},
	}); err != nil {
		t.Fatal(err)
	}
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if pattern == "/home/*/public_html/wp-config.php" {
				return []string{wpPath + "/wp-config.php"}, nil
			}
			return nil, nil
		},
		lstat: func(name string) (os.FileInfo, error) {
			return mockPathInfo(name, []string{wpPath + "/wp-config.php"})
		},
	})
	withMockCmd(t, &mockCmd{runContextStdout: func(context.Context, string, ...string) ([]byte, error) {
		return nil, context.DeadlineExceeded
	}})

	refreshPluginCache(context.Background(), db)

	if site, found := db.GetSitePlugins(wpPath); !found || len(site.Plugins) != 1 {
		t.Fatalf("failed inventory dropped the last known plugin list: %+v", site)
	}
	if !db.GetPluginRefreshTime().IsZero() {
		t.Fatal("failed inventory marked the cache fresh")
	}
}

func TestEnsurePluginCacheFreshCoalescesConcurrentRefreshes(t *testing.T) {
	db := setupPluginStore(t)
	wpConfig := "/home/alice/public_html/wp-config.php"
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if pattern == "/home/*/public_html/wp-config.php" {
				return []string{wpConfig}, nil
			}
			return nil, nil
		},
		lstat: func(name string) (os.FileInfo, error) {
			return mockPathInfo(name, []string{wpConfig})
		},
	})
	var inventoryCalls atomic.Int32
	withMockCmd(t, &mockCmd{runContextStdout: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		command := strings.Join(args, " ")
		if strings.Contains(command, "plugin list") {
			inventoryCalls.Add(1)
			return []byte("[]"), nil
		}
		if strings.Contains(command, "option get siteurl") {
			return []byte("https://alice.example\n"), nil
		}
		return nil, nil
	}})
	cfg := &config.Config{}
	cfg.Thresholds.PluginCheckIntervalMin = 1440

	var wg sync.WaitGroup
	results := make(chan bool, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- ensurePluginCacheFresh(context.Background(), cfg, db)
		}()
	}
	wg.Wait()
	close(results)
	for fresh := range results {
		if !fresh {
			t.Fatal("concurrent refresh did not produce a fresh cache")
		}
	}
	if got := inventoryCalls.Load(); got != 1 {
		t.Fatalf("concurrent detectors walked plugin inventory %d times, want 1", got)
	}
}

func TestEnsurePluginCacheFreshStopsWaitingWhenCancelled(t *testing.T) {
	db := setupPluginStore(t)
	call := &pluginCacheRefreshCall{done: make(chan struct{})}
	pluginCacheRefreshMu.Lock()
	pluginCacheRefreshes[db] = call
	pluginCacheRefreshMu.Unlock()
	t.Cleanup(func() {
		pluginCacheRefreshMu.Lock()
		delete(pluginCacheRefreshes, db)
		close(call.done)
		pluginCacheRefreshMu.Unlock()
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if ensurePluginCacheFresh(ctx, &config.Config{}, db) {
		t.Fatal("cancelled refresh wait reported a fresh cache")
	}
}

func TestPluginCacheFreshRejectsFutureTimestamp(t *testing.T) {
	db := setupPluginStore(t)
	if err := db.SetPluginRefreshTime(time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if pluginCacheFresh(db, &config.Config{}) {
		t.Fatal("future refresh timestamp must not suppress inventory refreshes")
	}
}

// TestRefreshPluginCacheDropsStderrFromStdout guards the "invalid character
// 'W'/'P'/'N' looking for beginning of value" class. The production code uses
// RunContextStdout so kernel-level stream separation makes pollution
// impossible. This test pins the contract: given valid JSON on stdout,
// plugins are cached; garbage on stderr is irrelevant (the mock returns only
// what the real exec.Cmd.Output() would return -- stdout bytes).
func TestRefreshPluginCacheDropsStderrFromStdout(t *testing.T) {
	sdb := setupPluginStore(t)

	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			// Match findAllWPInstalls(context.Background())'s "/home/*/*/wp-config.php" pattern.
			if pattern == "/home/*/*/wp-config.php" {
				return []string{"/home/alice/www/wp-config.php"}, nil
			}
			return nil, nil
		},
		lstat: func(name string) (os.FileInfo, error) {
			return mockPathInfo(name, []string{"/home/alice/www/wp-config.php"})
		},
	})

	withMockCmd(t, &mockCmd{
		runContextStdout: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			if strings.Contains(joined, "plugin list") {
				return []byte(`[{"name":"elementor","status":"active","version":"3.0.0","update_version":"4.0.1"}]`), nil
			}
			if strings.Contains(joined, "option get siteurl") {
				return []byte("https://alice.test\n"), nil
			}
			return nil, nil
		},
	})

	refreshPluginCache(context.Background(), sdb)

	all := sdb.AllSitePlugins()
	site, ok := all["/home/alice/www"]
	if !ok {
		t.Fatalf("expected cache entry for /home/alice/www, got keys=%v", keysOf(all))
	}
	if site.Domain != "alice.test" {
		t.Errorf("domain should not be polluted by stderr, got %q", site.Domain)
	}
	if len(site.Plugins) != 1 || site.Plugins[0].Slug != "elementor" {
		t.Errorf("plugins not parsed, got %+v", site.Plugins)
	}
}

func keysOf(m map[string]store.SitePlugins) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestRunWPCLIUsesRunuserNotSu pins that WP-CLI is launched via runuser, not su.
// Under the hardened systemd unit (/var/log is read-only), `su -l` triggers
// pam_lastlog on every invocation, which floods the journal with
// "unable to open /var/log/lastlog: Read-only file system" and would pollute
// users' lastlog/wtmp with CSM's internal scans. runuser's PAM session stack
// has no pam_lastlog, so it avoids both.
func TestRunWPCLIUsesRunuserNotSu(t *testing.T) {
	var gotName string
	var gotArgs []string
	withMockCmd(t, &mockCmd{
		runContextStdout: func(_ context.Context, name string, args ...string) ([]byte, error) {
			gotName = name
			gotArgs = args
			return []byte("ok"), nil
		},
	})

	if _, err := runWPCLIStdout(context.Background(), "alice", "plugin list --format=json"); err != nil {
		t.Fatalf("runWPCLIStdout: %v", err)
	}

	if gotName != "runuser" {
		t.Fatalf("WP-CLI must launch via runuser (no pam_lastlog), got %q", gotName)
	}
	wantArgs := []string{"-l", "-s", "/bin/bash", "--", "alice", "--noprofile", "-c", "plugin list --format=json"}
	if !slices.Equal(gotArgs, wantArgs) {
		t.Fatalf("runuser args = %#v, want %#v", gotArgs, wantArgs)
	}
}

// Plugin discovery already walked nested roots but never consulted the panel
// map, so a document root outside the home layout had no plugin coverage at
// all -- including the vulnerable-plugin findings that drive virtual patching.
func TestFindAllWPInstalls_UsesPanelMappedRoots(t *testing.T) {
	old := osFS
	fs := &mockOSGlobRoots{files: []string{"/home/alice/sites/live/wp-config.php"}}
	fs.readFile = func(name string) ([]byte, error) {
		if name == userdataDomainsPath {
			return []byte("shop.example.com: alice==alice==sub==shop.example.com==/home/alice/sites/live\n"), nil
		}
		return nil, os.ErrNotExist
	}
	osFS = fs
	t.Cleanup(func() { osFS = old })

	got, _ := findAllWPInstalls(context.Background())
	if len(got) != 1 || got[0] != "/home/alice/sites/live/wp-config.php" {
		t.Errorf("installs = %v, want the panel-mapped root", got)
	}
}
