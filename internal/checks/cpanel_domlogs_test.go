package checks

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

func TestCPanelDomlogsSelectActiveSiteLogsBeforeCap(t *testing.T) {
	root := t.TempDir()
	account := filepath.Join(root, "home", "alice")
	logs := filepath.Join(root, "usr/local/apache/domlogs/alice")
	if err := os.MkdirAll(account, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(logs, filepath.Join(account, "access-logs")); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	plain := filepath.Join(logs, "shop.example.com")
	tls := plain + "-ssl_log"
	writeAccessLog(t, plain, now.Add(-time.Minute))
	writeAccessLog(t, tls, now.Add(-2*time.Minute))
	for _, name := range []string{"README", ".metadata", "shop.example.com-bytes_log", "shop.example.com.1", "shop.example.com.gz", "shop.example.com-ssl_log.1"} {
		writeAccessLog(t, filepath.Join(logs, name), now)
	}
	if err := os.Mkdir(filepath.Join(logs, "backup.example.com"), 0o750); err != nil {
		t.Fatal(err)
	}

	platform.ResetForTest()
	panel := platform.PanelCPanel
	platform.SetOverrides(platform.Overrides{Panel: &panel})
	t.Cleanup(platform.ResetForTest)
	t.Cleanup(SetAccountHomeRootsForTest(nil))
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if !strings.HasPrefix(pattern, root) {
				pattern = root + pattern
			}
			return filepath.Glob(pattern)
		},
		stat: os.Stat,
		open: os.Open,
	})

	got := discoverFreshDomlogs(context.Background(), 2, 0)
	want := []string{resolveReal(t, plain), resolveReal(t, tls)}
	if !slices.Equal(got, want) {
		t.Fatalf("selected logs = %v, want %v", got, want)
	}
	counts := map[string]int{}
	scanDomlogs(context.Background(), nil, 2, counts, map[string]int{}, map[string]int{})
	if got := counts["203.0.113.5"]; got != 2 {
		t.Errorf("login attempts = %d, want one from each log", got)
	}
}

func TestWPLoopbackCombinesSiteLogsWithoutRecounting(t *testing.T) {
	platform.ResetForTest()
	platform.SetOverrides(platform.Overrides{Panel: ptrPanel(platform.PanelCPanel)})
	t.Cleanup(platform.ResetForTest)
	withWPLoopbackHostAddress(t)
	dir := t.TempDir()
	plain := writeWPLoopbackLog(t, dir, "example.com", sustainedLoopbacks(wpLoopbackTestHostIP, 20, 72, 10))
	secure := writeWPLoopbackLog(t, dir, "example.com-ssl_log", sustainedLoopbacks(wpLoopbackTestHostIP, 45, 0, 68))
	other := writeWPLoopbackLog(t, dir, "shop.example.com", sustainedLoopbacks(wpLoopbackTestHostIP, 1, 1, 1))
	paths := []string{plain, secure, other}
	var previous wpLoopbackState
	for range 2 {
		findings, next := scanWPLoopbackLogsState(context.Background(), paths, wpLoopbackTestNow, previous)
		if len(findings) != 1 || !strings.Contains(findings[0].Details, "65, 72, 78 per hour") ||
			!strings.HasPrefix(findings[0].DedupKey, "example.com ") {
			t.Fatalf("findings = %+v, want the combined hours for example.com", findings)
		}
		previous = next
	}
}

func TestWPLoopbackCustomLogsDoNotDoubleCount(t *testing.T) {
	withWPLoopbackHostAddress(t)
	prevNow := wpLoopbackNow
	wpLoopbackNow = func() time.Time { return wpLoopbackTestNow }
	t.Cleanup(func() { wpLoopbackNow = prevNow })
	dir := t.TempDir()
	requests := sustainedLoopbacks(wpLoopbackTestHostIP, 40, 40, 40)
	writeWPLoopbackLog(t, dir, "example.com", requests)
	writeWPLoopbackLog(t, dir, "example.com-ssl_log", requests)
	writeWPLoopbackLog(t, dir, "shop.example.com", sustainedLoopbacks(wpLoopbackTestHostIP, 65, 66, 67))
	t.Cleanup(platform.ResetForTest)
	for _, panel := range []platform.Panel{platform.PanelNone, platform.PanelCPanel} {
		platform.ResetForTest()
		platform.SetOverrides(platform.Overrides{Panel: &panel, DomlogGlobs: []string{filepath.Join(dir, "*")}})
		got := CheckWPLoopbackRequests(context.Background(), &config.Config{}, nil)
		if len(got) != 1 || !strings.HasPrefix(got[0].DedupKey, "shop.example.com ") ||
			!strings.Contains(got[0].Details, "65, 66, 67 per hour") {
			t.Errorf("panel %q: got %+v, want only the busy shop.example.com job", panel, got)
		}
	}
}

func TestDomlogReadersSkipNonRegularFileAtOpen(t *testing.T) {
	// Discovery's stat can be stale by the time the reader opens the path.
	dir := t.TempDir()
	if got := tailDomlogsInto(context.Background(), []string{dir}, nil, newDomlogStats(), nopBotClassifier{}, 10, nil); got != 0 {
		t.Errorf("scanned %d logs after the path became a directory", got)
	}
	if _, ok := followWPLoopbackLog(context.Background(), dir, nil, time.Now()); ok {
		t.Fatal("saved a read position for a directory")
	}
}

func TestWPLoopbackReportsReadableSiteLogDuringPartialScan(t *testing.T) {
	platform.ResetForTest()
	platform.SetOverrides(platform.Overrides{Panel: ptrPanel(platform.PanelCPanel)})
	t.Cleanup(platform.ResetForTest)
	withWPLoopbackHostAddress(t)
	dir := t.TempDir()
	plain := writeWPLoopbackLog(t, dir, "example.com", sustainedLoopbacks(wpLoopbackTestHostIP, 1, 2, 3))
	secure := writeWPLoopbackLog(t, dir, "example.com-ssl_log", sustainedLoopbacks(wpLoopbackTestHostIP, 61, 62, 63))
	_, previous := scanWPLoopbackLogsState(context.Background(), []string{plain}, wpLoopbackTestNow, nil)
	canReadPlain := false
	withMockOS(t, &mockOS{open: func(path string) (*os.File, error) {
		if path == plain && !canReadPlain {
			return nil, os.ErrPermission
		}
		return os.Open(path)
	}})
	paths := []string{plain, secure}
	ctx, incomplete := withIncompleteCheckCollector(context.Background())
	findings, next := scanWPLoopbackLogsState(ctx, paths, wpLoopbackTestNow, previous)
	if len(findings) != 1 || !strings.Contains(findings[0].Details, "61, 62, 63 per hour") ||
		!strings.Contains(findings[0].Details, "readable site logs only") {
		t.Fatalf("partial scan findings = %+v, want the counts from HTTPS marked as partial", findings)
	}
	if !incomplete.contains("perf_wp_loopback") || next[plain] == nil || next[plain] != previous[plain] {
		t.Fatal("partial scan must preserve the unreadable log's position and mark coverage incomplete")
	}

	canReadPlain = true
	findings, _ = scanWPLoopbackLogsState(context.Background(), paths, wpLoopbackTestNow, next)
	if len(findings) != 1 || !strings.Contains(findings[0].Details, "62, 64, 66 per hour") ||
		strings.Contains(findings[0].Details, "readable site logs only") {
		t.Fatalf("recovered scan findings = %+v, want complete counts from both protocols", findings)
	}
}

func TestDomlogHardLinksCountEachLogOnce(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "logs")
	plain := filepath.Join(logs, "example.com")
	central := filepath.Join(root, "access_log")
	now := time.Now()
	writeAccessLog(t, plain, now)
	writeAccessLog(t, central, now)
	if err := os.Link(plain, plain+"-ssl_log"); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(central, filepath.Join(logs, "shop.example.com")); err != nil {
		t.Fatal(err)
	}
	platform.ResetForTest()
	platform.SetOverrides(platform.Overrides{
		DomlogGlobs:    []string{filepath.Join(logs, "*")},
		AccessLogPaths: []string{central},
	})
	t.Cleanup(platform.ResetForTest)
	paths := discoverFreshDomlogs(context.Background(), 0, 0)
	if len(paths) != 1 || paths[0] != resolveReal(t, plain) {
		t.Fatalf("discovered %v, want the site log once", paths)
	}
}
