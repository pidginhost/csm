package checks

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func TestAccountLimitPreservesOnlyUnreadCronSite(t *testing.T) {
	h := newPlainSiteHost(t)
	tenantOwned(t)
	// Exercise the filesystem provider's own read limit before the
	// smaller site configuration limit.
	withMockOS(t, struct{ OS }{osFS})
	path := h.wordpress(t, "var/www/a/b", "b_wp", "")
	h.wordpress(t, "var/www/c", "c_wp", "")
	st := errorLogTestStore(t)
	checks := []namedCheck{{"perf_wp_cron", CheckWPCron}}
	h.cycle(t, st, checks)
	if got := st.LatestFindings(); len(got) != 2 {
		t.Fatalf("want two initial cron findings, got %d", len(got))
	}
	h.wordpress(t, "var/www/c", "c_wp", "define( 'DISABLE_WP_CRON', true );\n")
	if err := os.Truncate(path, accountFileMaxBytes+1); err != nil {
		t.Fatal(err)
	}
	purged := h.cycle(t, st, checks)
	if got := st.LatestFindings(); purged["perf_wp_cron"] || len(got) != 1 || !strings.Contains(got[0].Details, path) {
		t.Fatalf("complete=%t, want only unread site, got %+v", purged["perf_wp_cron"], got)
	}
}

func TestSystemCronPreservesChangesForUnreadFiles(t *testing.T) {
	tenantOwned(t)
	dir := t.TempDir()
	root := writeScanFixture(t, filepath.Join(dir, "root"), "# initial")
	drop := writeScanFixture(t, filepath.Join(dir, "daily"), "# initial")
	other := writeScanFixture(t, filepath.Join(dir, "other"), "# initial")
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			switch pattern {
			case filepath.Join(cronSpoolDir(), "*"):
				return []string{root}, nil
			case "/etc/cron.d/*":
				return []string{drop, other}, nil
			}
			return nil, nil
		},
		readFile: ReadAccountFile, stat: os.Stat,
	})
	st := newCrontabTestStore(t)
	run := func() []alert.Finding {
		ctx, gaps := WithCoverageGaps(context.Background())
		got, purge := runParallelWithContext(ctx, &config.Config{}, st, []namedCheck{{"crontabs", CheckCrontabs}}, "test", true)
		StoreLatestScanFindingsWithCoverage(st, purge, got, gaps.Snapshot())
		return st.LatestFindings()
	}
	run()
	for _, path := range []string{root, drop, other} {
		writeScanFixture(t, path, "# changed")
	}
	prior := run()
	if len(prior) != 3 {
		t.Fatalf("want three changes, got %v", prior)
	}
	for _, path := range []string{root, drop} {
		sparseFile(t, path, "", accountFileMaxBytes+1)
	}
	got := run()
	requireOversizedFinding(t, got, "crontab_change", root)
	requireOversizedFinding(t, got, "crond_change", drop)
	for _, f := range prior {
		want := !strings.Contains(f.Message, other)
		if slices.ContainsFunc(got, func(row alert.Finding) bool { return row.Key() == f.Key() }) != want {
			t.Errorf("want retained=%t for %s", want, f.Message)
		}
	}
}

func TestSensitiveRefreshReportsOversizedCronReplacement(t *testing.T) {
	tenantOwned(t)
	path := writeScanFixture(t, filepath.Join(t.TempDir(), "cron.daily", "example"), "# original")
	paths := []string{path}
	before, _ := NextSensitiveDigests(nil, paths)
	sparseFile(t, path, "", accountFileMaxBytes+1)
	large, contents := NextSensitiveDigests(before, paths)
	requireOversizedFinding(t, DiffSensitiveWatchset(before, large, contents, nil), "sensitive_file_modified", path)
	again, contents := NextSensitiveDigests(large, paths)
	if got := DiffSensitiveWatchset(large, again, contents, nil); len(got) != 0 {
		t.Errorf("unchanged file repeated alert: %v", got)
	}
	replacement := sparseFile(t, path+".new", "# changed", accountFileMaxBytes+1)
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	changed, contents := NextSensitiveDigests(again, paths)
	requireOversizedFinding(t, DiffSensitiveWatchset(again, changed, contents, nil), "sensitive_file_modified", path)
	writeScanFixture(t, path, "# replacement")
	after, contents := NextSensitiveDigests(changed, paths)
	if got := DiffSensitiveWatchset(changed, after, contents, nil); len(got) != 1 || got[0].FilePath != path {
		t.Errorf("lost change after size recovery: %v", got)
	}
}

func TestSensitivePollTimestampsSizeAlert(t *testing.T) {
	tenantOwned(t)
	path := sparseFile(t, filepath.Join(t.TempDir(), "cron.daily", "example"), "", accountFileMaxBytes+1)
	old := sensitiveWatchset
	sensitiveWatchset = []string{path}
	t.Cleanup(func() { sensitiveWatchset = old })
	got := CheckSensitiveFiles(context.Background(), &config.Config{}, newCrontabTestStore(t))
	if len(got) != 1 || got[0].FilePath != path || got[0].Timestamp.IsZero() {
		t.Fatalf("want one timestamped alert for %s, got %+v", path, got)
	}
}

func TestOversizedSievePreservesActivePathAtScanTime(t *testing.T) {
	withTestStore(t)
	tenantOwned(t)
	root := t.TempDir()
	withAccountHomeRoots(t, root)
	box := filepath.Join(root, "alice", "mail", "example.com", "info")
	active := writeScanFixture(t, filepath.Join(box, ".dovecot.sieve"), sieveStealthForward)
	st := newCrontabTestStore(t)
	cfg := &config.Config{}
	checks := []namedCheck{{"email_mail_filters", CheckMailFilters}}
	ctx, gaps := WithCoverageGaps(context.Background())
	run := func() func() {
		got, purge := runParallelWithContext(ctx, cfg, st, checks, "deep", true)
		return func() { StoreLatestScanFindingsWithCoverage(st, purge, got, gaps.Snapshot()) }
	}
	run()()
	if !hasFindingPath(st.LatestFindings(), "email_filter_exfil", active) {
		t.Fatal("missing initial active script finding")
	}
	source := sparseFile(t, filepath.Join(box, "sieve", "active.sieve"), "", accountFileMaxBytes+1)
	if err := os.Remove(active); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(source, active); err != nil {
		t.Fatal(err)
	}
	merge := run()
	// The active script can change after the audit, before the store merge.
	if err := os.Remove(active); err != nil {
		t.Fatal(err)
	}
	merge()
	requireOversizedFinding(t, st.LatestFindings(), "email_filter_forwarder", source)
	if !hasFindingPath(st.LatestFindings(), "email_filter_exfil", active) {
		t.Error("lost the unread active script's earlier finding")
	}
	writeScanFixture(t, source, "keep;\n")
	run()()
	if got := st.LatestFindings(); len(got) != 0 {
		t.Errorf("clean scan retained %d findings", len(got))
	}
}
