package checks

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// tenantOwned makes files the test creates count as an account's own.
func tenantOwned(t *testing.T) {
	t.Helper()
	old := fileOwnerTrusted
	fileOwnerTrusted = func(os.FileInfo) bool { return false }
	t.Cleanup(func() { fileOwnerTrusted = old })
}

func writeScanFixture(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func sparseFile(t *testing.T, path, head string, size int64) string {
	t.Helper()
	writeScanFixture(t, path, head)
	if err := os.Truncate(path, size); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAccountFileReadLimit(t *testing.T) {
	path := sparseFile(t, filepath.Join(t.TempDir(), "file"), "x", accountFileMaxBytes+1)
	readers := map[string]func(string) ([]byte, error){
		"ReadFile": realOS{}.ReadFile, "ReadRegularFile": realOS{}.ReadRegularFile,
	}
	for name, read := range readers {
		if data, err := read(path); err != nil || len(data) != accountFileMaxBytes+1 {
			t.Errorf("%s limited CSM's own file: %d bytes, %v", name, len(data), err)
		}
	}
	tenantOwned(t)
	for name, read := range readers {
		if _, err := read(path); !errors.Is(err, errAccountFileTooLarge) {
			t.Errorf("%s read an oversized account file: %v", name, err)
		}
	}
	if err := os.Truncate(path, accountFileMaxBytes); err != nil {
		t.Fatal(err)
	}
	for name, read := range readers {
		if data, err := read(path); err != nil || len(data) != accountFileMaxBytes {
			t.Errorf("%s refused a file at the limit: %d bytes, %v", name, len(data), err)
		}
	}
}

// On a panel an incomplete scan keeps stale results for every account, so one
// account's oversized file must not make it incomplete. A plain host tracks
// each site by itself, so there only the unread site stays open.
func TestOversizedWPConfigHoldsBackNoOtherSite(t *testing.T) {
	for panel, want := range map[platform.Panel]bool{platform.PanelCPanel: true, platform.PanelNone: false} {
		t.Run(string(panel), func(t *testing.T) {
			withInventoryPanel(t, panel)
			tenantOwned(t)
			root := t.TempDir()
			sparseFile(t, filepath.Join(root, "alice", "wp-config.php"), "<?php\n", accountFileMaxBytes+1)
			got := scanWPCronCandidates(context.Background(), root, root, "alice", 3, map[string]struct{}{root: {}}, map[string]wpCronCandidate{})
			if got != want {
				t.Errorf("scan complete = %t, want %t", got, want)
			}
		})
	}
}

func oversizedRead(paths ...string) func(string) ([]byte, error) {
	return func(name string) ([]byte, error) {
		for _, p := range paths {
			if p == name {
				return nil, &os.PathError{Op: "read", Path: name, Err: errAccountFileTooLarge}
			}
		}
		return nil, os.ErrNotExist
	}
}

func requireOversizedFinding(t *testing.T, findings []alert.Finding, check, path string) {
	t.Helper()
	for _, f := range findings {
		if f.Check == check && f.FilePath == path && f.Severity == alert.High && strings.Contains(f.Message, "too large") {
			return
		}
	}
	t.Errorf("no %s finding for %s in %v", check, path, findings)
}

func TestOversizedCrontabIsReported(t *testing.T) {
	path := filepath.Join(cronSpoolDir(), "alice")
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if pattern == filepath.Join(cronSpoolDir(), "*") {
				return []string{path}, nil
			}
			return nil, nil
		},
		readFile: oversizedRead(path),
	})
	requireOversizedFinding(t, CheckCrontabs(context.Background(), &config.Config{}, newCrontabTestStore(t)), "suspicious_crontab", path)
	requireOversizedFinding(t, makeAccountCrontabCheck("alice")(context.Background(), &config.Config{}, nil), "suspicious_crontab", path)
}

func TestOversizedForwarderFilesAreReported(t *testing.T) {
	const alias, filter = "/etc/valiases/example.com", "/etc/vfilters/example.com"
	tenantOwned(t)
	fixture := sparseFile(t, filepath.Join(t.TempDir(), "alias"), "", accountFileMaxBytes+1)
	withMockOS(t, &mockOS{
		open:     func(string) (*os.File, error) { return os.Open(fixture) },
		readFile: oversizedRead(alias, filter),
	})
	for path, audit := range map[string]func(context.Context, string, string, map[string]bool, *config.Config) ([]alert.Finding, bool){
		alias: auditValiasFileWithStatus, filter: auditVfilterFileWithStatus,
	} {
		findings, complete := audit(context.Background(), path, "example.com", nil, &config.Config{})
		requireOversizedFinding(t, findings, "email_suspicious_forwarder", path)
		if !complete {
			t.Errorf("%s keeps the whole audit incomplete", path)
		}
	}
}

func TestOversizedMailFiltersAreReported(t *testing.T) {
	db := withTestStore(t)
	tenantOwned(t)
	homes := t.TempDir()
	withAccountHomeRoots(t, homes)
	filter := sparseFile(t, filepath.Join(homes, "alice", "etc", "example.com", "info", "filter"), "", accountFileMaxBytes+1)
	sieve := sparseFile(t, filepath.Join(homes, "alice", "mail", "example.com", "info", "sieve", "a.sieve"), "", accountFileMaxBytes+1)
	findings := CheckMailFilters(context.Background(), &config.Config{}, nil)
	requireOversizedFinding(t, findings, "email_filter_forwarder", filter)
	requireOversizedFinding(t, findings, "email_filter_forwarder", sieve)
	if db.GetMetaString("email:mailfilter_last_refresh") == "" {
		t.Error("one account's file keeps the host baseline from completing")
	}
}

func TestOversizedSystemCronFiles(t *testing.T) {
	root := filepath.Join(cronSpoolDir(), "root")
	const drop = "/etc/cron.d/example"
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			switch pattern {
			case filepath.Join(cronSpoolDir(), "*"):
				return []string{root}, nil
			case "/etc/cron.d/*":
				return []string{drop}, nil
			}
			return nil, nil
		},
		readFile: oversizedRead(root, drop),
	})
	st := newCrontabTestStore(t)
	got := CheckCrontabs(context.Background(), &config.Config{}, st)
	requireOversizedFinding(t, got, "crontab_change", root)
	requireOversizedFinding(t, got, "crond_change", drop)
	if _, ok := st.GetRaw(cronDBaselineKey); !ok {
		t.Error("cron directory baseline did not complete")
	}
}

func TestOversizedPeriodicCronIsReported(t *testing.T) {
	const path = "/etc/cron.daily/example"
	old := sensitiveWatchset
	sensitiveWatchset = []string{path}
	t.Cleanup(func() { sensitiveWatchset = old })
	withMockOS(t, &mockOS{readFile: oversizedRead(path)})
	got := CheckSensitiveFiles(context.Background(), &config.Config{}, newCrontabTestStore(t))
	requireOversizedFinding(t, got, "sensitive_file_modified", path)
}

func TestOversizedAccountContentReaders(t *testing.T) {
	tenantOwned(t)
	path := sparseFile(t, filepath.Join(t.TempDir(), "file"), "x", accountFileMaxBytes+1)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readContentSnapshotForReverify(path, info); !errors.Is(err, errContentSnapshotTooLarge) {
		t.Errorf("verification read past the limit: %v", err)
	}
	if HashFile(path) != "" {
		t.Error("CMS cache hashed the oversized file")
	}
}

func TestValiasHashMatchesAuditedBytes(t *testing.T) {
	db := withTestStore(t)
	const domain = "example.com"
	const content = "info: /dev/null\n"
	path := writeScanFixture(t, filepath.Join(t.TempDir(), domain), content)
	withMockOS(t, &mockOS{
		open: os.Open,
		readFile: func(name string) ([]byte, error) {
			if name == path {
				return []byte("# replacement\n"), nil
			}
			return nil, os.ErrNotExist
		},
	})
	got, ok := auditValiasFileWithStatus(context.Background(), path, domain, nil, &config.Config{})
	hash, found := db.GetForwarderHash("valiases:" + domain)
	if !ok || !found || len(got) != 1 || got[0].Check != "email_suspicious_forwarder" || hash != sha256Hex([]byte(content)) {
		t.Fatalf("audit and saved hash disagree: complete=%t findings=%v hash=%q", ok, got, hash)
	}
}

func TestValiasLongLineKeepsLaterRules(t *testing.T) {
	path := writeScanFixture(t, filepath.Join(t.TempDir(), "example.com"), "#"+strings.Repeat("x", 70000)+"\ninfo: /dev/null\n")
	got, ok := auditValiasFileWithStatus(context.Background(), path, "example.com", nil, &config.Config{})
	if !ok || len(got) != 1 || got[0].Check != "email_suspicious_forwarder" {
		t.Fatalf("complete=%t findings=%v", ok, got)
	}
}

func TestHtaccessAtLimitKeepsScanComplete(t *testing.T) {
	path := writeScanFixture(t, filepath.Join(t.TempDir(), ".htaccess"), "#"+strings.Repeat("x", htaccessMaxFileBytes-1))
	ctx, coverage := withIncompleteCheckCollector(context.Background())
	var got []alert.Finding
	checkHtaccessFile(ctx, path, nil, nil, &got)
	if coverage.contains("htaccess") || len(got) != 0 {
		t.Fatalf("a comment at the limit affected coverage: %v", got)
	}
}

func TestOversizedAccountMailboxList(t *testing.T) {
	tenantOwned(t)
	path := sparseFile(t, filepath.Join(t.TempDir(), "list"), "alice:invalid\n", accountFileMaxBytes+1)
	if entries, _ := readShadowFile(shadowFile{path: path}); len(entries) != 0 {
		t.Error("accepted a partial account mailbox list")
	}
}

func TestOversizedConfigGapIsPerFile(t *testing.T) {
	for _, owner := range []string{"htaccess", "php_config_changes"} {
		t.Run(owner, func(t *testing.T) {
			ctx, _ := WithCoverageGaps(context.Background())
			ctx, paths := withCoveragePathCollector(ctx)
			ctx, incomplete := withIncompleteCheckCollector(ctx)
			var path string
			var findings []alert.Finding
			if owner == "htaccess" {
				dir := t.TempDir()
				path = sparseFile(t, filepath.Join(dir, ".htaccess"), "", htaccessMaxFileBytes+1)
				scanHtaccess(ctx, dir, 2, nil, nil, &config.Config{}, &findings)
			} else {
				path = "/home/victim/public_html/php.ini"
				withMockOS(t, phpIniFS(map[string]string{path: strings.Repeat("x", PHPConfigMaxBytes+1)}))
				findings = CheckPHPConfigChanges(ctx, &config.Config{}, newPHPConfigStore(t))
			}
			if len(findings) != 1 || findings[0].FilePath != path || findings[0].Severity != alert.High {
				t.Fatalf("want one size finding for %s, got %v", path, findings)
			}
			if incomplete.contains(owner) || !paths.gapPaths(owner)[path] {
				t.Errorf("want only %s preserved, incomplete=%t gaps=%v", path, incomplete.contains(owner), paths.gapPaths(owner))
			}
		})
	}
}

func TestAccountReaderReportsGrowthAfterStat(t *testing.T) {
	tenantOwned(t)
	path := writeScanFixture(t, filepath.Join(t.TempDir(), "file"), "x")
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	reader, err := ownedFileReader(f)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Truncate(path, accountFileMaxBytes+1); err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, reader)
	if !errors.Is(err, errAccountFileTooLarge) || n != accountFileMaxBytes {
		t.Fatalf("read %d bytes with error %v", n, err)
	}
}

func TestOversizedFilesPreserveOnlyAffectedRules(t *testing.T) {
	withTestStore(t)
	tenantOwned(t)
	root := t.TempDir()
	withAccountHomeRoots(t, root)
	home := filepath.Join(root, "alice")
	large := int64(accountFileMaxBytes + 1)
	ht := sparseFile(t, filepath.Join(home, "public_html", ".htaccess"), "", large)
	filter := sparseFile(t, filepath.Join(home, "etc", "example.com", "info", "filter"), "", large)
	sieve := sparseFile(t, filepath.Join(home, "mail", "example.com", "info", "sieve", "a.sieve"), "", large)
	alias := sparseFile(t, filepath.Join(root, "example.com"), "info: /dev/null\n", large)
	cron := sparseFile(t, filepath.Join(root, "alice-cron"), "", large)
	vfilter := sparseFile(t, filepath.Join(root, "example.net"), "", large)
	withMockOS(t, &mockOS{
		open: os.Open, readFile: ReadAccountFile, stat: os.Stat, lstat: os.Lstat, readDir: os.ReadDir,
		glob: func(pattern string) ([]string, error) {
			switch pattern {
			case filepath.Join(cronSpoolDir(), "*"):
				return []string{cron}, nil
			case "/etc/valiases/*":
				return []string{alias}, nil
			case "/etc/vfilters/*":
				return []string{vfilter}, nil
			}
			return filepath.Glob(pattern)
		},
	})
	st := newCrontabTestStore(t)
	cfg := &config.Config{}
	cfg.EmailProtection.PasswordCheckIntervalMin = 60
	ctx, gaps := WithCoverageGaps(context.Background())
	checks := []namedCheck{{"htaccess", CheckHtaccess}, {"crontabs", CheckCrontabs},
		{"email_forwarder_audit", CheckForwarders}, {"email_mail_filters", CheckMailFilters}}
	prior := []alert.Finding{
		{Check: "htaccess_php_in_uploads", FilePath: ht, Message: "previous handler"},
		{Check: "suspicious_crontab", FilePath: cron, Message: "previous command"},
		{Check: "email_filter_pipe", FilePath: filter, Message: "previous filter"},
		{Check: "email_filter_exfil", FilePath: sieve, Message: "previous Sieve rule"},
		{Check: "email_pipe_forwarder", FilePath: alias, Message: "previous alias"},
		{Check: "email_suspicious_forwarder", FilePath: vfilter, Message: "previous destination"},
	}
	var rows []alert.Finding
	for _, f := range prior {
		rows = append(rows, f, alert.Finding{Check: f.Check, Message: "stale", FilePath: "/home/bob/old"})
	}
	st.SetLatestFindings(rows)
	got, purge := runParallelWithContext(ctx, cfg, st, checks, "deep", true)
	StoreLatestScanFindingsWithCoverage(st, purge, got, gaps.Snapshot())
	latest := st.LatestFindings()
	for _, f := range prior {
		if !slices.ContainsFunc(latest, func(row alert.Finding) bool { return row.Key() == f.Key() }) {
			t.Errorf("lost %s", f.Message)
		}
		if hasFindingPath(latest, f.Check, "/home/bob/old") {
			t.Errorf("stale %s kept for unrelated account", f.Check)
		}
	}
	got, purge = runParallelWithContext(ctx, cfg, st, checks, "deep", true)
	StoreLatestScanFindingsWithCoverage(st, purge, got, gaps.Snapshot())
	requireOversizedFinding(t, st.LatestFindings(), "email_filter_forwarder", filter)
}

func TestForwarderFindingsIdentifyAuditedFiles(t *testing.T) {
	db := withTestStore(t)
	if err := db.SetMetaString("email:fwd_last_refresh", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	alias := writeScanFixture(t, filepath.Join(dir, "example.com"), "info: /dev/null, |example, user@example.net\n")
	filter := writeScanFixture(t, filepath.Join(dir, "example.org"), "to \"user@example.net\"\n")
	for path, findings := range map[string][]alert.Finding{
		alias:  auditValiasFile(alias, "example.com", nil, &config.Config{}),
		filter: auditVfilterFile(filter, "example.org", nil, &config.Config{}),
	} {
		want := 1
		if path == alias {
			want = 3
		}
		if len(findings) != want {
			t.Fatalf("%s produced %d findings, want %d", path, len(findings), want)
		}
		for _, f := range findings {
			if f.FilePath != path {
				t.Errorf("%s missing path %s", f.Check, path)
			}
		}
	}
}
