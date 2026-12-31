package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/wpcheck"
	"github.com/pidginhost/csm/internal/yara"
)

// loaderPHP raises a Critical content finding.
const loaderPHP = "<?php\n@eval(base64_decode($_POST['x'])); system($_GET['c']);\n"

func stubStockVerdict(t *testing.T, fn func(path, digest string) wpcheck.Verdict) {
	t.Helper()
	SetStockFileVerdict(fn)
	t.Cleanup(func() { SetStockFileVerdict(nil) })
}

// stockDigests verifies the files with these digests and no others.
func stockDigests(digests ...string) func(string, string) wpcheck.Verdict {
	return func(_, digest string) wpcheck.Verdict {
		for _, d := range digests {
			if digest == d {
				return wpcheck.VerdictVerified
			}
		}
		return wpcheck.VerdictMismatch
	}
}

func checkPaths(findings []alert.Finding) string {
	var out []string
	for _, f := range findings {
		out = append(out, f.Check+" "+f.FilePath)
	}
	return strings.Join(out, "\n")
}

// Only a finding about content can be settled by content. The same file can
// still be writable by everyone, sit where no PHP belongs or carry the name of
// a webshell.
func TestStockFileDropsOnlyContentFindings(t *testing.T) {
	stubStockVerdict(t, stockDigests("stock"))
	const path = "/home/alice/public_html/wp-includes/load.php"
	var content, others []alert.Finding
	for _, check := range contentReverifiableChecks {
		content = append(content, alert.Finding{Check: check, FilePath: path, ContentSHA256: "stock"})
	}
	for _, check := range []string{
		"world_writable_php", "group_writable_php", "webshell", "new_webshell_file", "new_php_in_uploads",
		"new_php_in_sensitive_dir", "wp_core_integrity", "db_options_injection", "suid_binary",
		"yara_scan_incomplete", "php_taint_scan_incomplete", "htaccess_injection",
	} {
		others = append(others, alert.Finding{Check: check, FilePath: path, ContentSHA256: "stock"})
	}
	want := checkPaths(others)

	got := dropStockFindings(context.Background(), append(content, others...), 0)

	if checkPaths(got) != want {
		t.Errorf("kept:\n%s\nwant:\n%s", checkPaths(got), want)
	}
}

func TestStockFileKeepsUnprovenFindings(t *testing.T) {
	finding := func(digest string) []alert.Finding {
		return []alert.Finding{{Check: "yara_match_scheduled", FilePath: "/home/alice/public_html/wp-includes/load.php", ContentSHA256: digest}}
	}
	for _, v := range []wpcheck.Verdict{
		wpcheck.VerdictUnknown, wpcheck.VerdictNoVersion, wpcheck.VerdictPending, wpcheck.VerdictUnavailable,
		wpcheck.VerdictReady, wpcheck.VerdictMismatch, wpcheck.VerdictUnverifiable,
	} {
		stubStockVerdict(t, func(string, string) wpcheck.Verdict { return v })
		if got := dropStockFindings(context.Background(), finding("x"), 0); len(got) != 1 {
			t.Errorf("%v dropped the finding", v)
		}
	}
	stubStockVerdict(t, func(string, string) wpcheck.Verdict { return wpcheck.VerdictVerified })
	if got := dropStockFindings(context.Background(), finding(""), 0); len(got) != 1 {
		t.Error("a finding without the digest of the scanned content was dropped")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if got := dropStockFindings(canceled, finding("x"), time.Minute); len(got) != 1 {
		t.Error("a canceled scan dropped the finding")
	}
	SetStockFileVerdict(nil)
	if got := dropStockFindings(context.Background(), finding("x"), time.Minute); len(got) != 1 {
		t.Error("the finding was dropped without a checksum cache")
	}
}

// Another version of the same file can be scanned in one run.
func TestStockFileJudgesEachScannedVersion(t *testing.T) {
	stubStockVerdict(t, stockDigests("stock"))
	const path = "/home/alice/public_html/wp-includes/load.php"
	got := dropStockFindings(context.Background(), []alert.Finding{
		{Check: "obfuscated_php", FilePath: path, ContentSHA256: "stock"},
		{Check: "yara_match_scheduled", FilePath: path, ContentSHA256: "infected"},
	}, 0)
	if checkPaths(got) != "yara_match_scheduled "+path {
		t.Errorf("kept %q", checkPaths(got))
	}
}

func TestStockFileWaitsForPendingChecksums(t *testing.T) {
	calls := 0
	stubStockVerdict(t, func(string, string) wpcheck.Verdict {
		if calls++; calls < 3 {
			return wpcheck.VerdictPending
		}
		return wpcheck.VerdictVerified
	})
	findings := []alert.Finding{
		{Check: "obfuscated_php", FilePath: "/a.php", ContentSHA256: "x"},
		{Check: "yara_match_scheduled", FilePath: "/a.php", ContentSHA256: "x"},
	}
	if got := dropStockFindings(context.Background(), findings, time.Minute); len(got) != 0 {
		t.Errorf("kept %q after the checksums arrived", checkPaths(got))
	}
}

func TestStockFileWaitIsBounded(t *testing.T) {
	stubStockVerdict(t, func(string, string) wpcheck.Verdict { return wpcheck.VerdictPending })
	start := time.Now()
	got := dropStockFindings(context.Background(), []alert.Finding{{Check: "obfuscated_php", FilePath: "/a.php", ContentSHA256: "x"}}, 50*time.Millisecond)
	if len(got) != 1 {
		t.Error("a finding whose checksums never arrived was dropped")
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("waited %s for checksums that never arrived", took)
	}
}

// stockPluginFiles installs one plugin twice: as released, and with a line
// added to the file.
func stockPluginFiles(t *testing.T, home, body string) (stock, modified string) {
	t.Helper()
	header := "<?php\n/*\nPlugin Name: Kit\nVersion: 1.2\n*/\n"
	for _, account := range []string{"alice", "bob"} {
		writeYARADeepFile(t, home, account+"/public_html/wp-content/plugins/kit/kit.php", header)
	}
	stock = writeYARADeepFile(t, home, "alice/public_html/wp-content/plugins/kit/inc/load.php", body)
	modified = writeYARADeepFile(t, home, "bob/public_html/wp-content/plugins/kit/inc/load.php", body+"system($_GET['c']);\n")
	return stock, modified
}

func TestRunnerDropsStockFileFindings(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	stock, modified := stockPluginFiles(t, home, loaderPHP)
	digest := FileContentSHA256(stock)
	if digest == "" {
		t.Fatal("no digest for the stock file")
	}
	stubStockVerdict(t, stockDigests(digest))
	scan := func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
		var findings []alert.Finding
		scanDirForObfuscatedPHP(ctx, home, 12, cfg, &findings)
		return append(findings, alert.Finding{Check: "world_writable_php", FilePath: stock})
	}
	checks := []namedCheck{{"php_content", scan}}

	got, _ := runParallelWithContext(context.Background(), &config.Config{}, nil, checks, "test", true)
	account := runAccountChecksBounded(context.Background(), &config.Config{}, nil, checks)

	for name, findings := range map[string][]alert.Finding{"tier": got, "account": account} {
		paths := checkPaths(findings)
		if strings.Contains(paths, "obfuscated_php "+stock) || strings.Contains(paths, "suspicious_php_content "+stock) {
			t.Errorf("%s scan reported the stock file:\n%s", name, paths)
		}
		if !strings.Contains(paths, modified) {
			t.Errorf("%s scan did not report the modified copy:\n%s", name, paths)
		}
		if !strings.Contains(paths, "world_writable_php "+stock) {
			t.Errorf("%s scan lost the permission finding:\n%s", name, paths)
		}
	}
}

func TestHiddenCallableInStockPlugin(t *testing.T) {
	home := t.TempDir()
	body := hiddenCallableSource(`$a='ass'.'ert'; $a(REQ);`)
	path := writeYARADeepFile(t, home, "wp-content/plugins/kit/kit.php", body)
	scan := func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
		var findings []alert.Finding
		scanDirForObfuscatedPHP(ctx, home, 4, cfg, &findings)
		return findings
	}
	run := func() []alert.Finding {
		found, _ := runParallelWithContext(context.Background(), &config.Config{}, nil, []namedCheck{{"php_content", scan}}, "test", true)
		return found
	}
	initial := requireOne(t, run(), "obfuscated_php")
	if initial.Severity != alert.Critical || !strings.Contains(initial.Details, indicatorHiddenName) {
		t.Fatal("expected a critical hidden call before checksum verification")
	}
	stubStockVerdict(t, stockDigests(FileContentSHA256(path)))
	if got := run(); len(got) != 0 {
		t.Errorf("verified plugin reported: %s", checkPaths(got))
	}
	writeTestFile(t, path, []byte(body+"\n// changed"))
	changed := requireOne(t, run(), "obfuscated_php")
	if changed.FilePath != path || changed.ContentSHA256 != FileContentSHA256(path) || changed.ContentSHA256 == initial.ContentSHA256 {
		t.Fatal("changed plugin lost its scanned identity")
	}
}

// The runner quarantines on the findings it collected, so the stock file has to
// leave them first.
func TestRunnerDoesNotQuarantineStockFile(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	withQuarantineAllowedRoots(t, home)
	oldDir := quarantineDir
	quarantineDir = t.TempDir()
	t.Cleanup(func() { quarantineDir = oldDir })
	stock := writeYARADeepFile(t, home, "alice/public_html/load.php", loaderPHP)
	modified := writeYARADeepFile(t, home, "bob/public_html/load.php", loaderPHP+"// modified\n")
	stubStockVerdict(t, stockDigests(FileContentSHA256(stock)))
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.QuarantineFiles = true
	cfg.AutoResponse.DryRun = new(false)
	scan := func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
		var findings []alert.Finding
		scanDirForObfuscatedPHP(ctx, home, 12, cfg, &findings)
		return findings
	}

	runParallelWithContext(context.Background(), cfg, nil, []namedCheck{{"php_content", scan}}, "test", false)

	if _, err := os.Stat(stock); err != nil {
		t.Errorf("the stock file was moved: %v", err)
	}
	if _, err := os.Stat(modified); !os.IsNotExist(err) {
		t.Errorf("the modified copy was not moved: %v", err)
	}
}

func TestDeepWalkFindingsCarryScannedDigest(t *testing.T) {
	root := t.TempDir()
	path := writeYARADeepFile(t, root, "wp-content/plugins/kit/image.dat", "dormant malware")
	want := FileContentSHA256(path)
	yara.SetActive(&deepYARATestBackend{})
	t.Cleanup(func() { yara.SetActive(nil) })
	stubStockVerdict(t, stockDigests(want))
	checks := []namedCheck{{"yara_deep", CheckYARADeep}}
	cfg := &config.Config{AccountRoots: []string{root}}
	if got, _ := runParallelWithContext(context.Background(), cfg, nil, checks, "test", true); containsFindingCheck(got, "yara_match_scheduled") {
		t.Errorf("deep scan reported a stock file: %s", checkPaths(got))
	}
	stubStockVerdict(t, stockDigests("another version"))
	if got, _ := runParallelWithContext(context.Background(), cfg, nil, checks, "test", true); !containsFindingCheck(got, "yara_match_scheduled") {
		t.Errorf("deep scan did not report a modified file: %s", checkPaths(got))
	}
}

// The scan and the digest must see one version of the file. Its owner can
// write the official content back into it while the scan runs.
func TestPHPScanDigestIsOfTheAnalyzedBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "load.php")
	infected := []byte(loaderPHP)
	stock := []byte("<?php\n" + strings.Repeat("/", len(loaderPHP)-6))
	writeTestFile(t, path, stock)
	stockDigest := FileContentSHA256(path)
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() {
		close(stop)
		<-done
		_ = f.Close()
	})
	go func() {
		defer close(done)
		for {
			for _, content := range [][]byte{infected, stock} {
				if _, err := f.WriteAt(content, 0); err != nil {
					return
				}
				time.Sleep(20 * time.Microsecond)
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	found := 0
	for deadline := time.Now().Add(20 * time.Second); found < 2000 && time.Now().Before(deadline); {
		var findings []alert.Finding
		newPHPContentScan(&config.Config{}, nil, true).scanFile(context.Background(), path, phpHandlerOverlay{}, &findings)
		for _, finding := range findings {
			found++
			if finding.ContentSHA256 == stockDigest {
				t.Fatalf("finding %d of the infected version carries the digest of the official one", found)
			}
		}
	}
	if found == 0 {
		t.Fatal("no scan read the infected version")
	}
}

func recheckFile(t *testing.T, check, path, detected string) VerifyResult {
	t.Helper()
	return VerifyFindingInput(VerifyInput{Check: check, Path: path, ContentSHA256: detected})
}

func TestRecheckResolvesOnlyStockContent(t *testing.T) {
	home := t.TempDir()
	withQuarantineAllowedRoots(t, home)
	stock, modified := stockPluginFiles(t, home, loaderPHP)
	digest := FileContentSHA256(stock)

	for _, check := range []string{"suspicious_php_content", "obfuscated_php_realtime", "webshell_content_realtime", "php_dropper_realtime"} {
		if res := recheckFile(t, check, stock, digest); !res.Checked || res.Resolved {
			t.Errorf("%s without a checksum cache: %+v", check, res)
		}
		stubStockVerdict(t, stockDigests(digest))
		if res := recheckFile(t, check, stock, digest); !res.Checked || !res.Resolved || !strings.Contains(res.Detail, "official") {
			t.Errorf("%s on the official file: %+v", check, res)
		}
		// The official file put back over a modified one is the cleanup.
		if res := recheckFile(t, check, stock, FileContentSHA256(modified)); !res.Checked || !res.Resolved {
			t.Errorf("%s on the restored file: %+v", check, res)
		}
		if res := recheckFile(t, check, modified, FileContentSHA256(modified)); !res.Checked || res.Resolved {
			t.Errorf("%s on a modified file: %+v", check, res)
		}
		stubStockVerdict(t, func(string, string) wpcheck.Verdict { return wpcheck.VerdictPending })
		if res := recheckFile(t, check, stock, digest); !res.Checked || res.Resolved || !strings.Contains(res.Detail, "not available yet") {
			t.Errorf("%s before the checksums arrive: %+v", check, res)
		}
		SetStockFileVerdict(nil)
	}
}

// A stock file can still be exposed, writable or misplaced.
func TestRecheckKeepsOtherFindingsOnStockFiles(t *testing.T) {
	home := t.TempDir()
	withQuarantineAllowedRoots(t, home)
	stock, _ := stockPluginFiles(t, home, loaderPHP)
	if err := os.Chmod(stock, 0o666); err != nil { // #nosec G302 -- the finding under test
		t.Fatal(err)
	}
	stubStockVerdict(t, func(string, string) wpcheck.Verdict { return wpcheck.VerdictVerified })
	for _, check := range []string{"world_writable_php", "webshell", "webshell_realtime", "php_in_uploads_realtime", "new_php_in_sensitive_dir"} {
		if res := recheckFile(t, check, stock, FileContentSHA256(stock)); res.Resolved {
			t.Errorf("%s: %+v", check, res)
		}
	}
}

func TestEscalationDropsStockFile(t *testing.T) {
	home := t.TempDir()
	stock, modified := stockPluginFiles(t, home, loaderPHP)
	stubStockVerdict(t, stockDigests(FileContentSHA256(stock)))
	cfg := &config.Config{}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.QuarantineFiles = true
	cfg.AutoResponse.DryRun = new(false)
	var realtime []alert.Finding
	for _, path := range []string{stock, modified} {
		realtime = append(realtime, alert.Finding{Check: "obfuscated_php_realtime", Severity: alert.Critical, FilePath: path})
	}
	got := EscalateRealtimePHP(cfg, realtime)
	if len(got) != 1 || got[0].FilePath != modified {
		t.Errorf("escalated:\n%s\nwant only %s", checkPaths(got), modified)
	}
}

func TestCompanionSweepDropsStockFile(t *testing.T) {
	home := t.TempDir()
	stock, modified := stockPluginFiles(t, home, loaderPHP)
	stubStockVerdict(t, stockDigests(FileContentSHA256(stock)))
	scan := func(path string) string {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		dir, err := openTenantDirectory(filepath.Dir(path))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = dir.Close() }()
		findings, _ := scanCompanionFile(context.Background(), &config.Config{}, dir, path, info, 1<<20)
		return checkPaths(findings)
	}
	if got := scan(stock); strings.Contains(got, "_php") {
		t.Errorf("sweep reported the stock file:\n%s", got)
	}
	if got := scan(modified); !strings.Contains(got, "_php") {
		t.Errorf("sweep did not report the modified copy:\n%s", got)
	}
}

func TestStockRecheckRejectsChangedTarget(t *testing.T) {
	home := t.TempDir()
	withQuarantineAllowedRoots(t, home)
	for _, check := range []string{"suspicious_php_content", "php_dropper_realtime"} {
		path, other := stockPluginFiles(t, home, loaderPHP)
		stubStockVerdict(t, func(string, string) wpcheck.Verdict {
			if err := os.Rename(other, path); err != nil {
				t.Fatal(err)
			}
			return wpcheck.VerdictVerified
		})
		if res := recheckFile(t, check, path, "old"); res.Resolved {
			t.Errorf("%s cleared a replacement: %+v", check, res)
		}
	}
}

func TestStockRecheckRejectsUncleanPath(t *testing.T) {
	home := t.TempDir()
	withQuarantineAllowedRoots(t, home)
	path, _ := stockPluginFiles(t, home, loaderPHP)
	stubStockVerdict(t, stockDigests(FileContentSHA256(path)))
	for _, check := range []string{"suspicious_php_content", "php_dropper_realtime"} {
		if res := recheckFile(t, check, filepath.Dir(path)+"/uploads/../load.php", "old"); res.Resolved {
			t.Errorf("%s cleared an ambiguous path: %+v", check, res)
		}
	}
}

func TestStockHostScanDoesNotWaitForOneAccount(t *testing.T) {
	stubStockVerdict(t, func(path, _ string) wpcheck.Verdict {
		if path == "/a.php" {
			return wpcheck.VerdictPending
		}
		return wpcheck.VerdictVerified
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	scan := func(context.Context, *config.Config, *state.Store) []alert.Finding {
		return []alert.Finding{{Check: "obfuscated_php", FilePath: "/a.php", ContentSHA256: "a"}, {Check: "obfuscated_php", FilePath: "/b.php", ContentSHA256: "b"}}
	}
	got, _ := runParallelWithContext(ctx, &config.Config{}, nil, []namedCheck{{"php_content", scan}}, "test", true)
	if ctx.Err() != nil || checkPaths(got) != "obfuscated_php /a.php" {
		t.Fatalf("host scan blocked by pending lookup: %v, %q", ctx.Err(), checkPaths(got))
	}
}

func TestStockWaitRejectsLateVerdict(t *testing.T) {
	calls := 0
	stubStockVerdict(t, func(string, string) wpcheck.Verdict {
		calls++
		if calls == 1 {
			return wpcheck.VerdictPending
		}
		return wpcheck.VerdictVerified
	})
	f := []alert.Finding{{Check: "obfuscated_php", FilePath: "/a.php", ContentSHA256: "a"}}
	if got := dropStockFindings(context.Background(), f, time.Millisecond); len(got) != 1 || calls != 1 {
		t.Errorf("used a verdict after the deadline, calls %d, kept %d", calls, len(got))
	}
}

func TestStockHostScanSharesLookupBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	stubStockVerdict(t, func(path, _ string) wpcheck.Verdict {
		calls++
		if calls == 3 {
			cancel()
		}
		return wpcheck.VerdictVerified
	})
	var findings []alert.Finding
	for _, p := range []string{"a/one.php", "a/two.php", "a/three.php", "b/one.php"} {
		findings = append(findings, alert.Finding{Check: "obfuscated_php", FilePath: "/home/" + p, TenantID: p[:1], ContentSHA256: "a"})
	}
	got := dropStockFindings(ctx, findings, 0)
	if checkPaths(got) != "obfuscated_php /home/a/two.php\nobfuscated_php /home/a/three.php" {
		t.Errorf("one account consumed the lookup budget or canceled lookup accepted: %s", checkPaths(got))
	}
}
