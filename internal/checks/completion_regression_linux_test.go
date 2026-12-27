package checks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

func completionStore(t *testing.T, prior ...alert.Finding) *state.Store {
	t.Helper()
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.PurgeAndMergeFindings(nil, prior)
	return st
}

func scanAndMergeCompletion(t *testing.T, st *state.Store, check namedCheck) []alert.Finding {
	t.Helper()
	ctx, gaps := WithCoverageGaps(context.Background())
	found, purge := runParallelWithContext(ctx, &config.Config{}, st, []namedCheck{check}, "test", true)
	StoreLatestScanFindingsWithCoverage(st, purge, found, gaps.Snapshot())
	return st.LatestFindings()
}

func TestCompletionMemoryLegacyScopes(t *testing.T) {
	for _, failed := range []string{"dmesg", "meminfo"} {
		t.Run(failed, func(t *testing.T) {
			h := newInputHost(t)
			h.write(t, "/proc/meminfo", "SwapTotal: 100 kB\nSwapFree: 100 kB\n")
			h.commands = func(string) ([]byte, error) { return nil, nil }
			want := "swap_high"
			if failed == "dmesg" {
				h.commands = func(string) ([]byte, error) { return nil, os.ErrPermission }
				want = "oom:host:php"
			} else {
				h.failing = "open /proc/meminfo"
			}
			st := completionStore(t, alert.Finding{Check: "perf_memory", DedupKey: "swap_high"}, alert.Finding{Check: "perf_memory", DedupKey: "oom:host:php"})
			got := scanAndMergeCompletion(t, st, namedCheck{"perf_memory", CheckSwapAndOOM})
			if len(got) != 1 || got[0].DedupKey != want {
				t.Errorf("want only %s, got %v", want, findingChecks(got))
			}
		})
	}
}

func TestCompletionWPFailedVerification(t *testing.T) {
	for _, tc := range []struct {
		name, out string
		err       error
	}{
		{"service failure", "Error: Cannot download checksums.\n", refusedCommand(t)},
		{"truncated", "Warning: File should not exist: wp-admin/extra.php\n", refusedCommand(t)},
		{"missing tool", "", exec.ErrNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configs, _ := wpCoreQueueFixtures(t, 2)
			bad, good := filepath.Dir(configs[0]), filepath.Dir(configs[1])
			withMockCmd(t, &mockCmd{runContext: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if slices.Contains(args, "--path="+bad) {
					return []byte(tc.out), tc.err
				}
				return []byte("Success: WordPress installation verifies against checksums.\n"), nil
			}})
			prior := func(root string) alert.Finding {
				return alert.Finding{Check: "wp_core_integrity", FilePath: filepath.Join(root, "index.php"), Message: root, CoverageScope: wpCoreScope(root)}
			}
			st := completionStore(t, prior(bad), prior(good))
			got := scanAndMergeCompletion(t, st, namedCheck{"wp_core", CheckWPCore})
			if !slices.ContainsFunc(got, func(f alert.Finding) bool { return f.Key() == prior(bad).Key() }) || slices.ContainsFunc(got, func(f alert.Finding) bool { return f.Key() == prior(good).Key() }) {
				t.Errorf("wrong retained sites: %v", findingChecks(got))
			}
			if tc.name == "truncated" && len(got) != 2 {
				t.Errorf("expected both old and partial evidence, got %v", findingChecks(got))
			}
		})
	}
}

func TestCompletionRejectedInputs(t *testing.T) {
	for _, tc := range []struct{ name, call string }{
		{"waf_status", "whmapi1 modsec_get_configs"},
		{"waf_status", "whmapi1 modsec_get_vendors --output=json"},
		{"perf_php_handler", "whmapi1 php_get_handlers"},
		{"firewall", "nft "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newFullInputHost(t)
			answer := h.commands
			denied := exitStatus(1)
			h.commands = func(call string) ([]byte, error) {
				if strings.HasPrefix(call, tc.call) {
					if tc.name == "firewall" {
						return nil, denied
					}
					return []byte(`{"metadata":{"result":0}}`), nil
				}
				return answer(call)
			}
			if incomplete, _ := h.scan(t, tc.name, scheduledCheck(t, tc.name)); !incomplete {
				t.Errorf("%s refused the request but the check completed", tc.call)
			}
		})
	}
	t.Run("mail_queue", func(t *testing.T) {
		withMockCmd(t, &mockCmd{lookPath: func(string) (string, error) { return "", syscall.EIO }})
		ctx, c := withIncompleteCheckCollector(context.Background())
		CheckMailQueue(ctx, &config.Config{}, nil)
		if !c.hasFailed("mail_queue") {
			t.Fatal("failed tool lookup counted as absent")
		}
	})
}

func TestCompletionRollingInputs(t *testing.T) {
	for _, failure := range []string{"list /site/blog", "stat /site/blog/a.php"} {
		t.Run(failure, func(t *testing.T) {
			useRollingStore(t)
			h := newInputHost(t)
			h.write(t, "/site/blog/a.php", "<?php echo 1;")
			h.failing = failure
			ctx, c := withIncompleteCheckCollector(context.Background())
			cfg := rollingCfg(100)
			var findings []alert.Finding
			whole, _ := rollingContentCoverage(ctx, cfg, newPHPContentScan(cfg, nil, false), "alice", []string{"/site"}, 100, &findings)
			if whole || !c.hasFailed("php_content") {
				t.Error("rolling scan ignored failed input")
			}
		})
	}
}

func TestCompletionTenantLongLine(t *testing.T) {
	h := newFullInputHost(t)
	const path = "/home/alice/etc/example.com/shadow"
	h.write(t, path, strings.Repeat("x", 70000)+"\nnext:invalid-format:")
	entries, err := readShadowFile(shadowFile{path: path})
	if err != nil || len(entries) != 1 || entries[0].mailbox != "next" {
		t.Errorf("expected next mailbox after long line, got %d entries, %v", len(entries), err)
	}
	h.write(t, path, strings.Repeat("x", 70000)+"\n")
	if incomplete, _ := h.scan(t, "email_weak_password", CheckEmailPasswords); incomplete {
		t.Error("one overlong line blocked all mailboxes")
	}
}

func TestCompletionRepeatedPanic(t *testing.T) {
	resetIncompleteRuns(t)
	check := completionCheck("uid0_accounts", func(context.Context) { panic("test") })
	for range stuckCheckRuns {
		runParallelWithContext(context.Background(), &config.Config{}, nil, []namedCheck{check}, "test", false)
	}
	if ChecksStayingIncomplete()[check.name] != stuckCheckRuns {
		t.Error("repeated panics did not count")
	}
}

func TestCompletionWPDiscovery(t *testing.T) {
	for _, partial := range []bool{false, true} {
		t.Run(map[bool]string{true: "incomplete listing", false: "complete listing"}[partial], func(t *testing.T) {
			roots, fs := wpCoreQueueFixtures(t, 2)
			good, bad := filepath.Dir(roots[0]), filepath.Dir(roots[1])
			gone := filepath.Join(filepath.Dir(good), "gone")
			if partial {
				glob := fs.glob
				fs.glob = func(pattern string) ([]string, error) {
					matches, err := glob(pattern)
					if len(matches) > 0 {
						return matches, errPartialListing
					}
					return matches, err
				}
			}
			withMockCmd(t, &mockCmd{runContext: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if !partial && slices.Contains(args, "--path="+bad) {
					return nil, context.DeadlineExceeded
				}
				return []byte("Success: WordPress installation verifies against checksums.\n"), nil
			}})
			st := completionStore(t,
				alert.Finding{Check: "wp_core_integrity", Message: "removed", CoverageScope: wpCoreScope(gone)},
				alert.Finding{Check: "wp_core_integrity", Message: "old format", FilePath: filepath.Join(good, "wp-includes", "file.php")},
				alert.Finding{Check: "wp_core_integrity", DedupKey: "extraneous:" + good},
				alert.Finding{Check: "wp_core_integrity", Message: "verified", CoverageScope: wpCoreScope(good)},
				alert.Finding{Check: "wp_core_integrity", Message: "other", CoverageScope: wpCoreScope(bad)})
			got := scanAndMergeCompletion(t, st, namedCheck{"wp_core", CheckWPCore})
			want := "other"
			if partial {
				want = "removed"
			}
			if len(got) != 1 || got[0].Message != want {
				t.Errorf("want only %s, retained %v", want, findingChecks(got))
			}
		})
	}
}

func TestCompletionMissingMailStore(t *testing.T) {
	previous := store.Global()
	store.SetGlobal(nil)
	t.Cleanup(func() { store.SetGlobal(previous) })
	for _, name := range []string{"email_weak_password", "email_forwarder_audit", "email_mail_filters"} {
		ctx, c := withIncompleteCheckCollector(context.Background())
		scheduledCheck(t, name)(ctx, inputHostConfig(), nil)
		if !c.hasFailed(name) {
			t.Errorf("%s completed without its state store", name)
		}
	}
}

func TestCompletionMalformedSwap(t *testing.T) {
	h := newInputHost(t)
	h.commands = func(string) ([]byte, error) { return nil, nil }
	for _, data := range []string{"SwapTotal: 100 kB\n", "SwapTotal: 100 kB\nSwapFree: 110 kB\n", "SwapTotal: bad\nSwapFree: 0 kB\n"} {
		h.write(t, "/proc/meminfo", data)
		if incomplete, n := h.scan(t, "perf_memory", CheckSwapAndOOM); !incomplete || n != 0 {
			t.Errorf("invalid swap data: incomplete %v findings %d", incomplete, n)
		}
	}
}

func TestCompletionGlobDirectorySuffix(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, pattern := range []string{filepath.Join(root, "*"), filepath.Join(root, "*") + "/"} {
		want, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatalf("invalid fixture: %v %v", want, err)
		}
		if got, err := (realOS{}).Glob(pattern); err != nil || !slices.Equal(got, want) {
			t.Errorf("got %v, %v want %v", got, err, want)
		}
	}
}

func TestCompletionWHMRejectedInventory(t *testing.T) {
	for _, tc := range []struct{ name, call, out string }{
		{"api_tokens", "whmapi1 api_token_list", "metadata:\n  result: 0\n"},
		{"api_tokens", "whmapi1 api_token_list", `{"metadata":{"result":0},"data":{"tokens":{}}}`},
		{"perf_php_handler", "whmapi1 php_get_handlers", `{"metadata":{"result":0},"data":{"version_handlers":[]}}`},
		{"waf_status", "whmapi1 modsec_is_installed", "metadata:\n  result: 0\n"},
		{"waf_status", "whmapi1 modsec_get_vendors --output=json", `{"metadata":{"result":1},"data":{"vendors":[]}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newFullInputHost(t)
			commands := h.commands
			h.commands = func(call string) ([]byte, error) {
				if strings.HasPrefix(call, tc.call) {
					return []byte(tc.out), nil
				}
				return commands(call)
			}
			if incomplete, _ := h.scan(t, tc.name, scheduledCheck(t, tc.name)); !incomplete {
				t.Errorf("%s did not provide its inventory", tc.call)
			}
		})
	}
}

func TestCompletionWHMLegacyReadRetry(t *testing.T) {
	st := completionStore(t)
	st.SetRaw(whmAPITokensHashKey, hashBytes([]byte("previous inventory")))
	failed := true
	withMockCmd(t, &mockCmd{run: func(_ string, args ...string) ([]byte, error) {
		if slices.Contains(args, "--output=json") {
			return []byte(whmTokensJSON(nil)), nil
		}
		if failed {
			return nil, syscall.EIO
		}
		return []byte("current inventory"), nil
	}})
	ctx, c := withIncompleteCheckCollector(context.Background())
	if _, fire := checkWHMRootAPITokens(ctx, st); fire || !c.hasFailed("api_tokens") {
		t.Fatal("failed migration not reported")
	}
	failed = false
	if _, fire := checkWHMRootAPITokens(context.Background(), st); !fire {
		t.Fatal("changed inventory was silently accepted before the previous comparison succeeded")
	}
}

func TestCompletionUnusableTenantPaths(t *testing.T) {
	h := newFullInputHost(t)
	if err := os.Symlink("loop.example.com", filepath.Join(h.root, "domlogs", "loop.example.com")); err != nil {
		t.Fatal(err)
	}
	if incomplete, _ := h.scan(t, "wp_bruteforce", CheckWPBruteForce); incomplete {
		t.Error("one looping access log blocked the whole audit")
	}
	if err := os.Symlink(".loop", filepath.Join(h.root, "tmp", ".loop")); err != nil {
		t.Fatal(err)
	}
	if incomplete, _ := h.scan(t, "filesystem", CheckFilesystem); incomplete {
		t.Error("one looping temporary file blocked the whole audit")
	}
}

func TestCompletionUnavailableDmesg(t *testing.T) {
	h := newInputHost(t)
	h.write(t, "/proc/meminfo", "SwapTotal: 0 kB\nSwapFree: 0 kB\n")
	ctx, c := withIncompleteCheckCollector(context.Background())
	CheckSwapAndOOM(ctx, inputHostConfig(), nil)
	if c.hasFailed("perf_memory") {
		t.Error("missing optional command counted as repeated failure")
	}
}

func TestCompletionMailQueueWarnings(t *testing.T) {
	st := completionStore(t, alert.Finding{Check: "mail_queue", Message: "large queue"}, alert.Finding{Check: "mail_queue_unavailable", Message: "old error"})
	withMockCmd(t, &mockCmd{lookPath: eximQueueLookPath, runContext: func(context.Context, string, ...string) ([]byte, error) { return nil, syscall.EIO }})
	got := scanAndMergeCompletion(t, st, namedCheck{"mail_queue", CheckMailQueue})
	if len(got) != 2 || !slices.Contains(findingChecks(got), "mail_queue") || slices.ContainsFunc(got, func(f alert.Finding) bool { return f.Message == "old error" }) {
		t.Errorf("want the last count and only the current error, got %v", findingChecks(got))
	}
}

func TestCompletionLiteralTokenDirectory(t *testing.T) {
	h := newInputHost(t)
	h.write(t, "/home/odd[/.cpanel/api_tokens/item", `{"has_full_access":1}`)
	ctx, c := withIncompleteCheckCollector(context.Background())
	findings := CheckAPITokens(ctx, inputHostConfig(), completionStore(t))
	if len(findings) != 1 || !strings.Contains(findings[0].Message, "odd[") || c.hasFailed("api_tokens") {
		t.Errorf("literal account path produced %d findings, failed %t", len(findings), c.hasFailed("api_tokens"))
	}
}

func TestCompletionConcurrentSnapshots(t *testing.T) {
	var counter incompleteRunCounter
	var wg sync.WaitGroup
	const workers, runs = 8, 100
	for range workers {
		wg.Go(func() {
			for range runs {
				counter.record([]string{"check"}, nil)
				delete(counter.stuck(), "check")
			}
		})
	}
	wg.Wait()
	if got := counter.stuck()["check"]; got != workers*runs {
		t.Errorf("counted %d failed scans, want %d", got, workers*runs)
	}
}

func TestCompletionRollingAccount(t *testing.T) {
	for _, failure := range []bool{false, true} {
		t.Run(map[bool]string{true: "listing fails", false: "loop in fixed pass"}[failure], func(t *testing.T) {
			useRollingStore(t)
			h := newInputHost(t)
			const home = "/home/alice"
			const dir = home + "/public_html/wp-content/plugins"
			h.write(t, dir+"/a.php", rollingBenignPHP)
			if err := os.Symlink("loop.php", filepath.Join(h.root, dir, "loop.php")); err != nil {
				t.Fatal(err)
			}
			ctx, c := withIncompleteCheckCollector(context.Background())
			cfg := rollingCfg(100)
			var findings []alert.Finding
			scan := newPHPContentScan(cfg, nil, false)
			scan.scanDir(ctx, dir, 4, phpHandlerOverlay{}, &findings)
			if failure {
				h.failing = "list " + home
			}
			homes := scanHomeDirsWithCoverage(ctx, "php_content")
			if len(homes) != 1 {
				t.Fatalf("expected one home, got %d", len(homes))
			}
			rollingContentPass(ctx, cfg, scan, homes, &findings)
			if c.hasFailed("php_content") != failure || c.contains("php_content") != failure {
				t.Errorf("failed %v, incomplete %v, want both %v", c.hasFailed("php_content"), c.contains("php_content"), failure)
			}
		})
	}
}

func TestCompletionRollingMissingStore(t *testing.T) {
	previous := store.Global()
	store.SetGlobal(nil)
	t.Cleanup(func() { store.SetGlobal(previous) })
	h := newInputHost(t)
	h.write(t, "/home/alice/public_html/assets/a.php", rollingBenignPHP)
	ctx, c := withIncompleteCheckCollector(context.Background())
	cfg := rollingCfg(100)
	var findings []alert.Finding
	rollingContentPass(ctx, cfg, newPHPContentScan(cfg, nil, false), scanHomeDirsWithCoverage(ctx, "php_content"), &findings)
	if !c.hasFailed("php_content") {
		t.Error("skipped rolling coverage allowed earlier findings to clear")
	}
}

func TestCompletionWPLegacyPaths(t *testing.T) {
	configs, _ := wpCoreQueueFixtures(t, 2)
	good, bad := filepath.Dir(configs[0]), filepath.Dir(configs[1])
	gone := filepath.Join(filepath.Dir(good), "removed")
	withMockCmd(t, &mockCmd{runContext: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if slices.Contains(args, "--path="+bad) {
			return nil, context.DeadlineExceeded
		}
		return []byte("Success: WordPress installation verifies against checksums.\n"), nil
	}})
	prior := func(root string) alert.Finding {
		return alert.Finding{Check: "wp_core_integrity", FilePath: filepath.Join(root, "index.php"), Message: root}
	}
	st := completionStore(t, prior(good), prior(bad), prior(gone))
	got := scanAndMergeCompletion(t, st, namedCheck{"wp_core", CheckWPCore})
	if len(got) != 1 || got[0].FilePath != prior(bad).FilePath {
		t.Errorf("want only unverified install, retained %d", len(got))
	}
}

// A site that wp-cli refuses is named by the verification report. It must not
// also show the whole check as one that cannot complete.
func TestCompletionWPRefusalIsNotAFailedCheck(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		failed bool
	}{
		"refused":   {refusedCommand(t), false},
		"timed out": {context.DeadlineExceeded, true},
	} {
		t.Run(name, func(t *testing.T) {
			wpCoreQueueFixtures(t, 1)
			withMockCmd(t, &mockCmd{runContext: func(context.Context, string, ...string) ([]byte, error) {
				return []byte("PHP Fatal error: broken site\n"), tc.err
			}})
			ctx, c := withIncompleteCheckCollector(context.Background())
			CheckWPCore(ctx, &config.Config{}, nil)
			if got := c.hasFailed("wp_core"); got != tc.failed {
				t.Errorf("failed = %v, want %v", got, tc.failed)
			}
		})
	}
}

// A link in place of a reported .htaccess is not evidence that it was cleaned,
// and it must not hold back the findings of other files.
func TestCompletionHtaccessReplacedByLink(t *testing.T) {
	root := t.TempDir()
	linked, gone := filepath.Join(root, "a", ".htaccess"), filepath.Join(root, "b", ".htaccess")
	for _, dir := range []string{"a", "b"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "a", "moved"), []byte("Options -Indexes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("moved", linked); err != nil {
		t.Fatal(err)
	}
	st := completionStore(t, alert.Finding{Check: "htaccess_injection", Message: "linked", FilePath: linked}, alert.Finding{Check: "htaccess_injection", Message: "gone", FilePath: gone})
	got := scanAndMergeCompletion(t, st, namedCheck{"htaccess", func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
		var findings []alert.Finding
		checkHtaccessFile(ctx, linked, nil, nil, &findings)
		checkHtaccessFile(ctx, gone, nil, nil, &findings)
		if checkMarkedIncomplete(ctx, "htaccess") {
			t.Error("one link held back the whole check")
		}
		return findings
	}})
	if len(got) != 1 || got[0].FilePath != linked {
		t.Errorf("kept %v, want only the linked file", got)
	}
}

func TestUnreadableHomeKeepsOnlyItsSymlinkFindings(t *testing.T) {
	h := newSymlinkHost(t)
	zoe := filepath.Join(h.home, "zoe", "public_html", "z")
	h.link(h.victims, filepath.Join(h.web, "a"))
	h.link(h.victims, zoe)
	st := newCrontabTestStore(t)
	const reaches = ": Symlink to another user's directory:"
	h.wantStored(st, "first scan", "alice"+reaches, "zoe"+reaches)

	denySitePaths(t, h.web)
	h.remove(zoe)
	h.wantStored(st, "one home unreadable", "alice"+reaches)
}
