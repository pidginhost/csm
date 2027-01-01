package checks

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/sourcewalk"
	"github.com/pidginhost/csm/internal/state"
)

// --- criticalChecks / deepChecks list non-empty -----------------------

func TestCriticalChecksNotEmpty(t *testing.T) {
	list := criticalChecks()
	if len(list) == 0 {
		t.Error("criticalChecks should return non-empty list")
	}
	for _, nc := range list {
		if nc.name == "" {
			t.Error("check name should not be empty")
		}
		if nc.fn == nil {
			t.Errorf("check %q has nil function", nc.name)
		}
	}
}

func TestRunParallelReportsPanicWithoutWaitingForTimeout(t *testing.T) {
	previous := timeoutForFunc
	t.Cleanup(func() { timeoutForFunc = previous })
	timeoutForFunc = func(string) time.Duration { return 5 * time.Second }
	started := time.Now()
	findings, purge := runParallel(&config.Config{}, nil, []namedCheck{{
		name: "panic_check",
		fn: func(context.Context, *config.Config, *state.Store) []alert.Finding {
			panic("crafted input")
		},
	}}, "test", true)
	if time.Since(started) > time.Second {
		t.Fatal("panicking check held a worker until its timeout")
	}
	if len(findings) != 1 || findings[0].Check != "check_panic" {
		t.Fatalf("findings = %+v, want one check_panic", findings)
	}
	if !strings.Contains(findings[0].Details, "runner_test.go") {
		t.Fatalf("panic finding lacks stack trace: %q", findings[0].Details)
	}
	if slices.Contains(purge, "panic_check") {
		t.Fatalf("panicking check entered purge list: %v", purge)
	}
}

func TestDeepChecksNotEmpty(t *testing.T) {
	list := deepChecks()
	if len(list) == 0 {
		t.Error("deepChecks should return non-empty list")
	}
	for _, nc := range list {
		if nc.name == "" {
			t.Error("check name should not be empty")
		}
		if nc.fn == nil {
			t.Errorf("check %q has nil function", nc.name)
		}
	}
}

func TestRunnerFindingNamesMatchesRegisteredRunnersAndChecks(t *testing.T) {
	runners := map[string]struct{}{}
	for _, nc := range criticalChecks() {
		runners[nc.name] = struct{}{}
	}
	for _, nc := range deepChecks() {
		runners[nc.name] = struct{}{}
	}

	for runner, findings := range runnerFindingNames {
		if _, ok := runners[runner]; !ok {
			t.Errorf("runnerFindingNames contains unknown runner %q", runner)
		}
		if len(findings) == 0 {
			t.Errorf("runnerFindingNames[%q] has no finding names", runner)
		}
		for _, finding := range findings {
			if _, ok := checkpolicy.LookupCheck(finding); !ok {
				t.Errorf("runnerFindingNames[%q] contains unregistered finding %q", runner, finding)
			}
		}
	}

	for runner := range runners {
		if _, ok := runnerFindingNames[runner]; !ok {
			t.Errorf("scheduled runner %q is missing from runnerFindingNames", runner)
		}
	}
}

func TestLatestPurgeCheckNamesForTierCriticalIncludesEmittedNames(t *testing.T) {
	names := LatestPurgeCheckNamesForTier(TierCritical)
	for _, want := range []string{"wp_bruteforce", "wp_comment_flood", "wp_login_bruteforce", "wp_user_enumeration", "xmlrpc_abuse"} {
		if !slices.Contains(names, want) {
			t.Fatalf("critical purge names missing %q in %v", want, names)
		}
	}
	if slices.Contains(names, "check_timeout") {
		t.Fatalf("critical purge names included generic check_timeout")
	}
	if slices.Contains(names, "outdated_plugins") {
		t.Fatalf("critical purge names included deep check outdated_plugins")
	}
}

// The deep tier owns the emitted names of every check it schedules, down to
// the per-run coverage summaries, so a run in this tier can retire what an
// earlier one left behind. The names of the filesystem checks it also runs are
// pinned separately, in deep_tier_filesystem_test.go.
func TestLatestPurgeCheckNamesForDeepCoversScheduledChecks(t *testing.T) {
	names := LatestPurgeCheckNamesForTier(TierDeep)
	if !slices.Contains(names, "outdated_plugins") {
		t.Fatalf("deep purge names missing outdated_plugins")
	}
	if !slices.Contains(names, "php_config_change") {
		t.Fatalf("deep purge names missing php_config_change")
	}
	if !slices.Contains(names, "php_config_scan_incomplete") {
		t.Fatalf("deep purge names missing php_config_scan_incomplete")
	}
}

func TestStoreLatestScanFindingsFiltersVolatileAndRefreshesCorrelation(t *testing.T) {
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	st.SetLatestFindings([]alert.Finding{
		{Check: "account_scan_truncated", Message: "old truncation"},
		{Check: "auto_block", Message: "old block"},
		{Check: "auto_response", Message: "old action"},
		{Check: "cross_account_malware", Message: "old correlation"},
	})

	StoreLatestScanFindings(st, []string{"webshell"}, []alert.Finding{
		{Severity: alert.Critical, Check: "webshell", Message: "Found in /home/alice/public_html/a.php"},
		{Severity: alert.Critical, Check: "webshell", Message: "Found in /home/bob/public_html/b.php"},
		{Severity: alert.Warning, Check: "account_scan_truncated", Message: "new truncation"},
		{Severity: alert.Critical, Check: "auto_block", Message: "new block"},
		{Severity: alert.Critical, Check: "auto_response", Message: "new action"},
	})

	got := st.LatestFindings()
	for _, f := range got {
		if f.Check == "account_scan_truncated" || f.Check == "auto_block" || f.Check == "auto_response" {
			t.Fatalf("volatile finding stored in latest findings: %+v", f)
		}
	}
	if !containsFindingCheck(got, "webshell") {
		t.Fatalf("webshell finding missing from latest findings: %+v", got)
	}
	if !containsFindingCheck(got, "cross_account_malware") {
		t.Fatalf("derived correlation missing from latest findings: %+v", got)
	}

	StoreLatestScanFindings(st, []string{"webshell"}, nil)
	got = st.LatestFindings()
	if containsFindingCheck(got, "webshell") {
		t.Fatalf("stale webshell finding remained: %+v", got)
	}
	if containsFindingCheck(got, "cross_account_malware") {
		t.Fatalf("stale derived correlation remained: %+v", got)
	}
}

// challenge_route is an auto-response action, not durable state. Like
// auto_block / auto_response it must be purged on every store so routed IPs
// do not accumulate one stale entry each in the latest-findings surface.
func TestStoreLatestScanFindingsPurgesChallengeRoute(t *testing.T) {
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	st.SetLatestFindings([]alert.Finding{
		{Check: "challenge_route", Message: "CHALLENGE: 192.0.2.7 sent to PoW challenge"},
	})

	StoreLatestScanFindings(st, []string{"wp_bruteforce"}, []alert.Finding{
		{Severity: alert.Warning, Check: "challenge_route", Message: "CHALLENGE: 198.51.100.9 sent to PoW challenge"},
	})

	if containsFindingCheck(st.LatestFindings(), "challenge_route") {
		t.Fatalf("challenge_route persisted in latest findings: %+v", st.LatestFindings())
	}
	if !isLatestVolatileFinding("challenge_route") {
		t.Fatal("challenge_route must be classified as a volatile finding")
	}
}

func TestStoreLatestScanFindingsPurgesCheckTimeout(t *testing.T) {
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	st.SetLatestFindings([]alert.Finding{
		{Check: "check_timeout", Message: "old timeout"},
	})

	StoreLatestScanFindings(st, []string{"webshell"}, []alert.Finding{
		{Severity: alert.Warning, Check: "check_timeout", Message: "new timeout"},
	})

	if containsFindingCheck(st.LatestFindings(), "check_timeout") {
		t.Fatalf("check_timeout persisted in latest findings: %+v", st.LatestFindings())
	}
	if !isLatestVolatileFinding("check_timeout") {
		t.Fatal("check_timeout must be classified as a volatile finding")
	}
}

func TestStoreLatestScanFindingsNoopsWithoutPurgeOrFindings(t *testing.T) {
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	st.SetLatestFindings([]alert.Finding{
		{Check: "account_scan_truncated", Message: "old truncation"},
		{Check: "cross_account_malware", Message: "old correlation"},
		{Check: "webshell", Message: "old webshell"},
	})

	StoreLatestScanFindings(st, nil, nil)

	got := st.LatestFindings()
	for _, check := range []string{"account_scan_truncated", "cross_account_malware", "webshell"} {
		if !containsFindingCheck(got, check) {
			t.Fatalf("finding %q was removed by an empty update: %+v", check, got)
		}
	}
}

func containsFindingCheck(findings []alert.Finding, check string) bool {
	for _, f := range findings {
		if f.Check == check {
			return true
		}
	}
	return false
}

// --- DisabledChecks honored at runner level --------------------------

func TestRunParallelSkipsDisabledChecks(t *testing.T) {
	ranA, ranB, ranC := false, false, false
	checks := []namedCheck{
		{"check_a", func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			ranA = true
			return []alert.Finding{{Check: "check_a", Severity: alert.Warning, Message: "a"}}
		}},
		{"check_b", func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			ranB = true
			return []alert.Finding{{Check: "check_b", Severity: alert.Warning, Message: "b"}}
		}},
		{"check_c", func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			ranC = true
			return []alert.Finding{{Check: "check_c", Severity: alert.Warning, Message: "c"}}
		}},
	}

	cfg := &config.Config{}
	cfg.DisabledChecks = []string{"check_a", "check_c"}

	findings, _ := runParallel(cfg, nil, checks, "test", false)

	if ranA {
		t.Error("check_a should have been skipped (in DisabledChecks)")
	}
	if !ranB {
		t.Error("check_b should have run (not in DisabledChecks)")
	}
	if ranC {
		t.Error("check_c should have been skipped (in DisabledChecks)")
	}

	for _, f := range findings {
		if f.Check == "check_a" || f.Check == "check_c" {
			t.Errorf("disabled check %q produced a finding: %+v", f.Check, f)
		}
	}
}

func TestRunParallelSkipsDisabledFindingNameAliases(t *testing.T) {
	tests := []struct {
		name     string
		disabled string
		runner   string
	}{
		{name: "waf rules finding disables WAF runner", disabled: "waf_rules", runner: "waf_status"},
		{name: "crontab finding disables crontab runner", disabled: "suspicious_crontab", runner: "crontabs"},
		{name: "scanner profile finding disables WP brute force runner", disabled: "http_scanner_profile", runner: "wp_bruteforce"},
		{name: "pending claimed bot finding disables WP brute force runner", disabled: "http_claimed_bot_unverified", runner: "wp_bruteforce"},
		{name: "runner ID compatibility still works", disabled: "crontabs", runner: "crontabs"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ranDisabled, ranOther atomic.Int32
			checks := []namedCheck{
				{tt.runner, func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
					ranDisabled.Add(1)
					return []alert.Finding{{Check: tt.disabled, Severity: alert.Warning, Message: "disabled"}}
				}},
				{"other_runner", func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
					ranOther.Add(1)
					return []alert.Finding{{Check: "other_check", Severity: alert.Warning, Message: "other"}}
				}},
			}

			cfg := &config.Config{DisabledChecks: []string{tt.disabled}}

			findings, _ := runParallel(cfg, nil, checks, "test", false)

			if got := ranDisabled.Load(); got != 0 {
				t.Fatalf("%s ran %d time(s), want skipped", tt.runner, got)
			}
			if got := ranOther.Load(); got != 1 {
				t.Fatalf("other_runner ran %d time(s), want 1", got)
			}
			for _, f := range findings {
				if f.Check == tt.disabled {
					t.Fatalf("disabled finding %q was returned: %+v", tt.disabled, f)
				}
			}
		})
	}
}

func TestRunParallelDisabledFindingAliasPurgesStoredFindings(t *testing.T) {
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	st.SetLatestFindings([]alert.Finding{
		{Check: "waf_rules", Severity: alert.Warning, Message: "old waf finding"},
		{Check: "other_check", Severity: alert.Warning, Message: "keep"},
	})

	var ranDisabled atomic.Int32
	checks := []namedCheck{
		{"waf_status", func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			ranDisabled.Add(1)
			return []alert.Finding{{Check: "waf_rules", Severity: alert.Warning, Message: "disabled"}}
		}},
		{"other_runner", func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			return nil
		}},
	}

	cfg := &config.Config{DisabledChecks: []string{"waf_rules"}}
	findings, purge := runParallel(cfg, st, checks, "test", false)
	if got := ranDisabled.Load(); got != 0 {
		t.Fatalf("disabled runner executed %d time(s), want 0", got)
	}
	if containsFindingCheck(findings, "waf_rules") {
		t.Fatalf("disabled runner emitted finding: %+v", findings)
	}
	if !slices.Contains(purge, "waf_rules") {
		t.Fatalf("purge list missing disabled finding alias waf_rules: %v", purge)
	}

	StoreLatestScanFindings(st, purge, findings)
	got := st.LatestFindings()
	if containsFindingCheck(got, "waf_rules") {
		t.Fatalf("disabled stale waf_rules finding remained: %+v", got)
	}
	if !containsFindingCheck(got, "other_check") {
		t.Fatalf("unowned finding was purged unexpectedly: %+v", got)
	}
}

func TestRunParallelDisabledChecksEmptyRunsAll(t *testing.T) {
	var ran atomic.Int32
	mkCheck := func(name string) namedCheck {
		return namedCheck{name, func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			ran.Add(1)
			return nil
		}}
	}
	checks := []namedCheck{mkCheck("a"), mkCheck("b")}

	cfg := &config.Config{} // DisabledChecks unset

	_, _ = runParallel(cfg, nil, checks, "test", false)
	if got := ran.Load(); got != 2 {
		t.Errorf("with empty DisabledChecks all checks should run, got ran=%d want 2", got)
	}
}

func TestRunParallelDisabledChecksTrimsAndIgnoresBlanks(t *testing.T) {
	ranA, ranB := false, false
	checks := []namedCheck{
		{"check_a", func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			ranA = true
			return nil
		}},
		{"check_b", func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			ranB = true
			return nil
		}},
	}

	cfg := &config.Config{}
	cfg.DisabledChecks = []string{"  check_a  ", "", "   "}

	_, _ = runParallel(cfg, nil, checks, "test", false)

	if ranA {
		t.Error("whitespace-padded check_a should still be treated as disabled")
	}
	if !ranB {
		t.Error("check_b should have run")
	}
}

func TestRunParallelDryRunSkipsAutoResponse(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.BlockIPs = true

	blocker := &recordingIPBlocker{}
	oldBlocker := getIPBlocker()
	SetIPBlocker(blocker)
	t.Cleanup(func() { SetIPBlocker(oldBlocker) })

	oldChallengeList := GetChallengeIPList()
	SetChallengeIPList(nil)
	t.Cleanup(func() { SetChallengeIPList(oldChallengeList) })

	checks := []namedCheck{{
		"synthetic_bruteforce",
		func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			return []alert.Finding{{
				Check:    "wp_login_bruteforce",
				Severity: alert.Critical,
				SourceIP: "203.0.113.77",
				Message:  "WordPress brute force from 203.0.113.77",
			}}
		},
	}}

	findings, _ := runParallel(cfg, nil, checks, "test", true)

	if len(blocker.blocked) != 0 {
		t.Fatalf("dry-run runParallel called BlockIP: %v", blocker.blocked)
	}
	if containsFindingCheck(findings, "auto_block") {
		t.Fatalf("dry-run runParallel emitted auto-response findings: %+v", findings)
	}
	stored := loadBlockState(cfg.StatePath)
	if len(stored.IPs) != 0 || len(stored.Pending) != 0 {
		t.Fatalf("dry-run runParallel wrote block state: %+v", stored)
	}
}

func TestRunParallelLiveInvokesAutoResponse(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.BlockIPs = true

	blocker := &recordingIPBlocker{}
	oldBlocker := getIPBlocker()
	SetIPBlocker(blocker)
	t.Cleanup(func() { SetIPBlocker(oldBlocker) })

	oldChallengeList := GetChallengeIPList()
	SetChallengeIPList(nil)
	t.Cleanup(func() { SetChallengeIPList(oldChallengeList) })

	checks := []namedCheck{{
		"synthetic_bruteforce",
		func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			return []alert.Finding{{
				Check:    "wp_login_bruteforce",
				Severity: alert.Critical,
				SourceIP: "203.0.113.78", Message: "WordPress brute force from 203.0.113.78",
			}}
		},
	}}

	findings, _ := runParallel(cfg, nil, checks, "test", false)

	if len(blocker.blocked) != 1 || blocker.blocked[0] != "203.0.113.78" {
		t.Fatalf("live runParallel BlockIP calls = %v, want [203.0.113.78]", blocker.blocked)
	}
	if !containsFindingCheck(findings, "auto_block") {
		t.Fatalf("live runParallel did not append auto_block finding: %+v", findings)
	}
	stored := loadBlockState(cfg.StatePath)
	if len(stored.IPs) != 1 || stored.IPs[0].IP != "203.0.113.78" {
		t.Fatalf("live runParallel block state = %+v, want 203.0.113.78", stored)
	}
}

func TestRunParallelRoutesChallengeBeforeAutoBlock(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.Challenge.Enabled = true
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.BlockIPs = true

	blocker := &recordingIPBlocker{}
	oldBlocker := getIPBlocker()
	SetIPBlocker(blocker)
	t.Cleanup(func() { SetIPBlocker(oldBlocker) })

	oldChallengeList := GetChallengeIPList()
	challengeList := &staticChallengeIPList{ips: make(map[string]bool)}
	SetChallengeIPList(challengeList)
	t.Cleanup(func() { SetChallengeIPList(oldChallengeList) })

	checks := []namedCheck{{
		"synthetic_scanner_profile",
		func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			return []alert.Finding{{
				Check:    "http_scanner_profile",
				Severity: alert.High,
				SourceIP: "203.0.113.79",
				Message:  "URL scanner profile from 203.0.113.79: 50 of 50 requests",
			}}
		},
	}}

	findings, _ := runParallel(cfg, nil, checks, "test", false)

	if len(blocker.blocked) != 0 {
		t.Fatalf("runParallel hard-blocked challenge-routed IPs: %v", blocker.blocked)
	}
	if !challengeList.ips["203.0.113.79"] {
		t.Fatal("scanner profile IP was not added to the challenge list")
	}
	if !containsFindingCheck(findings, "challenge_route") {
		t.Fatalf("runParallel did not append challenge_route finding: %+v", findings)
	}
	if containsFindingCheck(findings, "auto_block") {
		t.Fatalf("challenge-routed scanner profile also emitted auto_block: %+v", findings)
	}
}

// ChallengeThenBlock is the single ordered challenge->block step shared by the
// auto-response call sites. Challenge routing must run first so an eligible IP
// is on the challenge list before AutoBlockIPs checks membership; otherwise the
// IP gets hard-blocked instead of gated. This pins that ordering at the helper.
func TestChallengeThenBlockRoutesChallengeBeforeBlock(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.Challenge.Enabled = true
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.BlockIPs = true

	blocker := &recordingIPBlocker{}
	oldBlocker := getIPBlocker()
	SetIPBlocker(blocker)
	t.Cleanup(func() { SetIPBlocker(oldBlocker) })

	oldChallengeList := GetChallengeIPList()
	challengeList := &staticChallengeIPList{ips: make(map[string]bool)}
	SetChallengeIPList(challengeList)
	t.Cleanup(func() { SetChallengeIPList(oldChallengeList) })

	findings := []alert.Finding{{
		Check:    "http_scanner_profile",
		Severity: alert.High,
		SourceIP: "203.0.113.79",
		Message:  "URL scanner profile from 203.0.113.79: 50 of 50 requests",
	}}

	challengeActions, blockActions := ChallengeThenBlock(cfg, findings)

	if !challengeList.ips["203.0.113.79"] {
		t.Fatal("ChallengeThenBlock did not route the IP to the challenge list first")
	}
	if len(blocker.blocked) != 0 {
		t.Fatalf("ChallengeThenBlock hard-blocked a challenge-eligible IP: %v", blocker.blocked)
	}
	if !containsFindingCheck(challengeActions, "challenge_route") {
		t.Fatalf("missing challenge_route action: %+v", challengeActions)
	}
	if containsFindingCheck(blockActions, "auto_block") {
		t.Fatalf("challenge-eligible IP also auto-blocked: %+v", blockActions)
	}
}

// A throttled check that gets skipped in cycle N must NOT appear in the
// per-scan purge list, otherwise StoreLatestScanFindings wipes the
// findings emitted during cycle N-1 (when the throttle window had not
// elapsed). Regression guard: previously perf_* findings disappeared
// every other deep scan when interval and throttle were both 60 minutes.
func TestRunParallelThrottledCheckSkippedAndExcludedFromPurge(t *testing.T) {
	prev := checkThrottleMin["test_throttled"]
	checkThrottleMin["test_throttled"] = 60
	defer func() {
		if prev == 0 {
			delete(checkThrottleMin, "test_throttled")
		} else {
			checkThrottleMin["test_throttled"] = prev
		}
	}()

	store, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = store.Close() }()

	var ran atomic.Int32
	checks := []namedCheck{
		{"test_throttled", func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			ran.Add(1)
			return []alert.Finding{{Check: "test_throttled", Severity: alert.Warning, Message: "fired"}}
		}},
		{"test_unthrottled", func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			return nil
		}},
	}

	cfg := &config.Config{}

	// First cycle: throttle entry absent, check runs and is in purge list.
	findings1, purge1 := runParallel(cfg, store, checks, "test", false)
	if ran.Load() != 1 {
		t.Fatalf("first cycle: throttled check should have run once, got %d", ran.Load())
	}
	if !slices.Contains(purge1, "test_throttled") {
		t.Fatalf("first cycle: purge list missing test_throttled: %v", purge1)
	}
	if !containsFindingCheck(findings1, "test_throttled") {
		t.Fatalf("first cycle: findings missing test_throttled: %+v", findings1)
	}

	// Second cycle within the throttle window: check skipped, purge list
	// must exclude it so the prior finding stays in the latest set.
	findings2, purge2 := runParallel(cfg, store, checks, "test", false)
	if ran.Load() != 1 {
		t.Fatalf("second cycle: throttled check should NOT have re-run, ran=%d", ran.Load())
	}
	if slices.Contains(purge2, "test_throttled") {
		t.Fatalf("second cycle: purge list must not include throttled-out test_throttled: %v", purge2)
	}
	if containsFindingCheck(findings2, "test_throttled") {
		t.Fatalf("second cycle: throttled-out check must not emit findings: %+v", findings2)
	}
}

// A baseline accepts what its scan reports. A check skipped by its interval
// would report the same condition as new right after the baseline.
func TestRunParallelBaselineRunsThrottledChecks(t *testing.T) {
	const name = "test_throttled_baseline"
	checkThrottleMin[name] = 60
	previous := ForceAll
	ForceAll = true
	t.Cleanup(func() {
		delete(checkThrottleMin, name)
		ForceAll = previous
	})
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.MarkThrottledRan(name)
	findings, _ := runParallel(&config.Config{}, st, []namedCheck{{name, func(context.Context, *config.Config, *state.Store) []alert.Finding {
		return []alert.Finding{{Check: name, Severity: alert.Warning, Message: "fired"}}
	}}}, "test", true)
	if !containsFindingCheck(findings, name) {
		t.Fatalf("findings = %+v, want the check to run", findings)
	}
}

// A manual scan must not delay the scheduled run of a throttled check, but
// repeating it must not repeat the expensive work either.
func TestRunParallelManualScanLeavesScheduledThrottle(t *testing.T) {
	const name = "test_throttled_manual"
	checkThrottleMin[name] = 60
	t.Cleanup(func() { delete(checkThrottleMin, name) })
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	runs := 0
	during := func() {}
	checks := []namedCheck{{name, func(context.Context, *config.Config, *state.Store) []alert.Finding {
		runs++
		nested := during
		during = func() {}
		nested()
		return []alert.Finding{{Check: name, Severity: alert.Warning, Message: "fired"}}
	}}}
	for i, step := range []struct {
		manual bool
		want   int
	}{{true, 1}, {true, 1}, {false, 2}, {false, 2}, {true, 2}} {
		if runParallel(&config.Config{}, st, checks, "test", step.manual); runs != step.want {
			t.Fatalf("step %d (manual %t): runs = %d, want %d", i, step.manual, runs, step.want)
		}
	}

	for _, manual := range []bool{true, false} {
		st.ResetThrottle(name)
		st.ResetThrottle("manual:" + name)
		runs = 0
		during = func() { runParallel(&config.Config{}, st, checks, "test", !manual) }
		want := 1
		if manual {
			want = 2 // the scheduled scan does not wait for the manual one
		}
		if runParallel(&config.Config{}, st, checks, "test", manual); runs != want {
			t.Errorf("runs while a scan (manual %t) is in progress = %d, want %d", manual, runs, want)
		}
	}
}

func TestRunParallelThrottledCheckReservationBlocksConcurrentRun(t *testing.T) {
	const name = "test_throttled_concurrent"
	prev, had := checkThrottleMin[name]
	checkThrottleMin[name] = 60
	t.Cleanup(func() {
		if had {
			checkThrottleMin[name] = prev
		} else {
			delete(checkThrottleMin, name)
		}
	})

	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	started := make(chan struct{})
	release := make(chan struct{})
	var ran atomic.Int32
	checks := []namedCheck{
		{name, func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			if ran.Add(1) == 1 {
				close(started)
				<-release
				return []alert.Finding{{Check: name, Severity: alert.Warning, Message: "fired"}}
			}
			return nil
		}},
	}
	cfg := &config.Config{}

	firstDone := make(chan []string, 1)
	go func() {
		_, purge := runParallel(cfg, st, checks, "test", false)
		firstDone <- purge
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first throttled run did not start")
	}

	_, secondPurge := runParallel(cfg, st, checks, "test", false)
	if got := ran.Load(); got != 1 {
		t.Fatalf("concurrent throttled run executed %d time(s), want 1", got)
	}
	if slices.Contains(secondPurge, name) {
		t.Fatalf("concurrent skipped run must stay out of purge list: %v", secondPurge)
	}

	close(release)
	select {
	case firstPurge := <-firstDone:
		if !slices.Contains(firstPurge, name) {
			t.Fatalf("completed first run missing from purge list: %v", firstPurge)
		}
	case <-time.After(time.Second):
		t.Fatal("first throttled run did not finish")
	}
}

func TestRunParallelCancelledScanReleasesCompletedThrottleReservation(t *testing.T) {
	const name = "test_throttled_cancelled_scan"
	prev, had := checkThrottleMin[name]
	checkThrottleMin[name] = 60
	t.Cleanup(func() {
		if had {
			checkThrottleMin[name] = prev
		} else {
			delete(checkThrottleMin, name)
		}
	})

	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	prevTimeout := timeoutForFunc
	t.Cleanup(func() { timeoutForFunc = prevTimeout })
	timeoutForFunc = func(string) time.Duration { return time.Second }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	throttledDone := make(chan struct{})
	blockerStarted := make(chan struct{})
	checks := []namedCheck{
		{name, func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			close(throttledDone)
			return []alert.Finding{{Check: name, Severity: alert.Warning, Message: "fired"}}
		}},
		{"blocking_check", func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			close(blockerStarted)
			<-ctx.Done()
			return nil
		}},
	}

	type runResult struct {
		findings []alert.Finding
		purge    []string
	}
	done := make(chan runResult, 1)
	go func() {
		findings, purge := runParallelWithContext(ctx, &config.Config{}, st, checks, "test", false)
		done <- runResult{findings: findings, purge: purge}
	}()

	select {
	case <-throttledDone:
	case <-time.After(time.Second):
		t.Fatal("throttled check did not complete")
	}
	select {
	case <-blockerStarted:
	case <-time.After(time.Second):
		t.Fatal("blocking check did not start")
	}

	cancel()
	var result runResult
	select {
	case result = <-done:
	case <-time.After(time.Second):
		t.Fatal("cancelled scan did not return")
	}
	if result.findings != nil || result.purge != nil {
		t.Fatalf("cancelled scan returned partial state: findings=%+v purge=%v", result.findings, result.purge)
	}
	if !st.ThrottleAllows(name, 60) {
		t.Fatal("cancelled scan stamped the completed throttled check")
	}
	if !st.ReserveThrottle(name, 60) {
		t.Fatal("cancelled scan left the completed throttled check reserved")
	}
	st.ReleaseThrottle(name)
}

// --- Timed-out checks keep prior findings -----------------------------

// A check that blows its per-check budget must stay OUT of the per-scan
// purge list. The downstream purge+merge would otherwise wipe every
// finding the check emitted in earlier cycles while merging nothing
// back (the timed-out run returned no results) - e.g. a webshells check
// exceeding its budget on a loaded host made all active webshell
// findings vanish exactly when the box was busiest. Completed siblings
// and disabled checks keep normal purge semantics.
func TestRunParallelTimedOutCheckExcludedFromPurge(t *testing.T) {
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	st.SetLatestFindings([]alert.Finding{
		{Check: "slow_check", Severity: alert.Critical, Message: "old slow finding"},
		{Check: "fast_check", Severity: alert.Warning, Message: "old fast finding"},
		{Check: "disabled_check", Severity: alert.Warning, Message: "old disabled finding"},
	})

	prevTimeout := timeoutForFunc
	t.Cleanup(func() { timeoutForFunc = prevTimeout })
	timeoutForFunc = func(string) time.Duration { return 25 * time.Millisecond }

	checks := []namedCheck{
		{"slow_check", func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			<-ctx.Done()
			return nil
		}},
		{"fast_check", func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			return []alert.Finding{{Check: "fast_check", Severity: alert.Warning, Message: "new fast finding"}}
		}},
		{"disabled_check", func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			return nil
		}},
	}

	cfg := &config.Config{DisabledChecks: []string{"disabled_check"}}
	findings, purge := runParallel(cfg, st, checks, "test", false)

	if slices.Contains(purge, "slow_check") {
		t.Fatalf("timed-out slow_check must stay out of the purge list: %v", purge)
	}
	if !slices.Contains(purge, "fast_check") {
		t.Fatalf("completed fast_check missing from purge list: %v", purge)
	}
	if !slices.Contains(purge, "disabled_check") {
		t.Fatalf("disabled_check missing from purge list: %v", purge)
	}
	if !containsFindingCheck(findings, "check_timeout") {
		t.Fatalf("timed-out check did not emit check_timeout warning: %+v", findings)
	}

	StoreLatestScanFindings(st, purge, findings)
	got := st.LatestFindings()
	if !containsFindingCheck(got, "slow_check") {
		t.Fatalf("timed-out check's previous finding was purged: %+v", got)
	}
	var fastMsgs []string
	for _, f := range got {
		if f.Check == "fast_check" {
			fastMsgs = append(fastMsgs, f.Message)
		}
	}
	if len(fastMsgs) != 1 || fastMsgs[0] != "new fast finding" {
		t.Fatalf("completed check not purged+merged, fast_check messages = %v", fastMsgs)
	}
	if containsFindingCheck(got, "disabled_check") {
		t.Fatalf("disabled check's stale finding survived purge: %+v", got)
	}
}

// A throttled check that times out must not consume its throttle slot:
// the next scheduling window must still allow a retry instead of the
// check forfeiting the whole interval with zero results stored.
func TestRunParallelThrottledCheckTimeoutKeepsThrottleSlot(t *testing.T) {
	const name = "test_throttled_timeout"
	prev, had := checkThrottleMin[name]
	checkThrottleMin[name] = 60
	t.Cleanup(func() {
		if had {
			checkThrottleMin[name] = prev
		} else {
			delete(checkThrottleMin, name)
		}
	})

	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	prevTimeout := timeoutForFunc
	t.Cleanup(func() { timeoutForFunc = prevTimeout })
	timeoutForFunc = func(string) time.Duration { return 25 * time.Millisecond }

	var ran atomic.Int32
	checks := []namedCheck{
		{name, func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			ran.Add(1)
			<-ctx.Done()
			return nil
		}},
	}
	cfg := &config.Config{}

	_, _ = runParallel(cfg, st, checks, "test", false)
	if got := ran.Load(); got != 1 {
		t.Fatalf("first cycle: check ran %d time(s), want 1", got)
	}

	_, _ = runParallel(cfg, st, checks, "test", false)
	if got := ran.Load(); got != 2 {
		t.Fatalf("second cycle after timeout: check ran %d time(s), want 2 (timeout must not stamp the throttle)", got)
	}
}

func TestRunParallelThrottledCheckReturningAfterDeadlineDoesNotStamp(t *testing.T) {
	const name = "test_throttled_deadline_return"
	prev, had := checkThrottleMin[name]
	checkThrottleMin[name] = 60
	t.Cleanup(func() {
		if had {
			checkThrottleMin[name] = prev
		} else {
			delete(checkThrottleMin, name)
		}
	})

	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	prevTimeout := timeoutForFunc
	t.Cleanup(func() { timeoutForFunc = prevTimeout })
	timeoutForFunc = func(string) time.Duration { return time.Nanosecond }

	checks := []namedCheck{
		{name, func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			<-ctx.Done()
			return []alert.Finding{{Check: name, Severity: alert.Warning, Message: "late result"}}
		}},
	}

	findings, purge := runParallel(&config.Config{}, st, checks, "test", false)
	if slices.Contains(purge, name) {
		t.Fatalf("deadline-expired result must stay out of purge list: %v", purge)
	}
	// The result is kept because the work was already done, but the check is
	// still not a completed one: no purge, no throttle stamp, and the timeout
	// is reported.
	if !containsFindingCheck(findings, name) {
		t.Fatalf("deadline-expired result was dropped: %+v", findings)
	}
	if !containsFindingCheck(findings, "check_timeout") {
		t.Fatalf("deadline-expired result did not emit check_timeout: %+v", findings)
	}
	if !st.ThrottleAllows(name, 60) {
		t.Fatal("deadline-expired result stamped the throttle slot")
	}
}

// A throttled check that completes in a completed scan stamps its throttle
// slot, so it does not rerun within the window. Pins the stamp to scan
// completion (not scheduling) together with the timeout tests above.
func TestRunParallelThrottledCheckCompletionStampsThrottle(t *testing.T) {
	const name = "test_throttled_complete"
	prev, had := checkThrottleMin[name]
	checkThrottleMin[name] = 60
	t.Cleanup(func() {
		if had {
			checkThrottleMin[name] = prev
		} else {
			delete(checkThrottleMin, name)
		}
	})

	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	var ran atomic.Int32
	checks := []namedCheck{
		{name, func(_ context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			ran.Add(1)
			return []alert.Finding{{Check: name, Severity: alert.Warning, Message: "fired"}}
		}},
	}
	cfg := &config.Config{}

	_, purge1 := runParallel(cfg, st, checks, "test", false)
	if got := ran.Load(); got != 1 {
		t.Fatalf("first cycle: check ran %d time(s), want 1", got)
	}
	if !slices.Contains(purge1, name) {
		t.Fatalf("first cycle: completed throttled check missing from purge list: %v", purge1)
	}

	_, _ = runParallel(cfg, st, checks, "test", false)
	if got := ran.Load(); got != 1 {
		t.Fatalf("second cycle within window: check ran %d time(s), want 1 (completion must stamp the throttle)", got)
	}
}

// --- Per-check timeout budgets ---------------------------------------

// TestTimeoutForHeavyChecksGetExpandedBudget pins the heavy-filesystem checks
// to a longer execution budget than the default 5 minutes.
// On busy shared hosts these legitimately exceed 5 minutes on hundreds
// of WP installs, generating noisy check_timeout warnings even when the
// scan would have completed cleanly given another minute or two.
func TestTimeoutForHeavyChecksGetExpandedBudget(t *testing.T) {
	for _, name := range []string{
		"webshells",
		"php_content",
		"filesystem",
		"htaccess",
		"file_index",
		"phishing",
		"exposed_files",
		"yara_deep",
		"php_config_changes",
	} {
		got := timeoutFor(name)
		if got != heavyCheckTimeout {
			t.Errorf("timeoutFor(%q) = %s, want %s", name, got, heavyCheckTimeout)
		}
	}
}

func TestTimeoutForDefaultChecksKeepStandardBudget(t *testing.T) {
	for _, name := range []string{"crontabs", "ssh_logins", "mail_queue", "wp_bruteforce", "unknown_runner"} {
		got := timeoutFor(name)
		if got != checkTimeout {
			t.Errorf("timeoutFor(%q) = %s, want %s", name, got, checkTimeout)
		}
	}
}

func TestCheckDurationBucketsCoverHeavyTimeout(t *testing.T) {
	want := heavyCheckTimeout.Seconds()
	got := checkDurationBuckets[len(checkDurationBuckets)-1]
	if got != want {
		t.Fatalf("last check-duration bucket = %.0fs, want %.0fs", got, want)
	}
}

// TestRunParallelTimeoutMessageReflectsCheckBudget guards against the
// previous bug where the timeout finding's message hard-coded the
// global 5-minute string, hiding the fact that heavy checks now get a
// different ceiling.
func TestRunParallelTimeoutMessageReflectsCheckBudget(t *testing.T) {
	// Use a sub-second timeout via a check that blocks past its budget.
	// timeoutFor is hit from runParallel, so we plant a heavy-name entry
	// that we know returns heavyCheckTimeout, and a normal-name entry
	// that returns checkTimeout. The check functions block on ctx.Done
	// to force the timeout path deterministically; we then assert the
	// emitted message names the right budget.
	heavyName := "webshells"
	normalName := "ssh_logins"
	checks := []namedCheck{
		{heavyName, func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			<-ctx.Done()
			return nil
		}},
		{normalName, func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
			<-ctx.Done()
			return nil
		}},
	}

	// Shrink the live budgets just for this test by swapping the
	// vars/consts indirectly: the runner reads timeoutFor(), which
	// reads heavyChecks + the two constants. We avoid mutating consts
	// and instead time-bound the test by overriding the func pointer.
	prevHeavy := timeoutForFunc
	t.Cleanup(func() { timeoutForFunc = prevHeavy })
	timeoutForFunc = func(name string) time.Duration {
		if name == heavyName {
			return 30 * time.Millisecond
		}
		return 10 * time.Millisecond
	}

	cfg := &config.Config{}
	findings, _ := runParallel(cfg, nil, checks, "test", false)

	var saw [2]string
	for _, f := range findings {
		if f.Check != "check_timeout" {
			continue
		}
		switch {
		case strings.Contains(f.Message, "'"+heavyName+"'"):
			saw[0] = f.Message
		case strings.Contains(f.Message, "'"+normalName+"'"):
			saw[1] = f.Message
		}
	}
	if saw[0] == "" {
		t.Fatalf("expected check_timeout finding for %s, got %+v", heavyName, findings)
	}
	if !strings.Contains(saw[0], "30ms") {
		t.Errorf("heavy check timeout message must name 30ms budget, got %q", saw[0])
	}
	if saw[1] == "" {
		t.Fatalf("expected check_timeout finding for %s, got %+v", normalName, findings)
	}
	if !strings.Contains(saw[1], "10ms") {
		t.Errorf("normal check timeout message must name 10ms budget, got %q", saw[1])
	}
}

// --- Purge-map coverage for scheduled-check finding names ----------------

// TestRunnerFindingNamesIncludesHTTPASNCrawl pins the specific regression:
// CheckWPBruteForce (runner "wp_bruteforce") also emits http_asn_crawl via
// stats.emit -> emitASNCrawl, so the name must be in that runner's purge list
// or a stale Critical never gets cleared once the crawl ends.
func TestRunnerFindingNamesIncludesHTTPASNCrawl(t *testing.T) {
	if !slices.Contains(runnerFindingNames["wp_bruteforce"], "http_asn_crawl") {
		t.Errorf("runnerFindingNames[wp_bruteforce] must include http_asn_crawl, got %v",
			runnerFindingNames["wp_bruteforce"])
	}
}

// TestRunnerFindingNamesIncludesOutboundEvaluatorChecks pins the sibling gaps:
// the scheduled user_outbound check (CheckOutboundUserConnections -> scanProcNetTCP)
// emits direct_smtp_egress and bad_asn_outbound through the shared connection
// evaluators, so both must be owned by that runner's purge list.
func TestRunnerFindingNamesIncludesOutboundEvaluatorChecks(t *testing.T) {
	for _, name := range []string{"direct_smtp_egress", "bad_asn_outbound"} {
		if !slices.Contains(runnerFindingNames["user_outbound"], name) {
			t.Errorf("runnerFindingNames[user_outbound] must include %q, got %v",
				name, runnerFindingNames["user_outbound"])
		}
	}
}

// TestRunnerPurgeMapCoversEmittedCheckNames is the drift guard that closes the
// whole class of purge-map drift. It scans every production source file in
// internal/checks for finding-emission literals and fails if any emitted Check
// name is not purgeable -- i.e. absent from every runner's finding list in
// runnerFindingNames AND from the volatile/derived purge lists AND from the
// documented set of names emitted only by non-scheduled paths.
//
// Without this, adding a new Check name to a scheduled check without also
// registering it lets that finding persist forever after the condition clears,
// because StoreLatestScanFindings never lists it for purge. When this test
// fails on a genuinely new scheduled-check finding, add the name to that
// runner's entry in runnerFindingNames. When it fails on a finding emitted only
// by a realtime daemon path, the CLI account scan, or the scan-job manager, add
// it to nonScheduledEmitters below with a one-line reason.
func TestRunnerPurgeMapCoversEmittedCheckNames(t *testing.T) {
	parallelWithoutCoverage(t)
	// Emitted only outside the scheduled-tier purge/merge flow. Each is stored
	// (or intentionally not stored in the latest set) through its own path, so
	// runnerFindingNames does not and should not own it.
	nonScheduledEmitters := map[string]string{
		"account_scan":                      "RunAccountScan summary finding, per-account CLI path (not a tier)",
		"full_scan_file_too_large":          "full-scan account audit only, never dispatched to scheduled latest state",
		"malware_companion_files":           "companion sweep after a detection or quarantine, and account scan reports; never in scheduled latest state",
		"malware_companion_scan_incomplete": "companion sweep coverage diagnostic; never in scheduled latest state",
		"site_discovery_gap":                "account scan report on a host without a panel; never in scheduled latest state",
		"sensitive_file_modified":           "daemon legacy poller CheckSensitiveFiles, not wired into any tier",
	}

	covered := map[string]struct{}{}
	for _, names := range runnerFindingNames {
		for _, n := range names {
			covered[n] = struct{}{}
		}
	}
	for _, names := range logicalOwnerFindingNames {
		for _, n := range names {
			covered[n] = struct{}{}
		}
	}
	for _, n := range latestVolatileCheckNames {
		covered[n] = struct{}{}
	}
	for _, n := range checkpolicy.DerivedCorrelationChecks() {
		covered[n] = struct{}{}
	}
	for n := range nonScheduledEmitters {
		covered[n] = struct{}{}
	}

	// Finding-emission literals used across internal/checks. Kept in sync with
	// the emission styles the package actually uses; extend if a new one lands.
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`Check:\s*"([A-Za-z_][A-Za-z0-9_]*)"`),
		regexp.MustCompile(`\breturn\s+alert\.(?:Warning|High|Critical)\s*,\s*"([A-Za-z_][A-Za-z0-9_]*)"`),
		regexp.MustCompile(`\bcheck\s*:?=\s*"([A-Za-z_][A-Za-z0-9_]*)"`),
	}

	pkgDir := filepath.Join(repoRootFromSource(t), "internal", "checks")
	type hit struct{ name, where string }
	var missing []hit
	seen := map[string]struct{}{}

	err := filepath.WalkDir(pkgDir, sourcewalk.IgnoreVanished(pkgDir, func(path string, info fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, rerr := os.ReadFile(path) // #nosec G304 -- test-only scanner rooted at internal/checks
		if rerr != nil {
			return rerr
		}
		for lineNo, line := range strings.Split(string(data), "\n") {
			code := stripLineComment(line)
			for _, re := range patterns {
				for _, m := range re.FindAllStringSubmatch(code, -1) {
					name := m[1]
					if _, ok := seen[name]; ok {
						continue
					}
					seen[name] = struct{}{}
					if _, ok := covered[name]; !ok {
						missing = append(missing, hit{name: name, where: fmt.Sprintf("%s:%d", path, lineNo+1)})
					}
				}
			}
		}
		return nil
	}))
	if err != nil {
		t.Fatalf("walk %s: %v", pkgDir, err)
	}

	if len(missing) > 0 {
		sort.Slice(missing, func(i, j int) bool { return missing[i].name < missing[j].name })
		var lines []string
		for _, m := range missing {
			lines = append(lines, m.name+" (at "+m.where+")")
		}
		t.Fatalf("%d emitted Check name(s) not purgeable -- add to the owning runner in runnerFindingNames "+
			"(or to nonScheduledEmitters if emitted only off the scheduled tier):\n  %s",
			len(missing), strings.Join(lines, "\n  "))
	}
}
