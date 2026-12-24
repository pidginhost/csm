package checks

import (
	"context"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/yara"
)

func resetIncompleteRuns(t *testing.T) {
	t.Helper()
	reset := func() { incompleteRuns.record(nil, slices.Collect(maps.Keys(incompleteRuns.runs))) }
	reset()
	t.Cleanup(reset)
}

func completionCheck(name string, run func(ctx context.Context)) namedCheck {
	return namedCheck{name, func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
		run(ctx)
		return nil
	}}
}

// An incomplete check keeps what it found before and still shows what is new.
func TestIncompleteCheckKeepsEarlierAndShowsNewFindings(t *testing.T) {
	resetIncompleteRuns(t)
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	key := ""
	incomplete := false
	check := namedCheck{"uid0_accounts", func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
		if incomplete {
			markCheckIncomplete(ctx, "uid0_accounts")
		}
		return []alert.Finding{{Severity: alert.Critical, Check: "uid0_account", Message: key, DedupKey: key}}
	}}
	scan := func(name string, unfinished bool) []string {
		key, incomplete = name, unfinished
		ctx, gaps := WithCoverageGaps(context.Background())
		found, purge := runParallelWithContext(ctx, &config.Config{}, st, []namedCheck{check}, "test", false)
		StoreLatestScanFindingsWithCoverage(st, purge, found, gaps.Snapshot())
		var keys []string
		for _, f := range st.LatestFindings() {
			keys = append(keys, f.DedupKey)
		}
		slices.Sort(keys)
		return keys
	}
	if got := scan("first", false); !slices.Equal(got, []string{"first"}) {
		t.Fatalf("complete scan stored %q", got)
	}
	if got := scan("second", true); !slices.Equal(got, []string{"first", "second"}) {
		t.Errorf("incomplete scan left %q, want the earlier and the new finding", got)
	}
	if got := scan("third", false); !slices.Equal(got, []string{"third"}) {
		t.Errorf("complete scan left %q, want only its own finding", got)
	}
}

func TestChecksStayingIncompleteCountsScansInARow(t *testing.T) {
	resetIncompleteRuns(t)
	fails := func(ctx context.Context) { markCheckIncomplete(ctx, "uid0_accounts") }
	run := func(dryRun bool, checks ...namedCheck) {
		runParallelWithContext(context.Background(), &config.Config{}, nil, checks, "test", dryRun)
	}
	want := func(step string, runs map[string]int) {
		t.Helper()
		if got := ChecksStayingIncomplete(); !maps.Equal(got, runs) {
			t.Errorf("%s: %v, want %v", step, got, runs)
		}
	}
	run(false, completionCheck("uid0_accounts", fails))
	run(false, completionCheck("uid0_accounts", fails))
	want("two scans", nil)
	run(true, completionCheck("uid0_accounts", fails))
	want("an operator's dry run", nil)
	run(false, completionCheck("shadow_changes", func(context.Context) {}))
	want("a scan of other checks", nil)
	run(false, completionCheck("uid0_accounts", fails))
	want("three scans", map[string]int{"uid0_accounts": 3})
	run(false, completionCheck("uid0_accounts", fails))
	want("four scans", map[string]int{"uid0_accounts": 4})
	run(false, completionCheck("uid0_accounts", func(context.Context) {}))
	want("a complete scan", nil)
}

// A rolling scan reports a partial window on every run of a large host.
func TestPartialWindowIsNotAStuckCheck(t *testing.T) {
	resetIncompleteRuns(t)
	partial := completionCheck("php_content", func(ctx context.Context) { markCheckPartial(ctx, "php_content") })
	for range stuckCheckRuns {
		_, purge := runParallelWithContext(context.Background(), &config.Config{}, nil, []namedCheck{partial}, "test", false)
		if slices.Contains(purge, "obfuscated_php") {
			t.Fatal("a partial window retired earlier findings")
		}
	}
	if got := ChecksStayingIncomplete(); len(got) != 0 {
		t.Errorf("stuck checks = %v, want none", got)
	}
}

func TestHostedOwnerAndTimeoutCountAsStuck(t *testing.T) {
	resetIncompleteRuns(t)
	previous := timeoutForFunc
	timeoutForFunc = func(string) time.Duration { return 20 * time.Millisecond }
	defer func() { timeoutForFunc = previous }()
	list := []namedCheck{
		completionCheck("suspicious_processes", func(ctx context.Context) { markCheckIncomplete(ctx, logicalOwnerDocrootProcesses) }),
		completionCheck("shadow_changes", func(ctx context.Context) { <-ctx.Done() }),
	}
	for range stuckCheckRuns {
		runParallelWithContext(context.Background(), &config.Config{}, nil, list, "test", false)
	}
	want := map[string]int{logicalOwnerDocrootProcesses: stuckCheckRuns, "shadow_changes": stuckCheckRuns}
	if got := ChecksStayingIncomplete(); !maps.Equal(got, want) {
		t.Errorf("stuck checks = %v, want %v", got, want)
	}
}

func TestDisabledCheckIsNoLongerStuck(t *testing.T) {
	resetIncompleteRuns(t)
	check := completionCheck("uid0_accounts", func(ctx context.Context) { markCheckIncomplete(ctx, "uid0_accounts") })
	for range stuckCheckRuns {
		runParallelWithContext(context.Background(), &config.Config{}, nil, []namedCheck{check}, "test", false)
	}
	if len(ChecksStayingIncomplete()) != 1 {
		t.Fatal("setup: the check is not stuck")
	}
	runParallelWithContext(context.Background(), &config.Config{DisabledChecks: []string{"uid0_accounts"}}, nil, []namedCheck{check}, "test", false)
	if got := ChecksStayingIncomplete(); len(got) != 0 {
		t.Errorf("stuck checks = %v after the operator disabled it", got)
	}
}

func TestDeepScanWindowIsPartialAndALostRangeIsAFailure(t *testing.T) {
	for name, tc := range map[string]struct {
		roots, failed bool
	}{"window ended": {true, false}, "account roots unread": {false, true}} {
		ctx, collector := withIncompleteCheckCollector(context.Background())
		w := &yaraDeepWalk{ctx: ctx, rootsComplete: tc.roots}
		w.markUnfinished("yara_deep", &gapPathSet{})
		if !collector.contains("yara_deep") || collector.hasFailed("yara_deep") != tc.failed {
			t.Errorf("%s: incomplete = %v, failed = %v, want true and %v", name, collector.contains("yara_deep"), collector.hasFailed("yara_deep"), tc.failed)
		}
	}
}

func TestMissingYARARulesAreAFailureOnlyWithAnEngine(t *testing.T) {
	previousBackend, previousAvailable := activeYARABackend, yaraAvailable
	t.Cleanup(func() { activeYARABackend, yaraAvailable = previousBackend, previousAvailable })
	activeYARABackend = func() yara.Backend { return nil }
	for _, engine := range []bool{true, false} {
		yaraAvailable = func() bool { return engine }
		ctx, collector := withIncompleteCheckCollector(context.Background())
		CheckYARADeep(ctx, &config.Config{DisabledChecks: []string{"js_keylogger_dataflow", "php_remote_taint"}}, nil)
		if !collector.contains("yara_deep") || collector.hasFailed("yara_deep") != engine {
			t.Errorf("engine %v: incomplete = %v, failed = %v", engine, collector.contains("yara_deep"), collector.hasFailed("yara_deep"))
		}
	}
}
