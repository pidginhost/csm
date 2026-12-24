package checks

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

func TestPollRetriesRejectedChanges(t *testing.T) {
	for _, added := range []bool{false, true} {
		tc := twiceJudgedFiles()[0]
		h := changedHost(t, tc)
		h.cfg.DisabledChecks = []string{tc.runner}
		if added {
			h.write("/etc/cron.d/new", tc.second)
		}
		var refused []alert.Finding
		PollSensitiveFiles(h.cfg, h.st, func(f alert.Finding) bool { refused = append(refused, f); return false })
		want := 1
		if added {
			want++
		}
		if got := h.poll(); len(refused) != want || len(got) != want {
			t.Fatalf("refused %d, retried %d, want %d", len(refused), len(got), want)
		}
		if len(h.poll()) != 0 {
			t.Fatal("retried a successful delivery")
		}
	}
}

func TestRepeatedFileChangeIsNewAfterDismissal(t *testing.T) {
	for _, tc := range twiceJudgedFiles() {
		t.Run(tc.name, func(t *testing.T) {
			h := changedHost(t, tc)
			first := requireOne(t, h.poll(), tc.finding)
			h.st.Update([]alert.Finding{first})
			h.st.DismissFinding(first.Key())
			h.write(tc.path, tc.first)
			requireOne(t, h.poll(), tc.finding)
			h.write(tc.path, tc.second)
			requireOne(t, h.st.FilterNew(h.poll()), tc.finding)
		})
	}
}

func TestWatcherCanOnlyYieldOnceToAScan(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	for _, name := range []string{"consumed", "overtaken", "completed last"} {
		t.Run(name, func(t *testing.T) {
			h := changedHost(t, tc)
			ctx, claims := withCheckClaims(context.Background())
			defer claims.settle(false)
			requireOne(t, tc.check(ctx, h.cfg, h.st), tc.finding)
			if name == "consumed" && len(h.poll()) != 0 {
				t.Fatal("duplicated scheduled change")
			}
			h.write(tc.path, "# newer\n")
			requireOne(t, h.poll(), tc.finding)
			if name == "completed last" {
				claims.settle(true)
			}
			h.write(tc.path, tc.second)
			requireOne(t, h.poll(), tc.finding)
			claims.settle(true)
			if len(h.runScan(tc)) != 0 {
				t.Fatal("scan repeated watcher delivery")
			}
		})
	}
}

func TestInterruptedScanKeepsUnmutedName(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := changedHost(t, tc)
	if err := h.st.SaveSuppressions([]state.SuppressionRule{{ID: "watch", Check: "sensitive_file_modified"}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	check := func(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
		got := tc.check(ctx, cfg, st)
		if len(h.poll()) != 0 {
			t.Error("early delivery")
		}
		cancel()
		return got
	}
	runParallelWithContext(ctx, h.cfg, h.st, []namedCheck{{tc.runner, check}}, "test", false)
	parked, err := h.st.TakePendingFindings()
	if err != nil {
		t.Fatal(err)
	}
	requireOne(t, parked, tc.finding)
}

func TestDryScanKeepsScheduledNameAvailable(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := changedHost(t, tc)
	h.cfg.Alerts.Email.DisabledChecks = []string{"sensitive_file_modified"}
	runParallelWithContext(context.Background(), h.cfg, h.st, []namedCheck{{tc.runner, tc.check}}, "test", true)
	requireOne(t, h.poll(), tc.finding)
}

func TestScheduledSSHChangeNamesOnlyChangedDropIn(t *testing.T) {
	tc := twiceJudgedFiles()[5]
	h := changedHost(t, tc)
	f := requireOne(t, h.runScan(tc), tc.finding)
	if f.FilePath != tc.path {
		t.Errorf("path = %s", f.FilePath)
	}
	if len(h.poll()) != 0 {
		t.Fatal("duplicate drop-in report")
	}
	if len(reportedFiles(h.st)) != 0 {
		t.Fatal("unchanged SSH files claimed")
	}
}

func TestUnrelatedSSHWriteDoesNotConsumeChange(t *testing.T) {
	tc := twiceJudgedFiles()[5]
	h := changedHost(t, tc)
	data, err := os.ReadFile(filepath.Join(h.root, sshdConfigPath))
	if err != nil {
		t.Fatal(err)
	}
	f, _ := EvaluateSensitiveFileWrite(sshdConfigPath, 0, 1, "sh")
	var got []alert.Finding
	ReportWatchedChange(h.cfg, h.st, f, hashBytes(data), func(one alert.Finding) bool { got = append(got, one); return true })
	if requireOne(t, got, f.Check).FilePath != sshdConfigPath {
		t.Fatal("attributed a drop-in change to the main file")
	}
	requireOne(t, h.runScan(tc), tc.finding)
}

func TestOversizedObservationDoesNotAcceptLaterContent(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := changedHost(t, tc)
	seen, _ := OversizedFileFinding("sensitive_file_modified", tc.path, errAccountFileTooLarge)
	var got []alert.Finding
	ReportWatchedChange(h.cfg, h.st, seen, "", func(f alert.Finding) bool { got = append(got, f); return true })
	if requireOne(t, got, seen.Check).Message != seen.Message {
		t.Fatal("lost the size warning")
	}
	requireOne(t, h.runScan(tc), tc.finding)
}

func TestCorruptReportCacheFailsOpen(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := changedHost(t, tc)
	h.st.SetRaw(reportedFilesKey, "null")
	requireOne(t, h.runScan(tc), tc.finding)
	if len(h.poll()) != 0 {
		t.Fatal("duplicate report")
	}
}

func TestCancelledScanDoesNotWaitForFileRead(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := changedHost(t, tc)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, release, done, returned := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	m := osFS.(*mockOS)
	read := m.readFile
	m.readFile = func(path string) ([]byte, error) {
		if path == tc.path {
			close(started)
			<-release
		}
		return read(path)
	}
	check := func(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
		defer close(returned)
		return tc.check(ctx, cfg, st)
	}
	go func() {
		defer close(done)
		runParallelWithContext(ctx, h.cfg, h.st, []namedCheck{{tc.runner, check}}, "test", false)
	}()
	<-started
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Error("shutdown waited for file read")
	}
	close(release)
	<-returned
	<-done
	m.readFile = read
	requireOne(t, h.runScan(tc), tc.finding)
}

func TestAbandonedChangeBeforeMutedWatcher(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := changedHost(t, tc)
	h.cfg.Alerts.Email.DisabledChecks = []string{"sensitive_file_modified"}
	ctx, claims := withCheckClaims(context.Background())
	requireOne(t, tc.check(ctx, h.cfg, h.st), tc.finding)
	got := claims.settle(false)
	for _, f := range append(got, h.poll()...) {
		if f.Check == tc.finding {
			return
		}
	}
	t.Fatal("only muted name remained after abandonment")
}

func TestFailedCheckWithoutPersistentWatcher(t *testing.T) {
	old := bpf.ActiveKind("sensitive_files")
	t.Cleanup(func() { bpf.SetActive("sensitive_files", old) })
	for _, backend := range []string{bpf.BackendNone, bpf.BackendBPF, bpf.BackendLegacy} {
		t.Run(backend, func(t *testing.T) {
			bpf.SetActive("sensitive_files", backend)
			tc := twiceJudgedFiles()[0]
			h := changedHost(t, tc)
			if backend == bpf.BackendLegacy {
				// The first poll would silently establish a reference.
				h.st.DeleteRaw(sensitiveFileBaselineKey)
				h.st.DeleteRaw("_sensitive_file_hash:" + tc.path)
			}
			check := func(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
				tc.check(ctx, cfg, st)
				panic("test")
			}
			got, _ := runParallelWithContext(context.Background(), h.cfg, h.st, []namedCheck{{tc.runner, check}}, "test", false)
			var changes []alert.Finding
			for _, f := range append(got, h.runScan(tc)...) {
				if f.FilePath == tc.path {
					changes = append(changes, f)
				}
			}
			requireOne(t, changes, tc.finding)
		})
	}
}

func TestMutedScanInvalidatesPastReport(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := changedHost(t, tc)
	requireOne(t, h.runScan(tc), tc.finding)
	h.cfg.Alerts.Email.DisabledChecks = []string{tc.finding}
	h.write(tc.path, tc.first)
	requireOne(t, h.runScan(tc), tc.finding)
	h.write(tc.path, tc.second)
	requireOne(t, h.poll(), "sensitive_file_modified")
}

func TestReportedShadowChangesWithSameMtimeAreDistinct(t *testing.T) {
	tc := twiceJudgedFiles()[2]
	h := changedHost(t, tc)
	stamp := h.stamp
	for _, data := range []string{tc.second, tc.first, tc.second} {
		h.write(tc.path, data)
		if err := os.Chtimes(filepath.Join(h.root, tc.path), stamp, stamp); err != nil {
			t.Fatal(err)
		}
		got := h.runScan(tc)
		requireOne(t, h.st.FilterNew(got), tc.finding)
		h.st.Update(got)
	}
}

func TestFailedCheckInInterruptedScanKeepsWatcherReport(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := changedHost(t, tc)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		check := func(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
			tc.check(ctx, cfg, st)
			if len(h.poll()) != 0 {
				t.Error("early delivery")
			}
			panic("test")
		}
		go runParallelWithContext(ctx, h.cfg, h.st, []namedCheck{
			{tc.runner, check},
			{"uid0_accounts", func(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
				<-ctx.Done()
				return nil
			}},
		}, "test", false)
		synctest.Wait()
		cancel()
	})
	parked, err := h.st.TakePendingFindings()
	if err != nil {
		t.Fatal(err)
	}
	requireOne(t, parked, "sensitive_file_modified")
}

func TestDryScanDoesNotInventNewJobs(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := newTrackedHost(t)
	h.write(tc.path, tc.first)
	runParallelWithContext(context.Background(), h.cfg, h.st, []namedCheck{{tc.runner, tc.check}}, "test", true)
	if got := h.runScan(tc); len(got) != 0 {
		t.Fatalf("unchanged cron job reported: %v", got)
	}
}

func TestInterruptedScanBeforeLiveRestart(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := changedHost(t, tc)
	ctx, claims := withCheckClaims(context.Background())
	requireOne(t, tc.check(ctx, h.cfg, h.st), tc.finding)
	parkWithheld(h.st, claims)
	// A live watcher starts with a snapshot of the new bytes.
	StartLiveFileBaseline(h.st)
	parked, err := h.st.TakePendingFindings()
	if err != nil {
		t.Fatal(err)
	}
	requireOne(t, append(parked, h.runScan(tc)...), tc.finding)
}

func TestUnboundWriteCannotConsumeNewContent(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := changedHost(t, tc)
	f := alert.Finding{Check: "sensitive_file_modified", FilePath: tc.path, Severity: alert.High}
	var got []alert.Finding
	ReportWatchedChange(h.cfg, h.st, f, "", func(one alert.Finding) bool { got = append(got, one); return true })
	requireOne(t, got, f.Check)
	requireOne(t, h.runScan(tc), tc.finding)
}

func TestQuietPollSeparatesRepeatedChanges(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := changedHost(t, tc)
	requireOne(t, h.runScan(tc), tc.finding)
	// The poller's own reference still holds the first bytes.
	h.write(tc.path, tc.first)
	if len(h.poll()) != 0 {
		t.Fatal("poll reported unchanged content")
	}
	h.write(tc.path, tc.second)
	requireOne(t, append(h.poll(), h.runScan(tc)...), "sensitive_file_modified")
}

func TestQuietPollKeepsConcurrentReport(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := newTrackedHost(t)
	disableSensitiveProvenanceForTest(t)
	h.write(tc.path, tc.first)
	const other = "/etc/cron.d/z"
	h.write(other, "# unrelated\n")
	h.runScan(tc)
	h.poll()
	m := osFS.(*mockOS)
	read := m.readFile
	var scanned []alert.Finding
	m.readFile = func(path string) ([]byte, error) {
		if path == other {
			m.readFile = read
			h.write(tc.path, tc.second)
			scanned = h.runScan(tc)
		}
		return read(path)
	}
	if got := append(h.poll(), h.poll()...); len(got) != 0 {
		t.Fatalf("watcher repeated concurrent report: %v", got)
	}
	requireOne(t, scanned, tc.finding)
}
