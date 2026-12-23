package daemon

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

const addedBitPath = "/usr/bin/tool"

func addedBitFinding() alert.Finding {
	return alert.Finding{
		Severity: alert.Critical, Check: "rpm_integrity", Timestamp: time.Now(),
		Message: "Unexpected setuid or setgid bit on packaged file: " + addedBitPath + " (package: sudo)",
	}
}

// stubPrivilegeBits answers for the remover: it fixes every added-bit finding.
func stubPrivilegeBits(t *testing.T) *int {
	t.Helper()
	calls := 0
	orig := autoRemovePrivilegeBits
	autoRemovePrivilegeBits = func(_ context.Context, _ *config.Config, findings []alert.Finding) (actions []alert.Finding, fixed []string) {
		for _, f := range findings {
			if f.Check == "rpm_integrity" {
				calls++
				fixed = append(fixed, f.Key())
				actions = append(actions, alert.Finding{Severity: alert.Warning, Check: "auto_response", Message: "AUTO-FIX: test", Timestamp: time.Now()})
			}
		}
		return actions, fixed
	}
	t.Cleanup(func() { autoRemovePrivilegeBits = orig })
	return &calls
}

func alertedChecks(findings []alert.Finding) map[string]int {
	got := map[string]int{}
	for _, f := range findings {
		got[f.Check]++
	}
	return got
}

func TestScanRemovesAddedPrivilegeBits(t *testing.T) {
	d := newTestDaemon(t)
	calls := stubPrivilegeBits(t)

	d.processScanFindings(&config.Config{}, []alert.Finding{addedBitFinding()}, nil, "test")

	if *calls != 1 {
		t.Fatalf("remover saw %d findings, want 1", *calls)
	}
	if got := d.store.LatestFindings(); len(got) != 0 {
		t.Errorf("latest findings = %+v, want the fixed one cleared", got)
	}
	alerted := drainAlertCh(d)
	if got := alertedChecks(alerted); got["rpm_integrity"] != 1 || got["auto_response"] != 1 {
		t.Errorf("alerted = %v, want the finding and the action", got)
	}
	// Alert delivery must not bring the cleared finding back.
	d.dispatchBatch(alerted)
	for _, f := range d.store.LatestFindings() {
		if f.Check == "rpm_integrity" {
			t.Errorf("fixed finding is back: %+v", f)
		}
	}
}

func TestScanKeepsSuppressedPrivilegeBits(t *testing.T) {
	d := newTestDaemon(t)
	calls := stubPrivilegeBits(t)
	if err := d.store.SaveSuppressions([]state.SuppressionRule{{ID: "1", Check: "rpm_integrity", PathPattern: addedBitPath, Reason: "set on purpose"}}); err != nil {
		t.Fatal(err)
	}
	d.processScanFindings(&config.Config{}, []alert.Finding{addedBitFinding()}, nil, "test")
	if *calls != 0 {
		t.Error("a suppressed finding reached the remover")
	}
	if got := d.store.LatestFindings(); len(got) != 1 {
		t.Errorf("latest findings = %+v, want the finding kept", got)
	}
}

func TestOperatorScanRemovesAddedPrivilegeBitsOnlyWhenLive(t *testing.T) {
	for _, tc := range []struct {
		name           string
		live, alerts   bool
		calls, alerted int
	}{
		{"live", true, true, 1, 2},
		{"live without alerts", true, false, 1, 0},
		{"dry run", false, false, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newTestDaemon(t)
			calls := stubPrivilegeBits(t)
			(&ControlListener{d: d}).recordTierRunFindings(&config.Config{}, []alert.Finding{addedBitFinding()}, nil, nil, tc.live, tc.alerts)
			if *calls != tc.calls {
				t.Errorf("remover saw %d findings, want %d", *calls, tc.calls)
			}
			if got := drainAlertCh(d); len(got) != tc.alerted {
				t.Errorf("alerted = %+v, want %d", got, tc.alerted)
			}
			if got := d.store.LatestFindings(); len(got) != 1-tc.calls {
				t.Errorf("latest findings = %+v", got)
			}
		})
	}
}

func TestPrivilegeBitsLateReplyKeepsNewObservation(t *testing.T) {
	d := newTestDaemon(t)
	first := addedBitFinding()
	newer := first
	newer.Timestamp = first.Timestamp.Add(time.Second)
	orig := autoRemovePrivilegeBits
	t.Cleanup(func() { autoRemovePrivilegeBits = orig })
	autoRemovePrivilegeBits = func(context.Context, *config.Config, []alert.Finding) ([]alert.Finding, []string) {
		d.store.PurgeAndMergeFindings(nil, []alert.Finding{newer})
		return nil, []string{first.Key()}
	}
	d.processScanFindings(&config.Config{}, []alert.Finding{first}, nil, "test")
	if got := d.store.LatestFindings(); len(got) != 1 || !got[0].Timestamp.Equal(newer.Timestamp) {
		t.Errorf("late reply cleared newer evidence: %+v", got)
	}
}

func TestPrivilegeBitsUnreadableSuppressions(t *testing.T) {
	dir := t.TempDir()
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := os.WriteFile(filepath.Join(dir, "suppressions.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := New(&config.Config{}, st, nil, "")
	calls := stubPrivilegeBits(t)
	d.processScanFindings(&config.Config{}, []alert.Finding{addedBitFinding()}, nil, "test")
	if *calls != 0 || len(st.LatestFindings()) != 1 {
		t.Fatalf("remover called %d times with unreadable suppressions", *calls)
	}
}

func TestPrivilegeBitsOverlappingScansWaitForWorker(t *testing.T) {
	d := newTestDaemon(t)
	orig := autoRemovePrivilegeBits
	t.Cleanup(func() { autoRemovePrivilegeBits = orig })
	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{}, 2)
		release := make(chan struct{})
		autoRemovePrivilegeBits = func(context.Context, *config.Config, []alert.Finding) ([]alert.Finding, []string) {
			entered <- struct{}{}
			<-release
			return nil, nil
		}
		run := func() { d.removePrivilegeBits(&config.Config{}, []alert.Finding{addedBitFinding()}) }
		go run()
		<-entered
		go run()
		synctest.Wait()
		if len(entered) != 0 {
			t.Error("overlapping scans ran two workers together")
		}
		close(release)
		synctest.Wait()
		if len(entered) != 1 {
			t.Error("second scan did not run")
		}
	})
}

func TestPrivilegeBitsShutdownDrainsControlWorker(t *testing.T) {
	d := newTestDaemon(t)
	orig := autoRemovePrivilegeBits
	t.Cleanup(func() { autoRemovePrivilegeBits = orig })
	synctest.Test(t, func(t *testing.T) {
		d.scanCtx, d.scanCancel = context.WithCancel(t.Context())
		started := make(chan struct{})
		stopped := make(chan struct{})
		autoRemovePrivilegeBits = func(ctx context.Context, _ *config.Config, _ []alert.Finding) ([]alert.Finding, []string) {
			close(started)
			<-ctx.Done()
			<-stopped
			return nil, nil
		}
		go d.removePrivilegeBits(&config.Config{}, []alert.Finding{addedBitFinding()})
		<-started
		drained := make(chan struct{})
		go func() {
			d.stopScans()
			close(drained)
		}()
		synctest.Wait()
		select {
		case <-drained:
			t.Error("shutdown returned while the worker was still stopping")
		default:
		}
		close(stopped)
		<-drained
	})
}
