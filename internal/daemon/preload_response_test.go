package daemon

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

func preloadChange() alert.Finding {
	return alert.Finding{Severity: alert.High, Check: "sensitive_file_modified", FilePath: "/etc/ld.so.preload", Message: "changed", Timestamp: time.Now()}
}

func preloadTestDaemon(t *testing.T) (*Daemon, chan alert.Finding) {
	t.Helper()
	d := newTestDaemon(t)
	cfg := *d.currentCfg()
	cfg.AutoResponse.Enabled, cfg.AutoResponse.QuarantineFiles = true, true
	cfg.AutoResponse.DryRun = new(false)
	d.cfg = &cfg
	d.preloadChanges = make(chan alert.Finding, 1)
	seen := make(chan alert.Finding, 8)
	old := respondToPreload
	respondToPreload = func(_ context.Context, _ *config.Config, _ *state.Store, f alert.Finding) []alert.Finding {
		seen <- f
		return []alert.Finding{{Severity: alert.Warning, Check: "auto_response", Message: "AUTO-FIX: test", Timestamp: time.Now()}}
	}
	t.Cleanup(func() { respondToPreload = old })
	return d, seen
}

// The worker runs outside the dispatcher, and its action comes back as a
// finding. The same change reported again is answered again.
func TestDispatchAnswersEveryPreloadChange(t *testing.T) {
	d, seen := preloadTestDaemon(t)
	d.wg.Add(1)
	go d.preloadResponder()
	t.Cleanup(func() { close(d.stopCh); d.wg.Wait() })
	for round := range 2 {
		d.dispatchBatch([]alert.Finding{preloadChange()})
		select {
		case <-seen:
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: no response", round)
		}
		select {
		case f := <-d.alertCh:
			if f.Check != "auto_response" {
				t.Errorf("round %d: %+v, want the action", round, f)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: the action was not reported", round)
		}
	}
}

func TestDispatchDoesNotWaitForThePreloadWorker(t *testing.T) {
	d, _ := preloadTestDaemon(t)
	// No worker runs, and one change already waits.
	for range 3 {
		d.dispatchBatch([]alert.Finding{preloadChange()})
	}
	if len(d.preloadChanges) != 1 {
		t.Errorf("%d changes wait, want one that stands for all", len(d.preloadChanges))
	}
}

func TestPreloadChangeLeftAlone(t *testing.T) {
	for name, prepare := range map[string]func(*testing.T, *Daemon){
		"suppressed": func(t *testing.T, d *Daemon) {
			if err := d.store.SaveSuppressions([]state.SuppressionRule{{ID: "1", Check: "sensitive_file_modified", PathPattern: "/etc/ld.so.preload", Reason: "monitoring agent"}}); err != nil {
				t.Fatal(err)
			}
		},
		"response off": func(_ *testing.T, d *Daemon) { d.cfg.AutoResponse.QuarantineFiles = false },
		"other file":   nil,
	} {
		t.Run(name, func(t *testing.T) {
			d, _ := preloadTestDaemon(t)
			f := preloadChange()
			if prepare == nil {
				f.FilePath = "/etc/ld.so.conf"
			} else {
				prepare(t, d)
			}
			d.dispatchBatch([]alert.Finding{f})
			if len(d.preloadChanges) != 0 {
				t.Error("handed to the worker")
			}
		})
	}
}

// An entry can stay after its finding was answered, so the worker looks again
// without a new finding. A suppression rule accepts it instead.
func TestPreloadEntryIsCheckedAgain(t *testing.T) {
	for _, suppressed := range []bool{false, true} {
		t.Run(fmt.Sprintf("suppressed=%v", suppressed), func(t *testing.T) {
			d, seen := preloadTestDaemon(t)
			if suppressed {
				if err := d.store.SaveSuppressions([]state.SuppressionRule{{ID: "1", Check: "sensitive_file_modified", PathPattern: "/etc/ld.so.preload", Reason: "monitoring agent"}}); err != nil {
					t.Fatal(err)
				}
			}
			looked := make(chan struct{}, 1)
			oldDue, oldEvery := preloadRemovalDue, preloadRecheck
			preloadRecheck = time.Millisecond
			preloadRemovalDue = func(context.Context, *config.Config, *state.Store) (bool, *alert.Finding) {
				select {
				case looked <- struct{}{}:
				default:
				}
				return true, nil
			}
			d.wg.Add(1)
			go d.preloadResponder()
			t.Cleanup(func() { preloadRemovalDue, preloadRecheck = oldDue, oldEvery })
			t.Cleanup(func() { close(d.stopCh); d.wg.Wait() })
			for range 2 {
				select {
				case <-looked:
				case <-time.After(5 * time.Second):
					t.Fatal("never looked again")
				}
			}
			if suppressed {
				if len(seen) != 0 {
					t.Error("a suppressed entry was removed")
				}
				return
			}
			select {
			case f := <-seen:
				if f.Check != "sensitive_file_modified" || f.FilePath != "/etc/ld.so.preload" {
					t.Errorf("answered %+v", f)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the entry was not removed")
			}
		})
	}
}

func TestPreloadSuppressedWhileWaiting(t *testing.T) {
	d, seen := preloadTestDaemon(t)
	d.dispatchBatch([]alert.Finding{preloadChange()})
	if err := d.store.SaveSuppressions([]state.SuppressionRule{{ID: "1", Check: "sensitive_file_modified", PathPattern: "/etc/ld.so.preload", Reason: "monitoring agent"}}); err != nil {
		t.Fatal(err)
	}
	d.wg.Add(1)
	go d.preloadResponder()
	for deadline := time.Now().Add(5 * time.Second); len(d.preloadChanges) != 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	close(d.stopCh)
	d.wg.Wait()
	if len(seen) != 0 {
		t.Error("a change suppressed while it waited was removed")
	}
}

func TestPreloadDisabledWhileWaiting(t *testing.T) {
	d, seen := preloadTestDaemon(t)
	d.dispatchBatch([]alert.Finding{preloadChange()})
	d.cfg.AutoResponse.QuarantineFiles = false
	d.answerPreloadChange(<-d.preloadChanges)
	if len(seen) != 0 {
		t.Error("response ran with file quarantine off")
	}
	if _, ok := d.store.GetRaw("_ld_preload_entries"); !ok {
		t.Error("change was not accepted")
	}
}

func TestPreloadShutdownCancelsWorker(t *testing.T) {
	d, _ := preloadTestDaemon(t)
	d.scanCtx, d.scanCancel = context.WithCancel(t.Context())
	entered := make(chan struct{})
	respondToPreload = func(ctx context.Context, _ *config.Config, _ *state.Store, _ alert.Finding) []alert.Finding {
		close(entered)
		<-ctx.Done()
		return nil
	}
	d.wg.Add(1)
	go d.preloadResponder()
	d.dispatchBatch([]alert.Finding{preloadChange()})
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		d.stopScans()
		close(d.stopCh)
		d.wg.Wait()
		t.Fatal("worker never started")
	}
	close(d.stopCh)
	d.stopScans()
	done := make(chan struct{})
	go func() { d.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("worker held shutdown")
	}
}

// A crash can leave a packaged entry off the list. The next start finishes the
// check, and a later look tries again, also with the response off.
func TestPreloadOpenCheckIsFinished(t *testing.T) {
	d, _ := preloadTestDaemon(t)
	d.cfg.AutoResponse.Enabled = false
	oldFinish, oldEvery := finishPreload, preloadRecheck
	t.Cleanup(func() { finishPreload, preloadRecheck = oldFinish, oldEvery })
	for name, every := range map[string]time.Duration{"start": time.Hour, "later": time.Millisecond} {
		t.Run(name, func(t *testing.T) {
			d.stopCh = make(chan struct{})
			preloadRecheck = every
			calls := 0
			finishPreload = func(context.Context, *config.Config, *state.Store) []alert.Finding {
				if calls++; every == time.Hour || calls == 2 {
					return []alert.Finding{{Severity: alert.Warning, Check: "auto_response", Message: name, Timestamp: time.Now()}}
				}
				return nil
			}
			d.wg.Add(1)
			go d.preloadResponder()
			defer func() { close(d.stopCh); d.wg.Wait() }()
			select {
			case f := <-d.alertCh:
				if f.Message != name {
					t.Errorf("finding = %+v", f)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the check stayed open")
			}
		})
	}
}
