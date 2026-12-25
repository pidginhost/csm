package daemon

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/advisory"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/signatures"
)

func stubAdvisoryUpdate(t *testing.T, fn func(signatures.AdvisoryOptions) (advisory.Header, bool, error)) {
	t.Helper()
	old := advisoryUpdate
	advisoryUpdate = func(_ context.Context, o signatures.AdvisoryOptions) (advisory.Header, bool, error) { return fn(o) }
	t.Cleanup(func() { advisoryUpdate = old })
}

func TestAdvisoryUpdaterRetriesFailuresSooner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var at []time.Duration
		stubAdvisoryUpdate(t, func(o signatures.AdvisoryOptions) (advisory.Header, bool, error) {
			at = append(at, time.Since(start))
			if o.URL != "https://mirror.example/{version}/f" || o.SigningKey != "key" || o.StatePath != "/state" || o.Read == nil {
				t.Errorf("options = %+v", o)
			}
			if len(at) == 1 {
				return advisory.Header{}, false, errors.New("mirror down")
			}
			return advisory.Header{Generated: time.Now()}, true, nil
		})
		cfg := &config.Config{StatePath: "/state"}
		cfg.Advisories.URL, cfg.Advisories.SigningKey = "https://mirror.example/{version}/f", "key"
		d := &Daemon{cfg: cfg, stopCh: make(chan struct{})}
		d.wg.Add(1)
		go d.advisoryUpdater()
		time.Sleep(48 * time.Hour)
		close(d.stopCh)
		d.wg.Wait()
		if len(at) != 3 {
			t.Fatalf("attempts at %v, want 3", at)
		}
		if at[0] < advisoryFirstDelay || at[0] > advisoryFirstDelay+advisorySpread {
			t.Errorf("first attempt after %v", at[0])
		}
		if got := at[1] - at[0]; got != advisoryRetry {
			t.Errorf("retried after %v, want %v", got, advisoryRetry)
		}
		if got := at[2] - at[1]; got != advisoryInterval {
			t.Errorf("next update after %v, want %v", got, advisoryInterval)
		}
	})
}

func TestAdvisoryRollbackIsReported(t *testing.T) {
	stubAdvisoryUpdate(t, func(signatures.AdvisoryOptions) (advisory.Header, bool, error) {
		return advisory.Header{}, false, fmt.Errorf("%w: older", signatures.ErrUpdateRollback)
	})
	d := &Daemon{cfg: &config.Config{}, alertCh: make(chan alert.Finding, 2)}
	if d.updateAdvisories(context.Background()) {
		t.Error("a refused feed counted as success")
	}
	select {
	case f := <-d.alertCh:
		if f.Check != "signature_update_rollback" || f.Severity != alert.Critical || !strings.Contains(f.Message, "dvisor") {
			t.Errorf("finding = %+v", f)
		}
	default:
		t.Fatal("a replayed feed raised no finding")
	}

	stubAdvisoryUpdate(t, func(signatures.AdvisoryOptions) (advisory.Header, bool, error) {
		return advisory.Header{}, false, errors.New("mirror down")
	})
	d.updateAdvisories(context.Background())
	if len(d.alertCh) != 0 {
		t.Errorf("an unreachable mirror raised a finding: %+v", <-d.alertCh)
	}
}
