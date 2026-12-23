package daemon

import (
	"context"
	"testing"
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
