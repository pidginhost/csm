package daemon

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/state"
)

// Reports follow what CSM found, not what it tells the operator: a rule that
// mutes an alert, or a check that never sends one, is still reported once.
func TestDispatchReportsMutedAttackers(t *testing.T) {
	mail := smtpBruteForceFinding("192.0.2.23")
	ssh := alert.Finding{Severity: alert.Critical, Check: "pam_bruteforce", Message: "PAM brute-force detected: 192.0.2.24",
		SourceIP: "192.0.2.24", Timestamp: time.Now()}
	for name, tc := range map[string]struct {
		rules   []state.SuppressionRule
		finding alert.Finding
	}{
		"no rule":            {nil, mail},
		"suppressed":         {checkWideSuppression("smtp_bruteforce"), mail},
		"check never alerts": {nil, ssh},
	} {
		for path, dispatch := range map[string]func(*Daemon, []alert.Finding){
			"batch": func(d *Daemon, f []alert.Finding) { d.dispatchBatch(f) },
			"first scan": func(d *Daemon, f []alert.Finding) {
				d.respondToInitialScan(d.currentCfg(), f)
			},
		} {
			t.Run(name+"/"+path, func(t *testing.T) {
				cfg, _, _ := suppressionResponseSetup(t)
				d := suppressionTestDaemon(t, cfg, tc.rules)
				previous := alert.ReportHook
				t.Cleanup(func() { alert.SetReportHook(previous) })
				var got []string
				alert.SetReportHook(func(f alert.Finding) {
					if f.Check == tc.finding.Check {
						got = append(got, f.SourceIP)
					}
				})
				dispatch(d, []alert.Finding{tc.finding})
				if len(got) != 1 || got[0] != tc.finding.SourceIP {
					t.Fatalf("offered to the reporter: %v, want %s once", got, tc.finding.SourceIP)
				}
			})
		}
	}
}

// An attack read late from a log starts no response, but it happened: it is
// still reported with its own time.
func TestDispatchReportsAnAttackReadLate(t *testing.T) {
	cfg, blocker, _ := suppressionResponseSetup(t)
	d := suppressionTestDaemon(t, cfg, nil)
	previous := alert.ReportHook
	t.Cleanup(func() { alert.SetReportHook(previous) })
	at := time.Now().Add(-3 * time.Hour)
	var got []alert.Finding
	alert.SetReportHook(func(f alert.Finding) { got = append(got, f) })
	f := smtpBruteForceFinding("192.0.2.25")
	f.Timestamp, f.LogReplayAt = at, at
	d.dispatchBatch([]alert.Finding{f})
	if len(got) != 1 || !got[0].Timestamp.Equal(at) {
		t.Fatalf("offered to the reporter: %+v, want the late attack once at %v", got, at)
	}
	if len(blockedIPs(blocker)) != 0 {
		t.Fatal("a late attack was blocked")
	}
}
