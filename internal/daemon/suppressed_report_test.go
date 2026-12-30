package daemon

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/reporting"
	"github.com/pidginhost/csm/internal/state"
)

// The first scan and parked findings run before the normal scan loops.
// Both update alert state, so the reporter cannot catch them on a later pass.
func TestAbuseReporterLifetime(t *testing.T) {
	source, err := os.ReadFile("daemon.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	at := func(call string) int {
		i := strings.Index(text, "d."+call+"(")
		if i < 0 {
			t.Fatalf("missing lifecycle call %q", call)
		}
		return i
	}
	start := at("startAbuseReporting")
	for _, call := range []string{"respondToInitialScan", "releaseAlertDispatch", "replayPendingFindings"} {
		if start > at(call) {
			t.Errorf("%s can dispatch before reporting starts", call)
		}
	}
	if at("stopAbuseReporting") < at("flushPendingAlertsOnShutdown") {
		t.Error("reporting stops before the final alert drain")
	}
}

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
		for _, path := range []string{"dispatch", "startup", "control", "replay"} {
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
				runSuppressionBatch(t, d, path, []alert.Finding{tc.finding})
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

func TestMutedLateReportsDoNotDependOnEnforcement(t *testing.T) {
	cfg, blocker, rec := suppressionResponseSetup(t)
	d := suppressionTestDaemon(t, cfg, checkWideSuppression("smtp_bruteforce"))
	previous, previousCentral := alert.ReportHook, alert.CentralHook
	t.Cleanup(func() {
		alert.SetReportHook(previous)
		alert.SetCentralHook(previousCentral)
	})
	at := time.Now().Add(-3 * time.Hour)
	mail := smtpBruteForceFinding("192.0.2.31")
	mail.Timestamp, mail.LogReplayAt = at, at
	mail.Observation = alert.Observation{Producer: string(checkpolicy.ProducerEximLog), ObservedAt: at}
	ssh := alert.Finding{Check: "pam_bruteforce", Severity: alert.Critical, SourceIP: "192.0.2.32",
		Message: "PAM brute force", Timestamp: at, LogReplayAt: at,
		Observation: alert.Observation{Producer: string(checkpolicy.ProducerPAMSocket), ObservedAt: at}}
	gate := reporting.Gate{Enabled: map[reporting.Class]bool{reporting.ClassBruteforce: true}}
	seen := make(map[string]int)
	alert.SetReportHook(func(f alert.Finding) {
		seen[f.SourceIP]++
		r, ok := abuseReportFor(gate, f)
		if !ok || r.IP != f.SourceIP || !r.FirstSeen.Equal(at) || !r.LastSeen.Equal(at) {
			t.Errorf("report for %s = %+v (accepted %t), want attack at %v", f.Check, r, ok, at)
		}
	})
	alert.SetCentralHook(func(f alert.Finding) { t.Errorf("late finding reached central enforcement: %s", f.Check) })
	// Audit sees repeats, and delivery can retry them. Neither is new evidence.
	runSuppressionBatch(t, d, "replay", []alert.Finding{mail, ssh, mail, ssh})
	d.dispatchBatch([]alert.Finding{mail, ssh})
	if len(seen) != 2 || seen[mail.SourceIP] != 1 || seen[ssh.SourceIP] != 1 {
		t.Errorf("reported %v, want each muted address once", seen)
	}
	if len(blockedIPs(blocker)) != 0 || rec.delivered(suppressedDetailsMarker) || rec.delivered(ssh.Message) {
		t.Fatal("late muted attack caused a block or notification")
	}
}
