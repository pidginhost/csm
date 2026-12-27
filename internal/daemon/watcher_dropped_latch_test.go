package daemon

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// A finding the full alert queue refused must not leave its address latched.
func TestDroppedBlockFindingIsRaisedAgain(t *testing.T) {
	resetModSecState()
	t.Cleanup(resetModSecState)
	t.Cleanup(resetAccessLogTrackerState)
	installModSecRegistryForTest(t, map[int]string{211999: "deny"})
	for check, tc := range map[string]struct {
		handler LogLineHandler
		line    string
		n       int
	}{
		"modsec_block_escalation": {parseModSecLogLineDeduped, liteSpeedTriggerLineUnknownDeny, modsecDefaultEscalationHits},
		"wp_login_bruteforce":     {parseAccessLogBruteForce, makeAccessLogLine("::ffff:203.0.113.5", "POST", "/wp-login.php"), accessLogWPLoginThreshold},
		"xmlrpc_abuse":            {parseAccessLogBruteForce, makeAccessLogLine("203.0.113.5", "POST", "/xmlrpc.php"), 30},
		"admin_panel_bruteforce":  {parseAccessLogBruteForce, makeAccessLogLine("203.0.113.5", "POST", "/administrator/index.php"), accessLogAdminPanelThreshold},
	} {
		t.Run(check, func(t *testing.T) {
			resetAccessLogTrackerState()
			path := filepath.Join(t.TempDir(), "log")
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := &config.Config{}
			cfg.Thresholds.XMLRPCThreshold = 30
			ch := make(chan alert.Finding, 1)
			ch <- alert.Finding{Check: "filler"}
			w, err := newObservedLogWatcher(logWatchSpec{path: path, handler: tc.handler}, cfg, ch)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(w.closeFile)
			// The queue stays full well past the threshold.
			for range tc.n * 5 {
				appendLog(t, path, tc.line+"\n")
			}
			w.readNewLines()
			accessLogTrackers.Range(func(_, v any) bool {
				tr := v.(*accessLogTracker)
				if kept := max(len(tr.wpLoginTimes), len(tr.xmlrpcTimes), len(tr.adminPanelTimes)); kept > tc.n {
					t.Errorf("kept %d requests while the queue was full, want at most %d", kept, tc.n)
				}
				return true
			})
			<-ch // the dispatcher catches up
			raised := 0
			for range 100 {
				appendLog(t, path, tc.line+"\n")
				w.readNewLines()
				for _, f := range drainObservedFindings(ch) {
					if f.Check == check {
						raised++
					}
				}
			}
			if raised != 1 {
				t.Errorf("raised %d times in 100 more events after the drop, want once", raised)
			}
		})
	}
}

// A late refusal belongs to one alert and must not reopen a newer one.
func TestStaleRefusalKeepsTheNewerAlert(t *testing.T) {
	resetModSecState()
	resetAccessLogTrackerState()
	t.Cleanup(resetModSecState)
	t.Cleanup(resetAccessLogTrackerState)
	const ip = "203.0.113.5"
	at := time.Now()
	stale := alert.Finding{Check: "modsec_block_escalation", SourceIP: ip, Timestamp: at.Add(-time.Minute)}
	ctr := &modsecIPCounter{escalated: true, lastEscalated: at}
	modsecBlockCount.Store(ip, ctr)
	releaseModSecEscalation(stale)
	if !ctr.escalated || !ctr.lastEscalated.Equal(at) {
		t.Error("a stale refusal released a newer escalation")
	}
	tracker := &accessLogTracker{wpLoginAlerted: true, wpLoginTimes: []time.Time{at}, lastSeen: at}
	accessLogTrackers.Store(ip, tracker)
	stale.Check = "wp_login_bruteforce"
	releaseAccessLogAlert(stale, makeAccessLogLine(ip, "POST", "/wp-login.php"))
	if !tracker.wpLoginAlerted {
		t.Error("a stale refusal released a newer login alert")
	}
}
