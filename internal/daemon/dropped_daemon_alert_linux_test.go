//go:build linux

package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/workerproc"
)

// requireDropStartsNoQuiet drops the alert raise sends, frees the queue and
// expects the next one through, then a quiet period from the delivered one.
func requireDropStartsNoQuiet(t *testing.T, ch chan alert.Finding, check string, raise func()) {
	t.Helper()
	ch <- alert.Finding{Check: "filler"}
	raise()
	<-ch
	raise()
	select {
	case f := <-ch:
		if f.Check != check {
			t.Fatalf("reported %s, want %s", f.Check, check)
		}
	default:
		t.Fatal("the dropped alert muted the next one")
	}
	raise()
	if len(ch) != 0 {
		t.Fatalf("a delivered alert started no quiet period: %+v", <-ch)
	}
}

func TestDroppedSpoolAlertStartsNoQuietPeriod(t *testing.T) {
	for check, raise := range map[string]func(*SpoolWatcher){
		"email_av_degraded":       func(sw *SpoolWatcher) { sw.emitDegradedWarning("engines_down_unscanned", "m") },
		"email_av_queue_overflow": func(sw *SpoolWatcher) { sw.handleQueueOverflow() },
		"email_av_scanner_panic":  func(sw *SpoolWatcher) { sw.reportScannerPanic("/spool/a-D", "test panic") },
	} {
		t.Run(check, func(t *testing.T) {
			ch := make(chan alert.Finding, 1)
			sw := &SpoolWatcher{cfg: &config.Config{}, alertCh: ch}
			requireDropStartsNoQuiet(t, ch, check, func() { raise(sw) })
		})
	}
}

func TestDroppedYaraCrashAlertStartsNoQuietPeriod(t *testing.T) {
	d := newDaemonForYaraBackendTest(t)
	ch := make(chan alert.Finding, 1)
	d.alertCh = ch
	requireDropStartsNoQuiet(t, ch, "yara_worker_crashed", func() {
		d.onYaraWorkerFailure(workerproc.ReasonCrash, errWorkerDied)
	})
	if got := d.DroppedAlerts(); got != 1 {
		t.Fatalf("counted %d dropped alerts, want 1", got)
	}
}

// A bypass releases mail unscanned for minutes and starts only once, so a
// refused alert has to be sent later, not at the next burst.
func TestDroppedHoldBypassAlertIsSentLater(t *testing.T) {
	captureResponses(t)
	sw, _ := testHoldWatcher(t)
	ch := make(chan alert.Finding, 1)
	sw.alertCh = ch
	open := func() { sw.dispatchEvent(openSpoolFD(t), int32(os.Getpid()+1)) }

	ch <- alert.Finding{Check: "filler"}
	for range spoolHoldExpiryThreshold {
		sw.noteHoldExpiry(time.Now())
	}
	entered := time.Now()
	open()
	<-ch
	open()
	select {
	case f := <-ch:
		if f.Check != "email_av_hold_bypass" || f.Severity != alert.Critical {
			t.Fatalf("reported %+v", f)
		}
		// The text counts the bypass from the finding's own time.
		if f.Timestamp.After(entered) {
			t.Fatalf("finding is stamped %s, after the bypass began before %s", f.Timestamp, entered)
		}
	default:
		t.Fatal("no later mail open reported the bypass")
	}
	open()
	if len(ch) != 0 {
		t.Fatal("the bypass was reported twice")
	}
}

func relayTestSender(ch chan alert.Finding, p *spoolPipeline) {
	p.alerter = func(f alert.Finding) { sendPHPRelayFinding(ch, p.eng, f) }
}

func TestDroppedPHPRelayAlertStartsNoCooldown(t *testing.T) {
	for path, tune := range map[string]func(*config.Config){
		"header": func(c *config.Config) { c.EmailProtection.PHPRelay.HeaderScoreVolumeMin = 0 },
		"volume": func(c *config.Config) { c.EmailProtection.PHPRelay.AbsoluteVolumePerHour = 1 },
		"fanout": func(c *config.Config) { c.EmailProtection.PHPRelay.FanoutDistinctScripts = 1 },
	} {
		t.Run(path, func(t *testing.T) {
			p, _ := fanoutPipeline(t, "a")
			relay := &p.eng.config().EmailProtection.PHPRelay
			relay.HeaderScoreVolumeMin, relay.AbsoluteVolumePerHour, relay.FanoutDistinctScripts = 1000, 1000, 1000
			relay.FanoutDistinctRecipients = 0
			tune(p.eng.config())
			p.eng.metrics = newPHPRelayMetrics()
			counted := p.eng.metrics.Findings.With(path).Value()
			ch := make(chan alert.Finding, 1)
			relayTestSender(ch, p)
			n := 0
			requireDropStartsNoQuiet(t, ch, "email_php_relay_abuse", func() {
				n++
				feedScriptMail(t, p, fmt.Sprintf("m%d", n), "a", "/form.php", "203.0.113.7", time.Now(), fmt.Sprintf("v%d@victim.example", n))
			})
			if got := p.eng.metrics.Findings.With(path).Value() - counted; got != 1 {
				t.Fatalf("counted %v emitted findings, want 1", got)
			}
		})
	}
}

func TestDroppedFormRelayAlertStartsNoCooldown(t *testing.T) {
	for _, mode := range []string{"enforce", "observe"} {
		t.Run(mode, func(t *testing.T) {
			p, _ := path6Pipeline(t, "a")
			p.eng.config().EmailProtection.PHPRelay.IPRecipientMode = mode
			ch := make(chan alert.Finding, 2)
			relayTestSender(ch, p)
			start := time.Now().Add(-6 * time.Hour)
			ch <- alert.Finding{}
			ch <- alert.Finding{}
			feedVictims(t, p, "a", path6Form, path6IP, 0, 5, start)
			<-ch
			<-ch
			feedVictims(t, p, "a", path6Form, path6IP, 5, 1, start)
			client := path6Check
			if mode == "observe" {
				client = path6Observed
			}
			if len(ch) != 2 {
				t.Fatalf("%d alerts after the dropped ones, want the client and its script", len(ch))
			}
			if a, b := <-ch, <-ch; a.Check != client || b.Check != path6Script {
				t.Fatalf("reported %s and %s", a.Check, b.Check)
			}
			feedVictims(t, p, "a", path6Form, path6IP, 6, 1, start)
			if len(ch) != 0 {
				t.Fatal("delivered alerts started no cooldown")
			}
		})
	}
}

func TestDroppedFormRelayTableAlertStartsNoQuietDay(t *testing.T) {
	ch := make(chan alert.Finding, 1)
	d := &Daemon{alertCh: ch}
	eng := newEvaluator(newPerScriptWindow(), newPerIPWindow(64), newPerAccountWindow(5000), path6Cfg(), nil)
	var last time.Time
	at := formTestT0
	requireDropStartsNoQuiet(t, ch, "email_php_form_relay_table_full", func() {
		at = at.Add(5 * time.Minute)
		eng.form.hitCap = true
		last = sweepFormRelay(d, eng, at, last)
	})
}

func TestDroppedAccountVolumeAlertStartsNoCooldown(t *testing.T) {
	path2bTestHost(t)
	eng := newEvaluator(nil, nil, newPerAccountWindow(5000), defaultPHPRelayCfg(), nil)
	eng.SetEffectiveAccountLimit(1)
	previous := PHPRelayEvaluator()
	SetPHPRelayEvaluator(eng)
	t.Cleanup(func() { SetPHPRelayEvaluator(previous) })
	ch := make(chan alert.Finding, 1)
	w := &LogWatcher{path: "exim_mainlog", alertCh: ch}
	const line = "2026-04-29 12:00:01 1abc-DEF-01 <= info@example.com U=exampleuser P=local S=900 for buyer@example.net"
	requireDropStartsNoQuiet(t, ch, "email_php_relay_abuse", func() {
		now := time.Now()
		w.emitLineFindings(eng.parsePHPRelayAccountVolume(line, now), line, alert.Observation{}, now)
	})
}

// The history scan and the live watcher share the account cooldown.
func TestDroppedHistoryVolumeAlertStartsNoCooldown(t *testing.T) {
	path2bTestHost(t)
	eng := newEvaluator(nil, nil, newPerAccountWindow(5000), defaultPHPRelayCfg(), nil)
	eng.SetEffectiveAccountLimit(1)
	ch := make(chan alert.Finding, 1)
	requireDropStartsNoQuiet(t, ch, "email_php_relay_abuse", func() {
		now := time.Now()
		line := now.Format("2006-01-02 15:04:05") + " 1abc-DEF-01 <= info@example.com U=exampleuser P=local S=900 for buyer@example.net"
		emitPHPRelayHistoryLine([]byte(line), eng, now.Add(time.Second), func(f alert.Finding) { sendPHPRelayFinding(ch, eng, f) })
	})
}

// The running guard settles what its startup spool walk and history scan
// could not queue.
func TestPHPRelayStartupSettlesDroppedFindings(t *testing.T) {
	path2bTestHost(t)
	d, paths, _ := phpRelayStartupQueueFixture(t)
	relay := &d.cfg.EmailProtection.PHPRelay
	relay.Enabled, relay.RateWindowMin, relay.HeaderScoreVolumeMin = true, 5, 1000
	relay.AbsoluteVolumePerHour, relay.AccountVolumePerHour = 1, 1
	dir := filepath.Join(paths.spool, "a")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	const mail = "id-H\nexampleuser 1 1\n<exampleuser@host.example.test>\n0 0\n-local\n1\nv@victim.example\n\n" +
		"040  Subject: x\n070  X-PHP-Script: site-a.example/form.php for 203.0.113.7\n045F From: Site <info@site-a.example>\n"
	line := time.Now().Format("2006-01-02 15:04:05") + " 1abc-DEF-01 <= info@example.com U=exampleuser P=local S=900 for buyer@example.net\n"
	for path, body := range map[string]string{filepath.Join(dir, "1abc-DEF-01-H"): mail, paths.historyLog: line} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d.alertCh = make(chan alert.Finding, 1)
	d.alertCh <- alert.Finding{Check: "filler"}
	startPHPRelayLinuxAt(d, paths)
	eng := PHPRelayEvaluator()
	script := eng.scripts.getOrCreate("site-a.example:/form.php", "exampleuser")
	if script.volumeCount(time.Now().Add(-time.Hour)) != 1 {
		t.Fatal("startup did not read the queued mail")
	}
	if !script.shouldFire("volume", time.Now(), phpRelayPathCooldown) {
		t.Error("the dropped startup finding kept its script quiet")
	}
	for deadline := time.Now().Add(5 * time.Second); !eng.accounts.shouldFire("exampleuser", time.Now(), phpRelayAccountFireCooldown); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the dropped history finding kept its account quiet (%d sends read)", eng.accounts.volumeSince("exampleuser", time.Now().Add(-time.Hour)))
		}
	}
}

// A drop reported late must not end a cooldown another message has started.
func TestLateRelayDropKeepsNewerCooldown(t *testing.T) {
	eng := newEvaluator(newPerScriptWindow(), newPerIPWindow(64), newPerAccountWindow(5000), path6Cfg(), nil)
	old, now := time.Now().Add(-phpRelayPathCooldown), time.Now()
	const key = "site-a.example:/form.php"
	s := eng.scripts.getOrCreate(key, "")
	if !s.shouldFire("volume", old, phpRelayPathCooldown) || !s.shouldFire("volume", now, phpRelayPathCooldown) {
		t.Fatal("expired cooldown was not claimed again")
	}
	eng.finishFinding(alert.Finding{Path: "volume", ScriptKey: key, Timestamp: old}, false)
	if s.shouldFire("volume", now, phpRelayPathCooldown) {
		t.Fatal("a late drop released a newer cooldown")
	}
	eng.finishFinding(alert.Finding{Path: "volume", ScriptKey: strings.ToUpper(key), Timestamp: now}, false)
	if s.shouldFire("volume", now, phpRelayPathCooldown) {
		t.Fatal("another script's drop released the cooldown")
	}
}
