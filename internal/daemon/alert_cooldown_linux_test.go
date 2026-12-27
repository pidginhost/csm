//go:build linux

package daemon

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/queuehealth"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/workerproc"
	"github.com/pidginhost/csm/internal/yaraworker"
)

func TestDroppedEximDomainAlert(t *testing.T) {
	for _, tc := range []struct{ line, check, key string }{
		{"Sender user@example.org has an outgoing mail hold", "email_compromised_account", "email_hold:example.org"},
		{"DKIM: signing failed for example.org: key not found", "email_dkim_failure", "dkim_fail:example.org"},
		{"1abc23-000456-AB ** user@example.net F=<user@example.org> R=dkim_lookuphost T=remote : 550 5.7.23 SPF check failed for example.org", "email_spf_rejection", "spf_reject:example.org"},
	} {
		t.Run(tc.check, func(t *testing.T) {
			resetEmailRateState()
			defer resetEmailRateState()
			withGlobalStore(t, func(db *store.DB) {
				line := "2026-04-12 10:00:00 " + tc.line
				ch := make(chan alert.Finding, 1)
				w := &LogWatcher{alertCh: ch}
				first := true
				requireDropStartsNoQuiet(t, ch, tc.check, func() {
					w.emitLineFindings(parseEximLogLine(line, &config.Config{}), line, alert.Observation{}, time.Now())
					if first {
						if db.GetMetaString(tc.key) != "" || hasRecentCompromisedFinding("example.org") {
							t.Fatal("drop muted future mail alerts")
						}
						first = false
					}
				})
			})
		})
	}
}

func TestConcurrentEximDomainAlert(t *testing.T) {
	withGlobalStore(t, func(db *store.DB) {
		const line = "2026-04-12 10:00:00 DKIM: signing failed for example.org: key not found"
		ch := make(chan alert.Finding, 2)
		// Both readers parsed the line before either reader could enqueue.
		first, second := parseEximLogLine(line, &config.Config{}), parseEximLogLine(line, &config.Config{})
		var wg sync.WaitGroup
		for _, fs := range [][]alert.Finding{first, second} {
			if len(fs) != 1 {
				t.Fatalf("parsing consumed the cooldown: %v", fs)
			}
			w := &LogWatcher{alertCh: ch}
			wg.Go(func() { w.emitLineFindings(fs, line, alert.Observation{}, time.Now()) })
		}
		wg.Wait()
		if len(ch) != 1 || db.GetMetaString("dkim_fail:example.org") == "" {
			t.Fatalf("queued %d findings, want one with a persisted cooldown", len(ch))
		}
	})
}

func TestDroppedMailRateAlert(t *testing.T) {
	for _, user := range []string{"user@example.org", "bare"} {
		t.Run(user, func(t *testing.T) {
			resetEmailRateState()
			defer resetEmailRateState()
			cfg := &config.Config{}
			cfg.EmailProtection.RateWindowMin = 10
			cfg.EmailProtection.RateWarnThreshold = 1
			cfg.EmailProtection.RateCritThreshold = 4
			ch := make(chan alert.Finding, 1)
			w := &LogWatcher{alertCh: ch}
			for _, check := range []string{"email_rate_warning", "email_rate_critical"} {
				requireDropStartsNoQuiet(t, ch, check, func() {
					w.emitLineFindings(checkEmailRate(user, cfg), "", alert.Observation{}, time.Now())
				})
			}
		})
	}
}

func TestFullLogWatcherQueueBoundsWarnings(t *testing.T) {
	ch := make(chan alert.Finding, 1)
	ch <- alert.Finding{}
	w := &LogWatcher{alertCh: ch}
	logs := captureAppliedBlockStderr(t, func() {
		for range 12 {
			w.emitLineFindings([]alert.Finding{{Check: "email_php_relay_abuse", Path: "volume_account"}}, "", alert.Observation{}, time.Now())
		}
	})
	if got := strings.Count(logs, "alert channel full"); got != 1 {
		t.Fatalf("logged %d warnings during one burst", got)
	}
}

func TestFormRelayDropOnlyReleasesItsMode(t *testing.T) {
	p, fs := path6Pipeline(t, "a")
	feedVictims(t, p, "a", path6Form, path6IP, 0, 5, path6T0)
	if len(*fs) != 2 {
		t.Fatalf("expected client and script, got %+v", *fs)
	}
	at := (*fs)[0].Timestamp
	p.eng.config().EmailProtection.PHPRelay.IPRecipientMode = "observe"
	obs := p.eng.formRelayFindings("site-a.example:"+path6Form, path6IP, "usera", 5, 24*time.Hour, at, nil)
	if len(obs) != 1 || obs[0].Check != path6Observed {
		t.Fatalf("missing observe claim: %+v", obs)
	}
	p.eng.finishFinding(obs[0], false)
	if p.eng.form.evaluate(formRelayKey(path6IP), at, 24*time.Hour, 5, nil, "enforce", false).FireClient {
		t.Fatal("observe drop cancelled delivered enforce alert")
	}
}

func TestDroppedFormRelayCapRetriedWithoutAnotherEviction(t *testing.T) {
	d := &Daemon{alertCh: make(chan alert.Finding, 1)}
	e := newEvaluator(newPerScriptWindow(), newPerIPWindow(64), newPerAccountWindow(5000), path6Cfg(), nil)
	d.alertCh <- alert.Finding{}
	e.form.hitCap = true
	last := sweepFormRelay(d, e, formTestT0, time.Time{})
	<-d.alertCh
	now := formTestT0.Add(5 * time.Minute)
	if got := sweepFormRelay(d, e, now, last); !got.Equal(now) || len(d.alertCh) != 1 || (<-d.alertCh).Check != "email_php_form_relay_table_full" {
		t.Fatal("lost the only eviction notice")
	}
}

func TestDroppedYaraStartupAlertRetriedUntilQueued(t *testing.T) {
	d := newDaemonForYaraBackendTest(t)
	d.alertCh = make(chan alert.Finding, 1)
	d.alertCh <- alert.Finding{}
	d.stopCh = make(chan struct{})
	attempts := 0
	launch := func(context.Context) (workerproc.Process, error) {
		attempts++
		switch attempts {
		case 4:
			<-d.alertCh
		case 6:
			close(d.stopCh)
		}
		return nil, errors.New("cannot start compile worker")
	}
	b, err := yaraworker.NewBackend(yaraworker.BackendConfig{
		RulesDir: testYaraRulesDir(t), ScanLaunch: launch, CompileLaunch: launch,
		ScanTimeout: time.Minute, LoadTimeout: time.Minute, CompileTimeout: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Stop() }()
	d.retryYaraStart(b, time.Millisecond)
	if d.DroppedAlerts() != 1 || len(d.alertCh) != 1 || (<-d.alertCh).Check != "yara_backend_unavailable" {
		t.Fatalf("want one drop and one queued startup alert, drops=%d", d.DroppedAlerts())
	}
}

type countedWorkerError struct{ formats int }

func (p *countedWorkerError) Error() string {
	p.formats++
	return "scanner failure"
}

func TestFullYaraQueueDefersErrorFormatting(t *testing.T) {
	d := newDaemonForYaraBackendTest(t)
	d.alertCh = make(chan alert.Finding, 1)
	d.alertCh <- alert.Finding{}
	tracker := queuehealth.New(cap(d.alertCh), time.Minute)
	t.Cleanup(alert.RegisterQueue(d.alertCh, tracker))
	err := &countedWorkerError{}
	for range 3 {
		d.onYaraWorkerFailure(workerproc.ReasonCrash, err)
	}
	if err.formats != 0 || tracker.Snapshot(time.Now()).DroppedTotal != 3 || d.DroppedAlerts() != 3 {
		t.Fatalf("got %d drops and %d unnecessary error formats", d.DroppedAlerts(), err.formats)
	}
	<-d.alertCh
	d.onYaraWorkerFailure(workerproc.ReasonCrash, err)
	if len(d.alertCh) != 1 || !strings.Contains((<-d.alertCh).Message, "scanner failure") {
		t.Fatal("lost worker error after the queue recovered")
	}
}

func TestFullSpoolQueueBoundsPanicStacks(t *testing.T) {
	ch := make(chan alert.Finding, 1)
	ch <- alert.Finding{}
	sw := &SpoolWatcher{alertCh: ch}
	tracker := queuehealth.New(cap(ch), time.Minute)
	t.Cleanup(alert.RegisterQueue(ch, tracker))
	retry := &countedWorkerError{}
	logs := captureAppliedBlockStderr(t, func() {
		sw.reportScannerPanic("message-D", "panic")
		for range 2 {
			sw.reportScannerPanic("message-D", retry)
		}
	})
	if got := strings.Count(logs, "recovered panic scanning"); got != 1 {
		t.Fatalf("logged %d panic stacks during one burst", got)
	}
	if drops := tracker.Snapshot(time.Now()).DroppedTotal; drops != 3 || retry.formats != 0 {
		t.Fatalf("got %d drops and %d unnecessary panic formats", drops, retry.formats)
	}
}

func TestDroppedFormRelayDefersLogScanWhileFull(t *testing.T) {
	p, _ := path6Pipeline(t, "a")
	ch := make(chan alert.Finding, 2)
	ch <- alert.Finding{}
	ch <- alert.Finding{}
	p.eng.alertCh = ch
	relayTestSender(ch, p)
	feedVictims(t, p, "a", path6Form, path6IP, 0, 5, path6T0)
	p.eng.formRelayFindings("site-a.example:"+path6Form, path6IP, "usera", 5, 24*time.Hour, path6T0.Add(time.Hour), func(scriptKey) bool {
		t.Error("rebuilt the recipient breakdown while the queue remained full")
		return false
	})
	writeDomlog(t, "usera", "site-a.example", domlogLine(path6IP, "GET", "/wp-admin/edit.php", 200))
	feedVictims(t, p, "a", path6Form, path6IP, 5, 1, path6T0)
	staff := func() bool { return p.eng.form.isStaff("usera", formRelayKey(path6IP), path6T0.Add(4*time.Hour)) }
	if staff() {
		t.Fatal("retried the access log read while the queue remained full")
	}
	<-ch
	<-ch
	feedVictims(t, p, "a", path6Form, path6IP, 6, 1, path6T0)
	if !staff() || len(ch) != 0 {
		t.Fatal("did not recheck staff before delivery")
	}
}

func TestDroppedFormRelayCountsBothFindings(t *testing.T) {
	p, _ := path6Pipeline(t, "a")
	ch := make(chan alert.Finding, 2)
	ch <- alert.Finding{}
	ch <- alert.Finding{}
	tracker := queuehealth.New(cap(ch), time.Minute)
	t.Cleanup(alert.RegisterQueue(ch, tracker))
	p.eng.alertCh = ch
	relayTestSender(ch, p)
	feedVictims(t, p, "a", path6Form, path6IP, 0, 5, path6T0)
	if got := tracker.Snapshot(time.Now()); got.DroppedTotal != 2 || got.Depth != 0 {
		t.Fatalf("want a refused client and script, got %+v", got)
	}
}

func TestConcurrentEximAccountVolumeQueuesOnce(t *testing.T) {
	path2bTestHost(t)
	eng := newEvaluator(nil, nil, newPerAccountWindow(5000), defaultPHPRelayCfg(), newPHPRelayMetrics())
	eng.SetEffectiveAccountLimit(1)
	ch := make(chan alert.Finding, 2)
	eng.alertCh = ch
	now := time.Now()
	before := eng.metrics.Findings.With("volume_account").Value()
	send := func() {
		const line = "2026-04-29 12:00:01 1abc-DEF-01 <= info@example.com U=exampleuser P=local S=900 for buyer@example.net"
		for _, f := range eng.parsePHPRelayAccountVolumeAt(line, now, now) {
			sendPHPRelayFinding(ch, eng, f)
		}
	}
	var wg sync.WaitGroup
	wg.Go(send)
	wg.Go(send)
	wg.Wait()
	if got := eng.metrics.Findings.With("volume_account").Value() - before; len(ch) != 1 || got != 1 || eng.accounts.volumeSince("exampleuser", now) != 2 {
		t.Fatalf("two qualifying sends queued %d findings and counted %v", len(ch), got)
	}
}

// The Exim log watcher runs before relay startup. Registration of the
// persistence queue happens before the message index can be attached.
func TestPHPRelayStartupPublishesCompleteEvaluator(t *testing.T) {
	d, paths, _ := phpRelayStartupQueueFixture(t)
	SetPHPRelayEvaluator(nil)
	d.queueSourcesMu.RLock()
	done := make(chan struct{})
	go func() { defer close(done); startPHPRelayLinuxAt(d, paths) }()
	defer func() {
		d.queueSourcesMu.RUnlock()
		<-done
		if eng := PHPRelayEvaluator(); eng == nil || eng.msgIndex == nil || eng.policies == nil {
			t.Error("startup did not publish the initialized evaluator")
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for d.queueSourcesMu.TryRLock() {
		d.queueSourcesMu.RUnlock()
		if time.Now().After(deadline) {
			t.Fatal("relay startup did not reach queue registration")
		}
		time.Sleep(time.Millisecond)
	}
	if PHPRelayEvaluator() != nil {
		t.Fatal("live Exim watcher could read a partly initialized evaluator")
	}
}
