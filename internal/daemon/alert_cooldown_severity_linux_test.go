//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

func TestCriticalPassesWarningCooldown(t *testing.T) {
	root := eventFilterDir(t)
	fm := newDropperWiringTestMonitor(root, time.Minute)
	ch := make(chan alert.Finding, 32)
	fm.alertCh = ch
	fm.docRootPatterns = newWebRootSet([]string{root})
	path := filepath.Join(root, "wp-content", "uploads", "x.php")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		body string
		want alert.Severity
	}{{"<?php echo 1+1;", alert.Warning}, {"<?php namespace a; system($_POST['c']);", alert.Critical}} {
		if err := os.WriteFile(path, []byte(step.body), 0o644); err != nil {
			t.Fatal(err)
		}
		event, _ := fm.classifyEvent(path, openRawFd(t, path))
		fm.analyzeFile(event)
		got, ok := drainChecks(ch)["php_in_uploads_realtime"]
		if !ok || got != step.want {
			t.Fatalf("%q: reported=%v severity=%v, want %v", step.body, ok, got, step.want)
		}
	}
}

// Only a worse finding ends a cooldown early, so one file sends at most one
// alert of each severity per window however often it changes.
func TestAlertCooldownIsPerSeverity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ch := make(chan alert.Finding, 32)
		fm := &FileMonitor{alertCh: ch}
		send := func(sev alert.Severity) bool {
			fm.sendAlertWithPath(sev, "c", "m", "", "/a.php", "")
			return len(drainFindings(ch)) == 1
		}
		for range 3 {
			for i, step := range []struct {
				sev  alert.Severity
				want bool
			}{
				{alert.Warning, true}, {alert.Warning, false},
				{alert.High, true}, {alert.Warning, false}, {alert.High, false},
				{alert.Critical, true}, {alert.Critical, false}, {alert.High, false}, {alert.Warning, false},
			} {
				if got := send(step.sev); got != step.want {
					t.Fatalf("step %d, %v: reported=%v, want %v", i, step.sev, got, step.want)
				}
			}
			time.Sleep(alertDedupTTL)
		}
	})
}

// A worse finding that arrives while a slower one is still being prepared is
// sent, and the slower one must not shorten or release its cooldown.
func TestWorseAlertDuringPreparationKeepsItsCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ch := make(chan alert.Finding, 4)
		fm := &FileMonitor{alertCh: ch}
		fm.withAlertCooldown("c", alert.Warning, time.Now(), func() {
			time.Sleep(time.Second)
			fm.sendAlertWithPath(alert.Critical, "c", "worse", "", "/a.php", "")
		}, func() bool { return false }, "/a.php")
		if got := drainFindings(ch); len(got) != 1 || got[0].Message != "worse" {
			t.Fatalf("reported %v, want the Critical", got)
		}
		fm.sendAlertWithPath(alert.Critical, "c", "repeat", "", "/a.php", "")
		if got := drainFindings(ch); len(got) != 0 {
			t.Fatalf("a dropped Warning released the Critical cooldown: %v", got)
		}
	})
}

func TestOversizedHtaccessDoesNotMuteInjection(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".htaccess")
	ch := make(chan alert.Finding, 8)
	fm := newTestFileMonitor(t)
	fm.alertCh = ch
	const injected = "SetEnv PAYLOAD base64_decode(c29tZQ==)\n"
	for _, step := range []struct{ body, message string }{
		{strings.Repeat("# x\n", htaccessRealtimeMaxBytes/4+1), "too large"},
		{injected, "Suspicious"},
	} {
		if err := os.WriteFile(path, []byte(step.body), 0o600); err != nil {
			t.Fatal(err)
		}
		fm.checkHtaccess(openRawFd(t, path), path, "")
		found := false
		for _, f := range drainFindings(ch) {
			found = found || f.Check == "htaccess_injection_realtime" && strings.Contains(f.Message, step.message)
		}
		if !found {
			t.Fatalf("no htaccess_injection_realtime finding saying %q", step.message)
		}
	}
}

func TestDroppedEscalationKeepsDeliveredCooldown(t *testing.T) {
	ch := make(chan alert.Finding, 1)
	fm := &FileMonitor{alertCh: ch}
	send := func(sev alert.Severity) bool {
		return fm.sendAlertWithPath(sev, "c", "m", "", "/a.php", "")
	}
	if !send(alert.Warning) || send(alert.Critical) || fm.droppedAlerts != 1 {
		t.Fatal("expected a queued Warning and a dropped Critical")
	}
	<-ch
	if send(alert.Warning) {
		t.Fatal("dropped escalation erased the Warning cooldown")
	}
	if !send(alert.Critical) {
		t.Fatal("retry of the dropped Critical was muted")
	}
}

func TestAlertOvertakenDuringPreparationStaysMuted(t *testing.T) {
	ch := make(chan alert.Finding, 2)
	fm := &FileMonitor{alertCh: ch}
	sent := fm.withAlertCooldown("c", alert.Warning, time.Now(), func() {
		fm.sendAlertWithPath(alert.Critical, "c", "worse", "", "/a.php", "")
	}, func() bool { return true }, "/a.php")
	if sent || len(ch) != 1 || (<-ch).Severity != alert.Critical {
		t.Fatal("sent stale Warning after Critical")
	}
}
