//go:build linux

package daemon

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/kmitigation"
)

var testAFAlgEvent = checks.AFAlgEvent{UID: "1001", PID: "4242", Comm: "php-fpm", Exe: "/usr/bin/php"}

func TestAFAlgBPFFindingRefused(t *testing.T) {
	f := afAlgBPFFinding(testAFAlgEvent, kmitigation.VerdictRefused)
	if f.Check != "af_alg_socket_use" || f.Severity != alert.Critical {
		t.Fatalf("finding = %s/%v, want af_alg_socket_use Critical", f.Check, f.Severity)
	}
	if f.Message != "AF_ALG socket opened by uid=1001 exe=/usr/bin/php" {
		t.Fatalf("Message = %q", f.Message)
	}
	if !strings.Contains(f.Details, "REFUSED by the kernel-side BPF LSM program") {
		t.Fatalf("Details = %q, want the refusal sentence", f.Details)
	}
}

func TestAFAlgBPFFindingObserved(t *testing.T) {
	for _, v := range []kmitigation.Verdict{kmitigation.VerdictObserved, 0} {
		f := afAlgBPFFinding(testAFAlgEvent, v)
		if f.Severity != alert.Critical {
			t.Fatalf("verdict %d: Severity = %v, want Critical", v, f.Severity)
		}
		if strings.Contains(f.Message, "opened") || !strings.Contains(f.Message, "attempt") || !strings.Contains(f.Details, "CSM did not refuse this call") || strings.Contains(f.Details, "REFUSED") {
			t.Fatalf("verdict %d: Details = %q, want the observe sentence and no refusal claim", v, f.Details)
		}
	}
}

func TestAFAlgEventFromMitigationStampsDetectionTime(t *testing.T) {
	seen := time.Unix(1700000000, 123456789)
	ev := afAlgEventFromMitigation(kmitigation.Event{UID: 1001, PID: 4242, Comm: "php-fpm", Exe: "/usr/bin/php", SeenAt: seen})
	want := checks.AFAlgEvent{Timestamp: "1700000000.123456789", PID: "4242", UID: "1001", Comm: "php-fpm", Exe: "/usr/bin/php"}
	if ev != want {
		t.Fatalf("event = %+v, want %+v", ev, want)
	}
	var sec, nsec int64
	if _, err := fmt.Sscanf(ev.Timestamp, "%d.%d", &sec, &nsec); err != nil || !time.Unix(sec, nsec).Equal(seen) {
		t.Fatalf("Timestamp %q does not round-trip to %v", ev.Timestamp, seen)
	}
}

// The summary of a refused loop names the user and counts the repeats; the
// processes behind them go in the details, since they may differ.
func TestAFAlgAlertsSummarizeRefusedLoop(t *testing.T) {
	clock := time.Unix(1700000000, 0)
	ch := make(chan alert.Finding, 4)
	m := afAlgAlerts(ch)
	m.now = func() time.Time { return clock }
	for pid := uint32(1); pid <= 3; pid++ {
		m.handle(kmitigation.Event{Verdict: kmitigation.VerdictRefused, UID: 1001, PID: pid, Comm: "loop", Exe: "/tmp/loop"})
	}
	if f := <-ch; f.Message != "AF_ALG socket opened by uid=1001 exe=/tmp/loop" {
		t.Fatalf("first finding = %q", f.Message)
	}
	clock = clock.Add(kmitigationAlertWindow)
	m.flush(false)
	f := <-ch
	if f.Check != "af_alg_socket_use" || f.Message != "AF_ALG socket opened by uid=1001, 2 more within 1m0s" {
		t.Fatalf("summary = %q (%s)", f.Message, f.Check)
	}
	if !strings.Contains(f.Details, `pid=2 comm="loop", pid=3 comm="loop"`) {
		t.Fatalf("summary details lack the repeating processes:\n%s", f.Details)
	}
}
