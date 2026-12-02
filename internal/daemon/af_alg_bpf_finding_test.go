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
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/queuehealth"
)

var testAFAlgEvent = kmitigation.Event{UID: 1001, PID: 4242, Comm: "php-fpm", Exe: "/usr/bin/php"}

func TestAFAlgBPFFindingRefused(t *testing.T) {
	ev := testAFAlgEvent
	ev.Verdict = kmitigation.VerdictRefused
	f := afAlgBPFFinding(ev)
	if f.Check != "af_alg_socket_use" || f.Severity != alert.Critical {
		t.Fatalf("finding = %s/%v, want af_alg_socket_use Critical", f.Check, f.Severity)
	}
	if f.Message != "AF_ALG socket refused for uid=1001 exe=/usr/bin/php" {
		t.Fatalf("Message = %q", f.Message)
	}
	if !strings.Contains(f.Details, "REFUSED by the kernel-side BPF LSM program") {
		t.Fatalf("Details = %q, want the refusal sentence", f.Details)
	}
}

func TestAFAlgBPFFindingObserved(t *testing.T) {
	for _, v := range []kmitigation.Verdict{kmitigation.VerdictObserved, 0} {
		ev := testAFAlgEvent
		ev.Verdict = v
		f := afAlgBPFFinding(ev)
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
	if f := <-ch; f.Message != "AF_ALG socket refused for uid=1001 exe=/tmp/loop" {
		t.Fatalf("first finding = %q", f.Message)
	}
	clock = clock.Add(kmitigationAlertWindow)
	m.flush(false)
	f := <-ch
	if f.Check != "af_alg_socket_use" || f.Message != "AF_ALG socket refused for uid=1001, 2 more within 1m0s" {
		t.Fatalf("summary = %q (%s)", f.Message, f.Check)
	}
	if !strings.Contains(f.Details, `pid=2 comm="loop", pid=3 comm="loop"`) {
		t.Fatalf("summary details lack the repeating processes:\n%s", f.Details)
	}
}

func TestAFAlgObservedWindowKeepsEvidence(t *testing.T) {
	withOwnerTable(t)
	passwd := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwd, []byte("alice:x:1001:1001::/home/alice:/bin/bash\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(checks.SwapUIDCacheForTest(passwd))
	ch := make(chan alert.Finding, 2)
	m := afAlgAlerts(ch)
	first := time.Unix(1000, 0)
	last := first.Add(time.Second)
	ev := kmitigation.Event{Verdict: kmitigation.VerdictObserved, SeenAt: first, UID: 1001, PID: 10, Exe: "/bin/line\nbreak"}
	m.handle(ev)
	ev.SeenAt, ev.PID, ev.Exe = last, 11, "/bin/next"
	m.handle(ev)
	m.flush(true)
	if len(ch) != 2 {
		t.Fatalf("got %d findings, want first attempt and summary", len(ch))
	}
	for i, wantTime := range []time.Time{first, last} {
		f := <-ch
		if f.TenantID != "alice" || !f.Timestamp.Equal(wantTime) {
			t.Errorf("finding %d: owner %q, time %v, want alice at %v", i, f.TenantID, f.Timestamp, wantTime)
		}
		if !strings.Contains(f.Details, "CSM did not refuse this call") || strings.Contains(f.Details, "REFUSED") {
			t.Errorf("finding %d: incorrect observe verdict: %q", i, f.Details)
		}
		wantMessage := `AF_ALG socket attempt by uid=1001 exe=/bin/line\nbreak`
		if i == 1 {
			wantMessage = "AF_ALG socket attempt by uid=1001, 1 more within 1m0s"
		}
		if f.Message != wantMessage {
			t.Errorf("finding %d: message %q, want %q", i, f.Message, wantMessage)
		}
	}
}

func TestAFAlgWindowClosesWithPendingFirstFinding(t *testing.T) {
	for _, repeats := range []int{0, 2} {
		ch := make(chan alert.Finding, 1)
		ch <- alert.Finding{}
		m := afAlgAlerts(ch)
		ev := kmitigation.Event{Verdict: kmitigation.VerdictRefused, UID: 1001, Exe: "/bin/first"}
		m.handle(ev)
		ev.Exe = "/bin/repeat"
		for range repeats {
			m.handle(ev)
		}
		<-ch
		m.flush(true)
		if len(ch) != 1 {
			t.Fatalf("%d repeats: missing final finding", repeats)
		}
		f := <-ch
		if !strings.Contains(f.Details, "/bin/first") {
			t.Errorf("%d repeats: missing first event: %q", repeats, f.Details)
		}
		if repeats > 0 && (!strings.Contains(f.Details, "/bin/repeat") || !strings.Contains(f.Message, "2 more")) {
			t.Errorf("missing repeats: %+v", f)
		}
	}
}

// A full channel on the first attempt must not silence an entire window.
// Recover the original evidence even if the caller has stopped retrying.
func TestAFAlgWindowRecoversFirstFindingAfterBackpressure(t *testing.T) {
	ch := make(chan alert.Finding, 1)
	tracker := queuehealth.New(cap(ch), time.Minute)
	t.Cleanup(alert.RegisterQueue(ch, tracker))
	ch <- alert.Finding{}
	m := afAlgAlerts(ch)
	ev := kmitigation.Event{Verdict: kmitigation.VerdictRefused, UID: 1001, Exe: "/bin/first"}
	m.handle(ev)
	ev.Exe = "/bin/repeat"
	m.handle(ev)
	m.flush(false)
	<-ch
	m.flush(false)
	if len(ch) != 1 {
		t.Fatal("first finding missing after the queue drained")
	}
	first := <-ch
	if !strings.HasSuffix(first.Message, "exe=/bin/first") {
		t.Fatalf("recovered finding = %q", first.Message)
	}
	m.flush(false)
	m.flush(true)
	if len(ch) != 1 {
		t.Fatalf("got %d further findings, want one summary", len(ch))
	}
	summary := <-ch
	if !strings.Contains(summary.Message, "1 more") || !strings.Contains(summary.Details, "/bin/repeat") {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	alert.FinishQueued([]alert.Finding{first, summary})
	if status := tracker.Snapshot(time.Now()); status.DroppedTotal != 0 || status.Depth != 0 || status.InFlight != 0 {
		t.Fatalf("queue accounting after recovery: %+v", status)
	}
}
