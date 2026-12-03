package daemon

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// unreachableRelay refuses connections on every test host, and as a loopback
// relay it gets the same plaintext retry a local MTA would.
const unreachableRelay = "127.0.0.1:1"

func emailFailureConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.Alerts.MaxPerHour = 10
	cfg.Alerts.Email.Enabled = true
	cfg.Alerts.Email.To = []string{"ops@example.com"}
	cfg.Alerts.Email.From = "csm@example.com"
	cfg.Alerts.Email.SMTP = unreachableRelay
	return cfg
}

func installEmailFailureHook(t *testing.T, d *Daemon) {
	t.Helper()
	alert.SetEmailFailureHook(d.noteEmailFailure)
	t.Cleanup(func() { alert.SetEmailFailureHook(nil) })
}

func takeEmailFailure(t *testing.T, d *Daemon) alert.Finding {
	t.Helper()
	if n := len(d.alertCh); n != 1 {
		t.Fatalf("alert channel holds %d findings, want one alert_email_failed", n)
	}
	f := <-d.alertCh
	if f.Check != "alert_email_failed" || f.Severity != alert.High || f.DedupKey != unreachableRelay ||
		!strings.Contains(f.Message, unreachableRelay) || !strings.Contains(f.Message, "smtp dial") {
		t.Fatalf("finding = %+v, want a High alert_email_failed naming the relay and the failure", f)
	}
	return f
}

func TestNoteEmailFailureRaisesOneFindingPerInterval(t *testing.T) {
	d := &Daemon{alertCh: make(chan alert.Finding, 4)}
	d.noteEmailFailure(unreachableRelay, errors.New("smtp dial 127.0.0.1:1: connection refused"))
	d.noteEmailFailure(unreachableRelay, errors.New("smtp dial 127.0.0.1:1: connection refused"))
	first := takeEmailFailure(t, d)

	d.lastEmailFailure = time.Now().Add(-emailFailureInterval)
	d.noteEmailFailure(unreachableRelay, errors.New("smtp dial 127.0.0.1:1: i/o timeout"))
	if again := takeEmailFailure(t, d); again.Key() != first.Key() || again.Fingerprint() != first.Fingerprint() {
		t.Fatalf("identity changed with the error text: %q/%q, want %q/%q", again.Key(), again.Fingerprint(), first.Key(), first.Fingerprint())
	}
}

func TestEmailFailureHookCoversDispatchAndDailySummary(t *testing.T) {
	useActiveConfig(t, nil)
	cfg := emailFailureConfig(t)
	d := &Daemon{alertCh: make(chan alert.Finding, 4)}
	installEmailFailureHook(t, d)

	if err := alert.Dispatch(cfg, []alert.Finding{{Severity: alert.Critical, Check: "check_panic", Message: "fixture panic"}}); err == nil {
		t.Fatal("dispatch through an unreachable relay succeeded")
	}
	takeEmailFailure(t, d)

	d.lastEmailFailure = time.Time{}
	email, _ := d.blockDigestSinks(cfg)
	if err := email("daily summary", "body"); err == nil {
		t.Fatal("daily summary through an unreachable relay succeeded")
	}
	takeEmailFailure(t, d)
}

// Reporting an outage must still reach history, the webhook and the event
// stream once, even when dispatch resumes after the reporting interval.
func TestEmailFailureFindingReachesOtherChannelsWithoutLooping(t *testing.T) {
	var mu sync.Mutex
	var posts []string
	webhook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		posts = append(posts, string(body))
		mu.Unlock()
	}))
	t.Cleanup(webhook.Close)
	failurePosts := func() int {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, p := range posts {
			if strings.Contains(p, "alert_email_failed") {
				n++
			}
		}
		return n
	}
	d := newTestDaemon(t)
	openStoreForTest(t)
	cfg := emailFailureConfig(t)
	cfg.Alerts.Webhook.Enabled = true
	cfg.Alerts.Webhook.Type = "generic"
	cfg.Alerts.Webhook.URL = webhook.URL
	useActiveConfig(t, cfg)
	previousBus := alert.FindingBus
	events := &scanJobDispatchObserver{}
	alert.FindingBus = events
	t.Cleanup(func() { alert.FindingBus = previousBus })
	installEmailFailureHook(t, d)

	d.dispatchBatch([]alert.Finding{{Severity: alert.Critical, Check: "check_panic", Message: "first fixture panic", Timestamp: time.Now()}})
	failure := takeEmailFailure(t, d)
	// A queued or replayed finding can outlive the rate limit.
	d.lastEmailFailure = time.Now().Add(-emailFailureInterval)
	eventsBefore := events.calls.Load()
	d.dispatchBatch([]alert.Finding{failure})
	if n := len(d.alertCh); n != 0 {
		t.Fatalf("dispatching the failure queued %d more findings", n)
	}
	if got := failurePosts(); got != 1 {
		t.Fatalf("webhook got the failure %d times, want 1", got)
	}
	if got := events.calls.Load() - eventsBefore; got != 1 {
		t.Fatalf("event stream got %d events for the failure, want 1", got)
	}

	// A later failure past the interval reports the same condition again.
	d.lastEmailFailure = time.Now().Add(-emailFailureInterval)
	d.dispatchBatch([]alert.Finding{{Severity: alert.Critical, Check: "check_panic", Message: "second fixture panic", Timestamp: time.Now()}})
	d.dispatchBatch([]alert.Finding{takeEmailFailure(t, d)})
	if n := len(d.alertCh); n != 0 {
		t.Fatalf("the repeat queued %d more findings", n)
	}
	if got := failurePosts(); got != 1 {
		t.Fatalf("webhook got the failure %d times within a day, want 1", got)
	}
	history, _ := d.store.ReadHistory(100, 0)
	n := 0
	for _, f := range history {
		if f.Check == "alert_email_failed" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("history holds %d alert_email_failed entries, want 1", n)
	}
}

// Admission can email a recovered response as soon as it starts, and the
// shutdown drain emails the last findings, so the receiver spans both.
func TestEmailFailureHookLifetime(t *testing.T) {
	source, err := os.ReadFile("daemon.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	at := func(call string) int {
		i := strings.Index(text, call)
		if i < 0 {
			t.Fatalf("missing lifecycle call %q", call)
		}
		return i
	}
	if at("alert.SetEmailFailureHook(d.noteEmailFailure)") > at("d.startAdmission()") {
		t.Fatal("admission can send email before its failures are reported")
	}
	if at("alert.SetEmailFailureHook(nil)") < at("d.flushPendingAlertsOnShutdown()") {
		t.Fatal("the failure receiver stops before the final drain")
	}
}

func TestEmailFailureRetriesWhenQueueHasSpace(t *testing.T) {
	d := &Daemon{alertCh: make(chan alert.Finding, 1)}
	d.alertCh <- alert.Finding{}
	done := make(chan struct{})
	go func() {
		d.noteEmailFailure(unreachableRelay, errors.New("smtp dial failed"))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("hook blocked on a full queue")
	}
	<-d.alertCh
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() { d.noteEmailFailure(unreachableRelay, errors.New("smtp dial failed")) })
	}
	wg.Wait()
	takeEmailFailure(t, d)
	if d.droppedAlerts != 1 {
		t.Errorf("drops=%d, want only the initial full queue", d.droppedAlerts)
	}
}
