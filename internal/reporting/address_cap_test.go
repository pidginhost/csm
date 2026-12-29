package reporting

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// capCollector refuses every address outside known the way a collector does
// once a node has used its daily allowance of new ones.
func capCollector(t *testing.T, known map[string]bool, scope string, wait *string) (*Spooler, *[]string) {
	t.Helper()
	sp := retryTestSpooler(t, []string{"db"}, nil)
	var sent []string
	sp.sender = NewSender(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		ip := strings.Split(string(body), `"`)[3]
		sent = append(sent, ip)
		resp := &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}
		if !known[ip] {
			resp.StatusCode = http.StatusTooManyRequests
			resp.Header.Set("Retry-After", *wait)
			if scope != "" {
				resp.Header.Set(RetryScopeHeader, scope)
			}
		}
		return resp, nil
	})}, time.Now)
	return sp, &sent
}

func enqueueAll(t *testing.T, sp *Spooler, ips ...string) {
	t.Helper()
	for _, ip := range ips {
		if err := sp.Enqueue(Report{IP: ip, Class: ClassBruteforce}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSpoolerSendsKnownAddressesPastTheCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wait := "7200"
		known := map[string]bool{"192.0.2.1": true, "192.0.2.4": true}
		sp, sent := capCollector(t, known, RetryScopeAddress, &wait)
		var logs []string
		sp.logf = func(format string, _ ...any) { logs = append(logs, format) }
		enqueueAll(t, sp, "192.0.2.2", "192.0.2.1", "192.0.2.3", "192.0.2.4", "192.0.2.2")
		if next := sp.DrainOnce(context.Background()); next != time.Minute {
			t.Errorf("next pass in %v, want 1m", next)
		}
		if want := []string{"192.0.2.2", "192.0.2.1", "192.0.2.3", "192.0.2.4"}; !slices.Equal(*sent, want) {
			t.Fatalf("sent %v, want %v", *sent, want)
		}
		if got := sp.spool.Len(); got != 3 {
			t.Fatalf("%d reports queued, want the 3 of new addresses", got)
		}
		if got := sp.spool.QueueStatuses(time.Now())["spool"]; got.Reason != "delivery_failed" || got.DroppedTotal != 0 {
			t.Errorf("queue health hides the waiting reports: %+v", got)
		}
		if len(logs) != 1 {
			t.Errorf("logged %d lines, want 1: %q", len(logs), logs)
		}

		// A refused address is not tried again before the cap resets, past
		// the one-hour limit on ordinary waits too.
		*sent = nil
		for range 119 {
			time.Sleep(time.Minute)
			sp.DrainOnce(context.Background())
		}
		if len(*sent) != 0 || len(logs) != 1 {
			t.Fatalf("while capped: sent %v, logs %q", *sent, logs)
		}
		enqueueAll(t, sp, "192.0.2.4")
		sp.DrainOnce(context.Background())
		if !slices.Equal(*sent, []string{"192.0.2.4"}) {
			t.Fatalf("while capped: sent %v, want the known address", *sent)
		}

		known["192.0.2.2"], known["192.0.2.3"] = true, true
		*sent = nil
		time.Sleep(time.Minute)
		sp.DrainOnce(context.Background())
		if want := []string{"192.0.2.2", "192.0.2.3", "192.0.2.2"}; !slices.Equal(*sent, want) || sp.spool.Len() != 0 {
			t.Fatalf("after the cap: sent %v with %d left, want %v", *sent, sp.spool.Len(), want)
		}
	})
}

// Without the header, or without a usable wait, a 429 pauses the target.
func TestSpoolerPausesOnAnOrdinaryThrottle(t *testing.T) {
	for name, tc := range map[string]struct{ scope, wait string }{
		"no scope":      {"", "7200"},
		"unknown scope": {"node", "7200"},
		"no wait":       {RetryScopeAddress, ""},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sp, sent := capCollector(t, map[string]bool{"192.0.2.1": true}, tc.scope, &tc.wait)
				enqueueAll(t, sp, "192.0.2.2", "192.0.2.1")
				sp.DrainOnce(context.Background())
				if !slices.Equal(*sent, []string{"192.0.2.2"}) {
					t.Fatalf("sent %v, want the pass to stop at the refusal", *sent)
				}
			})
		})
	}
}

func TestSpoolerBoundsTheAddressWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wait := "999999999"
		sp, sent := capCollector(t, nil, RetryScopeAddress, &wait)
		enqueueAll(t, sp, "192.0.2.2")
		sp.DrainOnce(context.Background())
		time.Sleep(24 * time.Hour)
		sp.DrainOnce(context.Background())
		if len(*sent) != 2 {
			t.Fatalf("sent %d times in a day, want a second try after 24 hours", len(*sent))
		}
	})
}
