package reporting

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	bolt "go.etcd.io/bbolt"
)

// capCollector refuses every address outside known the way a collector does
// once a node has used its daily allowance of new ones.
func capCollector(t *testing.T, known map[string]bool, scope string, wait *string) (*Spooler, *[]string) {
	t.Helper()
	sp := retryTestSpooler(t, []string{"db"}, nil)
	var sent []string
	sp.sender = NewSender(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var report Report
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			return nil, err
		}
		ip := report.IP
		sent = append(sent, ip)
		resp := &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}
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

func reopenCollector(t *testing.T, sp *Spooler, capacity int) *Spooler {
	t.Helper()
	path := sp.spool.db.Path()
	if err := sp.spool.Close(); err != nil {
		t.Fatal(err)
	}
	queue, err := NewSpool(path, "reports", capacity)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = queue.Close() })
	return NewSpooler(queue, sp.sender, []Target{sp.targets["db"]}, time.Minute)
}

func cancelAfterReply(t *testing.T, sp *Spooler) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	transport := sp.sender.client.Transport
	sp.sender.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp, err := transport.RoundTrip(r)
		cancel()
		return resp, err
	})
	return ctx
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
		time.Sleep(24*time.Hour - time.Second)
		if got := sp.DrainOnce(context.Background()); got != time.Second || len(*sent) != 1 {
			t.Fatalf("sent %v before the cap reset, next retry in %v, want 1s", *sent, got)
		}
		time.Sleep(time.Second)
		sp.DrainOnce(context.Background())
		if len(*sent) != 2 {
			t.Fatalf("sent %d times in a day, want a second try after 24 hours", len(*sent))
		}
	})
}

func TestSpoolerHoldsEachAddressUntilItsOwnDeadline(t *testing.T) {
	const early, late = "192.0.2.1", "192.0.2.2"
	for _, tc := range []struct{ first, second, firstWait, secondWait string }{
		{early, late, "15", "85"},
		{late, early, "90", "10"},
	} {
		t.Run(tc.first, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				known := make(map[string]bool)
				wait := tc.firstWait
				sp, sent := capCollector(t, known, RetryScopeAddress, &wait)
				enqueueAll(t, sp, tc.first)
				sp.DrainOnce(context.Background())
				time.Sleep(5 * time.Second)
				wait = tc.secondWait
				enqueueAll(t, sp, tc.second)
				if next := sp.DrainOnce(context.Background()); next != 10*time.Second {
					t.Errorf("next pass in %v, want the first deadline in 10s", next)
				}
				known[early], known[late] = true, true
				time.Sleep(10 * time.Second)
				sp.DrainOnce(context.Background())
				if want := []string{tc.first, tc.second, early}; !slices.Equal(*sent, want) || sp.spool.Len() != 1 {
					t.Fatalf("first deadline: sent %v, want %v with one left", *sent, want)
				}
				time.Sleep(75 * time.Second)
				sp.DrainOnce(context.Background())
				if want := []string{tc.first, tc.second, early, late}; !slices.Equal(*sent, want) || sp.spool.Len() != 0 {
					t.Fatalf("last deadline: sent %v, want %v with none left", *sent, want)
				}
			})
		})
	}
}

func TestSpoolerRestoresAddressHolds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const held, other = "192.0.2.1", "192.0.2.2"
		known := map[string]bool{other: true}
		wait := time.Now().Add(2 * time.Hour).UTC().Format(http.TimeFormat)
		sp, sent := capCollector(t, known, RetryScopeAddress, &wait)
		enqueueAll(t, sp, held, held)
		sp.DrainOnce(context.Background())
		time.Sleep(time.Hour)
		sp = reopenCollector(t, sp, 100)
		known[held] = true
		enqueueAll(t, sp, held, other)
		sp.DrainOnce(context.Background())
		if !slices.Equal(*sent, []string{held, other}) || sp.spool.Len() != 3 {
			t.Fatalf("during hold: sent %v, want only the initial attempt and the other address", *sent)
		}
		time.Sleep(time.Hour)
		sp.DrainOnce(context.Background())
		if !slices.Equal(*sent, []string{held, other, held, held, held}) || sp.spool.Len() != 0 {
			t.Fatalf("after hold: sent %v, want all three retained reports delivered", *sent)
		}
	})
}

func TestSpoolerDropsHeldReportsForRemovedTargets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wait := "3600"
		sp, sent := capCollector(t, nil, RetryScopeAddress, &wait)
		enqueueAll(t, sp, "192.0.2.1")
		sp.DrainOnce(t.Context())
		sp = NewSpooler(sp.spool, sp.sender, nil, time.Minute)
		sp.DrainOnce(t.Context())
		if len(*sent) != 1 || sp.spool.Len() != 0 {
			t.Fatalf("removed target: sent %v, %d left", *sent, sp.spool.Len())
		}
	})
}

func TestSpoolerHoldExpiresDuringDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const held, other = "192.0.2.1", "192.0.2.2"
		wait := "1"
		sp, sent := capCollector(t, map[string]bool{other: true}, RetryScopeAddress, &wait)
		protected := false
		var checked []string
		sp.CheckProtection = func(r Report) Protection {
			checked = append(checked, r.IP)
			if r.IP == other {
				time.Sleep(2 * time.Second)
			}
			return ListProtection(protected && r.IP == held, true)
		}
		enqueueAll(t, sp, held, other, held)
		if next := sp.DrainOnce(t.Context()); next != 0 || !slices.Equal(*sent, []string{held, other}) || sp.spool.Len() != 2 {
			t.Fatalf("later report overtook the first or the retry was delayed: sent %v, next in %v", *sent, next)
		}
		protected = true
		sp.DrainOnce(t.Context())
		if !slices.Equal(checked, []string{held, other, held, held}) || len(*sent) != 2 || sp.spool.Len() != 0 {
			t.Fatalf("newly protected address: checked %v, sent %v, %d left", checked, *sent, sp.spool.Len())
		}
	})
}

func TestSpoolerStopsAfterAddressRefusalOnCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const held, other = "192.0.2.1", "192.0.2.2"
		wait := "7200"
		sp, sent := capCollector(t, map[string]bool{other: true}, RetryScopeAddress, &wait)
		ctx := cancelAfterReply(t, sp)
		var checked []string
		sp.CheckProtection = func(r Report) Protection {
			checked = append(checked, r.IP)
			return ProtectionClear
		}
		enqueueAll(t, sp, held, held, other)
		sp.DrainOnce(ctx)
		if !slices.Equal(*sent, []string{held}) || !slices.Equal(checked, []string{held}) {
			t.Fatalf("drain continued after cancellation: checked %v, sent %v", checked, *sent)
		}
		if got := sp.spool.QueueStatuses(time.Now())["spool"]; got.Depth != 3 || got.InFlight != 0 || got.DroppedTotal != 0 {
			t.Fatalf("shutdown lost work: %+v", got)
		}
		sp.DrainOnce(context.Background())
		if !slices.Equal(*sent, []string{held, other}) || !slices.Equal(checked, *sent) || sp.spool.Len() != 2 {
			t.Fatalf("resumed drain checked %v and sent %v, want only the other address after cancellation", checked, *sent)
		}
	})
}

// Shutdown stops delivery but still persists accepted work. That last
// enqueue can evict the only row that got an answer from the collector.
func TestAddressHoldSurvivesShutdownEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const held, other = "192.0.2.1", "192.0.2.2"
		wait := "90"
		sp, sent := capCollector(t, nil, RetryScopeAddress, &wait)
		sp = reopenCollector(t, sp, 2)
		ctx := cancelAfterReply(t, sp)
		enqueueAll(t, sp, held, held)
		sp.DrainOnce(ctx)
		enqueueAll(t, sp, other)
		sp = reopenCollector(t, sp, 2)
		if !slices.Equal(*sent, []string{held}) {
			t.Fatalf("sent %v before restart, want just the first attempt", *sent)
		}
		send := func(_ string, body []byte) error {
			var r Report
			if err := json.Unmarshal(body, &r); err != nil {
				return err
			}
			*sent = append(*sent, r.IP)
			return nil
		}
		n, err := sp.spool.Drain(send)
		if err != nil || n != 1 || !slices.Equal(*sent, []string{held, other}) {
			t.Fatalf("during hold: sent %v, delivered %d, error %v", *sent, n, err)
		}
		time.Sleep(90 * time.Second)
		n, err = sp.spool.Drain(send)
		if err != nil || n != 1 || !slices.Equal(*sent, []string{held, other, held}) || sp.spool.Len() != 0 {
			t.Fatalf("after hold: sent %v, delivered %d, error %v", *sent, n, err)
		}
	})
}

func TestSpoolerAddressHoldAndOrdinaryThrottleAreIndependent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const held, known, later = "192.0.2.1", "192.0.2.2", "192.0.2.3"
		sp := retryTestSpooler(t, []string{"central", "private"}, nil)
		var central, private []string
		sp.sender.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var report Report
			if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
				return nil, err
			}
			resp := &http.Response{StatusCode: http.StatusAccepted, Header: http.Header{}, Body: http.NoBody}
			if r.URL.Path == "/private" {
				private = append(private, report.IP)
				return resp, nil
			}
			central = append(central, report.IP)
			switch len(central) {
			case 1:
				resp.StatusCode = http.StatusTooManyRequests
				resp.Header.Set("X-CSM-Retry-Scope", "address")
				resp.Header.Set("Retry-After", "90")
			case 2:
				resp.StatusCode = http.StatusTooManyRequests
				resp.Header.Set("Retry-After", "1")
			}
			return resp, nil
		})
		enqueueAll(t, sp, held, known, held, later)
		if got := sp.DrainOnce(context.Background()); got != time.Second {
			t.Errorf("next retry in %v, want the ordinary 1s wait", got)
		}
		if !slices.Equal(private, []string{held, known, held, later}) || !slices.Equal(central, []string{held, known}) {
			t.Fatalf("private got %v, central got %v", private, central)
		}
		time.Sleep(time.Second)
		sp.DrainOnce(context.Background())
		if !slices.Equal(central, []string{held, known, known, later}) || sp.spool.Len() != 2 {
			t.Fatalf("ordinary retry sent %v, want both reports of the held address to wait", central)
		}
		time.Sleep(89 * time.Second)
		sp.DrainOnce(context.Background())
		if !slices.Equal(central, []string{held, known, known, later, held, held}) || len(private) != 4 || sp.spool.Len() != 0 {
			t.Fatalf("after hold: central got %v, private got %v, %d left", central, private, sp.spool.Len())
		}
	})
}

func TestSpoolerKeepsHoldWhenSavingItFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const held = "192.0.2.1"
		wait := "90"
		known := make(map[string]bool)
		sp, sent := capCollector(t, known, RetryScopeAddress, &wait)
		enqueueAll(t, sp, held)
		path := sp.spool.db.Path()
		transport := sp.sender.client.Transport
		sp.sender.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if err := sp.spool.db.Close(); err != nil {
				t.Fatal(err)
			}
			return transport.RoundTrip(r)
		})
		sp.DrainOnce(context.Background())
		if got := sp.spool.QueueStatuses(time.Now())["spool"]; got.Reason != "spool_io" || got.Depth != 1 || got.DroppedTotal != 0 {
			t.Fatalf("failed hold write: %+v", got)
		}
		db, err := bolt.Open(path, 0o600, nil)
		if err != nil {
			t.Fatal(err)
		}
		sp.spool.db = db
		sp.sender.client.Transport = transport
		known[held] = true
		time.Sleep(time.Minute)
		sp.DrainOnce(context.Background())
		if got := sp.spool.QueueStatuses(time.Now())["spool"]; len(*sent) != 1 || got.Reason != "delivery_failed" || got.Depth != 1 {
			t.Fatalf("recovered before deadline: sent %v, status %+v", *sent, got)
		}
		sp = reopenCollector(t, sp, 100)
		if next := sp.DrainOnce(context.Background()); next != 30*time.Second || len(*sent) != 1 {
			t.Fatalf("lost recovered deadline on restart: sent %v, next retry in %v", *sent, next)
		}
		time.Sleep(30 * time.Second)
		sp.DrainOnce(context.Background())
		if len(*sent) != 2 || sp.spool.Len() != 0 {
			t.Fatalf("after deadline: sent %v, %d left", *sent, sp.spool.Len())
		}
	})
}

// A replacement can arrive before the first drain after a restart. It must
// wait even if another restart follows before that drain.
func TestSpoolerHoldsNewReportWhenItEvictsTheFirst(t *testing.T) {
	for name, restart := range map[string]bool{"running": false, "between restarts": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const held = "192.0.2.1"
				wait := "90"
				known := make(map[string]bool)
				sp, sent := capCollector(t, known, RetryScopeAddress, &wait)
				sp = reopenCollector(t, sp, 1)
				enqueueAll(t, sp, held)
				sp.DrainOnce(context.Background())
				if restart {
					sp = reopenCollector(t, sp, 1)
				}
				enqueueAll(t, sp, held)
				if got := sp.spool.QueueStatuses(time.Now())["spool"]; got.DroppedTotal != 1 || got.Depth != 1 {
					t.Fatalf("first report was not evicted: %+v", got)
				}
				if restart {
					sp = reopenCollector(t, sp, 1)
				}
				known[held] = true
				time.Sleep(time.Minute)
				sp.DrainOnce(context.Background())
				if len(*sent) != 1 || sp.spool.Len() != 1 {
					t.Fatalf("replacement sent during hold: sent %v, %d left", *sent, sp.spool.Len())
				}
				time.Sleep(30 * time.Second)
				sp.DrainOnce(context.Background())
				if len(*sent) != 2 || sp.spool.Len() != 0 {
					t.Fatalf("after deadline: sent %v, %d left", *sent, sp.spool.Len())
				}
			})
		})
	}
}
