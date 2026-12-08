package central

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestConcurrentCyclesDoNotOverlap(t *testing.T) {
	c, _ := servingClient(t, reply{status: http.StatusNotModified})
	var mu sync.Mutex
	inFlight, most := 0, 0
	c.cfg.HTTP = &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		inFlight++
		most = max(most, inFlight)
		mu.Unlock()
		defer func() {
			mu.Lock()
			inFlight--
			mu.Unlock()
		}()
		time.Sleep(2 * time.Millisecond)
		return http.DefaultTransport.RoundTrip(r)
	})}

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 5 {
				if _, err := c.Cycle(t.Context()); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if most != 1 {
		t.Fatalf("%d requests in flight at once; Cycle calls overlapped", most)
	}
}

func TestClampInterval(t *testing.T) {
	for in, want := range map[int64]time.Duration{
		0: 15 * time.Minute, 60: 15 * time.Minute, 900: 15 * time.Minute, 3600: time.Hour,
		21600: 6 * time.Hour, 21601: 6 * time.Hour, 9007199254740991: 6 * time.Hour,
	} {
		if got := clampInterval(in); got != want {
			t.Errorf("clampInterval(%d) = %v, want %v", in, got, want)
		}
	}
}

func TestNextBackoff(t *testing.T) {
	var got []time.Duration
	b := time.Duration(0)
	for range 7 {
		b = nextBackoff(b)
		got = append(got, b)
	}
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 30 * time.Minute, 30 * time.Minute}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("backoff sequence %v, want %v", got, want)
		}
	}
}

func TestJitterBounds(t *testing.T) {
	for range 1000 {
		if d := jitter(8 * time.Minute); d < 4*time.Minute || d > 8*time.Minute {
			t.Fatalf("jitter(8m) = %v", d)
		}
	}
	if d := jitter(0); d != 0 {
		t.Fatalf("jitter(0) = %v", d)
	}
}

func within(t *testing.T, d, lo, hi time.Duration) {
	t.Helper()
	if d < lo || d > hi {
		t.Fatalf("delay %v outside [%v, %v]", d, lo, hi)
	}
}

// servingClient is a held client whose fake serves the held discovery
// document again and the given list replies.
func servingClient(t *testing.T, lists ...reply) (*Client, *fakeCentral) {
	t.Helper()
	fake := newFakeCentral(t)
	c, st := heldClient(t, fake)
	fake.setDiscovery(reply{body: st.get(keyDiscovery)})
	fake.setLists(lists...)
	return c, fake
}

func TestCycleSuccessUsesPullInterval(t *testing.T) {
	c, _ := servingClient(t, diffReply(7, 8, nil, nil))
	d, err := c.Cycle(context.Background())
	if err != nil || d != time.Hour {
		t.Fatalf("Cycle = %v, %v", d, err)
	}
	if c.Status().ListVersion != 8 {
		t.Fatal("list not pulled")
	}
}

func TestCycleFailureBacksOff(t *testing.T) {
	c, fake := servingClient(t, reply{status: http.StatusInternalServerError})
	held := fake.discovery
	fake.setDiscovery(reply{status: http.StatusInternalServerError})
	bounds := [][2]time.Duration{{30 * time.Second, time.Minute}, {time.Minute, 2 * time.Minute}, {2 * time.Minute, 4 * time.Minute}}
	for _, b := range bounds {
		d, err := c.Cycle(context.Background())
		if !errors.Is(err, ErrBadStatus) {
			t.Fatalf("err = %v", err)
		}
		within(t, d, b[0], b[1])
	}
	fake.setDiscovery(held)
	fake.setLists(reply{status: http.StatusNotModified})
	if d, err := c.Cycle(context.Background()); err != nil || d != time.Hour {
		t.Fatalf("after recovery: %v, %v", d, err)
	}
	fake.setLists(reply{status: http.StatusInternalServerError})
	d, err := c.Cycle(context.Background())
	if err == nil {
		t.Fatal("failure not reported")
	}
	within(t, d, 30*time.Second, time.Minute)
}

func TestCycleHonoursRetryAfter(t *testing.T) {
	c, fake := servingClient(t, reply{status: http.StatusServiceUnavailable, header: map[string]string{"Retry-After": "600"}})
	if d, err := c.Cycle(context.Background()); !errors.Is(err, ErrBadStatus) || d < 600*time.Second {
		t.Fatalf("Retry-After 600: %v, %v", d, err)
	}
	fake.setLists(reply{status: http.StatusTooManyRequests, header: map[string]string{"Retry-After": "99999"}})
	if d, _ := c.Cycle(context.Background()); d != time.Hour {
		t.Fatalf("Retry-After 99999: %v, want 1h", d)
	}
}

func TestCycleNoFormat2SkipsPull(t *testing.T) {
	fake := newFakeCentral(t)
	p := discoveryPayload(t0, fake.listURL())
	p["formats"] = []any{map[string]any{"format": 3, "status": "current", "list_url": fake.URL + "/v3/list", "report_url": fake.URL + "/v3/report"}}
	fake.setDiscovery(reply{body: discoveryFile(p, "root-a")})
	c := mustNew(t, testConfig(newMemStore(), newClock(testNow), fake.discoveryURL()))

	d, err := c.Cycle(context.Background())
	if err != nil || d != time.Hour {
		t.Fatalf("Cycle = %v, %v", d, err)
	}
	if n := len(fake.requests("/v2/list")) + len(fake.requests("/v3/list")); n != 0 {
		t.Fatalf("%d list requests", n)
	}
	if s := c.Status(); s.Reason != ReasonNoFormat {
		t.Fatalf("status %+v", s)
	}
}

func TestCycleNoDiscoveryUsesBackoff(t *testing.T) {
	fake := newFakeCentral(t)
	fake.setDiscovery(reply{status: http.StatusForbidden})
	c := mustNew(t, testConfig(newMemStore(), newClock(testNow), fake.discoveryURL()))
	d, err := c.Cycle(context.Background())
	if !errors.Is(err, ErrBadStatus) {
		t.Fatalf("err = %v", err)
	}
	within(t, d, 30*time.Second, time.Minute)
	if len(fake.requests("/v2/list")) != 0 {
		t.Fatal("pulled with no discovery document")
	}
}
