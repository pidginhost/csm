package central

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/centralproto"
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
	return servingClientAt(t, newClock(testNow), lists...)
}

func servingClientAt(t *testing.T, clk *clock, lists ...reply) (*Client, *fakeCentral) {
	t.Helper()
	fake := newFakeCentral(t)
	c, st := heldClientAt(t, fake, clk)
	fake.setDiscovery(reply{body: st.get(keyDiscovery)})
	fake.setLists(lists...)
	return c, fake
}

func TestCycleSuccessUsesPullInterval(t *testing.T) {
	c, _ := servingClient(t, diffReply(7, 8, nil, nil))
	d, err := c.Cycle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	within(t, d, 54*time.Minute, time.Hour)
	if c.Status().ListVersion != 8 {
		t.Fatal("list not pulled")
	}
}

func TestJitterIntervalBounds(t *testing.T) {
	spread := false
	for range 1000 {
		d := jitterInterval(time.Hour)
		within(t, d, 54*time.Minute, time.Hour)
		spread = spread || d < 59*time.Minute
	}
	if !spread {
		t.Fatal("1000 draws for 1h never fell below 59m")
	}
	if d := jitterInterval(minPullInterval); d != minPullInterval {
		t.Fatalf("jitterInterval(15m) = %v", d)
	}
}

// A refused older snapshot keeps the held list and says so.
func TestCycleReportsOlderSnapshot(t *testing.T) {
	// The diff does not apply to the held version 7; the forced snapshot is 3.
	c, _ := servingClient(t, diffReply(5, 6, nil, nil), snapshotReply(3, t0))
	d, err := c.Cycle(context.Background())
	if !errors.Is(err, ErrOlderSnapshot) {
		t.Fatalf("err = %v", err)
	}
	within(t, d, 30*time.Second, time.Minute)
	if c.Status().ListVersion != 7 {
		t.Fatalf("held version %d, want 7", c.Status().ListVersion)
	}
}

func TestCycleRetriesFailedPullAfterIntervalShortens(t *testing.T) {
	clk := newClock(testNow)
	c, fake := servingClientAt(t, clk, reply{status: http.StatusNotModified})
	delay, err := c.Cycle(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	// The old deadline is just outside the new interval now, but will
	// be inside it when the retry wakes up.
	clk.set(testNow.Add(delay - minPullInterval - time.Second))
	p := discoveryPayload(t0.Add(time.Minute), fake.listURL())
	p["pull_interval"] = 900
	fake.setDiscovery(reply{body: discoveryFile(p, "root-a")})
	fake.setLists(diffReply(5, 6, nil, nil), snapshotReply(3, t0), snapshotReply(8, t0))
	retry, err := c.Cycle(t.Context())
	if !errors.Is(err, ErrOlderSnapshot) || c.Status().ListVersion != 7 {
		t.Fatalf("refused pull = %v, held version %d", err, c.Status().ListVersion)
	}
	within(t, retry, 30*time.Second, time.Minute)

	clk.set(clk.Now().Add(retry))
	delay, err = c.Cycle(t.Context())
	if err != nil || c.Status().ListVersion != 8 || delay != minPullInterval {
		t.Fatalf("retry = %v, %v, held version %d", delay, err, c.Status().ListVersion)
	}
}

func TestCycleSchedulesFromPullCompletion(t *testing.T) {
	for _, step := range []time.Duration{-time.Minute, time.Minute} {
		t.Run(step.String(), func(t *testing.T) {
			clk := newClock(testNow)
			c, fake := servingClientAt(t, clk, reply{status: http.StatusNotModified})
			c.cfg.HTTP = &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/v2/list" {
					clk.set(clk.Now().Add(step))
				}
				return http.DefaultTransport.RoundTrip(r)
			})}
			delay, err := c.Cycle(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			due := clk.Now().Add(delay)
			clk.set(due.Add(-time.Second))
			wait, err := c.Cycle(t.Context())
			if err != nil || wait != time.Second || len(fake.requests("/v2/list")) != 1 {
				t.Fatalf("one second before due: delay %v, err %v, pulls %d", wait, err, len(fake.requests("/v2/list")))
			}
			clk.set(due)
			if _, err := c.Cycle(t.Context()); err != nil || len(fake.requests("/v2/list")) != 2 {
				t.Fatalf("at deadline: err %v, pulls %d", err, len(fake.requests("/v2/list")))
			}
		})
	}
}

// A discovery outage retries discovery on the backoff but keeps list pulls
// on the pull interval.
func TestCycleDiscoveryOutageKeepsListCadence(t *testing.T) {
	clk := newClock(testNow)
	c, fake := servingClientAt(t, clk, snapshotReply(7, t0))
	fake.setDiscovery(reply{status: http.StatusInternalServerError})
	var pulls []time.Time
	for clk.Now().Before(testNow.Add(3 * time.Hour)) {
		before := len(fake.requests("/v2/list"))
		at := clk.Now()
		d, err := c.Cycle(context.Background())
		if !errors.Is(err, ErrBadStatus) || d <= 0 {
			t.Fatalf("Cycle = %v, %v", d, err)
		}
		if len(fake.requests("/v2/list")) > before {
			pulls = append(pulls, at)
		}
		clk.set(at.Add(d))
	}
	if len(pulls) < 3 || len(pulls) > 4 {
		t.Fatalf("%d list requests in 3h at a 1h interval", len(pulls))
	}
	for i := 1; i < len(pulls); i++ {
		within(t, pulls[i].Sub(pulls[i-1]), 54*time.Minute, time.Hour)
	}
}

// A list dropped mid-interval, or a shorter interval, is pulled at once.
func TestCyclePullsEarlyWhenDue(t *testing.T) {
	clk := newClock(testNow)
	c, fake := servingClientAt(t, clk, reply{status: http.StatusNotModified})
	if _, err := c.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	p := discoveryPayload(t0.Add(time.Minute), fake.listURL())
	p["pull_interval"] = 900
	fake.setDiscovery(reply{body: discoveryFile(p, "root-a")})
	clk.set(testNow.Add(20 * time.Minute))
	d, err := c.Cycle(context.Background())
	if err != nil || len(fake.requests("/v2/list")) != 2 {
		t.Fatalf("shorter interval: %d list requests, %v", len(fake.requests("/v2/list")), err)
	}
	within(t, d, 15*time.Minute, 15*time.Minute)

	c.mu.Lock()
	c.list = nil
	c.mu.Unlock()
	fake.setLists(snapshotReply(7, t0))
	if _, err := c.Cycle(context.Background()); err != nil || c.Status().ListVersion != 7 {
		t.Fatalf("dropped list not pulled at once: %v, %+v", err, c.Status())
	}
}

func TestCyclePullsAtHeldListExpiry(t *testing.T) {
	expiry := t0.Add(48 * time.Hour)
	clk := newClock(expiry.Add(-time.Minute))
	c, fake := servingClientAt(t, clk, reply{status: http.StatusNotModified}, snapshotReply(5, expiry))
	if _, err := c.Cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	clk.set(expiry)
	delay, err := c.Cycle(t.Context())
	requests := fake.requests("/v2/list")
	if err != nil || len(requests) != 2 || since(t, requests[1]) != "" || c.Status().ListVersion != 5 {
		t.Fatalf("at expiry: %v, %d pulls, version %d", err, len(requests), c.Status().ListVersion)
	}
	within(t, delay, 54*time.Minute, time.Hour)
}

func TestCycleBacksOffAfterDiscoveryIsDropped(t *testing.T) {
	clk := newClock(testNow)
	c, fake := servingClientAt(t, clk, reply{status: http.StatusNotModified})
	delay, err := c.Cycle(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	clk.set(testNow.Add(delay - time.Second))
	p := discoveryPayload(testNow, fake.listURL())
	p["root_revocations"] = []any{revocationOfRootA()}
	fake.setDiscovery(reply{body: discoveryFile(p, "root-a")})
	for _, backoff := range []time.Duration{time.Minute, 2 * time.Minute} {
		delay, err = c.Cycle(t.Context())
		if !errors.Is(err, centralproto.ErrUntrusted) || c.Status().Reason != ReasonNoDiscovery || len(fake.requests("/v2/list")) != 1 {
			t.Fatalf("revoked discovery: %v, status %+v, pulls %d", err, c.Status(), len(fake.requests("/v2/list")))
		}
		within(t, delay, backoff/2, backoff)
		clk.set(clk.Now().Add(delay))
	}
}

func TestCycleFailureBacksOff(t *testing.T) {
	clk := newClock(testNow)
	c, fake := servingClientAt(t, clk, reply{status: http.StatusInternalServerError})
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
	d, err := c.Cycle(context.Background())
	if err != nil {
		t.Fatalf("after recovery: %v", err)
	}
	within(t, d, 54*time.Minute, time.Hour)
	// The next pull is due once the returned delay has passed.
	clk.set(clk.Now().Add(d))
	fake.setLists(reply{status: http.StatusInternalServerError})
	d, err = c.Cycle(context.Background())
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
	if err != nil {
		t.Fatal(err)
	}
	within(t, d, 54*time.Minute, time.Hour)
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
