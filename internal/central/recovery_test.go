package central

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/centralproto"
	"github.com/pidginhost/csm/internal/store"
)

func TestCycleRetriesStateDuringDiscoveryOutage(t *testing.T) {
	f := newFakeCentral(t)
	c, st := heldClient(t, f)
	p := discoveryPayload(t0.Add(-time.Hour), f.listURL())
	p["root_revocations"] = []any{revocationOfRootA()}
	f.setDiscovery(reply{body: discoveryFile(p, "root-b")})
	st.setFailPuts(true)
	if err := c.refreshDiscovery(t.Context()); !errors.Is(err, errPutFailed) || c.Status().Acting {
		t.Fatalf("revocation during write failure: %v, %+v", err, c.Status())
	}
	st.setFailPuts(false)
	f.setDiscovery(reply{status: http.StatusServiceUnavailable})
	f.setLists(reply{status: http.StatusServiceUnavailable})
	if _, err := c.Cycle(t.Context()); !errors.Is(err, ErrBadStatus) {
		t.Fatalf("outage: %v", err)
	}
	restarted := mustNew(t, c.cfg)
	if restarted.trust.RootTrusted(id("root-a")) || restarted.discovery == nil ||
		restarted.discovery.Root.RootKeyID != id("root-b") || restarted.Status().Reason != ReasonNoList {
		t.Fatalf("lost recovered trust state on restart: %+v", restarted.Status())
	}
}

func TestCycleRetriesListAfterNotModified(t *testing.T) {
	c, f := servingClient(t, diffReply(7, 8, nil, nil))
	st := c.cfg.Store.(*memStore)
	st.setFailPuts(true)
	if _, err := c.Cycle(t.Context()); !errors.Is(err, errPutFailed) {
		t.Fatal(err)
	}
	st.setFailPuts(false)
	f.setLists(reply{status: http.StatusNotModified})
	if _, err := c.Cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if v := mustNew(t, c.cfg).Status().ListVersion; v != 8 {
		t.Fatalf("restarted at version %d", v)
	}
}

func TestRetainedDiscoveryUsesSurvivingSignature(t *testing.T) {
	f := newFakeCentral(t)
	st := seeded(t)
	st.vals[keyDiscovery] = discoveryFile(discoveryPayload(t0, f.listURL()), "root-a", "root-b")
	c := mustNew(t, testConfig(st, newClock(testNow), f.discoveryURL()))
	p := discoveryPayload(t0.Add(-time.Hour), f.listURL())
	p["root_revocations"] = []any{revocationOfRootA()}
	f.setDiscovery(reply{body: discoveryFile(p, "root-a")})
	if err := c.refreshDiscovery(t.Context()); !errors.Is(err, centralproto.ErrUntrusted) {
		t.Fatal(err)
	}
	if c.discovery == nil || !c.discovery.IssuedAt.Equal(t0) || c.discovery.Root.RootKeyID != id("root-b") {
		t.Fatal("retained discovery does not identify its surviving signer")
	}
}

func TestMalformedSignedDiffRecoversOnce(t *testing.T) {
	bad := diffPayload(7, 8, t0, nil, nil)
	delete(bad, "format")
	c, f := servingClient(t, reply{body: listFile(bad, centralproto.TypeDiff, "root-a", "sig-1")}, snapshotReply(9, t0))
	if _, err := c.Cycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	r := f.requests("/v2/list")
	if len(r) != 2 || since(t, r[0]) != "7" || since(t, r[1]) != "" || c.Status().ListVersion != 9 {
		t.Fatal("malformed diff did not recover with a full snapshot")
	}
}

func TestSnapshotRequestRefusesIncrementalResponses(t *testing.T) {
	for name, next := range map[string]reply{"diff": diffReply(7, 8, nil, nil), "unchanged": {status: http.StatusNotModified}} {
		t.Run(name, func(t *testing.T) {
			c, f := servingClient(t, diffReply(6, 8, nil, nil), next)
			if _, err := c.Cycle(t.Context()); err == nil {
				t.Fatal("accepted incremental response on snapshot retry")
			}
			r := f.requests("/v2/list")
			if len(r) != 2 || since(t, r[1]) != "" || c.Status().ListVersion != 7 {
				t.Fatal("snapshot retry looped or changed the held list")
			}
		})
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestPullUsesReceiptTime(t *testing.T) {
	for _, tc := range []struct {
		name           string
		depart, arrive time.Time
		version        int
		wantErr        error
	}{
		{"certificate expires in transit", t0.AddDate(0, 0, 365), t0.AddDate(0, 0, 365).Add(time.Second), 7, centralproto.ErrUntrusted},
		{"held version expires in transit", t0.Add(48*time.Hour - time.Second), t0.Add(48 * time.Hour), 5, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clk := newClock(tc.depart)
			cfg := testConfig(seeded(t), clk, testDiscoveryURL)
			body := snapshotReply(5, tc.arrive).body
			cfg.HTTP = &http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
				clk.set(tc.arrive)
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body))}, nil
			})}
			c := mustNew(t, cfg)
			if _, err := c.pull(t.Context()); !errors.Is(err, tc.wantErr) || c.Status().ListVersion != int64(tc.version) {
				t.Fatalf("err %v, version %d", err, c.Status().ListVersion)
			}
		})
	}
}

func TestThrottleStatusPrecedesBody(t *testing.T) {
	c, _ := servingClient(t, reply{status: http.StatusTooManyRequests, header: map[string]string{"Retry-After": "600"}, body: []byte("busy")})
	old := maxListBytes
	maxListBytes = 1
	t.Cleanup(func() { maxListBytes = old })
	if delay, err := c.Cycle(t.Context()); !errors.Is(err, ErrBadStatus) || delay != 10*time.Minute {
		t.Fatalf("throttle delay %v, err %v", delay, err)
	}
}

func TestDiscoveryRevokesAnEarlierFileInHeldList(t *testing.T) {
	f := newFakeCentral(t)
	c, st := heldClient(t, f)
	rotated := diffPayload(7, 8, testNow, nil, nil)
	f.setLists(reply{body: listFile(rotated, centralproto.TypeDiff, "root-b", "sig-2")})
	if _, err := c.pull(t.Context()); err != nil {
		t.Fatal(err)
	}
	p := discoveryPayload(testNow, f.listURL())
	p["revoked_keys"] = []string{id("sig-1")}
	f.setDiscovery(reply{body: discoveryFile(p, "root-b")})
	f.setLists(reply{status: http.StatusServiceUnavailable})
	if _, err := c.Cycle(t.Context()); !errors.Is(err, ErrBadStatus) {
		t.Fatal(err)
	}
	r := f.requests("/v2/list")
	if len(r) != 2 || since(t, r[0]) != "7" || since(t, r[1]) != "" {
		t.Fatal("revocation of the base snapshot did not request a full list")
	}
	if _, ok := c.Lookup("192.0.2.1"); ok || c.Status().Reason != ReasonNoList || st.get(keyList) != nil {
		t.Fatal("list still active after revocation of its base snapshot")
	}
}

type stalledStore struct {
	Store
	saving  chan struct{}
	release chan struct{}
}

func (s *stalledStore) UpdateCentralState(u store.CentralUpdate) error {
	close(s.saving)
	<-s.release
	return s.Store.UpdateCentralState(u)
}

func TestReadersSeeRevocationWhileStoreIsBlocked(t *testing.T) {
	f := newFakeCentral(t)
	c, st := heldClient(t, f)
	blocked := &stalledStore{Store: st, saving: make(chan struct{}), release: make(chan struct{})}
	c.cfg.Store = blocked
	p := discoveryPayload(testNow, f.listURL())
	p["root_revocations"] = []any{revocationOfRootA()}
	f.setDiscovery(reply{body: discoveryFile(p, "root-a")})
	done := make(chan error, 1)
	go func() { done <- c.refreshDiscovery(t.Context()) }()
	defer func() {
		close(blocked.release)
		if err := <-done; !errors.Is(err, centralproto.ErrUntrusted) {
			t.Errorf("discovery error %v", err)
		}
	}()
	select {
	case <-blocked.saving:
	case <-time.After(5 * time.Second):
		t.Fatal("revocation never reached the store")
	}
	result := make(chan bool, 1)
	go func() {
		_, found := c.Lookup("192.0.2.1")
		result <- !found && c.Status().Reason == ReasonNoDiscovery
	}()
	select {
	case safe := <-result:
		if !safe {
			t.Fatal("reader still uses the revoked state")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reader blocked on storage")
	}
}

func TestPullDoesNotRetryMalformedSnapshotsOrUntrustedDiffs(t *testing.T) {
	p := snapshotPayload(8, t0)
	delete(p, "version")
	for _, tc := range []struct {
		name string
		body []byte
		want error
	}{
		{"malformed snapshot", listFile(p, centralproto.TypeSnapshot, "root-a", "sig-1"), centralproto.ErrMalformed},
		{"untrusted diff", listFile(diffPayload(7, 8, t0, nil, nil), centralproto.TypeDiff, "root-x", "sig-1"), centralproto.ErrUntrusted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f := servingClient(t, reply{body: tc.body}, snapshotReply(9, t0))
			if _, err := c.Cycle(t.Context()); !errors.Is(err, tc.want) {
				t.Fatal(err)
			}
			if c.Status().ListVersion != 7 || len(f.requests("/v2/list")) != 1 {
				t.Fatal("retried a response without a verified diff")
			}
		})
	}
}

func TestPullLimitsGzipReturnedByTransport(t *testing.T) {
	body := snapshotReply(8, t0).body
	old := maxListBytes
	maxListBytes = int64(len(body))
	t.Cleanup(func() { maxListBytes = old })
	for _, tc := range []struct {
		name    string
		padding int
		want    error
		version int64
	}{
		{"at limit", 0, nil, 8},
		{"over limit", 1, ErrTooLarge, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var compressed bytes.Buffer
			zw := gzip.NewWriter(&compressed)
			if _, err := zw.Write(append(bytes.Clone(body), bytes.Repeat([]byte(" "), tc.padding)...)); err != nil {
				t.Fatal(err)
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			cfg := testConfig(seeded(t), newClock(testNow), testDiscoveryURL)
			cfg.HTTP = &http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Encoding": {"gzip"}}, Body: io.NopCloser(&compressed)}, nil
			})}
			c := mustNew(t, cfg)
			if _, err := c.pull(t.Context()); !errors.Is(err, tc.want) || c.Status().ListVersion != tc.version {
				t.Fatalf("gzip response: %v, version %d", err, c.Status().ListVersion)
			}
		})
	}
}
