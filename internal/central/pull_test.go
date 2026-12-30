package central

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/centralproto"
	"github.com/pidginhost/csm/internal/reporting"
)

func snapshotReply(version int, issued time.Time, entries ...any) reply {
	return reply{body: listFile(snapshotPayload(version, issued, entries...), centralproto.TypeSnapshot, "root-a", "sig-1")}
}

func diffReply(from, to int, added []any, removed []string) reply {
	return reply{body: listFile(diffPayload(from, to, t0.Add(time.Hour), added, removed), centralproto.TypeDiff, "root-a", "sig-1")}
}

func since(t *testing.T, r recorded) string {
	t.Helper()
	q, err := url.ParseQuery(r.query)
	if err != nil {
		t.Fatal(err)
	}
	return q.Get("since")
}

// checkEnvelope rebuilds the envelope from a recorded request and verifies
// it with the node key.
func checkEnvelope(t *testing.T, r recorded, host string) {
	t.Helper()
	for _, h := range []string{"X-CSM-Node", "X-CSM-Key", "X-CSM-Timestamp", "X-CSM-Nonce", "X-CSM-Signature"} {
		if vals := r.header.Values(h); len(vals) != 1 || vals[0] == "" {
			t.Fatalf("header %s = %q, want one non-empty value", h, vals)
		}
	}
	ts, err := strconv.ParseInt(r.header.Get("X-CSM-Timestamp"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(nil)
	e := centralproto.Envelope{
		Host: host, NodeID: r.header.Get("X-CSM-Node"), KeyID: r.header.Get("X-CSM-Key"),
		Method: r.method, Path: r.path, BodyHash: sum[:], Nonce: r.header.Get("X-CSM-Nonce"), Timestamp: ts,
	}
	canon, err := e.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	sigHex, ok := strings.CutPrefix(r.header.Get("X-CSM-Signature"), "ed25519=")
	sig, decErr := hex.DecodeString(sigHex)
	if !ok || decErr != nil || len(sigHex) != 128 {
		t.Fatalf("signature header %q", r.header.Get("X-CSM-Signature"))
	}
	if !ed25519.Verify(nodeKey.Public().(ed25519.PublicKey), canon, sig) {
		t.Fatal("envelope signature does not verify")
	}
	if e.NodeID != "n_000000000000000000000001" || e.KeyID != "k_000000000000000000000001" || ts != testNow.Unix() || len(e.Nonce) != 32 {
		t.Fatalf("envelope fields %+v", e)
	}
}

func TestPullSignsEnvelopeV2(t *testing.T) {
	fake := newFakeCentral(t)
	st := newMemStore()
	st.vals[keyDiscovery] = discoveryFile(discoveryPayload(t0, fake.listURL()), "root-a")
	c := mustNew(t, testConfig(st, newClock(testNow), fake.discoveryURL()))
	fake.setLists(snapshotReply(7, t0, entry("192.0.2.1", "spam")), reply{status: http.StatusNotModified})

	for range 2 {
		if _, err := c.pull(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	reqs := fake.requests("/v2/list")
	if len(reqs) != 2 {
		t.Fatalf("%d list requests", len(reqs))
	}
	if since(t, reqs[0]) != "" || since(t, reqs[1]) != "7" {
		t.Fatalf("since %q then %q, want none then 7", since(t, reqs[0]), since(t, reqs[1]))
	}
	endpoint, err := url.Parse(fake.listURL())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range reqs {
		checkEnvelope(t, r, endpoint.Hostname())
	}
	if reqs[0].header.Get("X-CSM-Nonce") == reqs[1].header.Get("X-CSM-Nonce") {
		t.Fatal("nonce reused")
	}
	if s := c.Status(); !s.Acting || s.ListVersion != 7 {
		t.Fatalf("status %+v", s)
	}
}

func TestPullSignsForListHost(t *testing.T) {
	fake := newFakeCentral(t)
	lists := newFakeCentral(t)
	const listURL = "https://rep.pidginhost.net/v2/list"
	st := newMemStore()
	st.vals[keyDiscovery] = discoveryFile(discoveryPayload(t0, listURL), "root-a")
	cfg := testConfig(st, newClock(testNow), fake.discoveryURL())
	cfg.HTTP = &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != listURL {
			return nil, errors.New("request sent to wrong list endpoint")
		}
		w := httptest.NewRecorder()
		lists.serve(w, r)
		return w.Result(), nil
	})}
	c := mustNew(t, cfg)
	lists.setLists(snapshotReply(7, t0))

	if _, err := c.pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(fake.requests("/v2/list")); n != 0 {
		t.Fatalf("discovery host got %d list requests", n)
	}
	reqs := lists.requests("/v2/list")
	if len(reqs) != 1 {
		t.Fatalf("list host got %d requests", len(reqs))
	}
	checkEnvelope(t, reqs[0], "rep.pidginhost.net")
}

func TestEnvelopeForURL(t *testing.T) {
	u, _ := url.Parse("https://REP.PidginHost.net:8443/v2/list?since=7")
	e, err := envelopeFor(u, "n_1", "k_1", testNow)
	if err != nil || e.Host != "rep.pidginhost.net" || e.Path != "/v2/list" || e.Method != http.MethodGet ||
		hex.EncodeToString(e.BodyHash) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" || e.Timestamp != testNow.Unix() {
		t.Fatalf("envelope %+v, %v", e, err)
	}
	u, _ = url.Parse("https://[2001:DB8::1]:8443/v2/list")
	if e, _ := envelopeFor(u, "n_1", "k_1", testNow); e.Host != "2001:db8::1" {
		t.Fatalf("IPv6 host %q", e.Host)
	}
}

func TestPullAppliesDiff(t *testing.T) {
	fake := newFakeCentral(t)
	c, st := heldClient(t, fake)
	fake.setLists(diffReply(7, 8, []any{entry("192.0.2.9", "bruteforce")}, []string{"192.0.2.1"}))

	if _, err := c.pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := c.Status(); s.ListVersion != 8 || len(c.list.Files) != 2 {
		t.Fatalf("status %+v, files %d", s, len(c.list.Files))
	}
	if _, ok := c.Lookup("192.0.2.9"); !ok {
		t.Fatal("added entry missing")
	}
	if _, ok := c.Lookup("192.0.2.1"); ok {
		t.Fatal("removed entry still held")
	}
	if !strings.Contains(string(st.get(keyList)), `"Version":8`) {
		t.Fatal("applied list not saved")
	}
}

func TestPullWebAttackDiffSurvivesRestart(t *testing.T) {
	fake := newFakeCentral(t)
	c, _ := heldClient(t, fake)

	// Fill the reader's class buffer exactly, then exceed it with a repeat.
	all := []string{"bruteforce", "php_relay", "credential_stuffing", "bad_asn_egress", "spam", "web_attack"}
	repeated := append([]string{"web_attack", "future_class"}, all...)
	p := diffPayload(7, 8, testNow, []any{
		entry("192.0.2.2", all...),
		entry("192.0.2.3", repeated...),
	}, nil)
	p["changed"] = []any{entry("192.0.2.1", "web_attack")}
	fake.setLists(reply{body: listFile(p, centralproto.TypeDiff, "root-a", "sig-1")})
	if _, err := c.pull(t.Context()); err != nil {
		t.Fatal(err)
	}

	want := map[string][]string{
		"192.0.2.1": {"web_attack"},
		"192.0.2.2": all,
		"192.0.2.3": append([]string{"web_attack"}, all...),
	}
	check := func(stage string, client *Client) {
		t.Helper()
		if got := client.Status().ListVersion; got != 8 {
			t.Fatalf("%s: version %d, want 8", stage, got)
		}
		if got := len(client.list.Entries); got != len(want) {
			t.Fatalf("%s: %d entries, want %d", stage, got, len(want))
		}
		for ip, classes := range want {
			if e, ok := client.Lookup(ip); !ok || !slices.Equal(e.Classes, classes) {
				t.Errorf("%s: lookup %s = %q, %t, want %q, true", stage, ip, e.Classes, ok, classes)
			}
		}
	}
	check("applied", c)
	check("restored", mustNew(t, c.cfg))
}

func TestPullVersionGapRepullsSnapshot(t *testing.T) {
	fake := newFakeCentral(t)
	c, _ := heldClient(t, fake)
	fake.setLists(diffReply(9, 10, nil, nil), snapshotReply(10, t0))
	var contexts []context.Context
	tr := c.cfg.HTTP.Transport
	c.cfg.HTTP.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		if len(contexts) > 0 && contexts[0].Err() != context.Canceled {
			t.Error("diff request context still active at snapshot retry")
		}
		contexts = append(contexts, r.Context())
		return tr.RoundTrip(r)
	})

	if _, err := c.pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	reqs := fake.requests("/v2/list")
	if len(reqs) != 2 || since(t, reqs[0]) != "7" || since(t, reqs[1]) != "" {
		t.Fatalf("requests %+v", reqs)
	}
	diffDeadline, diffOK := contexts[0].Deadline()
	snapshotDeadline, snapshotOK := contexts[1].Deadline()
	if !diffOK || !snapshotOK || !snapshotDeadline.After(diffDeadline) || contexts[1].Err() != context.Canceled {
		t.Fatal("snapshot retry did not get and release a fresh deadline")
	}
	if v := c.Status().ListVersion; v != 10 {
		t.Fatalf("version %d", v)
	}
}

func TestPullMalformedDiffRepullsSnapshot(t *testing.T) {
	fake := newFakeCentral(t)
	c, _ := heldClient(t, fake)
	fake.setLists(diffReply(7, 8, nil, []string{"198.51.100.1"}), snapshotReply(8, t0))

	if _, err := c.pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	if v := c.Status().ListVersion; v != 8 || len(fake.requests("/v2/list")) != 2 {
		t.Fatalf("version %d after %d requests", v, len(fake.requests("/v2/list")))
	}
}

func TestPullKeepsHigherVersionWhileUnexpired(t *testing.T) {
	fake := newFakeCentral(t)
	clk := newClock(testNow)
	c, _ := heldClientAt(t, fake, clk)
	fake.setLists(snapshotReply(5, t0))

	if _, err := c.pull(context.Background()); !errors.Is(err, ErrOlderSnapshot) {
		t.Fatalf("older snapshot: %v", err)
	}
	if v := c.Status().ListVersion; v != 7 {
		t.Fatalf("version %d, want 7 kept", v)
	}
	clk.set(t0.Add(48 * time.Hour))
	if _, err := c.pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	reqs := fake.requests("/v2/list")
	if since(t, reqs[len(reqs)-1]) != "" {
		t.Fatal("since sent for an expired list")
	}
	if v := c.Status().ListVersion; v != 5 {
		t.Fatalf("version %d, want 5 after expiry", v)
	}
}

func TestCycleRefusesNonJWSBody(t *testing.T) {
	for _, body := range []string{"<html>", ""} {
		c, _ := servingClient(t, reply{body: []byte(body)})
		st := c.cfg.Store.(*memStore)
		held := string(st.get(keyList))
		delay, err := c.Cycle(context.Background())
		if !errors.Is(err, centralproto.ErrMalformed) {
			t.Fatalf("%q: err = %v, want malformed", body, err)
		}
		within(t, delay, 30*time.Second, time.Minute)
		if c.Status().ListVersion != 7 || string(st.get(keyList)) != held {
			t.Fatalf("%q: held list changed", body)
		}
	}
}

func TestPullGzip(t *testing.T) {
	fake := newFakeCentral(t)
	c, _ := heldClient(t, fake)
	var entries []any
	for i := range 200 {
		entries = append(entries, entry(fmt.Sprintf("192.0.2.%d", i), "spam"))
	}
	r := snapshotReply(8, t0, entries...)
	r.gzip = true
	fake.setLists(r)
	if _, err := c.pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	reqs := fake.requests("/v2/list")
	if !strings.Contains(reqs[0].header.Get("Accept-Encoding"), "gzip") || c.Status().ListVersion != 8 {
		t.Fatalf("gzip pull: accept %q, version %d", reqs[0].header.Get("Accept-Encoding"), c.Status().ListVersion)
	}

	old := maxListBytes
	maxListBytes = 1024
	t.Cleanup(func() { maxListBytes = old })
	r = snapshotReply(9, t0, entries...)
	r.gzip = true
	fake.setLists(r)
	if _, err := c.pull(context.Background()); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want too large", err)
	}
	if c.Status().ListVersion != 8 {
		t.Fatal("held list changed by an oversize body")
	}
}

func TestPullStatusCodes(t *testing.T) {
	fake := newFakeCentral(t)
	c, _ := heldClient(t, fake)

	fake.setLists(reply{status: http.StatusNotModified})
	if _, err := c.pull(context.Background()); err != nil || c.Status().ListVersion != 7 {
		t.Fatalf("304: %v, version %d", err, c.Status().ListVersion)
	}
	fake.setLists(reply{status: http.StatusUnauthorized})
	if _, err := c.pull(context.Background()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("401: %v", err)
	}
	fake.setLists(reply{status: http.StatusServiceUnavailable, header: map[string]string{"Retry-After": "120"}})
	if wait, err := c.pull(context.Background()); !errors.Is(err, ErrBadStatus) || wait != 120*time.Second {
		t.Fatalf("503: %v, %v", wait, err)
	}
	fake.setLists(reply{status: http.StatusTooManyRequests, header: map[string]string{"Retry-After": "30"}})
	if wait, err := c.pull(context.Background()); !errors.Is(err, ErrBadStatus) || wait != 30*time.Second {
		t.Fatalf("429: %v, %v", wait, err)
	}
	fake.setLists(reply{status: http.StatusTeapot})
	if _, err := c.pull(context.Background()); !errors.Is(err, ErrBadStatus) {
		t.Fatalf("418: %v", err)
	}

	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	defer other.Close()
	fake.setLists(reply{status: http.StatusFound, header: map[string]string{"Location": other.URL + "/v2/list"}})
	if _, err := c.pull(context.Background()); !errors.Is(err, ErrBadStatus) || hits.Load() != 0 {
		t.Fatalf("302: %v, %d hits", err, hits.Load())
	}
	if c.Status().ListVersion != 7 {
		t.Fatal("held list changed by a refused answer")
	}
}

// refusedAt answers the next pull with a 401 dated at, or without Date.
func refusedAt(fake *fakeCentral, date string) {
	fake.setLists(reply{status: http.StatusUnauthorized, header: map[string]string{"Date": date}})
}

func TestPull401WithSkewedDateReportsSkew(t *testing.T) {
	fake := newFakeCentral(t)
	c, _ := heldClient(t, fake)
	future, past := testNow.AddDate(500, 0, 0), testNow.AddDate(-500, 0, 0)
	for _, tc := range []struct {
		date, want string
	}{
		{testNow.Add(10 * time.Minute).Format(http.TimeFormat), "10m0s behind the response Date"},
		{testNow.Add(-time.Minute).In(time.FixedZone("GMT", 0)).Format(time.RFC850), "1m0s ahead of the response Date"},
		{testNow.Add(302 * time.Second).Format(time.ANSIC), "5m2s behind the response Date"},
		{future.Format(http.TimeFormat), "behind the response Date " + future.Format(time.RFC3339)},
		{past.Format(http.TimeFormat), "ahead of the response Date " + past.Format(time.RFC3339)},
	} {
		refusedAt(fake, tc.date)
		_, err := c.pull(context.Background())
		if !errors.Is(err, ErrClockSkew) || !errors.Is(err, ErrUnauthorized) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Date %q: got %v, want a refusal reporting %q", tc.date, err, tc.want)
		}
	}
}

func TestPull401UsesReceiptClockAndUnambiguousDate(t *testing.T) {
	date := testNow.Add(6 * time.Minute).Format(http.TimeFormat)
	for _, dates := range [][]string{{date}, {testNow.Format(http.TimeFormat), date}} {
		clk := newClock(testNow)
		cfg := testConfig(seeded(t), clk, testDiscoveryURL)
		cfg.HTTP = &http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
			clk.set(testNow.Add(6 * time.Minute))
			return &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{"Date": dates}, Body: http.NoBody}, nil
		})}
		c := mustNew(t, cfg)
		_, err := c.pull(t.Context())
		if !errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrClockSkew) {
			t.Errorf("Date %q: got %v, want a plain refusal", dates, err)
		}
	}
}

func TestPull401InsideWindowIsUnauthorized(t *testing.T) {
	fake := newFakeCentral(t)
	c, _ := heldClient(t, fake)
	for name, at := range map[string]time.Time{
		"same second":           testNow,
		"node 5 minutes behind": testNow.Add(5 * time.Minute),
		"node 30 seconds ahead": testNow.Add(-30 * time.Second),
		"node 4 minutes behind": testNow.Add(4 * time.Minute),
		"node 20 seconds ahead": testNow.Add(-20 * time.Second),
		// Date has 1 s resolution: one more second is not proof.
		"node 5m1s behind": testNow.Add(5*time.Minute + time.Second),
		"node 31s ahead":   testNow.Add(-31 * time.Second),
	} {
		refusedAt(fake, at.Format(http.TimeFormat))
		_, err := c.pull(context.Background())
		if !errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrClockSkew) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPull401WithoutDateIsUnauthorized(t *testing.T) {
	fake := newFakeCentral(t)
	c, _ := heldClient(t, fake)
	for name, date := range map[string]string{"missing": "", "garbage": "yesterday"} {
		refusedAt(fake, date)
		_, err := c.pull(context.Background())
		if !errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrClockSkew) {
			t.Errorf("%s Date: %v", name, err)
		}
	}
}

type countingTransport struct{ calls atomic.Int32 }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return nil, errors.New("no network in this test")
}

func TestPullRefusesInsecureListURL(t *testing.T) {
	st := newMemStore()
	st.vals[keyDiscovery] = discoveryFile(discoveryPayload(t0, "http://203.0.113.10/v2/list"), "root-a")
	rt := &countingTransport{}
	cfg := testConfig(st, newClock(testNow), testDiscoveryURL)
	cfg.HTTP = &http.Client{Transport: rt}
	c := mustNew(t, cfg)
	if _, err := c.pull(context.Background()); !errors.Is(err, reporting.ErrInsecureURL) {
		t.Fatalf("err = %v, want insecure URL", err)
	}
	if rt.calls.Load() != 0 {
		t.Fatal("dialled an insecure list URL")
	}
}

func TestPullKeepsOtherQueryParameters(t *testing.T) {
	fake := newFakeCentral(t)
	st := newMemStore()
	st.vals[keyDiscovery] = discoveryFile(discoveryPayload(t0, fake.listURL()+"?tier=a&since=99"), "root-a")
	c := mustNew(t, testConfig(st, newClock(testNow), fake.discoveryURL()))
	fake.setLists(snapshotReply(7, t0))
	if _, err := c.pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	q, _ := url.ParseQuery(fake.requests("/v2/list")[0].query)
	if q.Get("tier") != "a" || q.Has("since") {
		t.Fatalf("query %v", q)
	}
}

// lowerTimeouts sets the request timeouts for one test.
func lowerTimeouts(t *testing.T, header, discovery, list time.Duration) {
	t.Helper()
	oldH, oldD, oldL := headerTimeout, discoveryTimeout, listTimeout
	headerTimeout, discoveryTimeout, listTimeout = header, discovery, list
	t.Cleanup(func() { headerTimeout, discoveryTimeout, listTimeout = oldH, oldD, oldL })
}

func isTimeout(err error) bool {
	var ne interface{ Timeout() bool }
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()
}

// A large list on a slow link takes as long as its own deadline allows; the
// header timeout covers only the wait for headers.
func TestPullAllowsSlowListBody(t *testing.T) {
	lowerTimeouts(t, 100*time.Millisecond, 2*time.Second, 2*time.Second)
	fake := newFakeCentral(t)
	c, _ := heldClient(t, fake)
	slow := diffReply(7, 8, nil, nil)
	slow.trickle = 300 * time.Millisecond
	fake.setLists(slow)
	if _, err := c.pull(context.Background()); err != nil || c.Status().ListVersion != 8 {
		t.Fatalf("slow body: %v, version %d", err, c.Status().ListVersion)
	}
}

func TestPullStopsAtListDeadline(t *testing.T) {
	lowerTimeouts(t, 100*time.Millisecond, 2*time.Second, 100*time.Millisecond)
	fake := newFakeCentral(t)
	c, _ := heldClient(t, fake)
	var receivedGzip bool
	c.cfg.HTTP = &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		// Request gzip explicitly so do reads the compressed stream itself.
		wire := r.Clone(r.Context())
		wire.Header.Set("Accept-Encoding", "gzip")
		resp, err := http.DefaultTransport.RoundTrip(wire)
		if err == nil {
			receivedGzip = resp.Header.Get("Content-Encoding") == "gzip"
		}
		return resp, err
	})}
	slow := diffReply(7, 8, nil, nil)
	slow.gzip = true
	slow.trickle = 300 * time.Millisecond
	fake.setLists(slow)
	if _, err := c.pull(context.Background()); !isTimeout(err) || !receivedGzip || c.Status().ListVersion != 7 {
		t.Fatalf("past the list deadline: %v, gzip headers received %t, version %d", err, receivedGzip, c.Status().ListVersion)
	}
}

func TestDiscoveryStopsAtDeadline(t *testing.T) {
	lowerTimeouts(t, 2*time.Second, 100*time.Millisecond, 2*time.Second)
	fake := newFakeCentral(t)
	c, st := heldClient(t, fake)
	c.cfg.HTTP = &http.Client{}
	fake.setDiscovery(reply{body: st.get(keyDiscovery), trickle: 300 * time.Millisecond})
	if err := c.refreshDiscovery(context.Background()); !isTimeout(err) {
		t.Fatalf("past the discovery deadline: %v", err)
	}
}

func TestDefaultClientTimesOutStalledHeader(t *testing.T) {
	lowerTimeouts(t, 100*time.Millisecond, 2*time.Second, 2*time.Second)
	fake := newFakeCentral(t)
	c, _ := heldClient(t, fake)
	stalled := diffReply(7, 8, nil, nil)
	stalled.wait = 300 * time.Millisecond
	fake.setLists(stalled)
	if _, err := c.pull(context.Background()); !isTimeout(err) {
		t.Fatalf("stalled headers: %v", err)
	}
}
