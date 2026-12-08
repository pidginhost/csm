package central

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/centralproto"
)

// heldClient is a client on a store holding a root-a discovery issued at t0
// and a version 7 list from a root-a cert, fetching from fake.
func heldClient(t *testing.T, fake *fakeCentral) (*Client, *memStore) {
	t.Helper()
	return heldClientAt(t, fake, newClock(testNow))
}

func heldClientAt(t *testing.T, fake *fakeCentral, clk *clock) (*Client, *memStore) {
	t.Helper()
	st := newMemStore()
	st.vals[keyDiscovery] = discoveryFile(discoveryPayload(t0, fake.listURL()), "root-a")
	st.vals[keyList] = heldList(t, snapshotPayload(7, t0, entry("192.0.2.1", "spam")))
	c := mustNew(t, testConfig(st, clk, fake.discoveryURL()))
	if !c.Status().Acting {
		t.Fatalf("held state not acting: %+v", c.Status())
	}
	return c, st
}

func revokedSaved(t *testing.T, st *memStore) []string {
	t.Helper()
	var ids []string
	if raw := st.get(keyRevokedRoots); raw != nil {
		if err := json.Unmarshal(raw, &ids); err != nil {
			t.Fatal(err)
		}
	}
	return ids
}

func TestDiscoveryRollbackRefused(t *testing.T) {
	fake := newFakeCentral(t)
	c, st := heldClient(t, fake)
	held := st.get(keyDiscovery)

	fake.setDiscovery(reply{body: discoveryFile(discoveryPayload(t0.Add(-time.Hour), fake.listURL()), "root-a")})
	if err := c.refreshDiscovery(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !c.discovery.IssuedAt.Equal(t0) || string(st.get(keyDiscovery)) != string(held) {
		t.Fatal("an older document replaced the held one")
	}

	newer := discoveryFile(discoveryPayload(t0.Add(time.Minute), fake.listURL()), "root-a")
	fake.setDiscovery(reply{body: newer})
	if err := c.refreshDiscovery(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !c.discovery.IssuedAt.Equal(t0.Add(time.Minute)) || string(st.get(keyDiscovery)) != string(newer) {
		t.Fatal("a newer document was not accepted and saved")
	}
}

func TestDiscoveryRevocationDropsHeldAndPersists(t *testing.T) {
	fake := newFakeCentral(t)
	c, st := heldClient(t, fake)
	p := discoveryPayload(t0.Add(-24*time.Hour), fake.listURL())
	p["root_revocations"] = []any{revocationOfRootA()}
	fake.setDiscovery(reply{body: discoveryFile(p, "root-b")})

	if err := c.refreshDiscovery(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.discovery == nil || c.discovery.Root.RootKeyID != id("root-b") {
		t.Fatalf("root-b document not accepted: %+v", c.discovery)
	}
	if c.list != nil || st.get(keyList) != nil {
		t.Fatal("list from a root-a cert kept after the revocation")
	}
	if !slices.Equal(revokedSaved(t, st), []string{id("root-a")}) {
		t.Fatalf("revoked_roots saved %v", revokedSaved(t, st))
	}

	c2 := mustNew(t, testConfig(st, newClock(testNow), fake.discoveryURL()))
	_, _, err := centralproto.OpenList(listFile(snapshotPayload(8, t0), centralproto.TypeSnapshot, "root-a", "sig-1"),
		[]string{centralproto.TypeSnapshot}, c2.trust, testNow)
	if !errors.Is(err, centralproto.ErrUntrusted) {
		t.Fatalf("root-a cert after restart: err = %v, want untrusted", err)
	}
	if c2.discovery == nil || c2.discovery.Root.RootKeyID != id("root-b") {
		t.Fatal("root-b document not kept across a restart")
	}
}

func TestRefusedDiscoveryStillRevokes(t *testing.T) {
	fake := newFakeCentral(t)
	c, st := heldClient(t, fake)
	p := discoveryPayload(t0.Add(time.Hour), fake.listURL())
	p["root_revocations"] = []any{revocationOfRootA()}
	fake.setDiscovery(reply{body: discoveryFile(p, "root-a")})

	err := c.refreshDiscovery(context.Background())
	if !errors.Is(err, centralproto.ErrUntrusted) {
		t.Fatalf("err = %v, want untrusted", err)
	}
	if c.trust.RootTrusted(id("root-a")) || !slices.Equal(revokedSaved(t, st), []string{id("root-a")}) {
		t.Fatal("revocation in a refused document not applied and saved")
	}
	if c.discovery != nil || st.get(keyDiscovery) != nil || c.list != nil {
		t.Fatal("root-a state kept after root-a was revoked")
	}
	if s := c.Status(); s.Acting || s.Reason != ReasonNoDiscovery {
		t.Fatalf("status %+v", s)
	}
}

func TestRevocationAppliesWhenSaveFails(t *testing.T) {
	fake := newFakeCentral(t)
	c, st := heldClient(t, fake)
	p := discoveryPayload(t0, fake.listURL())
	p["root_revocations"] = []any{revocationOfRootA()}
	fake.setDiscovery(reply{body: discoveryFile(p, "root-b")})

	st.setFailPuts(true)
	if err := c.refreshDiscovery(context.Background()); !errors.Is(err, errPutFailed) {
		t.Fatalf("err = %v, want the store failure", err)
	}
	if c.trust.RootTrusted(id("root-a")) {
		t.Fatal("revocation not applied in memory when the save failed")
	}
	if revokedSaved(t, st) != nil {
		t.Fatal("store changed while puts fail")
	}

	st.setFailPuts(false)
	if err := c.refreshDiscovery(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(revokedSaved(t, st), []string{id("root-a")}) {
		t.Fatalf("revoked_roots not saved on the next refresh: %v", revokedSaved(t, st))
	}
}

func TestDiscoveryNoRedirect(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	defer other.Close()
	fake := newFakeCentral(t)
	c, _ := heldClient(t, fake)
	fake.setDiscovery(reply{status: http.StatusFound, header: map[string]string{"Location": other.URL + "/.well-known/csm-discovery"}})

	if err := c.refreshDiscovery(context.Background()); !errors.Is(err, ErrBadStatus) {
		t.Fatalf("err = %v, want bad status", err)
	}
	if hits.Load() != 0 {
		t.Fatal("redirect followed")
	}
	if c.discovery == nil {
		t.Fatal("held document dropped on a redirect")
	}
}

func TestDiscoveryOversize(t *testing.T) {
	fake := newFakeCentral(t)
	c, _ := heldClient(t, fake)
	doc := discoveryFile(discoveryPayload(t0.Add(time.Hour), fake.listURL()), "root-a")
	fake.setDiscovery(reply{body: append(doc, strings.Repeat(" ", centralproto.MaxDiscoveryBytes+1-len(doc))...)})

	if err := c.refreshDiscovery(context.Background()); !errors.Is(err, centralproto.ErrMalformed) {
		t.Fatalf("err = %v, want malformed", err)
	}
	if !c.discovery.IssuedAt.Equal(t0) {
		t.Fatal("held document replaced by an oversize one")
	}
}

func TestDiscoveryStatusErrors(t *testing.T) {
	fake := newFakeCentral(t)
	c, _ := heldClient(t, fake)
	fake.setDiscovery(reply{status: http.StatusServiceUnavailable})
	if err := c.refreshDiscovery(context.Background()); !errors.Is(err, ErrBadStatus) {
		t.Fatalf("err = %v, want bad status", err)
	}
	if c.discovery == nil {
		t.Fatal("held document dropped on a 503")
	}
}
