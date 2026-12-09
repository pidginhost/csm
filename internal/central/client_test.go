package central

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/centralproto"
)

const testDiscoveryURL = "https://rep.pidginhost.net/.well-known/csm-discovery"

var testNow = t0.Add(time.Hour)

// seeded returns a store holding a fresh root-a discovery document and a
// version 7 list with the given entries.
func seeded(t *testing.T, entries ...any) *memStore {
	t.Helper()
	st := newMemStore()
	st.vals[keyDiscovery] = discoveryFile(discoveryPayload(t0, "https://rep.pidginhost.net/v2/list"), "root-a")
	st.vals[keyList] = heldList(t, snapshotPayload(7, t0, entries...))
	return st
}

func TestStatusReasons(t *testing.T) {
	disc := func(edit func(p map[string]any)) []byte {
		p := discoveryPayload(t0, "https://rep.pidginhost.net/v2/list")
		if edit != nil {
			edit(p)
		}
		return discoveryFile(p, "root-a")
	}
	list := func(edit func(p map[string]any)) []byte {
		p := snapshotPayload(7, t0)
		if edit != nil {
			edit(p)
		}
		return heldList(t, p)
	}
	rows := []struct {
		name      string
		discovery []byte
		list      []byte
		now       time.Time
		want      Reason
	}{
		{"nothing held", nil, nil, testNow, ReasonNoDiscovery},
		{"discovery expired", disc(nil), list(nil), t0.Add(14 * 24 * time.Hour), ReasonDiscoveryExpired},
		{"discovery min_reader 2", disc(func(p map[string]any) { p["min_reader"] = 2 }), list(nil), testNow, ReasonDiscoveryMinReader},
		{"format 3 only", disc(func(p map[string]any) {
			p["formats"] = []any{map[string]any{"format": 3, "status": "current", "list_url": "https://rep.pidginhost.net/v3/list", "report_url": "https://rep.pidginhost.net/v3/report"}}
		}), list(nil), testNow, ReasonNoFormat},
		{"no list", disc(nil), nil, testNow, ReasonNoList},
		{"list expired", disc(nil), list(nil), t0.Add(48 * time.Hour), ReasonListExpired},
		{"list min_reader 2", disc(nil), list(func(p map[string]any) { p["min_reader"] = 2 }), testNow, ReasonListMinReader},
	}
	for _, r := range rows {
		st := newMemStore()
		if r.discovery != nil {
			st.vals[keyDiscovery] = r.discovery
		}
		if r.list != nil {
			st.vals[keyList] = r.list
		}
		c := mustNew(t, testConfig(st, newClock(r.now), testDiscoveryURL))
		if s := c.Status(); s.Acting || s.Reason != r.want {
			t.Errorf("%s: status %+v, want reason %q", r.name, s, r.want)
		}
	}

	c := mustNew(t, testConfig(seeded(t), newClock(testNow), testDiscoveryURL))
	s := c.Status()
	if !s.Acting || s.Reason != ReasonNone || s.ListVersion != 7 || !s.Until.Equal(t0.Add(48*time.Hour)) {
		t.Fatalf("fresh: %+v", s)
	}
}

func TestLookupOnlyActedEntriesWhileActing(t *testing.T) {
	clk := newClock(testNow)
	c := mustNew(t, testConfig(seeded(t, entry("192.0.2.1", "spam"), entry("192.0.2.2", "zzz"), opaqueEntry("203.0.113.0/24")), clk, testDiscoveryURL))
	if _, ok := c.Lookup("203.0.113.0/24"); ok {
		t.Error("opaque entry returned")
	}
	if _, ok := c.Lookup("192.0.2.2"); ok {
		t.Error("entry with no known class returned")
	}
	e, ok := c.Lookup("192.0.2.1")
	if !ok || !slices.Equal(e.Classes, []string{"spam"}) || e.Score != 80 {
		t.Fatalf("acted entry: %+v, %v", e, ok)
	}
	e.Classes[0] = "bruteforce"
	if again, _ := c.Lookup("192.0.2.1"); again.Classes[0] != "spam" {
		t.Error("Lookup shares the held classes with the caller")
	}
	clk.set(t0.Add(48 * time.Hour))
	if _, ok := c.Lookup("192.0.2.1"); ok {
		t.Error("entry returned after the list expired")
	}
}

func TestLookupCanonicalisesAddress(t *testing.T) {
	c := mustNew(t, testConfig(seeded(t, entry("203.0.113.5", "spam"), entry("2001:db8::1", "bruteforce")), newClock(testNow), testDiscoveryURL))
	for _, in := range []string{"203.0.113.5", "::ffff:203.0.113.5", " 203.0.113.5 ", "2001:DB8::1", "2001:db8:0::1"} {
		if _, ok := c.Lookup(in); !ok {
			t.Errorf("Lookup(%q) missed", in)
		}
	}
	for _, in := range []string{"not-an-ip", "", "203.0.113.0/24"} {
		if _, ok := c.Lookup(in); ok {
			t.Errorf("Lookup(%q) hit", in)
		}
	}
}

func TestNewDropsUndecodableList(t *testing.T) {
	for _, bad := range []string{`{"Version":`, `{"Version":7}`, `null`} {
		st := seeded(t)
		st.vals[keyList] = []byte(bad)
		c, err := New(testConfig(st, newClock(testNow), testDiscoveryURL))
		if err != nil {
			t.Fatalf("%s: %v", bad, err)
		}
		if s := c.Status(); s.Reason != ReasonNoList || s.ListVersion != 0 {
			t.Errorf("%s: status %+v", bad, s)
		}
		if st.get(keyList) != nil {
			t.Errorf("%s: drop not saved", bad)
		}
	}
}

func TestNewFailsOnCorruptRevocations(t *testing.T) {
	for _, bad := range []string{`[1`, `null`, `[null]`, `["incomplete"]`} {
		st := seeded(t)
		st.vals[keyRevokedRoots] = []byte(bad)
		if _, err := New(testConfig(st, newClock(testNow), testDiscoveryURL)); err == nil {
			t.Errorf("New accepted corrupt revoked_roots %s", bad)
		}
	}
}

func TestNewValidatesConfig(t *testing.T) {
	edits := map[string]func(c *Config){
		"nil store":         func(c *Config) { c.Store = nil },
		"zero roots":        func(c *Config) { c.Roots = centralproto.Roots{} },
		"malformed node id": func(c *Config) { c.NodeID = c.KeyID },
		"malformed key id":  func(c *Config) { c.KeyID = "k_00000000000000000000000G" },
		"no node id":        func(c *Config) { c.NodeID = "" },
		"no key id":         func(c *Config) { c.KeyID = "" },
		"no discovery url":  func(c *Config) { c.DiscoveryURL = "" },
		"short node key":    func(c *Config) { c.NodeKey = c.NodeKey[:32] },
		"equal roots":       func(c *Config) { c.Roots = roots("root-a", "root-a") },
		"insecure discover": func(c *Config) { c.DiscoveryURL = "http://203.0.113.10/.well-known/csm-discovery" },
	}
	for name, edit := range edits {
		cfg := testConfig(newMemStore(), newClock(testNow), testDiscoveryURL)
		edit(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: New accepted it", name)
		}
	}
	cfg := testConfig(newMemStore(), newClock(testNow), testDiscoveryURL)
	cfg.Now, cfg.HTTP = nil, nil
	c := mustNew(t, cfg)
	// Each request has its own deadline; the default client only bounds
	// the wait for headers, so a slow list body is not cut at 30 s.
	tr, ok := c.cfg.HTTP.Transport.(*http.Transport)
	if c.cfg.HTTP.Timeout != 0 || !ok || tr.ResponseHeaderTimeout != headerTimeout || c.cfg.Now == nil {
		t.Fatal("default client is not header-bounded, or no clock default")
	}
}

func TestNewUsesCustomDefaultTransport(t *testing.T) {
	offline := errors.New("offline transport")
	var requestCtx context.Context
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = transportFunc(func(r *http.Request) (*http.Response, error) {
		requestCtx = r.Context()
		return nil, offline
	})
	c := mustNew(t, testConfig(newMemStore(), newClock(testNow), testDiscoveryURL))
	if err := c.refreshDiscovery(t.Context()); !errors.Is(err, offline) {
		t.Fatalf("discovery error = %v, want custom transport error", err)
	}
	if _, ok := requestCtx.Deadline(); !ok || requestCtx.Err() != context.Canceled {
		t.Fatal("discovery did not release its request deadline on error")
	}
}

func TestNewKeepsStricterTransportTimeouts(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	tr := original.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = time.Second
	tr.TLSHandshakeTimeout = 2 * time.Second
	tr.IdleConnTimeout = 3 * time.Second
	http.DefaultTransport = tr

	c := mustNew(t, testConfig(newMemStore(), newClock(testNow), testDiscoveryURL))
	got := c.cfg.HTTP.Transport.(*http.Transport)
	if got == tr || got.ResponseHeaderTimeout != time.Second || tr.ResponseHeaderTimeout != time.Second {
		t.Fatal("client must clone the transport and keep its shorter header timeout")
	}
	if got.DialContext == nil || got.TLSHandshakeTimeout != tr.TLSHandshakeTimeout || got.IdleConnTimeout != tr.IdleConnTimeout {
		t.Fatal("client lost default transport settings")
	}
}

func TestNewReopensHeldDiscoveryUnderConfigRoots(t *testing.T) {
	st := seeded(t)
	cfg := testConfig(st, newClock(testNow), testDiscoveryURL)
	cfg.Roots = roots("root-x", "root-b")
	c := mustNew(t, cfg)
	if s := c.Status(); s.Reason != ReasonNoDiscovery {
		t.Fatalf("status %+v", s)
	}
	if st.get(keyDiscovery) != nil {
		t.Fatal("drop of the held discovery not saved")
	}
	if c.list != nil {
		t.Fatal("list from a root-a cert kept after root-a stopped being a configured root")
	}
}

func TestNewDropsListOnRevokedKey(t *testing.T) {
	st := seeded(t, entry("192.0.2.1", "spam"))
	p := discoveryPayload(t0, "https://rep.pidginhost.net/v2/list")
	p["revoked_keys"] = []any{id("sig-1")}
	st.vals[keyDiscovery] = discoveryFile(p, "root-a")
	c := mustNew(t, testConfig(st, newClock(testNow), testDiscoveryURL))
	if s := c.Status(); s.Reason != ReasonNoList {
		t.Fatalf("status %+v", s)
	}
	if st.get(keyList) != nil {
		t.Fatal("drop of the held list not saved")
	}
}

func TestNewKeepsRevokedPrimaryRevoked(t *testing.T) {
	st := seeded(t)
	raw, _ := json.Marshal([]string{id("root-a")})
	st.vals[keyRevokedRoots] = raw
	c := mustNew(t, testConfig(st, newClock(testNow), testDiscoveryURL))
	if s := c.Status(); s.Reason != ReasonNoDiscovery {
		t.Fatalf("status %+v", s)
	}
	if c.trust.RootTrusted(id("root-a")) {
		t.Fatal("root-a trusted again after a restart")
	}
	if c.list != nil || st.get(keyList) != nil {
		t.Fatal("kept the list certified by the revoked primary")
	}
}

// A release that ships a revoked old primary as the recovery root would
// leave the node with no recovery path; refuse to start instead.
func TestNewRefusesRevokedRecoveryRoot(t *testing.T) {
	st := newMemStore()
	cfg := testConfig(st, newClock(testNow), testDiscoveryURL)
	p := discoveryPayload(t0, "https://rep.pidginhost.net/v2/list")
	p["root_revocations"] = []any{revocationOfRootA()}
	st.vals[keyDiscovery] = discoveryFile(p, "root-b")
	mustNew(t, cfg)

	cfg.Roots = roots("root-x", "root-b")
	c := mustNew(t, cfg)
	if c.discovery == nil || c.discovery.Root.RootKeyID != id("root-b") || !c.trust.RootTrusted(id("root-x")) {
		t.Fatal("the old primary's revocation interfered with the replacement roots")
	}

	cfg.Roots = roots("root-x", "root-a")
	c, err := New(cfg)
	if c != nil || err == nil || !strings.Contains(err.Error(), "recovery root") || !strings.Contains(err.Error(), id("root-a")) {
		t.Fatalf("New with the recovery root revoked: %v", err)
	}
}

func TestNewAppliesRevocationInHeldDiscovery(t *testing.T) {
	st := newMemStore()
	p := discoveryPayload(t0, "https://rep.pidginhost.net/v2/list")
	p["root_revocations"] = []any{revocationOfRootA()}
	st.vals[keyDiscovery] = discoveryFile(p, "root-b")
	c := mustNew(t, testConfig(st, newClock(testNow), testDiscoveryURL))
	if c.trust.RootTrusted(id("root-a")) {
		t.Fatal("revocation in the held discovery not applied")
	}
	var saved []string
	if err := json.Unmarshal(st.get(keyRevokedRoots), &saved); err != nil || !slices.Equal(saved, []string{id("root-a")}) {
		t.Fatalf("revoked_roots saved %v, %v", saved, err)
	}
	if c.Status().Reason != ReasonNoList {
		t.Fatalf("status %+v", c.Status())
	}
}

func TestNewOwnsConfiguredTrustRoots(t *testing.T) {
	cfg := testConfig(seeded(t), newClock(testNow), testDiscoveryURL)
	c := mustNew(t, cfg)
	copy(cfg.Roots.Primary, pub("root-x"))
	if !c.trust.RootTrusted(id("root-a")) || c.trust.RootTrusted(id("root-x")) {
		t.Fatal("changing the caller's key slice replaced the active trust root")
	}
}

func TestNewRefusesInvalidCachedListData(t *testing.T) {
	for name, damage := range map[string]func(l *centralproto.List){
		"missing signer":         func(l *centralproto.List) { l.Files[0].SigningKeyID = "" },
		"missing reader level":   func(l *centralproto.List) { l.MinReader = 0 },
		"negative version":       func(l *centralproto.List) { l.Version = -1 },
		"entry at wrong address": func(l *centralproto.List) { l.Entries["192.0.2.2"] = l.Entries["192.0.2.1"] },
		"invalid score": func(l *centralproto.List) {
			e := l.Entries["192.0.2.1"]
			e.Score = 101
			l.Entries[e.Key] = e
		},
		"unknown class": func(l *centralproto.List) { l.Entries["192.0.2.1"].Classes[0] = "unknown" },
	} {
		t.Run(name, func(t *testing.T) {
			st := seeded(t, entry("192.0.2.1", "spam"))
			var l centralproto.List
			if err := json.Unmarshal(st.get(keyList), &l); err != nil {
				t.Fatal(err)
			}
			damage(&l)
			raw, err := json.Marshal(l)
			if err != nil {
				t.Fatal(err)
			}
			st.vals[keyList] = raw
			c := mustNew(t, testConfig(st, newClock(testNow), testDiscoveryURL))
			if c.Status().Reason != ReasonNoList || st.get(keyList) != nil {
				t.Fatal("restored a list with invalid data")
			}
		})
	}
}

// An empty revocation set is stored as an empty array, which New reads
// back; a null would refuse every later start.
func TestSaveEncodesEmptyRevocationsAsArray(t *testing.T) {
	st := newMemStore()
	cfg := testConfig(st, newClock(testNow), testDiscoveryURL)
	c := mustNew(t, cfg)
	c.dirty[keyRevokedRoots] = true
	if err := c.save(); err != nil {
		t.Fatal(err)
	}
	if got := string(st.get(keyRevokedRoots)); got != "[]" {
		t.Fatalf("stored revocations = %q, want []", got)
	}
	mustNew(t, cfg)
}
