package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/store"
)

// flakyGeo answers unavailable for the listed addresses.
func flakyGeo(t *testing.T) (down map[string]bool) {
	t.Helper()
	down = map[string]bool{}
	prev, prevAll := geoLookup, geoLookupAll
	geoLookup = func(ip string) geoip.Info {
		if down[ip] {
			return geoip.Info{Unavailable: true}
		}
		return travelPlaces[ip]
	}
	geoLookupAll = func(ips []string) []geoip.Info {
		infos := make([]geoip.Info, len(ips))
		for i, ip := range ips {
			infos[i] = geoLookup(ip)
		}
		return infos
	}
	unplacedLogins = loginNotes{}
	t.Cleanup(func() { geoLookup, geoLookupAll, unplacedLogins = prev, prevAll, loginNotes{} })
	return down
}

// The owner logged in abroad while the databases could not be asked. Sends
// from there later are not a thief's.
func TestLoginsDuringALookupOutageExplainLaterSends(t *testing.T) {
	trip := []travelStep{{"imap", airportIP, 20 * time.Hour}, {"imap", hotelIP, 3 * time.Hour}}
	sends := []travelStep{{"smtp", airportIP, 2 * time.Hour}, {"smtp", hotelIP, time.Hour}}
	for name, tc := range map[string]struct {
		outage, still bool
		logins        []travelStep
		suspend       bool
	}{
		"logins placed":            {logins: trip},
		"logins during an outage":  {outage: true, logins: trip},
		"login still not placed":   {outage: true, still: true, logins: []travelStep{{"imap", inFlightIP, 20 * time.Hour}}},
		"no logins":                {suspend: true},
		"login from another place": {outage: true, logins: []travelStep{{"imap", otherHotelIP, 20 * time.Hour}}, suspend: true},
		"login after the sends":    {outage: true, logins: []travelStep{{"imap", airportIP, time.Minute}, {"imap", hotelIP, time.Minute}}, suspend: true},
	} {
		t.Run(name, func(t *testing.T) {
			db, calls := travelCase(t)
			down := flakyGeo(t)
			before, _ := db.GetGeoHistory(travelMailbox)
			for _, s := range tc.logins {
				down[s.ip] = tc.outage
			}
			travel(t, tc.logins...)
			if after, _ := db.GetGeoHistory(travelMailbox); tc.outage && after.LoginCount != before.LoginCount {
				t.Errorf("a login without an answer was learned: %+v", after)
			}
			if !tc.still {
				clear(down)
			}
			travel(t, sends...)
			if got := len(*calls) > 0; got != tc.suspend {
				t.Errorf("suspended = %v, want %v", got, tc.suspend)
			}
		})
	}
}

func TestWebmailLoginDuringALookupOutageHasNoOrigin(t *testing.T) {
	db, _ := travelCase(t)
	down := flakyGeo(t)
	travel(t, travelStep{"webmail", homeIP, 2 * time.Hour})
	down[airportIP] = true
	travel(t, travelStep{"webmail", airportIP, time.Hour})
	h, _ := db.GetGeoHistory(travelMailbox)
	if h.Webmail != nil {
		t.Errorf("webmail origin = %+v, want none", h.Webmail)
	}
	if _, ok := h.Countries[""]; ok {
		t.Error("an empty country was learned")
	}
}

// The login was placed, but whether its address hides the country is asked
// again at each send. Without that answer the send shows no country.
func TestWebmailSendDuringALookupOutageHasNoCountry(t *testing.T) {
	travelCase(t)
	down := flakyGeo(t)
	travel(t, travelStep{"webmail", airportIP, time.Hour})
	for _, out := range []bool{false, true} {
		down[airportIP] = out
		country, _, login := sendCountry(eximAutoHoldConfig(), travelMailbox, "::1", time.Now())
		if out != (country == "") || out != (login == nil) {
			t.Errorf("outage %v: country %q, login %+v", out, country, login)
		}
	}
}

func TestUnplacedLoginsAreBounded(t *testing.T) {
	var l loginNotes
	now := time.Now()
	for i := range maxUnplacedLogins + 10 {
		l.add(fmt.Sprintf("u%d@example.com", i), "192.0.2.1", now.Add(time.Duration(i)), false)
	}
	if len(l.at) != maxUnplacedLogins {
		t.Errorf("%d notes", len(l.at))
	}
	if _, ok := l.at[loginNote{store.MailboxEvidenceKey("u0@example.com"), "192.0.2.1"}]; ok {
		t.Error("the oldest note was kept")
	}
}

func TestRepeatedUnplacedLoginsKeepTheirOwnWindow(t *testing.T) {
	flakyGeo(t)
	var notes loginNotes
	now := time.Now()
	const day = 24 * time.Hour
	notes.add(travelMailbox, airportIP, now.Add(-31*day), false)
	notes.add(travelMailbox, airportIP, now.Add(-2*day), false)
	for _, tc := range []struct {
		when time.Time
		want bool
	}{
		{now.Add(-32 * day), false},
		{now.Add(-30 * day), true},
		{now, true},
		{now.Add(28 * day), true},
		{now.Add(28*day + time.Second), false},
	} {
		if got := notes.explain(travelMailbox, "TR", tc.when); got != tc.want {
			t.Errorf("send at %v explained = %v, want %v", tc.when, got, tc.want)
		}
	}
	notes.add(travelMailbox, airportIP, now.Add(36*day), false)
	if notes.explain(travelMailbox, "TR", now.Add(34*day)) {
		t.Error("a later login explained a send inside a gap")
	}
}

func TestUnplacedWebmailCannotRestoreAnOlderOrigin(t *testing.T) {
	db, _ := travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	now := time.Now()
	down[airportIP] = true
	const user = "new@example.com"
	observeMailboxLoginGeo(cfg, user, airportIP, now.Add(-time.Hour), true, true)
	if h, ok := db.GetGeoHistory(user); ok {
		t.Errorf("an unavailable answer created login history: %+v", h)
	}
	travel(t, travelStep{"webmail", homeIP, 100 * time.Minute}, travelStep{"webmail", airportIP, time.Hour})
	clear(down)
	travel(t, travelStep{"webmail", hotelIP, 90 * time.Minute})
	if h, _ := db.GetGeoHistory(travelMailbox); h.Webmail != nil {
		t.Errorf("a late log line restored an old session: %+v", h.Webmail)
	}
	if country, _, login := sendCountry(cfg, travelMailbox, netip.IPv6Loopback().String(), now); country != "" || login != nil {
		t.Errorf("send inherited an older session: %q %+v", country, login)
	}
	travel(t, travelStep{"webmail", homeIP, 30 * time.Minute})
	if country, _, _ := sendCountry(cfg, travelMailbox, netip.IPv6Loopback().String(), now); country != "RO" {
		t.Errorf("a newer placed login was ignored: %q", country)
	}
}

func TestUnplacedLoginTimeAndTrust(t *testing.T) {
	travelCase(t)
	down := flakyGeo(t)
	down[airportIP] = true
	cfg := eximAutoHoldConfig()
	now := time.Now()
	observeMailboxLoginGeo(cfg, travelMailbox, airportIP, now.Add(-time.Minute), false, false)
	observeMailboxLoginGeo(cfg, travelMailbox, airportIP, time.Time{}, false, true)
	if len(unplacedLogins.at) != 0 {
		t.Error("an undated or untrusted login left an outage note")
	}
	observeMailboxLoginGeo(cfg, travelMailbox, airportIP, now.Add(time.Hour), false, true)
	if !unplacedLogins.explain(travelMailbox, "TR", now.Add(time.Minute)) {
		t.Error("unplaced future login was not capped at read time")
	}
}

func TestUnplacedLoginsResolveTogether(t *testing.T) {
	defer setGeoIPDB(getGeoIPDB())
	r := &publicationReader{}
	db := geoip.Open(r, "../../cmd/csm/testdata/geoip")
	defer db.Close()
	setGeoIPDB(db)
	var notes loginNotes
	now := time.Now()
	notes.add(travelMailbox, airportIP, now, false)
	notes.add(travelMailbox, hotelIP, now, false)
	if notes.explain(travelMailbox, "TR", now) || r.batches != 1 {
		t.Errorf("two unrelated addresses should take one lookup, got %d", r.batches)
	}
}

type downReader struct {
	geoip.InProcess
	down bool
}

func (r *downReader) Lookup(ctx context.Context, city, asn *os.File, addrs []netip.Addr) ([]geoip.Info, error) {
	if r.down {
		return nil, errors.New("worker died")
	}
	return r.InProcess.Lookup(ctx, city, asn, addrs)
}

// Without the network database a CDN edge looks like any address. A short
// outage must not get one blocked. A host whose worker never ran is like one
// without a database.
func TestLookupOutageDoesNotExposeProxies(t *testing.T) {
	data, err := os.ReadFile("../../cmd/csm/testdata/geoip/GeoLite2-ASN.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "GeoLite2-ASN.mmdb"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{54113}
	prev := getGeoIPDB()
	t.Cleanup(func() { setGeoIPDB(prev) })
	for _, worked := range []bool{true, false} {
		r := &downReader{down: !worked}
		db := geoip.Open(r, dir)
		if db == nil {
			t.Fatal("no database")
		}
		setGeoIPDB(db)
		r.down = true
		if checks.KnownProxyPeer("198.51.100.7", cfg) {
			t.Error("an unknown address vouches for forwarded clients")
		}
		if got := checks.MayBeKnownProxy("198.51.100.7", cfg); got != worked {
			t.Errorf("worked before %v: may be a proxy = %v", worked, got)
		}
		if checks.MayBeKnownProxy("198.51.100.7", &config.Config{}) {
			t.Error("no network is listed, so no answer is needed")
		}
		db.Close()
	}
}

func TestCityOutageWithoutASNDoesNotDelayWebBlocks(t *testing.T) {
	dir := t.TempDir()
	data, err := os.ReadFile("../../cmd/csm/testdata/geoip/GeoLite2-City.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "GeoLite2-City.mmdb"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	r := &downReader{}
	db := geoip.Open(r, dir)
	if db == nil {
		t.Fatal("no city database")
	}
	defer db.Close()
	defer setGeoIPDB(getGeoIPDB())
	setGeoIPDB(db)
	cfg := &config.Config{}
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
	r.down = true
	if !db.Lookup("192.0.2.1").Unavailable {
		t.Fatal("expected a city outage")
	}
	if checks.MayBeKnownProxy("192.0.2.1", cfg) {
		t.Error("a host without network data held a web block")
	}
}

func TestWebPeerTrustDoesNotWaitForNetworkLookup(t *testing.T) {
	t.Cleanup(checks.ResetWebPeersForTest())
	defer checks.SetASNLookup(checks.CurrentASNLookup())
	cfg := &config.Config{}
	cfg.Thresholds.HTTPASNCrawlReverseProxyASNs = []uint{64512}
	p := newWebPeerLog()
	p.serverRunsSiteCode = func(platform.WebServer) bool { return true }
	spec := p.hostSpec("", platform.Info{})
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan int, 1)
	checks.SetASNLookup(func(string) (uint, string) {
		close(started)
		<-release
		return 0, ""
	})
	line := fmt.Sprintf("%d example.com 203.0.113.9 192.0.2.1", time.Now().Unix())
	go func() { done <- len(spec.handler(line, cfg)) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("handler did not reach network lookup")
	}
	revoked := make(chan struct{})
	go func() {
		spec.beforeRead()
		close(revoked)
	}()
	select {
	case <-revoked:
	case <-time.After(time.Second):
		t.Error("trust revocation waited for a worker")
	}
	close(release)
	<-revoked
	if n := <-done; n != 0 {
		t.Error("a revoked log raised a forgery alert")
	}
}
