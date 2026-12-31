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
	"github.com/pidginhost/csm/internal/store"
)

// flakyGeo answers unavailable for the listed addresses.
func flakyGeo(t *testing.T) (down map[string]bool) {
	t.Helper()
	down = map[string]bool{}
	prev := geoLookup
	geoLookup = func(ip string) geoip.Info {
		if down[ip] {
			return geoip.Info{Unavailable: true}
		}
		return travelPlaces[ip]
	}
	unplacedLogins = loginNotes{}
	t.Cleanup(func() { geoLookup, unplacedLogins = prev, loginNotes{} })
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
		l.add(fmt.Sprintf("u%d@example.com", i), "192.0.2.1", now.Add(time.Duration(i)))
	}
	if len(l.at) != maxUnplacedLogins {
		t.Errorf("%d notes", len(l.at))
	}
	if _, ok := l.at[loginNote{store.MailboxEvidenceKey("u0@example.com"), "192.0.2.1"}]; ok {
		t.Error("the oldest note was kept")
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
