package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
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
		l.add(mailboxLogin{user: fmt.Sprintf("u%d@example.com", i), ip: "192.0.2.1", at: now.Add(time.Duration(i))})
	}
	if len(l.at) != maxUnplacedLogins {
		t.Errorf("%d notes", len(l.at))
	}
	if _, ok := l.at[store.MailboxEvidenceKey("u0@example.com")]["192.0.2.1"]; ok {
		t.Error("the oldest note was kept")
	}
}

func TestRepeatedUnplacedLoginsKeepTheirOwnWindow(t *testing.T) {
	flakyGeo(t)
	var notes loginNotes
	now := time.Now()
	const day = 24 * time.Hour
	notes.add(mailboxLogin{user: travelMailbox, ip: airportIP, at: now.Add(-31 * day)})
	notes.add(mailboxLogin{user: travelMailbox, ip: airportIP, at: now.Add(-2 * day)})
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
	notes.add(mailboxLogin{user: travelMailbox, ip: airportIP, at: now.Add(36 * day)})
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
	notes.add(mailboxLogin{user: travelMailbox, ip: airportIP, at: now})
	notes.add(mailboxLogin{user: travelMailbox, ip: hotelIP, at: now})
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

// A login that came during an outage counts, once the databases answer, as it
// would have without the outage.
func TestOutageLoginsAreJudgedAfterRecovery(t *testing.T) {
	const day = 24 * time.Hour
	// Keep both runs on the same UTC days, including the webmail send.
	now := time.Now().UTC().Truncate(day).Add(-6 * time.Hour)
	for name, tc := range map[string]struct {
		logins, sends []travelStep
		signs         int
		suspend       bool
	}{
		"new country":                   {logins: []travelStep{{"imap", airportIP, 3 * time.Hour}}, signs: 1},
		"new country, then mail":        {logins: []travelStep{{"imap", airportIP, 3 * time.Hour}}, sends: []travelStep{{"smtp", airportIP, time.Hour}}, signs: 1},
		"known country":                 {logins: []travelStep{{"imap", homeIP, 3 * time.Hour}}, sends: []travelStep{{"smtp", homeIP, time.Hour}}},
		"repeated":                      {logins: []travelStep{{"imap", airportIP, 3 * day}, {"imap", airportIP, day}}, signs: 1},
		"webmail":                       {logins: []travelStep{{"webmail", airportIP, 90 * time.Minute}}, sends: []travelStep{{"webmail send", "", time.Hour}}, signs: 1},
		"two webmail logins":            {logins: []travelStep{{"webmail", hotelIP, 100 * time.Minute}, {"webmail", airportIP, 90 * time.Minute}}, signs: 2},
		"three countries":               {logins: []travelStep{{"imap", hotelIP, 100 * time.Minute}, {"webmail", airportIP, 90 * time.Minute}, {"imap", otherHotelIP, time.Hour}}, signs: 3},
		"repeated webmail":              {logins: []travelStep{{"webmail", airportIP, 90 * time.Minute}, {"webmail", airportIP, 75 * time.Minute}}, sends: []travelStep{{"webmail send", "", time.Hour}}, signs: 1},
		"satellite":                     {logins: []travelStep{{"imap", satelliteIP, 3 * time.Hour}}},
		"thief sends from elsewhere":    {logins: []travelStep{{"imap", airportIP, 3 * time.Hour}}, sends: []travelStep{{"smtp", hotelIP, time.Hour}}, signs: 2, suspend: true},
		"traveller answers after login": {logins: []travelStep{{"imap", airportIP, 20 * time.Hour}, {"imap", hotelIP, 3 * time.Hour}}, sends: []travelStep{{"smtp", hotelIP, time.Hour}}, signs: 2},
	} {
		t.Run(name, func(t *testing.T) {
			type outcome struct {
				reports, sendCountries []string
				history                store.GeoHistory
				evidence               store.MailboxEvidence
				suspended              bool
			}
			run := func(outage bool) (o outcome) {
				db, calls := travelCase(t)
				down := flakyGeo(t)
				if err := db.SetGeoHistory(travelMailbox, store.GeoHistory{
					Countries: map[string]int64{"RO": now.Add(-4 * day).Unix()}, LoginCount: geoMinLoginCount + 1,
				}); err != nil {
					t.Fatal(err)
				}
				for _, s := range tc.logins {
					down[s.ip] = outage
				}
				got := travelAt(t, now, tc.logins...)
				if outage && len(got) != 0 {
					t.Errorf("reported without an answer: %+v", got)
				}
				clear(down)
				got = append(got, travelAt(t, now, tc.sends...)...)
				got = append(got, settleUnplacedLogins(eximAutoHoldConfig())...)
				for _, f := range got {
					o.reports = append(o.reports, f.Check+" "+f.SourceIP+" "+f.Message+" "+f.Details)
				}
				slices.Sort(o.reports)
				e, err := db.GetMailboxEvidence(travelMailbox)
				if err != nil {
					t.Fatal(err)
				}
				if e.ReportedAt != nil {
					e.ReportedAt = &now // the incident uses wall time
				}
				o.evidence = e
				o.history, _ = db.GetGeoHistory(travelMailbox)
				o.sendCountries = todaysSendCountriesOrNone(t, db)
				o.suspended = len(*calls) > 0
				if len(unplacedLogins.at) != 0 {
					t.Errorf("notes left: %+v", unplacedLogins.at)
				}
				return o
			}
			placed, outage := run(false), run(true)
			if len(placed.evidence.Signals) != tc.signs || placed.suspended != tc.suspend {
				t.Fatalf("without an outage: %+v, want %d signs, suspended %v", placed, tc.signs, tc.suspend)
			}
			if !reflect.DeepEqual(placed, outage) {
				t.Errorf("after an outage\n%+v\nwithout\n%+v", outage, placed)
			}
		})
	}
}

func TestOutageLoginWaitsForAnAnswer(t *testing.T) {
	db, _ := travelCase(t)
	down := flakyGeo(t)
	down[airportIP] = true
	travel(t, travelStep{"imap", airportIP, 3 * time.Hour}, travelStep{"imap", airportIP, 2 * time.Hour})
	cfg := eximAutoHoldConfig()
	if got := settleUnplacedLogins(cfg); len(got) != 0 || len(unplacedLogins.at) != 1 {
		t.Errorf("settled without an answer: %+v, notes %+v", got, unplacedLogins.at)
	}
	clear(down)
	at := time.Now()
	replayClock.Store(&at)
	t.Cleanup(func() { replayClock.Store(nil) })
	if got := settleUnplacedLogins(cfg); len(got) != 0 {
		t.Errorf("judged on the clock of a replayed line: %+v", got)
	}
	replayClock.Store(nil)
	if got := findingsOf(settleUnplacedLogins(cfg), "email_suspicious_geo"); len(got) != 1 {
		t.Errorf("findings = %+v", got)
	}
	if got := settleUnplacedLogins(cfg); len(got) != 0 {
		t.Errorf("judged twice: %+v", got)
	}
	h, _ := db.GetGeoHistory(travelMailbox)
	if since := time.Since(h.NewSince["TR"]); since < 179*time.Minute || since > 181*time.Minute {
		t.Errorf("new since %v ago, want the first login", since)
	}
}

func TestOutageLoginBeforeAReleaseAddsNothing(t *testing.T) {
	db, _ := travelCase(t)
	down := flakyGeo(t)
	down[airportIP] = true
	travel(t, travelStep{"imap", airportIP, 3 * time.Hour})
	if _, err := db.UpdateMailboxEvidence(travelMailbox, func(e *store.MailboxEvidence) {
		e.ClearedAt = time.Now().Add(-time.Hour)
	}); err != nil {
		t.Fatal(err)
	}
	clear(down)
	if got := settleUnplacedLogins(eximAutoHoldConfig()); len(got) != 0 {
		t.Errorf("reported a login from before the release: %+v", got)
	}
	if e, _ := db.GetMailboxEvidence(travelMailbox); len(e.Signals) != 0 {
		t.Errorf("evidence from before the release: %+v", e.Signals)
	}
}

// A login read late at start is only reported: it is no evidence and opens no
// incident. An outage at that moment must not change that.
func TestReplayedOutageLoginKeepsItsAge(t *testing.T) {
	// An old webmail line never gets as far as a note.
	for name, tc := range map[string]struct {
		via     string
		ago     time.Duration
		expired bool
	}{
		"old imap":       {"imap", 3 * time.Hour, true},
		"recent imap":    {"imap", 30 * time.Minute, false},
		"recent webmail": {"webmail", 30 * time.Minute, false},
	} {
		t.Run(name, func(t *testing.T) {
			db, _ := travelCase(t)
			down := flakyGeo(t)
			down[airportIP] = true
			at := time.Now().Add(-tc.ago)
			replayClock.Store(&at)
			t.Cleanup(func() { replayClock.Store(nil) })
			travel(t, travelStep{tc.via, airportIP, tc.ago})
			replayClock.Store(nil)
			clear(down)
			got := findingsOf(settleUnplacedLogins(eximAutoHoldConfig()), "email_suspicious_geo")
			if len(got) != 1 {
				t.Fatalf("findings = %+v, want the notice", got)
			}
			if got[0].LogReplayAt.IsZero() || expiredLogFinding(got[0]) != tc.expired || got[0].AutoIPResponseEvaluated != tc.expired {
				t.Errorf("replay marks = %+v", got[0])
			}
			if e, _ := db.GetMailboxEvidence(travelMailbox); (len(e.Signals) == 0) != tc.expired {
				t.Errorf("evidence = %+v", e.Signals)
			}
		})
	}
}

// Whether a replayed login is evidence was decided when its line was read. A
// long outage must not turn it into a notice.
func TestLongOutageKeepsReplayedEvidence(t *testing.T) {
	for _, duringReplay := range []bool{false, true} {
		t.Run(map[bool]string{false: "timer", true: "backlog"}[duringReplay], func(t *testing.T) {
			db, _ := travelCase(t)
			down := flakyGeo(t)
			down[airportIP] = true
			at := time.Now().Add(-30 * time.Minute).Truncate(time.Second)
			replayClock.Store(&at)
			t.Cleanup(func() { replayClock.Store(nil) })
			travelAt(t, at, travelStep{"imap", airportIP, 0})
			clear(down)
			for _, login := range unplacedLogins.pending(travelMailbox, time.Time{}, nil) {
				login.at = login.at.Add(-3 * time.Hour) // the outage lasted
				login.readAt = login.readAt.Add(-3 * time.Hour)
			}
			if duringReplay {
				travelAt(t, at, travelStep{"imap", homeIP, 0})
			} else {
				replayClock.Store(nil)
				settleUnplacedLogins(eximAutoHoldConfig())
			}
			if e, err := db.GetMailboxEvidence(travelMailbox); err != nil || len(e.Signals) != 1 || !e.Signals[0].First.Equal(at.Add(-3*time.Hour)) {
				t.Errorf("evidence = %+v, %v, want the new country at the original login time", e.Signals, err)
			}
		})
	}
}

func TestLoginDuringSettlingIsKept(t *testing.T) {
	var notes loginNotes
	now := time.Now()
	notes.add(mailboxLogin{user: travelMailbox, ip: airportIP, at: now.Add(-time.Hour)})
	seen := notes.pending(travelMailbox, now, nil)
	notes.add(mailboxLogin{user: travelMailbox, ip: airportIP, at: now})
	notes.settled(travelMailbox, seen[0])
	left := notes.pending(travelMailbox, now, nil)
	if len(left) != 1 || !left[0].at.Equal(now) {
		t.Fatalf("want only the login that came while settling, got %+v", left)
	}
	notes.settled(travelMailbox, left[0])
	if len(notes.at) != 0 {
		t.Errorf("notes left: %+v", notes.at)
	}
}

// A new mailbox has to learn its home before a foreign login can be news.
func TestOutageLoginsAreJudgedInTheirOrder(t *testing.T) {
	db, _ := travelCase(t)
	if err := db.SetGeoHistory(travelMailbox, store.GeoHistory{LoginCount: geoMinLoginCount - 2}); err != nil {
		t.Fatal(err)
	}
	down := flakyGeo(t)
	down[homeIP], down[airportIP] = true, true
	travel(t, travelStep{"imap", homeIP, 3 * time.Hour}, travelStep{"imap", airportIP, 2 * time.Hour})
	clear(down)
	if got := findingsOf(settleUnplacedLogins(eximAutoHoldConfig()), "email_suspicious_geo"); len(got) != 1 || got[0].SourceIP != airportIP {
		t.Errorf("findings = %+v, want the login from abroad", got)
	}
}
