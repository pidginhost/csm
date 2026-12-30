package daemon

import (
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/store"
)

func TestSendMarkerPairUsesActualSendTime(t *testing.T) {
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-48 * time.Hour)
	early, late := day.Add(time.Hour), day.Add(20*time.Hour)
	for _, tc := range []struct {
		name string
		row  []mailboxSignal
		at   time.Time
		want int
	}{
		{"later login cannot extend the window", []mailboxSignal{
			newCountrySend("DE", early), newCountry("DE", late),
		}, early.Add(newCountryPairWindow + time.Second), 2},
		{"earlier sighting cannot extend the window", []mailboxSignal{
			newCountry("DE", early), newCountrySend("DE", late),
		}, late.Add(-newCountryPairWindow - time.Second), 2},
		{"first of several sends at the boundary", []mailboxSignal{
			newCountrySend("DE", late), newCountrySend("DE", early),
		}, early.Add(-newCountryPairWindow), 4},
		{"last of several sends at the boundary", []mailboxSignal{
			newCountrySend("DE", late), newCountrySend("DE", early),
		}, late.Add(newCountryPairWindow), 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, otherFirst := range []bool{false, true} {
				var e store.MailboxEvidence
				if otherFirst {
					recordMailboxSignal(&e, newCountry("BR", tc.at))
				}
				for _, s := range tc.row {
					recordMailboxSignal(&e, s)
				}
				if !otherFirst {
					recordMailboxSignal(&e, newCountry("BR", tc.at))
				}
				if got := mailboxEvidenceScore(e); got != tc.want {
					t.Errorf("other first = %t: score = %d, want %d", otherFirst, got, tc.want)
				}
			}
		})
	}
}

func TestSendMarkerExpiresInsideLiveRow(t *testing.T) {
	sent := time.Now().UTC().Truncate(24 * time.Hour).Add(-mailboxEvidenceTTL)
	var e store.MailboxEvidence
	recordMailboxSignal(&e, newCountrySend("DE", sent))
	recordMailboxSignal(&e, newCountry("DE", sent.Add(time.Hour)))
	recordMailboxSignal(&e, newCountry("BR", sent.Add(time.Hour)))
	reported := sent.Add(time.Hour)
	e.ReportedAt = &reported
	e.SendingHandled = true
	expireMailboxEvidence(&e, sent.Add(mailboxEvidenceTTL))
	if mailboxEvidenceScore(e) != 4 || e.ReportedAt == nil {
		t.Fatalf("send expired at the inclusive boundary: %+v", e)
	}
	expireMailboxEvidence(&e, sent.Add(mailboxEvidenceTTL+time.Second))
	if len(e.Signals) != 2 || !e.Signals[0].LastSend.IsZero() || mailboxEvidenceScore(e) != 2 ||
		e.ReportedAt != nil || e.SendingHandled {
		t.Fatalf("expired send still counted with two live logins: %+v", e)
	}
}

func reportedBeforeSendMarkers(t *testing.T, db *store.DB, at time.Time) {
	t.Helper()
	if _, err := db.UpdateMailboxEvidence(travelMailbox, func(e *store.MailboxEvidence) {
		for _, country := range []string{"DE", "BR"} {
			e.Signals = append(e.Signals, store.MailboxSignal{
				Kind: signalNewCountry, Key: country, First: at, Last: at, Count: 1,
			})
		}
		e.ReportedAt, e.SendingHandled = &at, true
	}); err != nil {
		t.Fatal(err)
	}
}

func TestMailboxEvidenceAlreadyReportedBeforeSendMarkers(t *testing.T) {
	db, calls := evidenceCase(t)
	at := time.Now().Add(-time.Hour)
	reportedBeforeSendMarkers(t, db, at)
	if err := pruneMailboxEvidence(db, time.Now()); err != nil {
		t.Fatal(err)
	}
	e, err := db.GetMailboxEvidence(travelMailbox)
	if err != nil || e.ReportedAt == nil || !e.ReportedAt.Equal(at) || !e.SendingHandled || mailboxEvidenceScore(e) != 2 {
		t.Fatalf("old pair must stay reported without gaining send weight: %+v, %v", e, err)
	}
	got := observeMailboxSignal(eximAutoHoldConfig(), travelMailbox, newCountrySend("NL", time.Now()))
	if len(got) != 0 || len(*calls) != 0 {
		t.Fatalf("repeated the incident: %+v, calls %v", got, *calls)
	}
	if err := pruneMailboxEvidence(db, at.Add(mailboxEvidenceTTL+time.Second)); err != nil {
		t.Fatal(err)
	}
	if e, err := db.GetMailboxEvidence(travelMailbox); err != nil || e.ReportedAt != nil || e.SendingHandled || len(e.Signals) != 1 {
		t.Fatalf("expired incident still reported: %+v, %v", e, err)
	}
}

func TestMailboxEvidenceLegacyReportAndSameDayLogin(t *testing.T) {
	for _, released := range []bool{false, true} {
		t.Run(fmt.Sprintf("released=%t", released), func(t *testing.T) {
			db, calls := evidenceCase(t)
			at := time.Now().UTC().Truncate(24 * time.Hour).Add(-12 * time.Hour)
			reportedBeforeSendMarkers(t, db, at)
			if released {
				release := at.Add(time.Hour)
				row := cpanelRow(travelMailbox, store.AppliedSuspendLogin)
				row.ReleasedAt = &release
				putRows(t, db, row)
			}
			cfg := eximAutoHoldConfig()
			s := newCountry("DE", at.Add(2*time.Hour))
			s.summary = alert.Finding{Check: "email_suspicious_geo", SourceIP: hotelIP}
			got := observeMailboxSignal(cfg, travelMailbox, s)
			if released {
				if len(got) != 1 || got[0].Check != s.summary.Check || got[0].SourceIP != hotelIP {
					t.Errorf("first login since release should report its country: %+v", got)
				}
			} else if len(got) != 0 {
				t.Errorf("login repeated an open report: %+v", got)
			}
			got = observeMailboxSignal(cfg, travelMailbox, newCountrySend("NL", at.Add(3*time.Hour)))
			if released {
				onlyIncident(t, got)
			} else if len(got) != 0 || len(*calls) != 0 {
				t.Fatalf("repeated old report: %+v, calls %v", got, *calls)
			}
		})
	}
}

func TestMailboxEvidenceStoredReleaseForgetsPriorSendNotice(t *testing.T) {
	db, calls := travelCase(t)
	cfg := eximAutoHoldConfig()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-12 * time.Hour)
	row := cpanelRow(travelMailbox, store.AppliedSuspendLogin)
	released := at.Add(time.Hour)
	row.ReleasedAt = &released
	putRows(t, db, row)
	country := travelPlaces[hotelIP].Country
	if _, err := db.UpdateMailboxEvidence(travelMailbox, func(e *store.MailboxEvidence) {
		recordMailboxSignal(e, newCountrySend(country, at))
	}); err != nil {
		t.Fatal(err)
	}
	got := observeMailboxLoginGeo(cfg, travelMailbox, hotelIP, at.Add(2*time.Hour), false, true)
	if len(got) != 1 || got[0].Check != "email_suspicious_geo" {
		t.Errorf("first login since release = %+v", got)
	}
	got = observeMailboxLoginGeo(cfg, travelMailbox, airportIP, at.Add(3*time.Hour), false, true)
	if len(got) != 1 || got[0].Check != "email_suspicious_geo" || len(*calls) != 0 {
		t.Errorf("used pre-release send: %+v, calls %v", got, *calls)
	}
	e, err := db.GetMailboxEvidence(travelMailbox)
	if err != nil || len(e.Signals) != 2 || !e.Signals[0].LastSend.IsZero() ||
		!e.ClearedAt.Equal(released) || e.Signals[0].Count != 1 || !e.Signals[0].First.Equal(at.Add(2*time.Hour)) {
		t.Errorf("ledger = %+v, %v", e, err)
	}
}

func TestMailboxEvidenceLegacyReleaseBeforeAnotherSign(t *testing.T) {
	db, calls := evidenceCase(t)
	at := time.Now().Add(-2 * time.Hour)
	reportedBeforeSendMarkers(t, db, at)
	released := at.Add(time.Hour)
	row := cpanelRow(travelMailbox, store.AppliedSuspendLogin)
	row.ReleasedAt = &released
	putRows(t, db, row)
	onlyIncident(t, observeMailboxSignal(eximAutoHoldConfig(), travelMailbox, mailboxSignal{
		kind: signalBruteCrack, at: time.Now(),
	}))
	e, err := db.GetMailboxEvidence(travelMailbox)
	if err != nil || len(*calls) != 2 || len(e.Signals) != 1 || e.Signals[0].Kind != signalBruteCrack ||
		e.ReportedAt == nil || !e.ReportedAt.After(released) || !e.LegacyPairUntil.IsZero() {
		t.Errorf("a stored release must end the old country report: %+v, %v, calls %v", e, err, *calls)
	}
}

func TestTravelGeoReadersUseLoginTime(t *testing.T) {
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-12 * time.Hour)
	type event struct {
		at   time.Time
		smtp bool
	}
	send := event{at: day, smtp: true}
	before, after := event{at: day.Add(-time.Hour)}, event{at: day.Add(time.Hour)}
	for _, tc := range []struct {
		name   string
		events []event
		pair   bool
	}{
		{"send before login", []event{send, after}, true},
		{"send read late", []event{after, send}, true},
		{"login before send", []event{before, send}, false},
		{"login read late", []event{send, before}, false},
		{"first login read last", []event{send, after, before}, false},
		{"send between two logins", []event{before, after, send}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, calls := travelCase(t)
			cfg := eximAutoHoldConfig()
			var got []alert.Finding
			for _, ev := range tc.events {
				if ev.smtp {
					got = append(got, parseEximLogLine(geoSendAt(travelMailbox, hotelIP, ev.at), cfg)...)
				} else {
					got = append(got, parseDovecotLogLine(geoDovecotLine(ev.at, hotelIP, travelMailbox), cfg, true)...)
				}
			}
			if geo := findingsOf(got, "email_suspicious_geo"); len(geo) != 1 || geo[0].SourceIP != hotelIP {
				t.Errorf("one new country produced %+v", geo)
			}
			s, ok := ledgerSignal(t, db, travelMailbox, signalNewCountry, travelPlaces[hotelIP].Country)
			if !ok || (!s.LastSend.IsZero()) != tc.pair {
				t.Errorf("signal = %+v, want qualifying send = %t", s, tc.pair)
			}
			got = parseDovecotLogLine(geoDovecotLine(day.Add(2*time.Hour), airportIP, travelMailbox), cfg, true)
			if geo := findingsOf(got, "email_suspicious_geo"); len(geo) != 1 || geo[0].SourceIP != airportIP {
				t.Errorf("second country produced %+v", geo)
			}
			incidents := findingsOf(got, "email_mailbox_compromise")
			if tc.pair {
				onlyIncident(t, incidents)
				if len(*calls) != 2 {
					t.Errorf("calls = %v, want one suspension", *calls)
				}
			} else if len(incidents) != 0 || len(*calls) != 0 {
				t.Errorf("travel produced %+v, calls %v", incidents, *calls)
			}
		})
	}
}

// A committed login must count even while its finding waits for owner
// lookup and another reader handles the next country.
func TestTravelGeoLoginDuringOwnerLookup(t *testing.T) {
	_, calls := travelCase(t)
	cfg := eximAutoHoldConfig()
	at := time.Now().Add(-time.Hour)
	observeSendCountry(cfg, travelMailbox, hotelIP, travelPlaces[hotelIP].Country, nil, at)
	var first atomic.Bool
	entered, resume := make(chan struct{}), make(chan struct{})
	t.Cleanup(checks.SetAccountOwnerLookupForTest(func(domain string) (string, bool) {
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-resume
		}
		return "cpuser", domain == "victim.example"
	}))
	done := make(chan []alert.Finding, 1)
	go func() {
		done <- observeMailboxLoginGeo(cfg, travelMailbox, hotelIP, at.Add(-time.Minute), false, true)
	}()
	<-entered
	got := observeMailboxLoginGeo(cfg, travelMailbox, airportIP, at.Add(time.Minute), false, true)
	close(resume)
	got = append(got, (<-done)...)
	if len(got) != 1 || got[0].Check != "email_suspicious_geo" || got[0].SourceIP != airportIP || len(*calls) != 0 {
		t.Errorf("used a send despite the earlier login: %+v, calls %v", got, *calls)
	}
}

func TestGeoLoginNoticeSurvivesEvidenceError(t *testing.T) {
	db, calls := travelCase(t)
	cfg := eximAutoHoldConfig()
	at := time.Now().Add(-time.Hour)
	observeMailboxLoginGeo(cfg, travelMailbox, hotelIP, at, false, true)
	t.Cleanup(checks.SetAccountOwnerLookupForTest(func(domain string) (string, bool) {
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		return "cpuser", domain == "victim.example"
	}))
	got := observeMailboxLoginGeo(cfg, travelMailbox, airportIP, at.Add(time.Minute), false, true)
	if len(got) != 1 || got[0].Check != "email_suspicious_geo" || got[0].SourceIP != airportIP || len(*calls) != 0 {
		t.Errorf("lost verified login after store error: %+v, calls %v", got, *calls)
	}
}

func TestConcurrentTravelGeoReaders(t *testing.T) {
	db, _ := travelCase(t)
	cfg := dryRunConfig()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-12 * time.Hour)
	start := make(chan struct{})
	var wg sync.WaitGroup
	var login, send []alert.Finding
	wg.Go(func() {
		<-start
		login = observeMailboxLoginGeo(cfg, travelMailbox, hotelIP, at, false, true)
	})
	wg.Go(func() {
		<-start
		send = observeSendCountry(cfg, "Real@Victim.example", hotelIP, travelPlaces[hotelIP].Country, nil, at.Add(time.Minute))
	})
	close(start)
	wg.Wait()
	if geo := findingsOf(append(login, send...), "email_suspicious_geo"); len(geo) != 1 {
		t.Errorf("concurrent findings = %+v, want one", geo)
	}
	e, err := db.GetMailboxEvidence(travelMailbox)
	if err != nil || len(e.Signals) != 1 || !e.Signals[0].LastSend.IsZero() {
		t.Fatalf("send after a login was marked: %+v, %v", e, err)
	}
}

func TestGeoSendAndLoginWithinOneSecond(t *testing.T) {
	db, _ := travelCase(t)
	cfg := dryRunConfig()
	sent := time.Now().Add(-time.Hour).Truncate(time.Second)
	country := travelPlaces[hotelIP].Country
	observeMailboxLoginGeo(cfg, travelMailbox, hotelIP, sent.Add(time.Millisecond), false, true)
	observeSendCountry(cfg, travelMailbox, hotelIP, country, nil, sent)
	s, ok := ledgerSignal(t, db, travelMailbox, signalNewCountry, country)
	if !ok || !s.LastSend.Equal(sent) {
		t.Errorf("a later login hid the preceding send: %+v", s)
	}
}

func TestSendMarkerMergedIntoOlderRowKeepsBothLoginTimes(t *testing.T) {
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-48 * time.Hour)
	for _, other := range []time.Time{at.Add(-23 * time.Hour), at.Add(42 * time.Hour)} {
		e := store.MailboxEvidence{Signals: []store.MailboxSignal{{
			Kind: signalNewCountry, Key: "DE", First: at, Last: at.Add(20 * time.Hour), Count: 2,
		}}}
		recordMailboxSignal(&e, newCountrySend("BR", other))
		if mailboxEvidenceScore(e) != 4 {
			t.Fatal("send should pair with the original login row")
		}
		recordMailboxSignal(&e, newCountrySend("DE", at.Add(10*time.Hour)))
		if mailboxEvidenceScore(e) != 4 {
			t.Errorf("merging a send lost an earlier pair: %+v", e)
		}
	}
}

func TestSendMarkerExpiryDoesNotKeepALegacyReport(t *testing.T) {
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-mailboxEvidenceTTL)
	reported := at.Add(time.Hour)
	e := store.MailboxEvidence{ReportedAt: &reported, Signals: []store.MailboxSignal{
		{Kind: signalNewCountry, Key: "DE", First: at, Last: reported, LastSend: at, Count: 2},
		{Kind: signalNewCountry, Key: "BR", First: reported, Last: reported, Count: 1},
	}}
	expireMailboxEvidence(&e, at.Add(mailboxEvidenceTTL+time.Minute))
	if e.ReportedAt != nil || mailboxEvidenceScore(e) != 2 {
		t.Errorf("kept the report of an expired send: %+v", e)
	}
}

func TestSendMarkerCorrectionDoesNotCreateALegacyReport(t *testing.T) {
	sent := time.Now().Add(-time.Hour)
	reported := sent.Add(time.Minute)
	e := store.MailboxEvidence{ReportedAt: &reported, Signals: []store.MailboxSignal{
		{Kind: signalNewCountry, Key: "DE", First: sent, Last: sent, LastSend: sent, Count: 1},
		{Kind: signalNewCountry, Key: "BR", First: reported, Last: reported, Count: 1},
	}}
	reconcileCountrySends(&e, map[string]time.Time{"DE": sent.Add(-time.Hour)})
	expireMailboxEvidence(&e, time.Now())
	if e.ReportedAt != nil || !e.LegacyPairUntil.IsZero() || mailboxEvidenceScore(e) != 2 {
		t.Errorf("kept a cancelled send as an older incident: %+v", e)
	}
}

func TestGeoFindingsAcrossUTCDays(t *testing.T) {
	db, calls := travelCase(t)
	cfg := eximAutoHoldConfig()
	midnight := time.Now().UTC().Truncate(24 * time.Hour).Add(-24 * time.Hour)
	login := midnight.Add(-time.Hour)
	got := observeMailboxLoginGeo(cfg, travelMailbox, hotelIP, login, true, true)
	got = append(got, parseEximLogLine(geoSendAt(travelMailbox, netip.IPv6Loopback().String(), midnight.Add(time.Minute)), cfg)...)
	got = append(got, parseEximLogLine(geoSendAt(travelMailbox, airportIP, midnight.Add(23*time.Hour+time.Minute)), cfg)...)
	if geo := findingsOf(got, "email_suspicious_geo"); len(geo) != 2 || geo[0].SourceIP != hotelIP || geo[1].SourceIP != airportIP {
		t.Errorf("two new countries produced %+v", geo)
	}
	e, err := db.GetMailboxEvidence(travelMailbox)
	if err != nil || len(e.Signals) != 3 || mailboxEvidenceScore(e) != 2 || len(*calls) != 0 {
		t.Fatalf("webmail extended the pair window: %+v, %v, calls %v", e, err, *calls)
	}
}

func TestGeoLoginFindingsSurviveLedgerOverflow(t *testing.T) {
	db, calls := travelCase(t)
	cfg := eximAutoHoldConfig()
	places := make(map[string]geoip.Info)
	withTravelPlaces(t, places)
	at := time.Now().Add(-time.Hour)
	for i := range mailboxSignalKeysPerKind + 2 {
		ip := fmt.Sprintf("192.0.2.%d", i+10)
		places[ip] = geoip.Info{Country: string([]byte{'A', byte('A' + i)})}
		got := observeMailboxLoginGeo(cfg, travelMailbox, ip, at, false, true)
		if len(got) != 1 || got[0].Check != "email_suspicious_geo" || got[0].SourceIP != ip {
			t.Errorf("country %d: findings = %+v", i, got)
		}
	}
	e, err := db.GetMailboxEvidence(travelMailbox)
	if err != nil || len(e.Signals) != mailboxSignalKeysPerKind || mailboxEvidenceScore(e) != 2 || len(*calls) != 0 {
		t.Fatalf("ledger = %+v, %v, calls %v", e, err, *calls)
	}
}

func TestSendMarkerSurvivesCountryRotation(t *testing.T) {
	var e store.MailboxEvidence
	at := time.Now().Add(-time.Hour)
	recordMailboxSignal(&e, newCountrySend("DE", at))
	for i := range 2 * mailboxSignalKeysPerKind {
		recordMailboxSignal(&e, newCountry(fmt.Sprint(i), at.Add(time.Duration(i+1)*time.Minute)))
	}
	if len(e.Signals) != mailboxSignalKeysPerKind || mailboxEvidenceScore(e) != 4 {
		t.Fatalf("country rotation lost the qualifying send: %+v", e)
	}
	for _, s := range e.Signals {
		if !s.LastSend.IsZero() && (s.Overflow || s.Key != "DE" || !s.LastSend.Equal(at)) {
			t.Errorf("send attributed to the wrong row: %+v", s)
		}
	}
}

func TestSendMarkerCanPairAfterDelayedLoginAtCapacity(t *testing.T) {
	var e store.MailboxEvidence
	now := time.Now().UTC()
	sent := now.Add(-72 * time.Hour)
	recordMailboxSignal(&e, newCountrySend("DE", sent))
	for i := range mailboxSignalKeysPerKind {
		recordMailboxSignal(&e, newCountry(string([]byte{'A', byte('A' + i)}), now))
	}
	if got := mailboxEvidenceScore(e); got != 2 {
		t.Fatalf("distant logins scored %d", got)
	}
	recordMailboxSignal(&e, newCountry("BR", sent.Add(time.Hour)))
	if len(e.Signals) != mailboxSignalKeysPerKind || mailboxEvidenceScore(e) != 4 {
		t.Errorf("delayed login could not pair with the only send: %+v", e)
	}
}

func TestMailboxEvidenceOverflowKeepsReportedCountryPair(t *testing.T) {
	var e store.MailboxEvidence
	now := time.Now().UTC()
	sent := now.Add(-72 * time.Hour)
	recordMailboxSignal(&e, newCountrySend("DE", sent))
	recordMailboxSignal(&e, newCountry("BR", sent.Add(time.Hour)))
	reported := sent.Add(time.Hour)
	e.ReportedAt = &reported
	for i := range mailboxSignalKeysPerKind {
		recordMailboxSignal(&e, newCountry(string([]byte{'A', byte('A' + i)}), now))
	}
	expireMailboxEvidence(&e, now)
	if len(e.Signals) != mailboxSignalKeysPerKind || mailboxEvidenceScore(e) != 4 ||
		e.ReportedAt == nil || !e.ReportedAt.Equal(reported) {
		t.Errorf("lost a live incident on overflow: score %d, report %v", mailboxEvidenceScore(e), e.ReportedAt)
	}
	expireMailboxEvidence(&e, sent.Add(mailboxEvidenceTTL+time.Second))
	if mailboxEvidenceScore(e) != 2 || e.ReportedAt != nil {
		t.Errorf("kept the incident past expiry: score %d, report %v", mailboxEvidenceScore(e), e.ReportedAt)
	}
}

func TestGeoSendFindingsAtLedgerLimit(t *testing.T) {
	db, _ := travelCase(t)
	cfg := dryRunConfig()
	at := time.Now().Add(-time.Hour)
	for pass := range 2 {
		for i := range mailboxSignalKeysPerKind + 2 {
			country := string([]byte{'A', byte('A' + i)})
			ip := fmt.Sprintf("192.0.2.%d", i+10)
			got := observeSendCountry(cfg, travelMailbox, ip, country, nil, at)
			if geo := findingsOf(got, "email_suspicious_geo"); len(geo) != 1-pass {
				t.Errorf("country %s, pass %d: findings = %+v", country, pass, geo)
			}
		}
	}
	e, err := db.GetMailboxEvidence(travelMailbox)
	if err != nil || len(e.Signals) != mailboxSignalKeysPerKind || mailboxEvidenceScore(e) != 4 {
		t.Fatalf("ledger = %+v, %v", e, err)
	}
}

func TestTravelEarlierLoginBetweenSends(t *testing.T) {
	db, calls := travelCase(t)
	cfg := eximAutoHoldConfig()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-48 * time.Hour)
	country := travelPlaces[hotelIP].Country
	observeSendCountry(cfg, travelMailbox, hotelIP, country, nil, at)
	observeSendCountry(cfg, travelMailbox, hotelIP, country, nil, at.Add(3*time.Hour))
	observeMailboxLoginGeo(cfg, travelMailbox, hotelIP, at.Add(time.Hour), false, true)
	s, ok := ledgerSignal(t, db, travelMailbox, signalNewCountry, country)
	if !ok || !s.LastSend.Equal(at) {
		t.Errorf("send after a delayed login moved the marker: %+v", s)
	}
	got := observeMailboxLoginGeo(cfg, travelMailbox, airportIP, at.Add(25*time.Hour), false, true)
	if len(findingsOf(got, "email_mailbox_compromise")) != 0 || len(*calls) != 0 {
		t.Fatalf("post-login send counted in pair: %+v, calls %v", got, *calls)
	}
}

func TestTravelDelayedLoginKeepsLastQualifyingSend(t *testing.T) {
	db, calls := travelCase(t)
	cfg := eximAutoHoldConfig()
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(-48 * time.Hour)
	country := travelPlaces[hotelIP].Country
	for _, hour := range []int{0, 3, 1, 2, 1} {
		observeSendCountry(cfg, travelMailbox, hotelIP, country, nil, at.Add(time.Duration(hour)*time.Hour))
	}
	observeMailboxLoginGeo(cfg, travelMailbox, hotelIP, at.Add(2*time.Hour), false, true)
	s, ok := ledgerSignal(t, db, travelMailbox, signalNewCountry, country)
	if !ok || !s.LastSend.Equal(at.Add(time.Hour)) {
		t.Errorf("last send before login = %v, want %v", s.LastSend, at.Add(time.Hour))
	}
	got := observeMailboxLoginGeo(cfg, travelMailbox, airportIP, at.Add(25*time.Hour), false, true)
	onlyIncident(t, findingsOf(got, "email_mailbox_compromise"))
	if len(*calls) != 2 {
		t.Errorf("calls = %v, want one suspension", *calls)
	}
}

func TestSendMarkerAtDailyCapacity(t *testing.T) {
	var e store.MailboxEvidence
	first := time.Now().UTC().Truncate(24 * time.Hour).Add(-48 * time.Hour)
	last := first.Add(2 * senderMaxDaySet * time.Second)
	for at := last; !at.Before(first); at = at.Add(-time.Second) {
		recordMailboxSignal(&e, newCountrySend("DE", at))
		recordMailboxSignal(&e, newCountrySend("DE", at))
	}
	if len(e.Signals) != 1 || e.Signals[0].Country == nil {
		t.Fatalf("want one timed country row, got %+v", e.Signals)
	}
	row := e.Signals[0]
	if row.Count != 2*(2*senderMaxDaySet+1) || !row.LastSend.Equal(last) ||
		len(row.Country.EarlierSends) != senderMaxDaySet-1 || !row.Country.EarlierSends[0].Equal(first) {
		t.Fatalf("send times at capacity: first %v, last %v, count %d, saved %d",
			row.First, row.LastSend, row.Count, len(row.Country.EarlierSends))
	}
	// A correction can select an earlier send, but it must never bring
	// back a send discarded at release or expiry.
	cut := last.Add(-2 * time.Second)
	expireMailboxEvidence(&e, cut.Add(mailboxEvidenceTTL))
	times := e.Signals[0].Country.EarlierSends
	if len(times) != 2 || !times[0].Equal(cut) || !times[1].Equal(cut.Add(time.Second)) {
		t.Fatalf("send times at expiry = %v", times)
	}
	discardReleasedEvidence(&e, cut)
	reconcileCountrySends(&e, map[string]time.Time{"DE": cut.Add(time.Second)})
	if !e.Signals[0].LastSend.IsZero() || len(e.Signals[0].Country.EarlierSends) != 0 {
		t.Errorf("release followed by login correction restored a send: %+v", e.Signals[0])
	}
}

func TestUnlocatedUndatedWebmailDoesNotBuildLoginHistory(t *testing.T) {
	db, _ := travelCase(t)
	before, _ := db.GetGeoHistory(travelMailbox)
	observeMailboxLoginGeo(eximAutoHoldConfig(), travelMailbox, satelliteIP, time.Time{}, true, true)
	h, _ := db.GetGeoHistory(travelMailbox)
	if h.LoginCount != before.LoginCount || h.Webmail == nil || h.Webmail.Country != "" {
		t.Errorf("undated webmail login changed the count or kept a location: %+v", h)
	}
}

func TestGeoReplayReportsEachLoginCountryWithoutEvidence(t *testing.T) {
	db, calls := travelCase(t)
	cfg := eximAutoHoldConfig()
	at := time.Now().Add(-48 * time.Hour)
	replayClock.Store(&at)
	t.Cleanup(func() { replayClock.Store(nil) })
	for _, ip := range []string{airportIP, hotelIP} {
		got := observeMailboxLoginGeo(cfg, travelMailbox, ip, at, false, true)
		if len(got) != 1 || got[0].Check != "email_suspicious_geo" || got[0].SourceIP != ip {
			t.Errorf("replayed login from %s produced %+v", ip, got)
		}
	}
	if e, err := db.GetMailboxEvidence(travelMailbox); err != nil || len(e.Signals) != 0 || len(*calls) != 0 {
		t.Fatalf("stale login added evidence: %+v, %v, calls %v", e, err, *calls)
	}
}

func TestGeoReplayDoesNotRepeatReportedSendCountry(t *testing.T) {
	db, calls := travelCase(t)
	cfg := eximAutoHoldConfig()
	sent := time.Now().Add(-48 * time.Hour)
	country := travelPlaces[hotelIP].Country
	first := observeSendCountry(cfg, travelMailbox, hotelIP, country, nil, sent)
	if len(first) != 1 || first[0].Check != "email_suspicious_geo" {
		t.Fatalf("first send = %+v", first)
	}
	login := sent.Add(time.Hour)
	replayClock.Store(&login)
	t.Cleanup(func() { replayClock.Store(nil) })
	if got := observeMailboxLoginGeo(cfg, travelMailbox, hotelIP, login, false, true); len(got) != 0 {
		t.Errorf("repeated the send notice on replay: %+v", got)
	}
	e, err := db.GetMailboxEvidence(travelMailbox)
	if err != nil || len(e.Signals) != 1 || e.Signals[0].Count != 1 ||
		!e.Signals[0].LastSend.Equal(sent) || len(*calls) != 0 {
		t.Errorf("replay changed evidence: %+v, %v, calls %v", e, err, *calls)
	}
}

func TestUnlocatedStoredWebmailOrigin(t *testing.T) {
	db, _ := travelCase(t)
	at := time.Now().Truncate(time.Second)
	homeHistory(t, db, travelMailbox, &store.WebmailLogin{
		IP: satelliteIP, Country: travelPlaces[satelliteIP].Country, At: at.Add(-time.Minute), New: true,
	})
	got := parseEximLogLine(geoSendAt(travelMailbox, netip.IPv6Loopback().String(), at), eximAutoHoldConfig())
	if len(got) != 0 || len(todaysSendCountriesOrNone(t, db)) != 0 {
		t.Errorf("stored gateway located the send: %+v", got)
	}
	if e, err := db.GetMailboxEvidence(travelMailbox); err != nil || len(e.Signals) != 0 {
		t.Fatalf("gateway in ledger: %+v, %v", e, err)
	}
}
