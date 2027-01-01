package daemon

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/incident"
	"github.com/pidginhost/csm/internal/store"
)

const travelMailbox = "real@victim.example"

// Addresses of the places a mailbox is used from. The country of the
// satellite, in-flight and Exchange Online ones is where their gateway is.
const (
	homeIP       = "203.0.113.5"
	airportIP    = "198.51.100.1"
	hotelIP      = "198.51.100.2"
	otherHotelIP = "198.51.100.3"
	satelliteIP  = "192.0.2.1"
	satelliteIP2 = "192.0.2.2"
	inFlightIP   = "192.0.2.3"
)

var travelPlaces = map[string]geoip.Info{
	homeIP:       {Country: "RO", ASN: 64496},
	airportIP:    {Country: "TR", ASN: 64497},
	hotelIP:      {Country: "LK", ASN: 64498},
	otherHotelIP: {Country: "RS", ASN: 64499},
	satelliteIP:  {Country: "DE", ASN: 14593},
	satelliteIP2: {Country: "BG", ASN: 14593},
	inFlightIP:   {Country: "CH", ASN: 206433},
}

type travelStep struct {
	via string // imap, webmail, smtp, webmail send
	ip  string
	ago time.Duration
}

func withTravelPlaces(t *testing.T, places map[string]geoip.Info) {
	t.Helper()
	prev := geoLookup
	geoLookup = func(ip string) geoip.Info { return places[ip] }
	t.Cleanup(func() { geoLookup = prev })
}

// travel replays the steps through the log parsers and returns the findings.
func travel(t *testing.T, steps ...travelStep) []alert.Finding {
	t.Helper()
	return travelAt(t, time.Now(), steps...)
}

func travelAt(t *testing.T, now time.Time, steps ...travelStep) []alert.Finding {
	t.Helper()
	cfg := eximAutoHoldConfig()
	d := sessionLogDaemon(cfg)
	var out []alert.Finding
	for _, s := range steps {
		at := now.Add(-s.ago)
		switch s.via {
		case "imap":
			out = append(out, parseDovecotLogLine(geoDovecotLine(at, s.ip, travelMailbox), cfg, true)...)
		case "webmail":
			out = append(out, d.cpanelSessionLogHandler(geoSessionLine(at, s.ip, travelMailbox), cfg)...)
		case "smtp":
			out = append(out, parseEximLogLine(geoSendAt(travelMailbox, s.ip, at), cfg)...)
		case "webmail send":
			out = append(out, parseEximLogLine(geoSendAt(travelMailbox, netip.IPv6Loopback().String(), at), cfg)...)
		default:
			t.Fatalf("unknown step %q", s.via)
		}
	}
	return out
}

func travelCase(t *testing.T) (*store.DB, *[][]string) {
	t.Helper()
	db, calls := evidenceCase(t)
	resetSenderProfileState()
	resetBulkRecipientState()
	resetPurgeTrackerState()
	withTravelPlaces(t, travelPlaces)
	homeHistory(t, db, travelMailbox, nil)
	return db, calls
}

func TestMailboxTravel(t *testing.T) {
	for _, tc := range []struct {
		name    string
		steps   []travelStep
		suspend bool
	}{
		{"airport, satellite overnight, in-flight network", []travelStep{
			{"imap", airportIP, 14 * time.Hour}, {"smtp", airportIP, 14 * time.Hour}, {"imap", satelliteIP, 8 * time.Hour},
			{"smtp", satelliteIP, 7 * time.Hour}, {"imap", inFlightIP, time.Hour}, {"smtp", inFlightIP, time.Hour}}, false},
		{"airport, two satellite gateways an hour apart", []travelStep{
			{"imap", airportIP, 4 * time.Hour}, {"smtp", satelliteIP, 2 * time.Hour}, {"smtp", satelliteIP2, time.Hour}}, false},
		{"two countries on ordinary networks, nothing sent", []travelStep{
			{"imap", airportIP, 20 * time.Hour}, {"imap", hotelIP, time.Hour}}, false},
		{"two countries, mail answered from each after logging in", []travelStep{
			{"imap", airportIP, 20 * time.Hour}, {"smtp", airportIP, 19 * time.Hour},
			{"imap", hotelIP, 2 * time.Hour}, {"smtp", hotelIP, time.Hour}}, false},
		{"two countries, mail answered in webmail", []travelStep{
			{"webmail", airportIP, 20 * time.Hour}, {"webmail send", "", 19 * time.Hour},
			{"webmail", hotelIP, 2 * time.Hour}, {"webmail send", "", time.Hour}}, false},
		{"stolen: one login, then sends from two more countries", []travelStep{
			{"imap", airportIP, 20 * time.Hour}, {"smtp", hotelIP, time.Hour}, {"smtp", otherHotelIP, 30 * time.Minute}}, true},
		{"stolen: sends from two countries, never logged in", []travelStep{
			{"smtp", hotelIP, time.Hour}, {"smtp", otherHotelIP, 30 * time.Minute}}, true},
		{"stolen: a send, then a login from the same country and another", []travelStep{
			{"smtp", hotelIP, 2 * time.Hour}, {"imap", hotelIP, time.Hour}, {"imap", otherHotelIP, 30 * time.Minute}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, calls := travelCase(t)
			got := findingsOf(travel(t, tc.steps...), "email_mailbox_compromise")
			if tc.suspend {
				onlyIncident(t, got)
			} else if len(got) != 0 {
				t.Errorf("reported an incident: %+v", got)
			}
			if suspended := len(*calls) > 0; suspended != tc.suspend {
				t.Errorf("suspended = %v, want %v", suspended, tc.suspend)
			}
		})
	}
}

// A login-only pair raises no incident, so the second country needs a finding
// of its own.
func TestEveryNewLoginCountryIsReported(t *testing.T) {
	travelCase(t)
	got := findingsOf(travel(t,
		travelStep{"imap", airportIP, 2 * time.Hour}, travelStep{"imap", hotelIP, time.Hour},
		travelStep{"imap", hotelIP, time.Hour}, travelStep{"webmail", airportIP, time.Hour}), "email_suspicious_geo")
	if len(got) != 2 || got[0].SourceIP != airportIP || got[1].SourceIP != hotelIP {
		t.Fatalf("geo findings = %+v, want one for each new country", got)
	}
}

// A gateway's country must not become one the mailbox is known in, or a
// thief there would be taken for the owner.
func TestUnlocatedNetworkLeavesCountriesAlone(t *testing.T) {
	db, _ := travelCase(t)
	before, _ := db.GetGeoHistory(travelMailbox)
	if got := travel(t, travelStep{"imap", satelliteIP, 3 * time.Hour}, travelStep{"smtp", inFlightIP, 2 * time.Hour},
		travelStep{"webmail", satelliteIP2, time.Hour}, travelStep{"webmail send", "", time.Hour}); len(got) != 1 || got[0].Check != "email_unlocated_network" {
		t.Errorf("findings = %+v, want only the first use of the network", got)
	}
	h, _ := db.GetGeoHistory(travelMailbox)
	if len(h.Countries) != 1 || h.Countries["RO"] == 0 {
		t.Errorf("known countries = %v, want only RO", h.Countries)
	}
	// The logins still count, or a mailbox only ever used through such a
	// network would never be checked for new countries at all.
	if h.LoginCount != before.LoginCount+2 {
		t.Errorf("login count = %d, want %d", h.LoginCount, before.LoginCount+2)
	}
	if h.Webmail == nil || h.Webmail.IP != satelliteIP2 || h.Webmail.Country != "" {
		t.Errorf("last webmail login = %+v, want it unlocated", h.Webmail)
	}
	if got := todaysSendCountriesOrNone(t, db); len(got) != 0 {
		t.Errorf("sender profile countries = %v, want none", got)
	}
	if e, err := db.GetMailboxEvidence(travelMailbox); err != nil || len(e.Signals) != 0 || !e.LastNewCountry.IsZero() {
		t.Errorf("ledger = %+v, %v; want empty", e, err)
	}
}

func todaysSendCountriesOrNone(t *testing.T, db *store.DB) []string {
	t.Helper()
	flushSenderProfiles()
	p, err := db.GetSenderProfile(travelMailbox)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, day := range p.Days {
		out = append(out, day.Countries...)
	}
	return out
}

func TestMailboxOnlyUsedThroughUnlocatedNetworkIsStillChecked(t *testing.T) {
	_, calls := evidenceCase(t)
	resetSenderProfileState()
	resetBulkRecipientState()
	withTravelPlaces(t, travelPlaces)
	for range geoMinLoginCount {
		travel(t, travelStep{"imap", satelliteIP, 3 * time.Hour})
	}
	got := travel(t, travelStep{"smtp", hotelIP, time.Hour}, travelStep{"smtp", otherHotelIP, time.Hour})
	onlyIncident(t, findingsOf(got, "email_mailbox_compromise"))
	if len(*calls) == 0 {
		t.Error("the stolen mailbox was not suspended")
	}
}

// Satellite gateways change between messages, which must not look like
// sending from three countries within an hour.
func TestUnlocatedNetworkSendsAreNotCountryChurn(t *testing.T) {
	_, calls := travelCase(t)
	got := travel(t, travelStep{"smtp", homeIP, 30 * time.Minute}, travelStep{"smtp", satelliteIP, 20 * time.Minute},
		travelStep{"smtp", satelliteIP2, 10 * time.Minute})
	if len(got) != 1 || got[0].Check != "email_unlocated_network" || len(*calls) != 0 {
		t.Fatalf("findings = %+v, uapi %v; want only the network notice", got, *calls)
	}
}

// A database without network numbers cannot tell a satellite gateway from
// an ordinary address: its country counts, and logins alone still never
// suspend.
func TestMailboxTravelWithoutNetworkDatabase(t *testing.T) {
	_, calls := travelCase(t)
	places := map[string]geoip.Info{}
	for ip, info := range travelPlaces {
		info.ASN = 0
		places[ip] = info
	}
	withTravelPlaces(t, places)
	if got := findingsOf(travel(t, travelStep{"imap", airportIP, 3 * time.Hour}, travelStep{"imap", satelliteIP, 2 * time.Hour}), "email_mailbox_compromise"); len(got) != 0 || len(*calls) != 0 {
		t.Fatalf("logins alone produced %+v, uapi %v", got, *calls)
	}
	onlyIncident(t, findingsOf(travel(t, travelStep{"smtp", otherHotelIP, time.Hour}), "email_mailbox_compromise"))
}

func TestOneNewCountryKeepsItsWeightWithOtherSigns(t *testing.T) {
	for _, tc := range []struct {
		kind    string
		suspend bool
	}{
		{signalCrack, true}, {signalBruteCrack, true}, {signalRedirect, true},
		{signalForgedSender, true}, {signalBulkRecipients, true}, {signalReputation, false},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			_, calls := evidenceCase(t)
			at := time.Now()
			observeMailboxSignal(eximAutoHoldConfig(), travelMailbox, newCountry("DE", at.Add(-time.Minute)))
			got := observeMailboxSignal(eximAutoHoldConfig(), travelMailbox, mailboxSignal{kind: tc.kind, key: "k", at: at, detail: tc.kind})
			if (len(got) == 1) != tc.suspend || (len(*calls) > 0) != tc.suspend {
				t.Fatalf("findings = %+v, uapi %v; want suspended = %v", got, *calls, tc.suspend)
			}
		})
	}
}

func TestExchangeOnlineHidesTheCountry(t *testing.T) {
	inside := exchangeOnlineRanges[0].Addr().Next()
	outside := exchangeOnlineRanges[0].Addr().Prev() // the next block is shared with rented servers
	prev := geoLookup
	geoLookup = func(string) geoip.Info { return geoip.Info{Country: "NL", ASN: 8075} }
	t.Cleanup(func() { geoLookup = prev })
	for ip, want := range map[string]bool{
		inside.String(): true, "::ffff:" + inside.String(): true, outside.String(): false, homeIP: false, "": false,
	} {
		if info, hidden := mailboxLocation(ip); (hidden != "") != want || (info.Country == "") != want {
			t.Errorf("mailboxLocation(%q) = %+v, %v; want hidden = %v", ip, info, hidden, want)
		}
	}
}

// Outlook syncs from whichever Microsoft server is free, in any country.
func TestOutlookSyncIsNotTravel(t *testing.T) {
	db, calls := travelCase(t)
	places := map[string]geoip.Info{homeIP: travelPlaces[homeIP]}
	var steps []travelStep
	for i, country := range []string{"NL", "IE", "AT"} {
		ip := exchangeOnlineRanges[i].Addr().Next().String()
		places[ip] = geoip.Info{Country: country} // no network database needed
		steps = append(steps, travelStep{"imap", ip, time.Hour}, travelStep{"smtp", ip, time.Hour})
	}
	withTravelPlaces(t, places)
	if got := travel(t, steps...); len(got) != 1 || got[0].Check != "email_unlocated_network" || len(*calls) != 0 {
		t.Fatalf("findings = %+v, uapi %v; want only the network notice", got, *calls)
	}
	if h, _ := db.GetGeoHistory(travelMailbox); len(h.Countries) != 1 {
		t.Errorf("known countries = %v, want only home", h.Countries)
	}
}

func TestSendMarkerSurvivesLoginsInTheSameRow(t *testing.T) {
	at := time.Now().UTC().Truncate(24 * time.Hour).Add(12 * time.Hour)
	for name, signs := range map[string][]mailboxSignal{
		"send then login":  {newCountrySend("DE", at), newCountry("DE", at.Add(time.Hour))},
		"login then send":  {newCountry("DE", at.Add(-time.Hour)), newCountrySend("DE", at)},
		"older send later": {newCountrySend("DE", at), newCountrySend("DE", at.Add(-time.Hour))},
	} {
		var e store.MailboxEvidence
		for _, s := range signs {
			recordMailboxSignal(&e, s)
		}
		if len(e.Signals) != 1 || e.Signals[0].Count != 2 || !e.Signals[0].LastSend.Equal(at) {
			t.Errorf("%s: ledger = %+v, want one row last sent from at %v", name, e.Signals, at)
		}
	}
}

// Displaced countries are no longer told apart, so their sends pair with
// nothing. The newest send always keeps its own row.
func TestSendMarkerInOverflow(t *testing.T) {
	now := time.Now().UTC()
	e := store.MailboxEvidence{Signals: []store.MailboxSignal{
		{Kind: signalNewCountry, Overflow: true, First: now, Last: now, LastSend: now, Count: 3},
		{Kind: signalNewCountry, Key: "DE", First: now, Last: now, Count: 1}}}
	if got := mailboxEvidenceScore(e); got >= mailboxCompromiseScore {
		t.Errorf("a grouped send formed a pair: score %d", got)
	}
	e = store.MailboxEvidence{}
	for i := range 2 * mailboxSignalKeysPerKind {
		recordMailboxSignal(&e, newCountry(string(rune('a'+i)), now.Add(time.Duration(i-100)*time.Minute)))
	}
	if got := mailboxEvidenceScore(e); got >= mailboxCompromiseScore {
		t.Fatalf("logins alone scored %d", got)
	}
	recordMailboxSignal(&e, newCountrySend("DE", now))
	if got := mailboxEvidenceScore(e); got < mailboxCompromiseScore {
		t.Errorf("a send after many logins scored %d", got)
	}
}

// Only a send seen after the release may count toward a new incident.
func TestReleaseDropsEarlierSendMarker(t *testing.T) {
	released := time.Now().Add(-2 * time.Hour)
	for name, tc := range map[string]struct {
		lastSend time.Time
		kept     bool
	}{
		"sent before release": {released.Add(-time.Hour), false},
		"sent after release":  {released.Add(time.Hour), true},
	} {
		t.Run(name, func(t *testing.T) {
			db, _ := evidenceCase(t)
			row := cpanelRow(travelMailbox, store.AppliedSuspendLogin)
			row.ReleasedAt = &released
			putRows(t, db, row)
			last := released.Add(time.Hour)
			if _, err := db.UpdateMailboxEvidence(travelMailbox, func(e *store.MailboxEvidence) {
				e.Signals = []store.MailboxSignal{
					{Kind: signalNewCountry, Key: "DE", First: released.Add(-2 * time.Hour), Last: last, LastSend: tc.lastSend, Count: 3},
					{Kind: signalNewCountry, Key: "BR", First: last, Last: last, Count: 1}}
			}); err != nil {
				t.Fatal(err)
			}
			e, err := evidenceResponse{id: row.ID}.currentEvidence(db, travelMailbox)
			if err != nil || len(e.Signals) != 2 {
				t.Fatalf("evidence = %+v, %v", e, err)
			}
			if kept := !e.Signals[0].LastSend.IsZero(); kept != tc.kept || (mailboxEvidenceScore(e) >= mailboxCompromiseScore) != tc.kept {
				t.Errorf("send marker kept = %v, score %d; want kept = %v", kept, mailboxEvidenceScore(e), tc.kept)
			}
		})
	}
}

// Such a network hides the country, so its first use is the only trace a
// thief behind one leaves. It must stay a notice: no evidence, no incident.
func TestUnlocatedNetworkFirstUseIsReported(t *testing.T) {
	outlookIP := exchangeOnlineRanges[0].Addr().Next().String()
	for _, tc := range []struct {
		name  string
		steps []travelStep
		want  []string
	}{
		{"each kind of network once, whatever the protocol", []travelStep{
			{"imap", satelliteIP, 5 * time.Hour}, {"smtp", satelliteIP2, 4 * time.Hour}, {"webmail", inFlightIP, 3 * time.Hour},
			{"imap", outlookIP, 2 * time.Hour}, {"imap", outlookIP, time.Hour}}, []string{satelliteIP, outlookIP}},
		{"sends without any login", []travelStep{
			{"smtp", satelliteIP, 2 * time.Hour}, {"smtp", satelliteIP, time.Hour}, {"imap", satelliteIP, time.Minute}}, []string{satelliteIP}},
		{"a webmail send adds nothing to its login", []travelStep{
			{"webmail", satelliteIP, 2 * time.Hour}, {"webmail send", "", time.Hour}}, []string{satelliteIP}},
		{"ordinary networks", []travelStep{
			{"imap", airportIP, 2 * time.Hour}, {"smtp", homeIP, time.Hour}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, calls := travelCase(t)
			var got []string
			for _, f := range findingsOf(travel(t, tc.steps...), "email_unlocated_network") {
				got = append(got, f.SourceIP)
				if f.Severity != alert.Warning || !checks.IsSummaryNotice(f) || !incident.KeyFor(f).IsEmpty() ||
					f.Mailbox != travelMailbox || f.Domain != "victim.example" || f.TenantID != "cpuser" || f.Timestamp.IsZero() {
					t.Errorf("notice = %#v, summary %v, incident key %+v", f, checks.IsSummaryNotice(f), incident.KeyFor(f))
				}
				if checkpolicy.AddressEvidence(f.Check, f.Severity) || checks.ManualBlockIP(f) != "" {
					t.Errorf("notice identified %s as a block target", f.SourceIP)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("reported %v, want %v", got, tc.want)
			}
			if tc.want == nil {
				return
			}
			if e, err := db.GetMailboxEvidence(travelMailbox); err != nil || len(e.Signals) != 0 || len(*calls) != 0 {
				t.Errorf("notice became evidence: %+v, %v, calls %v", e, err, *calls)
			}
		})
	}
}

// A send just after a login must renew the full window, even on the same day.
func TestUnlocatedNetworkRemembersLastSend(t *testing.T) {
	db, _ := travelCase(t)
	cfg := dryRunConfig()
	now := time.Now().UTC().Truncate(time.Second)
	last := now.Add(-geoHistoryMaxAge * time.Second)
	if got := parseDovecotLogLine(geoDovecotLine(last.Add(-time.Hour), satelliteIP, travelMailbox), cfg, true); len(got) != 1 {
		t.Fatalf("first login produced %v, want one notice", got)
	}
	if got := parseEximLogLine(geoSendAt("Real@Victim.Example", inFlightIP, last), cfg); len(got) != 0 {
		t.Errorf("send after login produced %v", got)
	}
	if h, _ := db.GetGeoHistory(travelMailbox); h.Networks[networkSatellite] != last.Unix() {
		t.Errorf("history after send = %v, want last use %v", h.Networks, last)
	}
	if got := parseDovecotLogLine(geoDovecotLine(now, satelliteIP2, travelMailbox), cfg, true); len(got) != 0 {
		t.Errorf("notice repeated within a month of the send: %v", got)
	}
}

func TestUnlocatedNetworkKeepsHistoryAcrossDelayedReaders(t *testing.T) {
	db, _ := travelCase(t)
	outlookIP := exchangeOnlineRanges[0].Addr().Next().String()
	got := travel(t,
		travelStep{"imap", satelliteIP, 31 * 24 * time.Hour},
		travelStep{"imap", outlookIP, 0},
		travelStep{"smtp", inFlightIP, 29 * 24 * time.Hour},
		travelStep{"imap", satelliteIP2, time.Hour})
	if len(got) != 2 || got[0].SourceIP != satelliteIP || got[1].SourceIP != outlookIP {
		t.Errorf("delayed send produced %v, want one notice per kind", got)
	}
	if h, _ := db.GetGeoHistory(travelMailbox); len(h.Networks) != 2 {
		t.Errorf("history lost a network: %v", h.Networks)
	}
}

func TestUnlocatedNetworkBoundsFutureSendTime(t *testing.T) {
	db, _ := travelCase(t)
	now := time.Now().UTC().Truncate(time.Second)
	cfg := dryRunConfig()
	if got := observeEximSend(geoSendAt(travelMailbox, satelliteIP, now.Add(-time.Hour)), cfg, now); len(got) != 1 {
		t.Fatalf("first send produced %v, want one notice", got)
	}
	if got := observeEximSend(geoSendAt(travelMailbox, satelliteIP, now.Add(31*24*time.Hour)), cfg, now); len(got) != 0 {
		t.Errorf("future send repeated the notice: %v", got)
	}
	if h, _ := db.GetGeoHistory(travelMailbox); h.Networks[networkSatellite] != now.Unix() {
		t.Errorf("history after future send = %v, want last use %v", h.Networks, now)
	}
}

func TestConcurrentUnlocatedNetworkReaders(t *testing.T) {
	db, calls := travelCase(t)
	before, _ := db.GetGeoHistory(travelMailbox)
	cfg := eximAutoHoldConfig()
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	outlookIP := exchangeOnlineRanges[0].Addr().Next().String()
	const pairs = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	var results [pairs * 4][]alert.Finding
	for i := range pairs {
		for j, ip := range []string{satelliteIP, outlookIP} {
			seen := at.Add(time.Duration(i) * time.Minute)
			index := 4*i + 2*j
			wg.Go(func() {
				<-start
				results[index] = parseDovecotLogLine(geoDovecotLine(seen, ip, travelMailbox), cfg, true)
			})
			wg.Go(func() {
				<-start
				results[index+1] = observeEximSend(geoSendAt("Real@Victim.Example", ip, seen.Add(time.Second)), cfg, logNow())
			})
		}
	}
	close(start)
	wg.Wait()
	immediate, summary := alert.SplitByClass(cfg, slices.Concat(results[:]...))
	counts := make(map[string]int)
	for _, f := range summary {
		if f.Check != "email_unlocated_network" {
			t.Errorf("unexpected summary finding %v", f)
		}
		counts[f.SourceIP]++
	}
	if len(immediate) != 0 || !maps.Equal(counts, map[string]int{satelliteIP: 1, outlookIP: 1}) {
		t.Errorf("immediate = %v, summary = %v, want just one notice per kind", immediate, summary)
	}
	last := at.Add((pairs-1)*time.Minute + time.Second).Unix()
	h, _ := db.GetGeoHistory(travelMailbox)
	if !maps.Equal(h.Networks, map[string]int64{networkSatellite: last, networkOutlook: last}) ||
		h.LoginCount != before.LoginCount+2*pairs || !maps.Equal(h.Countries, before.Countries) {
		t.Errorf("concurrent history = %+v, want both sends at %d and every login", h, last)
	}
	if e, err := db.GetMailboxEvidence(travelMailbox); err != nil || len(e.Signals) != 0 || len(*calls) != 0 {
		t.Errorf("notice became evidence: %+v, %v, calls %v", e, err, *calls)
	}
}

func TestUnlocatedNetworkOneLookupPerSend(t *testing.T) {
	travelCase(t)
	cfg := dryRunConfig()
	var lookups []string
	geoLookup = func(ip string) geoip.Info {
		lookups = append(lookups, ip)
		return travelPlaces[ip]
	}
	for _, ip := range []string{satelliteIP, inFlightIP, exchangeOnlineRanges[0].Addr().Next().String()} {
		lookups = nil
		parseEximLogLine(geoSendAt(travelMailbox, ip, time.Now()), cfg)
		if !slices.Equal(lookups, []string{ip}) {
			t.Errorf("lookups for send from %s = %v, want one", ip, lookups)
		}
	}
}

// A send can independently trip the sender profile. The notice cannot
// speak for what the other checks did about that same message.
func TestUnlocatedNetworkNoticeAlongsideSenderResponse(t *testing.T) {
	db, calls := travelCase(t)
	resetEmailRateState()
	t.Cleanup(resetEmailRateState)
	now := time.Now()
	seedSenderBaseline(t, db, now, travelMailbox, senderBaselineMinDays, func(int) *store.SenderDay {
		return &store.SenderDay{Sends: 1, IPs: []string{homeIP}, MaxHourIPs: 1, Countries: []string{"RO"}}
	})
	cfg := eximAutoHoldConfig()
	for _, ip := range []string{homeIP, airportIP, "192.0.2.4"} {
		observeEximSend(geoSendAt(travelMailbox, ip, now), cfg, now)
	}
	if len(*calls) != 0 {
		t.Fatal("mailbox already suspended before the gateway send")
	}
	got := observeEximSend(geoSendAt(travelMailbox, satelliteIP, now), cfg, now)
	if f := compromiseFindings(got); len(f) != 1 || f[0].Severity != alert.Critical || len(*calls) != 2 {
		t.Fatalf("want independent sender profile suspension, got %v, calls %v", got, *calls)
	}
	notice := findingsOf(got, "email_unlocated_network")
	if len(notice) != 1 || !strings.Contains(notice[0].Details, "This notice cannot suspend a mailbox or block an address") {
		t.Errorf("notice must describe only its own effect: %v", notice)
	}
}

func TestUnlocatedNetworkIsReportedAgainAfterAMonth(t *testing.T) {
	travelCase(t)
	now := time.Now()
	for _, tc := range []struct {
		ago  time.Duration
		want int
	}{{70 * 24 * time.Hour, 1}, {45 * 24 * time.Hour, 0}, {20 * 24 * time.Hour, 0}, {0, 0}} {
		if got := observeSendNetwork(travelMailbox, satelliteIP, networkSatellite, now.Add(-tc.ago)); len(got) != tc.want {
			t.Errorf("send %v ago: %+v, want %d", tc.ago, got, tc.want)
		}
	}
	if got := observeSendNetwork(travelMailbox, satelliteIP, networkSatellite, now.Add(31*24*time.Hour)); len(got) != 1 {
		t.Errorf("after a month without use: %+v, want one", got)
	}
}

func TestUnlocatedNetworkNoticeLimits(t *testing.T) {
	db, _ := travelCase(t)
	cfg := dryRunConfig()
	d, _ := newPairingDaemon(t, cfg)
	// Any local user can write a line in a mail log file. It must neither
	// report nor use up the notice of a real login.
	before, _ := db.GetGeoHistory(travelMailbox)
	line := geoDovecotLine(time.Now(), satelliteIP, travelMailbox)
	if got := d.handleMailLine(line, fileMailObs, cfg); len(got) != 0 {
		t.Errorf("file login: %+v", got)
	}
	if h, _ := db.GetGeoHistory(travelMailbox); h.LoginCount != before.LoginCount || len(h.Networks) != 0 {
		t.Errorf("file login changed gateway history: %+v", h)
	}
	if got := d.handleMailLine(line, trustedMailObs, cfg); len(got) != 1 || got[0].Check != "email_unlocated_network" {
		t.Errorf("real login after it: %+v, want one notice", got)
	}
	// The notice must not use up the daily limit of the country notice.
	if got := parseDovecotLogLine(geoDovecotLine(time.Now(), airportIP, travelMailbox), cfg, true); len(findingsOf(got, "email_suspicious_geo")) != 1 {
		t.Errorf("new country after it: %+v, want one", got)
	}
	// A new mailbox has no habit yet to compare with.
	const fresh = "new@victim.example"
	if got := append(observeSendNetwork(fresh, satelliteIP, networkSatellite, time.Now()),
		parseDovecotLogLine(geoDovecotLine(time.Now(), satelliteIP, fresh), cfg, true)...); len(got) != 0 {
		t.Errorf("new mailbox: %+v", got)
	}
	if h, _ := db.GetGeoHistory(fresh); h.LoginCount != 1 {
		t.Errorf("sends counted as logins: %+v", h)
	}
	cfg.InfraIPs = []string{satelliteIP}
	if err := db.SetGeoHistory(travelMailbox, store.GeoHistory{LoginCount: geoMinLoginCount}); err != nil {
		t.Fatal(err)
	}
	if got := parseEximLogLine(geoSendAt(travelMailbox, satelliteIP, time.Now()), cfg); len(got) != 0 {
		t.Errorf("own infrastructure: %+v", got)
	}
}
