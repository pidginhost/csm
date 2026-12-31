package daemon

import (
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/maillog"
	"github.com/pidginhost/csm/internal/store"
)

func TestOutageLoginArrivingDuringSettlement(t *testing.T) {
	db, _ := travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	at := time.Now().Add(-time.Hour)
	before, _ := db.GetGeoHistory(travelMailbox)
	down[airportIP] = true
	observeMailboxLoginGeo(cfg, travelMailbox, airportIP, at, true, true)
	clear(down)

	// Hold the first report after its history write, while another line
	// from the same address needs a note.
	entered, resume := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	t.Cleanup(checks.SetAccountOwnerLookupForTest(func(string) (string, bool) {
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-resume
		}
		return "", false
	}))
	done := make(chan []alert.Finding, 1)
	go func() { done <- settleUnplacedLogins(cfg) }()
	select {
	case <-entered:
	case <-done:
		t.Fatal("first login produced no report")
	}
	down[airportIP] = true
	observeMailboxLoginGeo(cfg, travelMailbox, airportIP, at.Add(time.Minute), false, true)
	clear(down)
	close(resume)
	got := append(<-done, settleUnplacedLogins(cfg)...)
	h, _ := db.GetGeoHistory(travelMailbox)
	if h.LoginCount != before.LoginCount+2 || h.Countries["TR"] != at.Add(time.Minute).Unix() ||
		h.Webmail == nil || !h.Webmail.New || !h.Webmail.At.Equal(at) || len(unplacedLogins.at) != 0 {
		t.Errorf("history = %+v, origin = %+v, pending = %d", h, h.Webmail, len(unplacedLogins.at))
	}
	if len(got) != 1 || got[0].SourceIP != airportIP {
		t.Errorf("findings = %+v, want the first login once", got)
	}
}

func TestOutageLoginRetriesFailedHistoryWrite(t *testing.T) {
	db, _ := travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	down[airportIP] = true
	travel(t, travelStep{"imap", airportIP, time.Hour})
	clear(down)
	closed := withMailboxStore(t)
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if got := settleUnplacedLogins(cfg); len(got) != 0 || !unplacedLogins.explain(travelMailbox, "TR", time.Now()) {
		t.Errorf("lost the note on a failed write, findings = %+v", got)
	}
	store.SetGlobal(db)
	got := settleUnplacedLogins(cfg)
	h, _ := db.GetGeoHistory(travelMailbox)
	if len(got) != 1 || got[0].SourceIP != airportIP || h.Countries["TR"] == 0 || len(unplacedLogins.at) != 0 {
		t.Errorf("retry = %+v, history = %+v, pending = %d", got, h, len(unplacedLogins.at))
	}
}

func TestOutageWebmailSendBeforeNextTick(t *testing.T) {
	db, calls := travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	login := time.Now().UTC().Truncate(24 * time.Hour).Add(-25 * time.Hour)
	sent := login.Add(90 * time.Minute)
	down[airportIP] = true
	observeMailboxLoginGeo(cfg, travelMailbox, airportIP, login, true, true)
	clear(down)
	got := parseEximLogLine(geoSendAt(travelMailbox, netip.IPv6Loopback().String(), sent), cfg)
	got = append(got, settleUnplacedLogins(cfg)...)
	if len(got) != 1 || got[0].SourceIP != airportIP || !strings.Contains(got[0].Message, "webmail login") || len(*calls) != 0 {
		t.Errorf("findings = %+v, calls = %v", got, *calls)
	}
	if countries := todaysSendCountriesOrNone(t, db); !slices.Equal(countries, []string{"TR"}) {
		t.Errorf("sender countries = %v, want TR", countries)
	}
	e, err := db.GetMailboxEvidence(travelMailbox)
	if err != nil || len(e.Signals) != 2 || !e.Signals[0].First.Equal(login) || !e.Signals[1].First.Equal(sent) ||
		!e.Signals[1].LastSend.IsZero() || !e.LastNewCountry.Equal(sent) {
		t.Errorf("evidence across midnight = %+v, %v", e, err)
	}
}

func TestOutageLoginPrecedesFreshActivity(t *testing.T) {
	for _, via := range []string{"imap", "smtp"} {
		t.Run(via, func(t *testing.T) {
			db, _ := travelCase(t)
			down := flakyGeo(t)
			h, _ := db.GetGeoHistory(travelMailbox)
			h.LoginCount = geoMinLoginCount - 1
			if via == "imap" {
				h.LoginCount--
			}
			if err := db.SetGeoHistory(travelMailbox, h); err != nil {
				t.Fatal(err)
			}
			down[homeIP] = true
			travel(t, travelStep{"imap", homeIP, time.Hour})
			clear(down)
			got := travel(t, travelStep{via, airportIP, time.Minute})
			got = append(got, settleUnplacedLogins(eximAutoHoldConfig())...)
			e, err := db.GetMailboxEvidence(travelMailbox)
			if err != nil || len(got) != 1 || got[0].SourceIP != airportIP || len(e.Signals) != 1 ||
				e.Signals[0].Key != "TR" || e.Signals[0].LastSend.IsZero() != (via == "imap") {
				t.Errorf("reports = %+v, evidence = %+v, %v", got, e, err)
			}
		})
	}
}

func TestOutageLoginKeepsReplayIdentity(t *testing.T) {
	for _, another := range []bool{false, true} {
		t.Run(map[bool]string{false: "timer", true: "live login"}[another], func(t *testing.T) {
			db, calls := travelCase(t)
			down := flakyGeo(t)
			cfg := eximAutoHoldConfig()
			at := time.Now().Add(-3 * time.Hour).Truncate(time.Second)
			replayClock.Store(&at)
			t.Cleanup(func() { replayClock.Store(nil) })
			down[airportIP] = true
			observeMailboxLoginGeo(cfg, travelMailbox, airportIP, at, false, true)
			replayClock.Store(nil)
			clear(down)
			var got []alert.Finding
			if another {
				got = observeMailboxLoginGeo(cfg, travelMailbox, airportIP, time.Now(), false, true)
			}
			got = append(got, settleUnplacedLogins(cfg)...)
			if len(got) != 1 || got[0].SourceIP != airportIP || !got[0].Timestamp.Equal(at) ||
				!got[0].LogReplayAt.Equal(at) || !got[0].AutoIPResponseEvaluated || !strings.HasPrefix(got[0].DedupKey, "expired:") {
				t.Errorf("want the expired journal notice, got %+v", got)
			}
			if e, err := db.GetMailboxEvidence(travelMailbox); err != nil || len(e.Signals) != 0 || len(*calls) != 0 {
				t.Errorf("old login became evidence: %+v, %v, calls %v", e, err, *calls)
			}
		})
	}
}

func TestOutageLoginKeepsJournalObservation(t *testing.T) {
	travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	d := New(cfg, nil, nil, "")
	at := time.Now().Add(-90 * time.Minute).Truncate(time.Second)
	obs := alert.Observation{Producer: string(checkpolicy.ProducerMailJournal), Stream: "mail", Cursor: "entry", ObservedAt: at}
	down[airportIP] = true
	replayClock.Store(&at)
	t.Cleanup(func() { replayClock.Store(nil) })
	d.handleMailLine(geoDovecotLine(at, airportIP, travelMailbox), obs, cfg)
	replayClock.Store(nil)
	clear(down)
	got := settleUnplacedLogins(cfg)
	if len(got) != 1 || got[0].Observation != obs || !got[0].Timestamp.Equal(at) || !got[0].LogReplayAt.Equal(at) ||
		!strings.HasPrefix(got[0].DedupKey, "backlog:") {
		t.Errorf("recovered journal finding = %+v, want observation %+v", got, obs)
	}
}

func TestOutageWebmailOriginAndOrder(t *testing.T) {
	for _, tc := range []struct {
		name, first, last string
		delay             time.Duration
	}{
		{"same second", hotelIP, airportIP, 0},
		{"same address", airportIP, airportIP, time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, _ := travelCase(t)
			down := flakyGeo(t)
			cfg := eximAutoHoldConfig()
			at := time.Now().Add(-time.Hour).Truncate(time.Second)
			down[tc.first], down[tc.last] = true, true
			observeMailboxLoginGeo(cfg, travelMailbox, tc.first, at, true, true)
			observeMailboxLoginGeo(cfg, travelMailbox, tc.last, at.Add(tc.delay), true, true)
			clear(down)
			got := settleUnplacedLogins(cfg)
			h, _ := db.GetGeoHistory(travelMailbox)
			if h.Webmail == nil || h.Webmail.IP != tc.last || h.Webmail.New != (tc.first != tc.last) || !h.Webmail.At.Equal(at.Add(tc.delay)) {
				t.Errorf("last webmail login = %+v", h.Webmail)
			}
			want := 1
			if tc.first != tc.last {
				want++
			}
			if len(got) != want || len(h.NewSince) != want || got[0].SourceIP != tc.first || got[want-1].SourceIP != tc.last || !strings.Contains(got[0].Message, "webmail login") {
				t.Errorf("reports = %+v, want webmail starting with %s", got, tc.first)
			}
		})
	}
}

func TestOutageNetworkNoticeUsesReadTime(t *testing.T) {
	travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	down[satelliteIP] = true
	observeMailboxLoginGeo(cfg, travelMailbox, satelliteIP, time.Now().Add(-time.Hour), false, true)
	notes := unplacedLogins.at[travelMailbox][satelliteIP]
	if len(notes) != 1 {
		t.Fatalf("got %d pending logins, want one", len(notes))
	}
	readAt := notes[0].readAt
	clear(down)
	got := settleUnplacedLogins(cfg)
	if len(got) != 1 || got[0].Check != "email_unlocated_network" || !got[0].Timestamp.Equal(readAt) {
		t.Errorf("network notice = %+v, want login read time %v", got, readAt)
	}
}

func TestOutageRepeatedLoginsKeepFirstLastAndWebmail(t *testing.T) {
	db, _ := travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	at := time.Now().Add(-time.Hour)
	before, _ := db.GetGeoHistory(travelMailbox)
	down[airportIP] = true
	for i, webmail := range []bool{false, true, false, true, false, false} {
		observeMailboxLoginGeo(cfg, travelMailbox, airportIP, at.Add(time.Duration(i)*time.Minute), webmail, true)
	}
	if n := len(unplacedLogins.at[travelMailbox][airportIP]); n != 3 {
		t.Fatalf("kept %d pending logins, want three", n)
	}
	clear(down)
	got := settleUnplacedLogins(cfg)
	h, _ := db.GetGeoHistory(travelMailbox)
	if h.LoginCount != before.LoginCount+3 || !h.NewSince["TR"].Equal(at) || h.Countries["TR"] != at.Add(5*time.Minute).Unix() ||
		h.Webmail == nil || !h.Webmail.At.Equal(at.Add(3*time.Minute)) || h.Webmail.New || len(unplacedLogins.at) != 0 {
		t.Errorf("history = %+v, webmail = %+v, pending = %d", h, h.Webmail, len(unplacedLogins.at))
	}
	if len(got) != 1 || got[0].SourceIP != airportIP || !strings.Contains(got[0].Message, "email login") {
		t.Errorf("reports = %+v, want the first IMAP login once", got)
	}
}

func TestOutageSettlesOtherMailboxesOnPartialAnswer(t *testing.T) {
	db, _ := travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	at := time.Now().Add(-time.Hour)
	const other = "other@example.com"
	homeHistory(t, db, other, nil)
	down[airportIP], down[hotelIP] = true, true
	observeMailboxLoginGeo(cfg, travelMailbox, airportIP, at, false, true)
	observeMailboxLoginGeo(cfg, other, hotelIP, at, false, true)
	// Only the first lookup fails. Either mailbox can be visited first.
	first := true
	geoLookup = func(ip string) geoip.Info {
		if first {
			first = false
			return geoip.Info{Unavailable: true}
		}
		return travelPlaces[ip]
	}
	got := settleUnplacedLogins(cfg)
	if len(got) != 1 || len(unplacedLogins.at) != 1 {
		t.Errorf("first pass = %+v, pending = %d, want one of each", got, len(unplacedLogins.at))
	}
	got = append(got, settleUnplacedLogins(cfg)...)
	if len(got) != 2 || got[0].SourceIP == got[1].SourceIP || len(unplacedLogins.at) != 0 {
		t.Errorf("both passes = %+v, pending = %d", got, len(unplacedLogins.at))
	}
}

func TestOutageReplayStatusBelongsToEachLogin(t *testing.T) {
	db, _ := travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	down[airportIP] = true
	replay := time.Now().Add(-3 * time.Hour)
	replayClock.Store(&replay)
	t.Cleanup(func() { replayClock.Store(nil) })
	observeMailboxLoginGeo(cfg, travelMailbox, airportIP, replay, false, true)
	replayClock.Store(nil)
	// A buffered live record can be older than the last replayed one.
	live := replay.Add(-time.Hour)
	observeMailboxLoginGeo(cfg, travelMailbox, airportIP, live, true, true)
	clear(down)
	got := settleUnplacedLogins(cfg)
	e, err := db.GetMailboxEvidence(travelMailbox)
	if len(got) != 1 || !got[0].LogReplayAt.IsZero() || err != nil || len(e.Signals) != 1 || !e.Signals[0].First.Equal(live) {
		t.Errorf("live login lost its evidence: %+v, %+v, %v", got, e, err)
	}
}

func TestOutageBeforeReleaseDoesNotReport(t *testing.T) {
	for _, ip := range []string{airportIP, satelliteIP} {
		t.Run(ip, func(t *testing.T) {
			db, _ := travelCase(t)
			down := flakyGeo(t)
			cfg := eximAutoHoldConfig()
			down[ip] = true
			at := time.Now().Add(-3 * time.Hour)
			replayClock.Store(&at)
			t.Cleanup(func() { replayClock.Store(nil) })
			observeMailboxLoginGeo(cfg, travelMailbox, ip, at, false, true)
			replayClock.Store(nil)
			if _, err := db.UpdateMailboxEvidence(travelMailbox, func(e *store.MailboxEvidence) {
				e.ClearedAt = at.Add(time.Hour)
			}); err != nil {
				t.Fatal(err)
			}
			clear(down)
			if got := settleUnplacedLogins(cfg); len(got) != 0 {
				t.Errorf("reported a pre-release login: %+v", got)
			}
			if e, err := db.GetMailboxEvidence(travelMailbox); err != nil || len(e.Signals) != 0 || !e.LastNewCountry.IsZero() {
				t.Errorf("pre-release evidence: %+v, %v", e, err)
			}
		})
	}
}

func TestOutageNoticesRespectStoredRelease(t *testing.T) {
	db, _ := travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	login := time.Now().Add(-3 * time.Hour)
	replayClock.Store(&login)
	t.Cleanup(func() { replayClock.Store(nil) })
	for _, ip := range []string{airportIP, satelliteIP} {
		down[ip] = true
		observeMailboxLoginGeo(cfg, travelMailbox, ip, login, false, true)
	}
	replayClock.Store(nil)
	// Older releases left the cutoff on the suspension alone.
	released := login.Add(time.Hour)
	row := cpanelRow(travelMailbox, store.AppliedSuspendLogin)
	row.SuspendedAt = login.Add(time.Minute)
	row.ReleasedAt = &released
	putRows(t, db, row)
	clear(down)
	got := settleUnplacedLogins(cfg)
	h, _ := db.GetGeoHistory(travelMailbox)
	if len(got) != 0 || len(unplacedLogins.at) != 0 || h.Countries["TR"] == 0 || h.Networks[networkSatellite] == 0 {
		t.Errorf("reports = %+v, history = %+v, pending = %d", got, h, len(unplacedLogins.at))
	}
}

// The SMTP reader saw the old history. By the time it tries the notes the
// login is in the store and the note is gone.
func TestOutageSendRechecksHistoryAfterNoteRetires(t *testing.T) {
	db, calls := travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	at := time.Now().Add(-time.Hour)
	down[airportIP] = true
	observeMailboxLoginGeo(cfg, travelMailbox, airportIP, at, false, true)
	sent := at.Add(time.Minute)
	h, _ := db.GetGeoHistory(travelMailbox)
	if loginBeforeSend(h, "TR", sent) {
		t.Fatal("login was already recorded")
	}
	clear(down)
	settleUnplacedLogins(cfg)
	if unplacedLogins.explain(travelMailbox, "TR", sent) {
		t.Fatal("note was not retired")
	}
	observeMailboxSignal(cfg, travelMailbox, newCountrySend("TR", sent))
	got := observeMailboxLoginGeo(cfg, travelMailbox, hotelIP, sent.Add(time.Minute), false, true)
	s, ok := ledgerSignal(t, db, travelMailbox, signalNewCountry, "TR")
	if !ok || s.Count != 1 || !s.LastSend.IsZero() || len(got) != 1 || got[0].SourceIP != hotelIP || len(*calls) != 0 {
		t.Errorf("unexpected send evidence: %+v, reports %+v, calls %v", s, got, *calls)
	}
}

func TestOutageWebmailOriginChangesDuringLookup(t *testing.T) {
	db, _ := travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	at := time.Now().Add(-time.Hour)
	homeHistory(t, db, travelMailbox, &store.WebmailLogin{IP: homeIP, Country: "RO", At: at})
	lookup := geoLookup
	geoLookup = func(ip string) geoip.Info {
		// The send read the previous origin. Both the invalidation and
		// recovery finish while the worker is checking its network.
		geoLookup = lookup
		down[airportIP] = true
		observeMailboxLoginGeo(cfg, travelMailbox, airportIP, at.Add(time.Minute), true, true)
		clear(down)
		settleUnplacedLogins(cfg)
		return lookup(ip)
	}
	country, _, origin := sendCountry(cfg, travelMailbox, netip.IPv6Loopback().String(), at.Add(2*time.Minute))
	if country != "TR" || origin == nil || origin.IP != airportIP || !origin.New {
		t.Errorf("webmail inherited a stale login: %q %+v", country, origin)
	}
}

func TestOutageWaitingLoginKeepsItsAnswer(t *testing.T) {
	db, _ := travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	cfg.InfraIPs = []string{hotelIP}
	at := time.Now().Add(-time.Hour)
	down[airportIP] = true
	observeMailboxLoginGeo(cfg, travelMailbox, airportIP, at, false, true)
	// One address already has an answer and the other needs none.
	got := observeMailboxLoginGeo(cfg, travelMailbox, otherHotelIP, at.Add(time.Minute), false, true)
	got = append(got, observeMailboxLoginGeo(cfg, travelMailbox, hotelIP, at.Add(2*time.Minute), true, true)...)
	clear(down)
	down[otherHotelIP] = true
	got = append(got, settleUnplacedLogins(cfg)...)
	h, _ := db.GetGeoHistory(travelMailbox)
	if len(got) != 2 || got[0].SourceIP != airportIP || got[1].SourceIP != otherHotelIP ||
		h.Webmail == nil || h.Webmail.IP != hotelIP || h.Webmail.Country != "" || h.Countries["LK"] != 0 || len(unplacedLogins.at) != 0 {
		t.Errorf("reports = %+v, history = %+v, webmail = %+v, pending = %d", got, h, h.Webmail, len(unplacedLogins.at))
	}
}

func TestOutageLoginAnswersArriveInDifferentBatches(t *testing.T) {
	db, _ := travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	at := time.Now().Add(-time.Hour)
	before, _ := db.GetGeoHistory(travelMailbox)
	down[airportIP], down[hotelIP] = true, true
	observeMailboxLoginGeo(cfg, travelMailbox, airportIP, at, false, true)
	observeMailboxLoginGeo(cfg, travelMailbox, hotelIP, at.Add(time.Minute), true, true)
	delete(down, hotelIP)
	if got := settleUnplacedLogins(cfg); len(got) != 0 {
		t.Fatalf("later login overtook the earlier one: %+v", got)
	}
	delete(down, airportIP)
	down[hotelIP] = true
	got := settleUnplacedLogins(cfg)
	h, _ := db.GetGeoHistory(travelMailbox)
	if len(got) != 2 || got[0].SourceIP != airportIP || got[1].SourceIP != hotelIP ||
		h.LoginCount != before.LoginCount+2 || h.Webmail == nil || h.Webmail.IP != hotelIP || len(unplacedLogins.at) != 0 {
		t.Errorf("reports = %+v, history = %+v, pending = %d", got, h, len(unplacedLogins.at))
	}
}

func TestOutageLoginDoesNotBorrowNextPosition(t *testing.T) {
	for _, replay := range []bool{false, true} {
		t.Run(map[bool]string{false: "live", true: "journal replay"}[replay], func(t *testing.T) {
			db, _ := travelCase(t)
			down := flakyGeo(t)
			d := New(eximAutoHoldConfig(), nil, nil, "")
			login := time.Now().Add(-30 * time.Minute).Truncate(time.Second)
			t.Cleanup(func() { replayClock.Store(nil) })
			dispatch := func(at time.Time, ip, cursor string) {
				t.Helper()
				if replay {
					replayClock.Store(&at)
				}
				line := maillog.Line{Message: geoDovecotLine(at, ip, travelMailbox),
					Position: maillog.Position{Stream: "mail", Cursor: cursor, ObservedAt: at}}
				if !d.dispatchLogLine(checkpolicy.ProducerMailJournal, line, d.handleMailLine) {
					t.Fatal("login dispatch stopped")
				}
			}
			down[airportIP] = true
			dispatch(login, airportIP, "first")
			clear(down)
			dispatch(login.Add(time.Minute), homeIP, "second")
			got := drainObservedFindings(d.alertCh)
			if len(got) != 1 || got[0].SourceIP != airportIP || got[0].Observation.Cursor != "first" || !got[0].Observation.ObservedAt.Equal(login) {
				t.Fatalf("recovered report has the wrong position: %+v", got)
			}
			if replay && (!got[0].Timestamp.Equal(login) || !got[0].LogReplayAt.Equal(login)) || !replay && !got[0].LogReplayAt.IsZero() {
				t.Errorf("recovered report has the wrong replay time: %+v", got)
			}
			h, _ := db.GetGeoHistory(travelMailbox)
			if !h.NewSince["TR"].Equal(login) || len(unplacedLogins.at) != 0 {
				t.Errorf("history = %+v, pending = %d", h, len(unplacedLogins.at))
			}
		})
	}
}

// The session log has no position. A later Exim line that prompts a
// retry cannot supply one for that login.
func TestOutageWebmailDoesNotBorrowSendPosition(t *testing.T) {
	travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	login := time.Now().Add(-time.Hour).Truncate(time.Second)
	down[airportIP] = true
	observeMailboxLoginGeo(cfg, travelMailbox, airportIP, login, true, true)
	clear(down)
	w, path, ch := observingWatcher(t, checkpolicy.ProducerEximLog)
	w.handler, w.cfg = parseEximLogLine, cfg
	appendLog(t, path, geoSendAt(travelMailbox, netip.IPv6Loopback().String(), login.Add(time.Minute))+"\n")
	w.readNewLines()
	got := drainObservedFindings(ch)
	if len(got) != 1 || got[0].SourceIP != airportIP || got[0].Observation != (alert.Observation{}) {
		t.Errorf("webmail login got the Exim position: %+v", got)
	}
}

func TestOutageEndsInsideWebmailReplay(t *testing.T) {
	db, _ := travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	login := time.Now().Add(-90 * time.Minute).Truncate(time.Second)
	sent := login.Add(time.Hour)
	replayClock.Store(&login)
	t.Cleanup(func() { replayClock.Store(nil) })
	down[airportIP] = true
	travelAt(t, login, travelStep{"webmail", airportIP, 0})
	clear(down)
	replayClock.Store(&sent)
	w, _, ch := observingWatcher(t, checkpolicy.ProducerEximLog)
	w.backlog = &logBacklog{}
	line := geoSendAt(travelMailbox, netip.IPv6Loopback().String(), sent)
	obs := alert.Observation{Producer: string(w.producer), Cursor: "send", ObservedAt: sent}
	w.emitLineFindings(parseEximLogLine(line, cfg), line, obs, sent)
	replayClock.Store(nil)
	got := append(drainObservedFindings(ch), settleUnplacedLogins(cfg)...)
	if len(got) != 1 || got[0].SourceIP != airportIP || got[0].Observation != (alert.Observation{}) ||
		!got[0].Timestamp.Equal(login) || !got[0].LogReplayAt.Equal(login) || !strings.HasPrefix(got[0].DedupKey, "backlog:") {
		t.Errorf("want only the original webmail finding, got %+v", got)
	}
	if countries := todaysSendCountriesOrNone(t, db); !slices.Equal(countries, []string{"TR"}) {
		t.Errorf("sender countries = %v, want TR", countries)
	}
	if e, err := db.GetMailboxEvidence(travelMailbox); err != nil || !e.LastNewCountry.Equal(sent) {
		t.Errorf("missing webmail send: %+v, %v", e, err)
	}
}

func TestOutageSendAndTimerSettleOnce(t *testing.T) {
	db, calls := travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	at := time.Now().Add(-time.Hour).Truncate(time.Second)
	before, _ := db.GetGeoHistory(travelMailbox)
	down[airportIP] = true
	observeMailboxLoginGeo(cfg, travelMailbox, airportIP, at, false, true)
	clear(down)
	lookup := geoLookupAll
	started, resume := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	geoLookupAll = func(ips []string) []geoip.Info {
		if first.CompareAndSwap(false, true) {
			close(started)
			<-resume
		}
		return lookup(ips)
	}
	done := make(chan []alert.Finding, 1)
	go func() { done <- settleUnplacedLogins(cfg) }()
	select {
	case <-started:
	case <-done:
		t.Fatal("timer missed the pending login")
	}
	got := observeEximSend(geoSendAt(travelMailbox, airportIP, at.Add(time.Minute)), cfg, time.Now())
	close(resume)
	got = append(got, (<-done)...)
	h, _ := db.GetGeoHistory(travelMailbox)
	e, err := db.GetMailboxEvidence(travelMailbox)
	if h.LoginCount != before.LoginCount+1 || len(got) != 1 || got[0].SourceIP != airportIP ||
		err != nil || len(e.Signals) != 1 || e.Signals[0].Count != 1 || !e.Signals[0].LastSend.IsZero() ||
		!e.Signals[0].First.Equal(at) || len(*calls) != 0 || len(unplacedLogins.at) != 0 {
		t.Fatalf("history = %+v, reports = %+v, evidence = %+v, %v", h, got, e, err)
	}
}

func TestOutageReplayKeepsOlderLoginTime(t *testing.T) {
	db, _ := travelCase(t)
	down := flakyGeo(t)
	cfg := eximAutoHoldConfig()
	// A recently received journal line can describe a much older login.
	read := time.Now().Add(-time.Minute).Truncate(time.Second)
	login := read.Add(-3 * time.Hour)
	replayClock.Store(&read)
	t.Cleanup(func() { replayClock.Store(nil) })
	down[airportIP] = true
	parseDovecotLogLine(geoDovecotLine(login, airportIP, travelMailbox), cfg, true)
	replayClock.Store(nil)
	clear(down)
	got := settleUnplacedLogins(cfg)
	if len(got) != 1 || !got[0].LogReplayAt.Equal(login) || !got[0].AutoIPResponseEvaluated || len(currentResponseEvidence(got)) != 0 {
		t.Errorf("recovered an actionable finding for an old login: %+v", got)
	}
	if e, err := db.GetMailboxEvidence(travelMailbox); err != nil || len(e.Signals) != 0 {
		t.Errorf("old login became evidence: %+v, %v", e, err)
	}
}

func TestOutageWebmailSendAfterRelease(t *testing.T) {
	for _, outage := range []bool{false, true} {
		t.Run(map[bool]string{false: "placed", true: "outage"}[outage], func(t *testing.T) {
			db, calls := travelCase(t)
			down := flakyGeo(t)
			cfg := eximAutoHoldConfig()
			login := time.Now().Add(-time.Hour).Truncate(time.Second)
			down[airportIP] = outage
			observeMailboxLoginGeo(cfg, travelMailbox, airportIP, login, true, true)
			released := login.Add(time.Minute)
			if _, err := db.UpdateMailboxEvidence(travelMailbox, func(e *store.MailboxEvidence) {
				*e = store.MailboxEvidence{ClearedAt: released}
			}); err != nil {
				t.Fatal(err)
			}
			clear(down)
			got := settleUnplacedLogins(cfg)
			got = append(got, parseEximLogLine(geoSendAt(travelMailbox, netip.IPv6Loopback().String(), released.Add(time.Minute)), cfg)...)
			e, err := db.GetMailboxEvidence(travelMailbox)
			if len(got) != 0 || err != nil || len(e.Signals) != 0 || !e.LastNewCountry.IsZero() || len(*calls) != 0 {
				t.Errorf("webmail revived the released login: %+v, evidence %+v, %v", got, e, err)
			}
		})
	}
}
