package daemon

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/store"
)

var senderTestNow = time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)

func resetSenderProfileState() { senderWindows = sync.Map{} }

// senderSendLine is an authenticated Exim arrival for user from ip to rcpts.
func senderSendLine(user, ip string, rcpts ...string) string {
	return time.Now().Format(time.DateTime) + " 1abc-0000-AB <= " + user +
		" H=(helo.example) [" + ip + "]:4000 P=esmtpsa X=TLS1.3:TLS_AES_256_GCM_SHA384:256" +
		" A=dovecot_login:" + user + ` S=1200 id=x@example.com T="Regular mail" for ` + strings.Join(rcpts, " ")
}

func stubGeo(t *testing.T, byIP map[string]string) {
	t.Helper()
	prev := geoLookup
	geoLookup = func(ip string) geoip.Info { return geoip.Info{Country: byIP[ip]} }
	t.Cleanup(func() { geoLookup = prev })
}

// seedSenderBaseline stores `days` prior active days for user, counting back
// from base, each shaped by shape(i) where i is the number of days back.
func seedSenderBaseline(t *testing.T, db *store.DB, base time.Time, user string, days int, shape func(i int) *store.SenderDay) {
	t.Helper()
	p := store.SenderProfile{Days: map[string]*store.SenderDay{}}
	for i := 1; i <= days; i++ {
		p.Days[base.UTC().AddDate(0, 0, -i).Format("2006-01-02")] = shape(i)
	}
	if err := db.SetSenderProfile(user, p); err != nil {
		t.Fatal(err)
	}
}

func compromiseFindings(findings []alert.Finding) []alert.Finding {
	var out []alert.Finding
	for _, f := range findings {
		if f.Check == "email_compromised_account" {
			out = append(out, f)
		}
	}
	return out
}

func sendAt(t *testing.T, cfg *config.Config, at time.Time, user, ip string, rcpts ...string) []alert.Finding {
	t.Helper()
	return compromiseFindings(senderProfileObserve(cfg, user, ip, rcpts, at).findings)
}

func manyRecipients(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("r%d@example.net", i)
	}
	return out
}

func TestSenderProfile_SteadySingleSourceStaysSilent(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, map[string]string{"203.0.113.5": "RO"})
	withGlobalStore(t, func(_ *store.DB) {
		cfg := cloudRelayTestConfig()
		for i := 0; i < 80; i++ {
			at := senderTestNow.Add(time.Duration(i) * time.Minute)
			if got := sendAt(t, cfg, at, "user@example.com", "203.0.113.5", fmt.Sprintf("r%d@example.net", i%10)); len(got) != 0 {
				t.Fatalf("send %d from one address: unexpected %+v", i, got)
			}
		}
	})
}

func TestSenderProfile_ThreeCountriesInAnHourIsCritical(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, map[string]string{"203.0.113.5": "LK", "198.51.100.7": "IN", "192.0.2.9": "NG"})
	withGlobalStore(t, func(_ *store.DB) {
		cfg := cloudRelayTestConfig()
		if got := sendAt(t, cfg, senderTestNow, "user@example.com", "203.0.113.5", "a@example.net"); len(got) != 0 {
			t.Fatalf("one country: unexpected %+v", got)
		}
		if got := sendAt(t, cfg, senderTestNow.Add(time.Minute), "user@example.com", "198.51.100.7", "b@example.net"); len(got) != 0 {
			t.Fatalf("two countries: unexpected %+v", got)
		}
		got := sendAt(t, cfg, senderTestNow.Add(2*time.Minute), "user@example.com", "192.0.2.9", "c@example.net")
		if len(got) != 1 || got[0].Severity != alert.Critical {
			t.Fatalf("three countries in an hour: want one Critical, got %+v", got)
		}
		f := got[0]
		if !strings.Contains(f.Message, "3 countries") {
			t.Errorf("message does not explain the countries: %q", f.Message)
		}
		if f.Mailbox != "user@example.com" || f.Domain != "example.com" {
			t.Errorf("mailbox=%q domain=%q", f.Mailbox, f.Domain)
		}
		if f.SourceIP != "" {
			t.Errorf("source IP %q would let the response block the owner's own address", f.SourceIP)
		}
	})
}

func TestSenderProfile_HourChurnFloor(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, nil)
	withGlobalStore(t, func(_ *store.DB) {
		cfg := cloudRelayTestConfig()
		for i := 1; i <= 3; i++ {
			if got := sendAt(t, cfg, senderTestNow.Add(time.Duration(i)*time.Minute), "user@example.com", fmt.Sprintf("203.0.113.%d", i), "a@example.net"); len(got) != 0 {
				t.Fatalf("%d addresses in an hour: unexpected %+v", i, got)
			}
		}
		got := sendAt(t, cfg, senderTestNow.Add(4*time.Minute), "user@example.com", "203.0.113.4", "a@example.net")
		if len(got) != 1 || got[0].Severity != alert.High {
			t.Fatalf("four addresses in an hour: want High, got %+v", got)
		}
		if !strings.Contains(got[0].Message, "4 addresses") {
			t.Errorf("message does not explain the churn: %q", got[0].Message)
		}
	})
}

func TestSenderProfile_BaselineRaisesThresholds(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, nil)
	withGlobalStore(t, func(db *store.DB) {
		seedSenderBaseline(t, db, senderTestNow, "user@example.com", 5, func(int) *store.SenderDay {
			return &store.SenderDay{Sends: 20, IPs: []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"}, MaxHourIPs: 3, Recipients: []string{"a@example.net"}}
		})
		cfg := cloudRelayTestConfig()
		for i := 1; i <= 6; i++ {
			if got := sendAt(t, cfg, senderTestNow.Add(time.Duration(i)*time.Minute), "user@example.com", fmt.Sprintf("198.51.100.%d", i), "a@example.net"); len(got) != 0 {
				t.Fatalf("%d addresses within twice the mailbox's own churn must stay silent, got %+v", i, got)
			}
		}
		got := sendAt(t, cfg, senderTestNow.Add(7*time.Minute), "user@example.com", "198.51.100.7", "a@example.net")
		if len(got) != 1 || got[0].Severity != alert.High {
			t.Fatalf("seven addresses against a baseline of three: want High, got %+v", got)
		}
	})
}

func TestSenderProfile_ChurnFromNovelCountryIsCriticalAndSuspends(t *testing.T) {
	withMailBackendHost(t, true) // models a cPanel host
	resetSenderProfileState()
	resetEmailRateState()
	stubGeo(t, map[string]string{"198.51.100.1": "DE", "198.51.100.2": "DE", "198.51.100.3": "DE", "198.51.100.4": "DE"})
	withUserdomains(t, "example.com: cpuser\n")
	calls := stubMailboxActions(t, func([]string) ([]byte, error) { return uapiOK() })
	holds := stubAccountHold(t, true)
	captureActionRecords(t)
	withGlobalStore(t, func(db *store.DB) {
		seedSenderBaseline(t, db, time.Now(), "user@example.com", 5, func(int) *store.SenderDay {
			return &store.SenderDay{Sends: 3, IPs: []string{"203.0.113.5"}, MaxHourIPs: 1, Countries: []string{"RO"}, Recipients: []string{"a@example.net"}}
		})
		cfg := eximAutoHoldConfig()
		var got []alert.Finding
		for i := 1; i <= 4; i++ {
			got = compromiseFindings(parseEximLogLine(senderSendLine("user@example.com", fmt.Sprintf("198.51.100.%d", i), "a@example.net"), cfg))
			if i < 4 && len(got) != 0 {
				t.Fatalf("send %d: unexpected %+v", i, got)
			}
		}
		if len(got) != 1 || got[0].Severity != alert.Critical {
			t.Fatalf("churn from a country the mailbox never sent from: want Critical, got %+v", got)
		}
		if !strings.Contains(got[0].Message, "DE") {
			t.Errorf("message does not name the new country: %q", got[0].Message)
		}
		if len(*calls) != 2 || len(*holds) != 0 {
			t.Fatalf("a Critical compromise must suspend the mailbox itself: uapi=%v holds=%v", *calls, *holds)
		}
		if !hasRecentCompromisedFinding("example.com") {
			t.Fatal("domain must be marked compromised so rate alerts stay quiet")
		}
	})
}

func TestSenderProfile_DayChurnAcrossHours(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, nil)
	withGlobalStore(t, func(_ *store.DB) {
		cfg := cloudRelayTestConfig()
		var got []alert.Finding
		for i := 0; i < 6; i++ {
			got = sendAt(t, cfg, senderTestNow.Add(time.Duration(i)*90*time.Minute), "user@example.com", fmt.Sprintf("203.0.113.%d", i+1), "a@example.net")
			if i < 5 && len(got) != 0 {
				t.Fatalf("%d addresses spread over the day: unexpected %+v", i+1, got)
			}
		}
		if len(got) != 1 || got[0].Severity != alert.High {
			t.Fatalf("six addresses in a day, one per send: want High, got %+v", got)
		}
	})
}

func TestSenderProfile_RecipientFanOut(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, nil)
	withGlobalStore(t, func(_ *store.DB) {
		cfg := cloudRelayTestConfig()
		if got := sendAt(t, cfg, senderTestNow, "list@example.com", "203.0.113.5", manyRecipients(50)...); len(got) != 0 {
			t.Fatalf("one message to fifty recipients is an announcement, got %+v", got)
		}
		var got []alert.Finding
		for i := 0; i < 50; i++ {
			got = sendAt(t, cfg, senderTestNow.Add(time.Duration(i)*time.Minute), "user@example.com", "203.0.113.5", fmt.Sprintf("r%d@example.net", i))
			if i < 49 && len(got) != 0 {
				t.Fatalf("message %d: unexpected %+v", i+1, got)
			}
		}
		if len(got) != 1 || got[0].Severity != alert.High {
			t.Fatalf("fifty messages to fifty recipients: want High, got %+v", got)
		}
		if !strings.Contains(got[0].Message, "50 recipients") {
			t.Errorf("message does not explain the fan-out: %q", got[0].Message)
		}
	})
}

func TestSenderProfile_DedupThenEscalation(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, map[string]string{
		"203.0.113.1": "RO", "203.0.113.2": "RO", "203.0.113.3": "RO", "203.0.113.4": "RO", "203.0.113.5": "RO",
		"198.51.100.1": "LK", "198.51.100.2": "IN",
	})
	withGlobalStore(t, func(_ *store.DB) {
		cfg := cloudRelayTestConfig()
		var got []alert.Finding
		for i := 1; i <= 4; i++ {
			got = sendAt(t, cfg, senderTestNow.Add(time.Duration(i)*time.Minute), "user@example.com", fmt.Sprintf("203.0.113.%d", i), "a@example.net")
		}
		if len(got) != 1 || got[0].Severity != alert.High {
			t.Fatalf("want High after four addresses, got %+v", got)
		}
		if got = sendAt(t, cfg, senderTestNow.Add(5*time.Minute), "user@example.com", "203.0.113.5", "a@example.net"); len(got) != 0 {
			t.Fatalf("a second High inside the cooldown must be suppressed, got %+v", got)
		}
		if got = sendAt(t, cfg, senderTestNow.Add(6*time.Minute), "user@example.com", "198.51.100.1", "a@example.net"); len(got) != 0 {
			t.Fatalf("two countries: unexpected %+v", got)
		}
		got = sendAt(t, cfg, senderTestNow.Add(7*time.Minute), "user@example.com", "198.51.100.2", "a@example.net")
		if len(got) != 1 || got[0].Severity != alert.Critical {
			t.Fatalf("escalation to Critical must pass the cooldown, got %+v", got)
		}
		if got = sendAt(t, cfg, senderTestNow.Add(8*time.Minute), "user@example.com", "198.51.100.2", "a@example.net"); len(got) != 0 {
			t.Fatalf("a repeat Critical inside the cooldown must be suppressed, got %+v", got)
		}
	})
}

func TestSenderProfile_HighVolumeSenderSkipped(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, map[string]string{"203.0.113.5": "LK", "198.51.100.7": "IN", "192.0.2.9": "NG"})
	withGlobalStore(t, func(_ *store.DB) {
		cfg := cloudRelayTestConfig()
		cfg.EmailProtection.HighVolumeSenders = []string{"Bulk@Example.com"}
		for i, ip := range []string{"203.0.113.5", "198.51.100.7", "192.0.2.9"} {
			if got := sendAt(t, cfg, senderTestNow.Add(time.Duration(i)*time.Minute), "bulk@example.com", ip, "a@example.net"); len(got) != 0 {
				t.Fatalf("allowlisted sender produced %+v", got)
			}
		}
	})
}

func TestSenderProfile_DayCountsSurviveRestart(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, nil)
	withGlobalStore(t, func(_ *store.DB) {
		cfg := cloudRelayTestConfig()
		for i := 1; i <= 3; i++ {
			if got := sendAt(t, cfg, senderTestNow.Add(time.Duration(i)*time.Minute), "user@example.com", fmt.Sprintf("203.0.113.%d", i), "a@example.net"); len(got) != 0 {
				t.Fatalf("send %d: unexpected %+v", i, got)
			}
		}
		// A clean shutdown saves pending days after stopping the log readers.
		flushSenderProfiles()
		resetSenderProfileState()
		var got []alert.Finding
		for i := 4; i <= 6; i++ {
			got = sendAt(t, cfg, senderTestNow.Add(time.Duration(10+i)*time.Minute), "user@example.com", fmt.Sprintf("203.0.113.%d", i), "a@example.net")
			if i < 6 && len(got) != 0 {
				t.Fatalf("send %d: unexpected %+v", i, got)
			}
		}
		if len(got) != 1 || got[0].Severity != alert.High {
			t.Fatalf("sixth address of the day after a restart: want High, got %+v", got)
		}
	})
}

func TestSenderProfile_TrustedCountryIsNeverNovel(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, map[string]string{"203.0.113.1": "RO", "203.0.113.2": "RO", "203.0.113.3": "RO", "203.0.113.4": "RO"})
	withGlobalStore(t, func(db *store.DB) {
		seedSenderBaseline(t, db, senderTestNow, "user@example.com", 5, func(int) *store.SenderDay {
			return &store.SenderDay{Sends: 3, IPs: []string{"198.51.100.5"}, MaxHourIPs: 1, Countries: []string{"DE"}, Recipients: []string{"a@example.net"}}
		})
		cfg := cloudRelayTestConfig()
		cfg.Suppressions.TrustedCountries = []string{"ro"}
		var got []alert.Finding
		for i := 1; i <= 4; i++ {
			got = sendAt(t, cfg, senderTestNow.Add(time.Duration(i)*time.Minute), "user@example.com", fmt.Sprintf("203.0.113.%d", i), "a@example.net")
		}
		if len(got) != 1 || got[0].Severity != alert.High {
			t.Fatalf("churn from a trusted country stays High, got %+v", got)
		}
	})
}

func TestSenderProfile_EvictsIdleWindows(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, nil)
	withGlobalStore(t, func(_ *store.DB) {
		sendAt(t, cloudRelayTestConfig(), senderTestNow, "user@example.com", "203.0.113.5", "a@example.net")
		if _, ok := senderWindows.Load("user@example.com"); !ok {
			t.Fatal("window missing after a send")
		}
		evictSenderWindows(senderTestNow.Add(90 * time.Minute))
		if _, ok := senderWindows.Load("user@example.com"); !ok {
			t.Fatal("window evicted while still inside the idle allowance")
		}
		evictSenderWindows(senderTestNow.Add(3 * time.Hour))
		if _, ok := senderWindows.Load("user@example.com"); ok {
			t.Fatal("idle window was not evicted")
		}
	})
}

func TestSenderProfile_BusyHourKeepsNewCountries(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, map[string]string{"203.0.113.5": "RO", "198.51.100.7": "DE", "192.0.2.9": "FR"})
	withGlobalStore(t, func(_ *store.DB) {
		cfg := cloudRelayTestConfig()
		for i := 0; i < senderMaxHourEvents+1; i++ {
			sendAt(t, cfg, senderTestNow, "user@example.com", "203.0.113.5", "a@example.net")
		}
		sendAt(t, cfg, senderTestNow.Add(time.Minute), "user@example.com", "198.51.100.7", "a@example.net")
		got := sendAt(t, cfg, senderTestNow.Add(2*time.Minute), "user@example.com", "192.0.2.9", "a@example.net")
		if len(got) != 1 || got[0].Severity != alert.Critical {
			t.Fatalf("busy mailbox lost new source countries: %+v", got)
		}
	})
}

func TestSenderProfile_AnnouncementDoesNotBecomeIndividualFanout(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, nil)
	withGlobalStore(t, func(_ *store.DB) {
		cfg := cloudRelayTestConfig()
		for i := 0; i < senderRcptFloorDay; i++ {
			recipients := []string{"a@example.net"}
			if i == 0 {
				recipients = manyRecipients(senderRcptFloorDay)
			}
			if got := sendAt(t, cfg, senderTestNow.Add(time.Duration(i)*time.Second), "user@example.com", "203.0.113.5", recipients...); len(got) != 0 {
				t.Fatalf("announcement plus routine correspondence raised %+v", got)
			}
		}
	})
}

func TestSenderProfile_HotSenderAvoidsPerSendWrites(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, nil)
	withGlobalStore(t, func(db *store.DB) {
		cfg := cloudRelayTestConfig()
		before := db.WriteTxID()
		for i := 0; i < 100; i++ {
			sendAt(t, cfg, senderTestNow, "user@example.com", "203.0.113.5", "a@example.net")
		}
		if writes := db.WriteTxID() - before; writes > 1 {
			t.Fatalf("one burst committed %d database transactions", writes)
		}
		// Eviction must save the final counters before dropping the cache.
		evictSenderWindows(senderTestNow.Add(3 * time.Hour))
		p, err := db.GetSenderProfile("user@example.com")
		if err != nil || p.Days[senderDayKey(senderTestNow)] == nil || p.Days[senderDayKey(senderTestNow)].Sends != 100 {
			t.Fatalf("eviction lost pending sends: %+v", p)
		}
	})
}

func TestSenderProfile_DailyHistoryWithoutStore(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, nil)
	prev := store.Global()
	store.SetGlobal(nil)
	t.Cleanup(func() { store.SetGlobal(prev) })
	var got []alert.Finding
	for i := 0; i < senderIPFloorDay; i++ {
		got = sendAt(t, cloudRelayTestConfig(), senderTestNow.Add(time.Duration(i)*90*time.Minute), "user@example.com", fmt.Sprintf("203.0.113.%d", i+1), "a@example.net")
	}
	if len(got) != 1 || got[0].Severity != alert.High {
		t.Fatalf("daily history disappeared without a store: %+v", got)
	}
}

func TestSenderBaseline_OnlyPriorUTCDays(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	// Subtracting calendar days in local time crosses DST and changes the UTC date.
	now := time.Date(2026, 3, 20, 19, 30, 0, 0, loc)
	p := store.SenderProfile{Days: map[string]*store.SenderDay{
		"2026-03-05": {Sends: 1, MaxHourIPs: 9},
		"2026-03-06": {Sends: 1, MaxHourIPs: 2},
		"2026-03-20": {Sends: 1, MaxHourIPs: 8},
		"2026-03-21": {Sends: 1, MaxHourIPs: 7},
	}}
	p.Countries = map[string]string{
		"DE": senderDayKey(now.UTC().AddDate(0, 0, -senderCountryMemoryDays)),
		"US": "2026-03-20", "FR": "2026-03-21",
	}
	got := senderBaseline(p, now)
	if got.activeDays != 1 || got.maxHourIPs != 2 {
		t.Fatalf("baseline must include only the prior UTC days: %+v", got)
	}
	if len(got.countries) != 1 || !got.countries["DE"] {
		t.Fatalf("remembered countries must also come from prior UTC days: %v", got.countries)
	}
}

func TestSenderProfile_FlushAfterMidnightPrune(t *testing.T) {
	resetSenderProfileState()
	withGlobalStore(t, func(db *store.DB) {
		user := "user@example.com"
		before := time.Date(2026, 3, 10, 23, 59, 0, 0, time.UTC)
		after := before.Add(time.Minute)
		last := senderDayKey(before.AddDate(0, 0, -senderBaselineDays))
		if err := db.SetSenderProfile(user, store.SenderProfile{
			Days:      map[string]*store.SenderDay{last: {Countries: []string{"DE"}, Recipients: []string{"old@example.net"}}},
			Countries: map[string]string{"FR": senderDayKey(before.AddDate(0, 0, -senderCountryMemoryDays))},
		}); err != nil {
			t.Fatal(err)
		}
		senderProfileAtCountry(cloudRelayTestConfig(), user, "192.0.2.1", "US", nil, before)
		pruneSenderHistory(after)
		evictSenderWindows(after.Add(senderEvictWindow))

		p, err := db.GetSenderProfile(user)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Countries) != 1 || p.Countries["DE"] != last || p.Days[last] != nil {
			t.Fatalf("idle eviction overwrote the daily prune: %+v", p)
		}
		if day := p.Days[senderDayKey(before)]; day == nil || day.Sends != 1 {
			t.Fatalf("idle eviction lost the pending submission: %+v", p.Days)
		}
	})
}

func TestSenderProfile_NovelCountryBeforeChurn(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, map[string]string{"198.51.100.1": "DE", "203.0.113.2": "RO", "203.0.113.3": "RO", "203.0.113.4": "RO"})
	withGlobalStore(t, func(db *store.DB) {
		seedSenderBaseline(t, db, senderTestNow, "user@example.com", senderBaselineMinDays, func(int) *store.SenderDay {
			return &store.SenderDay{Sends: 1, IPs: []string{"203.0.113.1"}, MaxHourIPs: 1, Countries: []string{"RO"}}
		})
		var got []alert.Finding
		for _, ip := range []string{"198.51.100.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"} {
			got = sendAt(t, cloudRelayTestConfig(), senderTestNow, "user@example.com", ip, "a@example.net")
		}
		if len(got) != 1 || got[0].Severity != alert.Critical {
			t.Fatalf("a new country preceding source churn must still escalate: %+v", got)
		}
	})
}

func TestSenderProfile_UnreadableBaselineDoesNotAlert(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, nil)
	withGlobalStore(t, func(db *store.DB) {
		seedSenderBaseline(t, db, senderTestNow, "user@example.com", 3, func(int) *store.SenderDay {
			return &store.SenderDay{Sends: 10, MaxHourIPs: 10}
		})
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < senderIPFloorHour; i++ {
			got := sendAt(t, cloudRelayTestConfig(), senderTestNow, "user@example.com", fmt.Sprintf("203.0.113.%d", i+1), "a@example.net")
			if len(got) != 0 {
				t.Fatalf("unreadable history was treated as an empty baseline: %+v", got)
			}
		}
	})
}

func TestSenderProfile_FailedSaveKeepsDirtyWindow(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, nil)
	withGlobalStore(t, func(db *store.DB) {
		sendAt(t, cloudRelayTestConfig(), senderTestNow, "user@example.com", "203.0.113.5", "a@example.net")
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		evictSenderWindows(senderTestNow.Add(3 * time.Hour))
		val, ok := senderWindows.Load("user@example.com")
		if !ok {
			t.Fatal("failed persistence evicted unsaved history")
		}
		w := val.(*senderWindow)
		if !w.dirty || w.profile.Days[senderDayKey(senderTestNow)].Sends != 1 {
			t.Fatal("failed persistence discarded the pending send")
		}
	})
}

func TestSenderProfile_UTCRolloverPersistsRollingHour(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, nil)
	withGlobalStore(t, func(db *store.DB) {
		cfg := cloudRelayTestConfig()
		at := time.Date(2026, 1, 10, 23, 59, 0, 0, time.UTC).In(time.FixedZone("offset", 3*60*60))
		sendAt(t, cfg, at, "user@example.com", "203.0.113.1", "a@example.net")
		sendAt(t, cfg, at.Add(time.Minute), "user@example.com", "203.0.113.2", "b@example.net")
		flushSenderProfiles()
		p, err := db.GetSenderProfile("user@example.com")
		if err != nil || len(p.Days) != 2 {
			t.Fatalf("missing UTC days: %+v", p)
		}
		old, current := p.Days["2026-01-10"], p.Days["2026-01-11"]
		if old.Sends != 1 || current.Sends != 1 || old.MaxHourIPs != 1 || current.MaxHourIPs != 2 {
			t.Fatalf("midnight reset the rolling hour or merged daily counts: old=%+v current=%+v", old, current)
		}
		resetSenderProfileState()
		sendAt(t, cfg, at.Add(2*time.Minute), "user@example.com", "203.0.113.3", "c@example.net")
		flushSenderProfiles()
		p, _ = db.GetSenderProfile("user@example.com")
		if p.Days["2026-01-11"].MaxHourIPs != 2 || p.Days["2026-01-11"].Sends != 2 {
			t.Fatalf("restart reduced the persisted daily maximum: %+v", p)
		}
	})
}

func TestSenderProfile_ConcurrentEvictionPreservesSends(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, nil)
	withGlobalStore(t, func(db *store.DB) {
		cfg := cloudRelayTestConfig()
		sendAt(t, cfg, senderTestNow.Add(-3*time.Hour), "user@example.com", "203.0.113.5", "a@example.net")
		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Add(2)
			go func() {
				defer wg.Done()
				sendAt(t, cfg, senderTestNow, "user@example.com", "203.0.113.5", "a@example.net")
			}()
			go func() {
				defer wg.Done()
				evictSenderWindows(senderTestNow)
				flushSenderProfiles()
			}()
		}
		wg.Wait()
		flushSenderProfiles()
		p, err := db.GetSenderProfile("user@example.com")
		if err != nil || p.Days[senderDayKey(senderTestNow)] == nil || p.Days[senderDayKey(senderTestNow)].Sends != 21 {
			t.Fatalf("concurrent flush/eviction lost sends: %+v", p)
		}
	})
}

func TestSenderWindow_RefreshesSourcesAndExpiresCountries(t *testing.T) {
	w := &senderWindow{}
	w.observeSource(senderTestNow, "203.0.113.1", "RO")
	w.observeSource(senderTestNow.Add(59*time.Minute), "203.0.113.1", "RO")
	w.observeSource(senderTestNow.Add(61*time.Minute), "203.0.113.2", "DE")
	if len(w.events) != 2 || len(w.countries) != 2 {
		t.Fatalf("repeat did not refresh source: %+v", w)
	}
	w.observeSource(senderTestNow.Add(119*time.Minute), "203.0.113.2", "DE")
	if len(w.events) != 1 || len(w.countries) != 1 || w.events[0].ip != "203.0.113.2" {
		t.Fatalf("source and country survived the hour cutoff: %+v", w)
	}
}

func TestSenderProfile_ExpiresInactiveHistory(t *testing.T) {
	resetSenderProfileState()
	withGlobalStore(t, func(db *store.DB) {
		old := senderDayKey(senderTestNow.AddDate(0, 0, -senderBaselineDays-1))
		keep := senderDayKey(senderTestNow.AddDate(0, 0, -senderBaselineDays))
		for user, days := range map[string]map[string]*store.SenderDay{
			"idle@example.com":   {old: {Sends: 1}},
			"active@example.com": {old: {Sends: 1}, keep: {Sends: 2}},
		} {
			if err := db.SetSenderProfile(user, store.SenderProfile{Days: days}); err != nil {
				t.Fatal(err)
			}
		}
		evictSenderWindows(senderTestNow)
		idle, err := db.GetSenderProfile("idle@example.com")
		if err != nil || idle.Days != nil {
			t.Fatalf("inactive history outlived retention: %+v, %v", idle, err)
		}
		active, err := db.GetSenderProfile("active@example.com")
		if err != nil || len(active.Days) != 1 || active.Days[keep] == nil || active.Days[keep].Sends != 2 {
			t.Fatalf("retention failed to preserve the baseline boundary: %+v, %v", active, err)
		}
	})
}

func TestSenderProfile_RepeatedRecipientIsStillIndividual(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, nil)
	withGlobalStore(t, func(_ *store.DB) {
		var got []alert.Finding
		for i := 0; i < senderRcptFloorDay; i++ {
			r := fmt.Sprintf("r%d@example.net", i)
			got = sendAt(t, cloudRelayTestConfig(), senderTestNow, "user@example.com", "203.0.113.5", r, strings.ToUpper(r))
		}
		if len(got) != 1 || got[0].Severity != alert.High {
			t.Fatalf("duplicate copies of the same envelope recipient hid fan-out: %+v", got)
		}
	})
}

func TestForgetSenderEvidence_StopsRetrigger(t *testing.T) {
	resetSenderProfileState()
	stubGeo(t, nil)
	withGlobalStore(t, func(db *store.DB) {
		cfg := cloudRelayTestConfig()
		user := "user@example.com"
		dayStart := time.Now().UTC().Truncate(24 * time.Hour)
		for i := 0; i < 5; i++ {
			if got := sendAt(t, cfg, dayStart.Add(time.Duration(i)*90*time.Minute), user, fmt.Sprintf("203.0.113.%d", i+1), "a@example.net"); len(got) != 0 {
				t.Fatalf("send %d: unexpected %+v", i+1, got)
			}
		}
		releaseTestSender(t, db, user)
		profile, err := db.GetSenderProfile(user)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(profile.Days[senderDayKey(dayStart)], &store.SenderDay{Sends: 5}) {
			t.Fatalf("expected only today's activity after release: %+v", profile.Days)
		}
		// Without the reset, this sixth address of the day raises a finding.
		if got := sendAt(t, cfg, dayStart.Add(7*time.Hour+30*time.Minute), user, "203.0.113.6", "a@example.net"); len(got) != 0 {
			t.Fatalf("sends from before the release triggered again: %+v", got)
		}
	})
}

func TestForgetSenderEvidence_PreservesOnlyPriorCountries(t *testing.T) {
	resetSenderProfileState()
	withGlobalStore(t, func(db *store.DB) {
		user := "user@example.com"
		dayStart := time.Now().UTC().Truncate(24 * time.Hour)
		last := senderDayKey(dayStart.AddDate(0, 0, -31))
		if err := db.SetSenderProfile(user, store.SenderProfile{
			Days: map[string]*store.SenderDay{
				last:                   {Sends: 1, Countries: []string{"DE"}, Recipients: []string{"old@example.net"}},
				senderDayKey(dayStart): {Sends: 1, Countries: []string{"US"}},
			},
		}); err != nil {
			t.Fatal(err)
		}
		releaseTestSender(t, db, user)
		p, err := db.GetSenderProfile(user)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(p.Days, map[string]*store.SenderDay{senderDayKey(dayStart): {Sends: 1}}) || len(p.Countries) != 1 || p.Countries["DE"] != last {
			t.Fatalf("release must discard today's evidence and retain the prior sighting: %+v", p)
		}
	})
}

// After a compromise, the attacker's sends must not vouch for a return from
// the same place. A false alarm keeps them, so the same sending is not
// suspended again.
func TestMailboxRelease_CompromiseForgetsIncidentSends(t *testing.T) {
	for _, tc := range []struct {
		name        string
		falseAlarm  bool
		incidentAgo int  // days before the release that the mailbox was suspended
		planted     bool // the attacker also sent once, three days before the suspension
		prune       bool
		loaded      bool // the attacker sent just before the release, so its window is cached
		want        []alert.Severity
	}{
		{name: "false alarm keeps the incident", falseAlarm: true, incidentAgo: 2},
		{name: "compromise forgets the incident day", incidentAgo: 2, want: []alert.Severity{alert.Critical}},
		{name: "compromise forgets a sign before the suspension", incidentAgo: 2, planted: true, want: []alert.Severity{alert.Critical}},
		{name: "compromise rebuilds a cached window", incidentAgo: 0, planted: true, loaded: true, want: []alert.Severity{alert.Critical}},
		{name: "false alarm keeps a remembered country", falseAlarm: true, incidentAgo: 20, prune: true, want: []alert.Severity{alert.High}},
		{name: "compromise forgets a remembered country", incidentAgo: 20, prune: true, want: []alert.Severity{alert.Critical}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetSenderProfileState()
			stubGeo(t, map[string]string{"198.51.100.7": "US", "203.0.113.5": "RO"})
			withGlobalStore(t, func(db *store.DB) {
				user := "office@example.com"
				now := time.Now()
				suspended := now.AddDate(0, 0, -tc.incidentAgo)
				// Two days of its own sending; the incident adds the third
				// active day that new-country detection needs.
				p := store.SenderProfile{Days: map[string]*store.SenderDay{}, Countries: map[string]string{}}
				ro := []int{6, 8}
				if tc.incidentAgo > senderBaselineDays {
					ro = append(ro, 10)
				}
				for _, ago := range ro {
					p.Days[senderDayKey(now.AddDate(0, 0, -ago))] = &store.SenderDay{
						Sends: 3, IPs: []string{"203.0.113.5"}, MaxHourIPs: 1, Countries: []string{"RO"}, Recipients: []string{"a@example.net"},
					}
				}
				burst := manyRecipients(senderRcptFloorDay)
				p.Days[senderDayKey(suspended)] = &store.SenderDay{
					Sends: len(burst), IPs: []string{"198.51.100.7"}, MaxHourIPs: 1, Countries: []string{"US"}, Recipients: burst, SingleRecipients: burst,
				}
				if tc.planted {
					planted := suspended.AddDate(0, 0, -3)
					p.Days[senderDayKey(planted)] = &store.SenderDay{
						Sends: 1, IPs: []string{"198.51.100.7"}, MaxHourIPs: 1, Countries: []string{"US"}, Recipients: []string{"b@example.net"},
					}
					if _, err := db.UpdateMailboxEvidence(user, func(e *store.MailboxEvidence) {
						e.Signals = append(e.Signals, store.MailboxSignal{Kind: signalNewCountry, Key: "US", First: planted, Last: planted, Count: 1})
					}); err != nil {
						t.Fatal(err)
					}
				}
				if err := db.SetSenderProfile(user, p); err != nil {
					t.Fatal(err)
				}
				if tc.prune {
					pruneSenderHistory(now)
				}
				if tc.loaded {
					sendAt(t, cloudRelayTestConfig(), now.Add(-time.Minute), user, "198.51.100.7", "x@example.net")
				}
				row := store.MailboxSuspension{
					ID: store.MailboxSuspensionID(activeMailBackend.name(), user), Backend: activeMailBackend.name(),
					Subject: user, Kind: store.SuspensionKindMailbox, SuspendedAt: suspended,
				}
				if err := db.PutMailboxSuspension(row); err != nil {
					t.Fatal(err)
				}
				if _, err := finishMailboxRelease(db, row, "operator", tc.falseAlarm, nil); err != nil {
					t.Fatal(err)
				}
				var got []alert.Severity
				for _, rcpt := range burst {
					for _, f := range sendAt(t, cloudRelayTestConfig(), now, user, "198.51.100.7", rcpt) {
						got = append(got, f.Severity)
					}
				}
				if !reflect.DeepEqual(got, tc.want) {
					t.Fatalf("the same sending after release: got severities %v, want %v", got, tc.want)
				}
			})
		})
	}
}

// A payroll run each month from the same cloud address must not read as a
// new country: the mailbox sent from there before its 14-day baseline.
func TestSenderProfile_MonthlySenderCountryStaysKnown(t *testing.T) {
	for _, tc := range []struct {
		name     string
		lastSeen int // days before the run that the country was last seen
		prune    bool
		want     alert.Severity
	}{
		{name: "loaded with the expired day", lastSeen: 31, want: alert.High},
		{name: "after the daily prune", lastSeen: 31, prune: true, want: alert.High},
		{name: "last remembered UTC day", lastSeen: 62, prune: true, want: alert.High},
		{name: "beyond the country memory", lastSeen: 63, prune: true, want: alert.Critical},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetSenderProfileState()
			stubGeo(t, map[string]string{"198.51.100.7": "US", "203.0.113.5": "RO"})
			withGlobalStore(t, func(db *store.DB) {
				user := "office@example.com"
				seedSenderBaseline(t, db, senderTestNow, user, 5, func(int) *store.SenderDay {
					return &store.SenderDay{Sends: 3, IPs: []string{"203.0.113.5"}, MaxHourIPs: 1, Countries: []string{"RO"}, Recipients: []string{"a@example.net"}}
				})
				p, err := db.GetSenderProfile(user)
				if err != nil {
					t.Fatal(err)
				}
				p.Days[senderDayKey(senderTestNow.AddDate(0, 0, -tc.lastSeen))] = &store.SenderDay{
					Sends: 12, IPs: []string{"198.51.100.7"}, MaxHourIPs: 1, Countries: []string{"US"}, SingleRecipients: manyRecipients(12),
				}
				if err := db.SetSenderProfile(user, p); err != nil {
					t.Fatal(err)
				}
				if tc.prune {
					pruneSenderHistory(senderTestNow)
				}
				var got []alert.Finding
				for _, rcpt := range manyRecipients(senderRcptFloorDay) {
					got = append(got, sendAt(t, cloudRelayTestConfig(), senderTestNow, user, "198.51.100.7", rcpt)...)
				}
				if len(got) != 1 || got[0].Severity != tc.want {
					t.Fatalf("payroll run, country last seen %d days earlier: want one finding of severity %v, got %+v", tc.lastSeen, tc.want, got)
				}
			})
		})
	}
}
