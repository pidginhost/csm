package daemon

import (
	"reflect"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/store"
)

func releaseTestSender(t *testing.T, db *store.DB, subject string) {
	t.Helper()
	row := cpanelRow(subject, store.AppliedSuspendLogin)
	putRows(t, db, row)
	if _, err := finishMailboxRelease(db, row, "operator", false, nil); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseDaySenderHistory(t *testing.T) {
	for _, falseAlarm := range []bool{false, true} {
		name := "compromise"
		if falseAlarm {
			name = "false alarm"
		}
		t.Run(name, func(t *testing.T) {
			db := withMailboxStore(t)
			resetSenderProfileState()
			stubGeo(t, map[string]string{"198.51.100.7": "US"})
			now := time.Now().UTC()
			row := cpanelRow("Sales@example.com", store.AppliedSuspendLogin)
			today := senderDayKey(now)
			day := &store.SenderDay{Sends: senderRcptFloorDay, Countries: []string{"US"}, Recipients: manyRecipients(senderRcptFloorDay)}
			p := store.SenderProfile{Days: map[string]*store.SenderDay{
				today:                               day,
				senderDayKey(now.AddDate(0, 0, -6)): {Sends: 1},
				senderDayKey(now.AddDate(0, 0, -5)): {Sends: 1},
			}}
			for _, user := range []string{"sales@example.com", "SALES@example.com"} {
				if err := db.SetSenderProfile(user, p); err != nil {
					t.Fatal(err)
				}
			}
			putRows(t, db, row)
			if _, err := finishMailboxRelease(db, row, "operator", falseAlarm, nil); err != nil {
				t.Fatal(err)
			}
			want := &store.SenderDay{Sends: day.Sends}
			if falseAlarm {
				want = day
			}
			for _, user := range []string{"sales@example.com", "SALES@example.com"} {
				profile, err := db.GetSenderProfile(user)
				if err != nil || !reflect.DeepEqual(profile.Days[today], want) {
					t.Fatalf("persisted day for %s = %+v, want %+v (%v)", user, profile.Days[today], want, err)
				}
			}
			if falseAlarm {
				// The accepted mailing sets the bar immediately, including after a restart.
				resetSenderProfileState()
				for _, r := range day.Recipients {
					if got := sendAt(t, cloudRelayTestConfig(), now, "SALES@example.com", "198.51.100.7", r); len(got) != 0 {
						t.Fatalf("same-day accepted mailing retriggered: %+v", got)
					}
				}
			}
			resetSenderProfileState()
			// A mailbox idle after release must retain the activity it needs
			// tomorrow, and an accepted mailing must still set its usual volume.
			var got []alert.Severity
			for _, r := range day.Recipients {
				for _, f := range sendAt(t, cloudRelayTestConfig(), now.AddDate(0, 0, 1), "sales@example.com", "198.51.100.7", r) {
					got = append(got, f.Severity)
				}
			}
			if falseAlarm && len(got) != 0 || !falseAlarm && !reflect.DeepEqual(got, []alert.Severity{alert.Critical}) {
				t.Fatalf("tomorrow's mailing: %v", got)
			}
		})
	}
}

func TestReleaseUsesEarliestSignalAfterLedgerExpiry(t *testing.T) {
	db := withMailboxStore(t)
	resetSenderProfileState()
	now := time.Now().UTC()
	row := stalwartRow("Sales@example.com", "A")
	withLifecycleBackend(t, lifecycleBackend{backend: "stalwart", activeFn: func([]store.MailboxSuspension) (map[string]bool, error) { return map[string]bool{row.ID: false}, nil }})
	row.SuspendedAt = now.AddDate(0, 0, -9)
	start := row.SuspendedAt.AddDate(0, 0, -3)
	if _, err := db.UpdateMailboxEvidence("SALES@example.com", func(e *store.MailboxEvidence) {
		e.Signals = []store.MailboxSignal{{Kind: signalNewCountry, First: start, Last: start}}
	}); err != nil {
		t.Fatal(err)
	}
	putRows(t, db, row)
	if err := pruneMailboxEvidence(db, now); err != nil {
		t.Fatal(err)
	}
	day := senderDayKey(start)
	before := senderDayKey(start.AddDate(0, 0, -1))
	for _, user := range []string{"sales@example.com", "SALES@example.com", "\u017fales@example.com"} {
		if err := db.SetSenderProfile(user, store.SenderProfile{Days: map[string]*store.SenderDay{
			day: {Sends: 2, Countries: []string{"US"}}, before: {Sends: 3, Countries: []string{"DE"}},
		}}); err != nil {
			t.Fatal(err)
		}
	}
	// Warm all three baselines before the release is detected.
	for _, user := range []string{"sales@example.com", "SALES@example.com", "\u017fales@example.com"} {
		senderProfileAtCountry(cloudRelayTestConfig(), user, "198.51.100.7", "US", nil, now)
	}
	rows, err := listMailboxSuspensions()
	if err != nil || len(rows) != 1 || rows[0].ReleasedBy != releasedOutsideCSM {
		t.Fatalf("outside release = %+v (%v)", rows, err)
	}
	for _, user := range []string{"sales@example.com", "SALES@example.com", "\u017fales@example.com"} {
		want := &store.SenderDay{Sends: 2}
		if user == "\u017fales@example.com" {
			want.Countries = []string{"US"}
		}
		senderProfileAtCountry(cloudRelayTestConfig(), user, "203.0.113.5", "DE", nil, now)
		w := lockSenderWindow(user, now)
		known := w.baseline.countries["US"]
		w.mu.Unlock()
		if known != (len(want.Countries) > 0) {
			t.Errorf("%s: US in cached baseline = %v", user, known)
		}
		p, err := db.GetSenderProfile(user)
		if err != nil || !reflect.DeepEqual(p.Days[day], want) || !reflect.DeepEqual(p.Days[before], &store.SenderDay{Sends: 3, Countries: []string{"DE"}}) {
			t.Errorf("%s: first signal day = %+v, preceding day = %+v (%v)", user, p.Days[day], p.Days[before], err)
		}
	}
}

func TestResuspensionForgetsExternallyReleasedIncident(t *testing.T) {
	db := withMailboxStore(t)
	resetSenderProfileState()
	row := cpanelRow("Sales@example.com", store.AppliedSuspendLogin)
	row.SuspendedAt = time.Now().AddDate(0, 0, -4)
	putRows(t, db, row)
	day := senderDayKey(row.SuspendedAt)
	if err := db.SetSenderProfile(row.Subject, store.SenderProfile{Days: map[string]*store.SenderDay{day: {Sends: 4, Countries: []string{"DE"}}}}); err != nil {
		t.Fatal(err)
	}
	withLifecycleBackend(t, lifecycleBackend{
		activeFn:  func([]store.MailboxSuspension) (map[string]bool, error) { return map[string]bool{row.ID: false}, nil },
		suspendFn: func(mailboxCompromise) (store.MailboxSuspension, error) { return row, nil },
	})
	if !respondToCompromise(eximAutoHoldConfig(), sendingCompromise(row.Subject, time.Now())) {
		t.Fatal("new response failed")
	}
	p, err := db.GetSenderProfile(row.Subject)
	if err != nil || !reflect.DeepEqual(p.Days[day], &store.SenderDay{Sends: 4}) {
		t.Fatalf("externally released incident day = %+v (%v)", p.Days[day], err)
	}
}

func TestReleaseChecksProfilesBeforeLiftingSuspension(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	row := cpanelRow("Sales@example.com", store.AppliedSuspendLogin)
	putRows(t, db, row)
	day := senderDayKey(time.Now())
	prior := &store.SenderDay{Sends: 4, Countries: []string{"US"}}
	if err = db.SetSenderProfile(row.Subject, store.SenderProfile{Days: map[string]*store.SenderDay{day: prior}}); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := bolt.Open(db.Path(), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = raw.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte("email:sender")).Put([]byte("SALES@example.com"), []byte("{"))
	}); err != nil {
		t.Fatal(err)
	}
	if err = raw.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	prev := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() {
		store.SetGlobal(prev)
		_ = db.Close()
	})
	resetSenderProfileState()
	released := false
	withLifecycleBackend(t, lifecycleBackend{releaseFn: func(store.MailboxSuspension, string) error { released = true; return nil }})
	if err = releaseMailboxSuspension(row.ID, "operator", false); err == nil || released {
		t.Fatalf("invalid profile: backend release=%v, error=%v", released, err)
	}
	p, err := db.GetSenderProfile(row.Subject)
	if err != nil || !reflect.DeepEqual(p.Days[day], prior) || storedRow(t, db, row.ID).ReleasedAt != nil {
		t.Fatalf("failed release changed state: day=%+v (%v)", p.Days[day], err)
	}
	withLifecycleBackend(t, lifecycleBackend{
		activeFn:  func([]store.MailboxSuspension) (map[string]bool, error) { return map[string]bool{row.ID: false}, nil },
		suspendFn: func(mailboxCompromise) (store.MailboxSuspension, error) { return row, nil },
	})
	if !respondToCompromise(eximAutoHoldConfig(), sendingCompromise(row.Subject, time.Now())) {
		t.Fatal("unreadable history prevented a fresh suspension")
	}
	p, err = db.GetSenderProfile(row.Subject)
	if err != nil || !reflect.DeepEqual(p.Days[day], &store.SenderDay{Sends: 4}) {
		t.Fatalf("external release kept readable incident history: %+v (%v)", p.Days[day], err)
	}
	if _, err := db.GetSenderProfile("SALES@example.com"); err == nil {
		t.Fatal("external release replaced damaged history with a trusted profile")
	}
}

func TestReleaseAfterUncertainResuspensionKeepsOriginalStart(t *testing.T) {
	db := withMailboxStore(t)
	resetSenderProfileState()
	row := cpanelRow("Sales@example.com", store.AppliedSuspendLogin)
	row.SuspendedAt = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3).Add(15 * time.Minute)
	putRows(t, db, row)
	day := senderDayKey(row.SuspendedAt.Add(-senderHourWindow))
	if err := db.SetSenderProfile(row.Subject, store.SenderProfile{Days: map[string]*store.SenderDay{day: {Sends: 4, Countries: []string{"DE"}}}}); err != nil {
		t.Fatal(err)
	}
	withLifecycleBackend(t, lifecycleBackend{
		activeFn:  func([]store.MailboxSuspension) (map[string]bool, error) { return nil, nil },
		suspendFn: func(mailboxCompromise) (store.MailboxSuspension, error) { return row, nil },
		releaseFn: func(store.MailboxSuspension, string) error { return nil },
	})
	if !respondToCompromise(eximAutoHoldConfig(), sendingCompromise(row.Subject, time.Now())) {
		t.Fatal("failed to reapply suspension")
	}
	if err := releaseMailboxSuspension(row.ID, "operator", false); err != nil {
		t.Fatal(err)
	}
	p, err := db.GetSenderProfile(row.Subject)
	if err != nil || !reflect.DeepEqual(p.Days[day], &store.SenderDay{Sends: 4}) {
		t.Fatalf("original incident day = %+v (%v)", p.Days[day], err)
	}
}

func TestReleaseUsesTheCurrentStore(t *testing.T) {
	resetSenderProfileState()
	old := withMailboxStore(t)
	subject := "Sales@example.com"
	senderProfileAtCountry(cloudRelayTestConfig(), subject, "198.51.100.7", "US", nil, time.Now())
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	db := withMailboxStore(t)
	day := senderDayKey(time.Now())
	if err := db.SetSenderProfile(subject, store.SenderProfile{Days: map[string]*store.SenderDay{day: {Sends: 3, Countries: []string{"DE"}}}}); err != nil {
		t.Fatal(err)
	}
	releaseTestSender(t, db, subject)
	p, err := db.GetSenderProfile(subject)
	if err != nil || !reflect.DeepEqual(p.Days[day], &store.SenderDay{Sends: 3}) {
		t.Fatalf("current store day = %+v (%v)", p.Days[day], err)
	}
}

func TestPruneSenderHistoryPastDamagedProfile(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err = db.UpdateMailboxEvidence("z@example.com", func(e *store.MailboxEvidence) {
		old := now.Add(-2 * mailboxEvidenceTTL)
		e.Signals = append(e.Signals, store.MailboxSignal{Kind: signalNewCountry, Key: "DE", First: old, Last: old, Count: 1})
	}); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := bolt.Open(db.Path(), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = raw.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte("email:sender")).Put([]byte("a@example.com"), []byte("{"))
	}); err != nil {
		t.Fatal(err)
	}
	if err = raw.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	prev := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() {
		store.SetGlobal(prev)
		_ = db.Close()
	})

	pruneSenderHistory(now)
	e, err := db.GetMailboxEvidence("z@example.com")
	if err != nil || len(e.Signals) != 0 {
		t.Fatalf("mailbox evidence after the prune = %+v, %v; want it expired", e, err)
	}
	if senderHistoryPrune.db != db || senderHistoryPrune.day != senderDayKey(now) {
		t.Fatalf("prune for %q is due again the same day, last ran %q", senderDayKey(now), senderHistoryPrune.day)
	}
}
