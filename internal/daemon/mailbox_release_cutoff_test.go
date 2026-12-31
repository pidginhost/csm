package daemon

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/stalwartapi"
	"github.com/pidginhost/csm/internal/store"
)

func releaseScanLines(user string, start time.Time, count int) []string {
	var lines []string
	for i := range count {
		lines = append(lines, eximLine(start.Add(time.Duration(i)*time.Minute), user, retroTestPTR, fmt.Sprintf("192.0.2.%d", 10+i), "x"))
	}
	return lines
}

func TestStartupScanClockStep(t *testing.T) {
	const user = "real@victim.example"
	// Both dates are in the past on the test host. The scan clock alone
	// knows which timestamps the server could have reached since the step.
	now := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	ahead := now.Add(time.Hour)
	for _, state := range []string{"release", "release and prior report", "ledger only", "damaged release date"} {
		t.Run(state, func(t *testing.T) {
			db, _ := cpanelMailboxHost(t)
			row := cpanelRow(user, store.AppliedSuspendLogin)
			row.SuspendedAt = now.Add(-time.Hour)
			if state == "ledger only" {
				if _, err := db.UpdateMailboxEvidence(user, func(e *store.MailboxEvidence) { e.ClearedAt = ahead }); err != nil {
					t.Fatal(err)
				}
			} else {
				putRows(t, db, row)
				if err := db.MarkMailboxSuspensionReleased(row.ID, ahead, "admin", nil); err != nil {
					t.Fatal(err)
				}
				if state == "damaged release date" {
					damageReleaseDate(t, db, "mail:suspensions", row.ID)
				}
			}
			old := ahead.Add(-5 * time.Minute)
			lines := releaseScanLines(user, old, 3)
			if state == "release and prior report" {
				markReportedRetro(user, old.Add(2*time.Minute))
			}
			scan := func() []alert.Finding {
				return ScanEximHistoryForCloudRelay(eximAutoHoldConfig(), writeEximFixture(t, lines), now, 24*time.Hour)
			}
			if got := scan(); len(got) != 0 {
				t.Fatalf("replayed a burst from before the clock step: %+v", got)
			}
			start := now.Add(-5 * time.Minute)
			lines = append(lines, releaseScanLines(user, start, 3)...)
			got := scan()
			if len(got) != 1 || !got[0].LastSendAt.Equal(start.Add(2*time.Minute)) {
				t.Fatalf("want just the burst after the clock step, got %+v", got)
			}
			if again := scan(); len(again) != 0 {
				t.Fatalf("repeated the same burst: %+v", again)
			}
			// By dispatch the clock has caught up with the stored date.
			retroCloudRelayResponse(eximAutoHoldConfig(), got[0])
			if !mailboxSuspended(t, row.ID) {
				t.Fatal("the clock correction hid the new burst at dispatch")
			}
		})
	}
}

// A release ahead of the clock cannot date the new incident. The
// suspension can still separate the old burst from a single new send.
func TestStartupScanSeparatesSendsAcrossClockStep(t *testing.T) {
	const user = "real@victim.example"
	now := time.Now().Truncate(time.Second)
	released := now.Add(time.Hour)
	for _, latestFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("latest first %t", latestFirst), func(t *testing.T) {
			db, _ := cpanelMailboxHost(t)
			row := cpanelRow(user, store.AppliedSuspendLogin)
			row.SuspendedAt, row.ReleasedAt = now.Add(-15*time.Minute), &released
			putRows(t, db, row)
			old := releaseScanLines(user, row.SuspendedAt.Add(-3*time.Minute), 3)
			burst := releaseScanLines(user, now.Add(-5*time.Minute), 3)
			cfg := eximAutoHoldConfig()
			scan := func(n int) []alert.Finding {
				lines := slices.Concat(old, burst[:n])
				if latestFirst {
					lines = slices.Concat(burst[:n], old)
				}
				return ScanEximHistoryForCloudRelay(cfg, writeEximFixture(t, lines), now, 24*time.Hour)
			}
			if got := scan(1); len(got) != 0 {
				t.Fatalf("one new send inherited a burst: %+v", got)
			}
			got := scan(3)
			if len(got) != 1 || got[0].SourceIP != "192.0.2.12" {
				t.Fatalf("new burst = %+v", got)
			}
			retroCloudRelayResponse(cfg, got[0])
			if !mailboxSuspended(t, row.ID) {
				t.Fatal("the new burst did not suspend the mailbox")
			}
		})
	}
}

// A status request for one account can outlast the release of another.
// The scan start is the end of the log window, not a deadline for releases.
func TestStartupScanReleaseDuringStatus(t *testing.T) {
	db, _ := cpanelMailboxHost(t)
	first := cpanelRow("other@victim.example", store.AppliedSuspendLogin)
	second := cpanelRow("real@victim.example", store.AppliedHoldOutgoing)
	putRows(t, db, first, second)
	var released bool
	withLifecycleBackend(t, lifecycleBackend{
		activeFn: func(rows []store.MailboxSuspension) (map[string]bool, error) {
			if len(rows) != 1 || rows[0].ID != first.ID || released {
				t.Fatalf("unexpected status request: %+v", rows)
			}
			if err := db.MarkMailboxSuspensionReleased(second.ID, time.Now(), "admin", nil); err != nil {
				t.Fatal(err)
			}
			released = true
			return map[string]bool{first.ID: true}, nil
		},
	})
	now := time.Now()
	lines := releaseScanLines(first.Subject, now.Add(-10*time.Minute), 1)
	lines = append(lines, releaseScanLines(second.Subject, now.Add(-5*time.Minute), 3)...)
	got := ScanEximHistoryForCloudRelay(eximAutoHoldConfig(), writeEximFixture(t, lines), now, time.Hour)
	if !released || len(got) != 0 {
		t.Fatalf("released = %t, pending responses = %+v", released, got)
	}
}

// A response can wait in the dispatch queue while staff release the
// mailbox. The release wins over a window built before the evidence reset.
func TestStartupScanReleaseBeforeResponse(t *testing.T) {
	const user = "real@victim.example"
	for _, state := range []string{"admin", releasedOutsideCSM, "release after clock step", "damaged suspension", "missing release date"} {
		t.Run(state, func(t *testing.T) {
			db, _ := cpanelMailboxHost(t)
			now := time.Now().Truncate(time.Second)
			cfg := eximAutoHoldConfig()
			row := cpanelRow(user, store.AppliedSuspendLogin)
			if state == releasedOutsideCSM {
				row = cpanelRow(user, store.AppliedHoldOutgoing)
				withHoldUsers(t, row.Account)
			}
			putRows(t, db, row)
			path := writeEximFixture(t, releaseScanLines(user, now.Add(-10*time.Minute), 3))
			got := ScanEximHistoryForCloudRelay(cfg, path, now, 24*time.Hour)
			if len(got) != 1 {
				t.Fatalf("want a pending response, got %+v", got)
			}
			actor := "admin"
			if state == releasedOutsideCSM {
				actor = releasedOutsideCSM
			}
			released := time.Now()
			if state == "release after clock step" {
				// The release completed after the scan but the wall clock
				// now reads earlier than the sends it counted.
				released = now.Add(-15 * time.Minute)
			}
			if err := db.MarkMailboxSuspensionReleased(row.ID, released, actor, nil); err != nil {
				t.Fatal(err)
			}
			switch state {
			case "damaged suspension":
				damageReleaseDate(t, db, "mail:suspensions", row.ID)
			case "missing release date":
				row.ReleasedBy = actor
				putRows(t, db, row)
			}
			withLifecycleBackend(t, lifecycleBackend{
				activeFn: func([]store.MailboxSuspension) (map[string]bool, error) {
					return map[string]bool{row.ID: false}, nil
				},
				suspendFn: func(mailboxCompromise) (store.MailboxSuspension, error) {
					t.Fatal("pending response undid a release")
					return row, nil
				},
			})
			retroCloudRelayResponse(cfg, got[0])
			if state != "damaged suspension" && storedRow(t, db, row.ID).ReleasedBy != actor {
				t.Fatal("pending response changed the release actor")
			}
		})
	}
}

// The scan found the hold already lifted. Listing suspensions while the
// response waits can record that same release, not a second decision.
func TestStartupScanHoldNoticedBeforeDispatch(t *testing.T) {
	db, _ := cpanelMailboxHost(t)
	row := cpanelRow("real@victim.example", store.AppliedHoldOutgoing)
	putRows(t, db, row)
	withHoldUsers(t)
	now := time.Now()
	cfg := eximAutoHoldConfig()
	path := writeEximFixture(t, releaseScanLines(row.Subject, now.Add(-10*time.Minute), 3))
	got := ScanEximHistoryForCloudRelay(cfg, path, now, time.Hour)
	if len(got) != 1 {
		t.Fatalf("want one burst after the hold, got %+v", got)
	}
	if mailboxSuspended(t, row.ID) || storedRow(t, db, row.ID).ReleasedBy != releasedOutsideCSM {
		t.Fatal("listing did not record the outside release")
	}
	retroCloudRelayResponse(cfg, got[0])
	if !mailboxSuspended(t, row.ID) {
		t.Fatal("noticing the same release twice hid a new burst")
	}
}

// The first status request found a hold or failed. The response can still
// discover that the server lifted it. It must not restore it on old mail.
func TestStartupScanHoldStatusRecovers(t *testing.T) {
	const user = "real@victim.example"
	now := time.Now().Truncate(time.Second)
	for _, active := range []bool{false, true} {
		for _, newSends := range []int{0, 1, 3} {
			t.Run(fmt.Sprintf("active %t/%d new sends", active, newSends), func(t *testing.T) {
				db, _ := cpanelMailboxHost(t)
				row := cpanelRow(user, store.AppliedHoldOutgoing)
				row.SuspendedAt = now.Add(-15 * time.Minute)
				putRows(t, db, row)
				var reads, changes int
				withLifecycleBackend(t, lifecycleBackend{
					activeFn: func(rows []store.MailboxSuspension) (map[string]bool, error) {
						reads++
						if reads == 1 && !active {
							return nil, fmt.Errorf("unavailable")
						}
						return map[string]bool{row.ID: reads == 1}, nil
					},
					suspendFn: func(mailboxCompromise) (store.MailboxSuspension, error) {
						changes++
						return row, nil
					},
				})
				cfg := eximAutoHoldConfig()
				lines := releaseScanLines(user, row.SuspendedAt.Add(-3*time.Minute), 3)
				lines = append(lines, releaseScanLines(user, now.Add(-5*time.Minute), newSends)...)
				for _, finding := range ScanEximHistoryForCloudRelay(cfg, writeEximFixture(t, lines), now, 24*time.Hour) {
					retroCloudRelayResponse(cfg, finding)
				}
				if (newSends == 3 && changes != 1) || (newSends < 3 && changes != 0) {
					t.Fatalf("reapplied the hold %d times after %d new sends", changes, newSends)
				}
			})
		}
	}
}

func TestMailReplayIgnoresAnotherBackendRelease(t *testing.T) {
	const user = "real@victim.example"
	for _, scan := range []bool{false, true} {
		t.Run(fmt.Sprintf("history %t", scan), func(t *testing.T) {
			db, _ := cpanelMailboxHost(t)
			now := time.Now().Truncate(time.Second)
			row := stalwartRow(user, "account")
			putRows(t, db, row)
			if err := db.MarkMailboxSuspensionReleased(row.ID, now, "admin", nil); err != nil {
				t.Fatal(err)
			}
			cfg := eximAutoHoldConfig()
			start := now.Add(-5 * time.Minute)
			if scan {
				path := writeEximFixture(t, releaseScanLines(user, start, 3))
				for _, finding := range ScanEximHistoryForCloudRelay(cfg, path, now, 24*time.Hour) {
					retroCloudRelayResponse(cfg, finding)
				}
			} else {
				t.Cleanup(func() { replayClock.Store(nil) })
				for i := range 3 {
					at := start.Add(time.Duration(i) * time.Minute)
					replayClock.Store(&at)
					cloudRelayObserve(cfg, user, fmt.Sprintf("192.0.2.%d", 10+i), retroTestPTR, at).respond(cfg, at)
				}
			}
			if !mailboxSuspended(t, store.MailboxSuspensionID("cpanel", user)) || storedRow(t, db, row.ID).ReleasedAt == nil {
				t.Fatal("the Stalwart release hid a cPanel burst or lost its release date")
			}
		})
	}
}

// A discarded line should not consume a slot or displace a partial burst.
func TestStartupScanReleasedSendAtCapacity(t *testing.T) {
	const user = "real@victim.example"
	db, _ := cpanelMailboxHost(t)
	now := time.Now().Truncate(time.Second)
	row := cpanelRow(user, store.AppliedSuspendLogin)
	row.ReleasedAt = &now
	putRows(t, db, row)
	byUser := make(map[string]*cloudRelayScanAccumulator)
	for i := range cloudRelayScanMaxUsers - 1 {
		byUser[fmt.Sprint(i)] = &cloudRelayScanAccumulator{reportable: true}
	}
	add := func(line string) {
		processCloudRelayScanLine(line, eximAutoHoldConfig(), now.Add(-time.Hour), byUser)
	}
	const other = "other@victim.example"
	lines := releaseScanLines(other, now.Add(-5*time.Minute), 3)
	add(lines[0])
	add(lines[1])
	add(releaseScanLines(user, now, 1)[0])
	add(lines[2])
	byUser[other].flush()
	if !byUser[other].reportable || byUser[other].total != 3 {
		t.Fatal("a released send displaced another mailbox's burst")
	}
}

// Released records can fill the cache without using any burst slots.
// Checking a still-open hold must not make a server call per log line.
func TestStartupScanCachesHoldStatusAtCapacity(t *testing.T) {
	db, _ := cpanelMailboxHost(t)
	row := cpanelRow("real@victim.example", store.AppliedHoldOutgoing)
	putRows(t, db, row)
	calls := 0
	withLifecycleBackend(t, lifecycleBackend{
		activeFn: func([]store.MailboxSuspension) (map[string]bool, error) {
			calls++
			return map[string]bool{row.ID: false}, nil
		},
	})
	now := time.Now()
	scan := cloudRelayScan{now: now, releases: make(map[string]cloudRelayCutoff)}
	for i := range cloudRelayScanMaxUsers {
		scan.releases[fmt.Sprint(i)] = cloudRelayCutoff{through: now}
	}
	for _, spelling := range []string{row.Subject, "Real@Victim.example", row.Subject} {
		if got := scan.mailboxRelease(spelling); !got.through.Equal(row.SuspendedAt) {
			t.Fatalf("release boundary = %v, want %v", got.through, row.SuspendedAt)
		}
	}
	if calls != 1 {
		t.Fatalf("checked one account hold %d times", calls)
	}
}

// Break one of the two dates committed by a release, without changing
// the other. A decode error must not undo the operator's decision.
func damageReleaseDate(t *testing.T, db *store.DB, bucket, key string) {
	t.Helper()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, openErr := bolt.Open(db.Path(), 0600, nil)
	if openErr != nil {
		t.Fatal(openErr)
	}
	updateErr := raw.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		var row map[string]json.RawMessage
		if err := json.Unmarshal(b.Get([]byte(key)), &row); err != nil {
			return err
		}
		field := "released_at"
		if bucket == "mail:evidence" {
			field = "cleared_at"
		}
		if row[field] == nil {
			return fmt.Errorf("missing %s", field)
		}
		row[field] = json.RawMessage(`"damaged"`)
		data, err := json.Marshal(row)
		if err != nil {
			return err
		}
		return b.Put([]byte(key), data)
	})
	if closeErr := raw.Close(); updateErr != nil || closeErr != nil {
		t.Fatalf("damage release date: %v, close: %v", updateErr, closeErr)
	}
	reopened, err := store.Open(filepath.Dir(db.Path()))
	if err != nil {
		t.Fatal(err)
	}
	store.SetGlobal(reopened)
	t.Cleanup(func() { _ = reopened.Close() })
}

func TestStartupScanUsesSurvivingReleaseDate(t *testing.T) {
	const user = "real@victim.example"
	for _, state := range []string{"missing suspension", "damaged suspension", "missing release date", "future release date", "missing ledger", "damaged ledger"} {
		t.Run(state, func(t *testing.T) {
			db, _ := cpanelMailboxHost(t)
			now := time.Now().Truncate(time.Second)
			released := now.Add(-10 * time.Minute)
			row := cpanelRow(user, store.AppliedHoldOutgoing)
			if state != "missing suspension" {
				row.ReleasedAt = &released
				if state == "missing release date" {
					row.ReleasedAt, row.ReleasedBy = nil, "admin"
				}
				if state == "future release date" {
					ahead := now.Add(time.Hour)
					row.ReleasedAt = &ahead
				}
				putRows(t, db, row)
			}
			withHoldUsers(t)
			if state != "missing ledger" {
				if _, err := db.UpdateMailboxEvidence(user, func(e *store.MailboxEvidence) { e.ClearedAt = released }); err != nil {
					t.Fatal(err)
				}
			}
			switch state {
			case "damaged suspension":
				damageReleaseDate(t, db, "mail:suspensions", row.ID)
			case "damaged ledger":
				damageReleaseDate(t, db, "mail:evidence", user)
			}
			cfg := eximAutoHoldConfig()
			const spelling = "Real@Victim.example"
			lines := releaseScanLines(spelling, released.Add(-time.Minute), 2)
			burst := releaseScanLines(spelling, released.Add(time.Minute), 3)
			scan := func(n int) []alert.Finding {
				path := writeEximFixture(t, slices.Concat(burst[:n], lines))
				return ScanEximHistoryForCloudRelay(cfg, path, now, 24*time.Hour)
			}
			if got := scan(1); len(got) != 0 {
				t.Fatalf("counted sends up to and including release: %+v", got)
			}
			got := scan(3)
			if len(got) != 1 || !got[0].LastSendAt.Equal(released.Add(3*time.Minute)) {
				t.Fatalf("want one new burst, got %+v", got)
			}
			retroCloudRelayResponse(cfg, got[0])
			if !mailboxSuspended(t, row.ID) {
				t.Fatal("new burst did not suspend the mailbox")
			}
		})
	}
}

// Both detectors can rebuild an hour from the backlog. A release must split
// it even if the ledger predates release markers or the marker is damaged.
func TestReplayUsesSurvivingReleaseDate(t *testing.T) {
	const user = "real@victim.example"
	for _, state := range []string{"missing ledger", "damaged ledger", "empty date", "missing date", "noticed late", "outside missing date", "outside damaged date", "clock moved back"} {
		for _, detector := range []string{"cloud relay", "sender profile"} {
			t.Run(state+"/"+detector, func(t *testing.T) {
				db, _ := cpanelMailboxHost(t)
				row := cpanelRow(user, store.AppliedHoldOutgoing)
				now := time.Now().Truncate(time.Second)
				released := now.Add(-10 * time.Minute)
				row.SuspendedAt = released.Add(-time.Minute)
				putRows(t, db, row)
				switch state {
				case "missing ledger":
					row.ReleasedAt = &released
					putRows(t, db, row)
				case "damaged ledger":
					if err := db.MarkMailboxSuspensionReleased(row.ID, released, "admin", nil); err != nil {
						t.Fatal(err)
					}
					damageReleaseDate(t, db, "mail:evidence", user)
				case "empty date", "missing date":
					row.ReleasedBy = "admin"
					if state == "empty date" {
						row.ReleasedAt = &time.Time{}
					}
					putRows(t, db, row)
					withHoldUsers(t)
				case "noticed late", "outside missing date", "outside damaged date":
					if err := db.MarkMailboxSuspensionReleased(row.ID, now, releasedOutsideCSM, nil); err != nil {
						t.Fatal(err)
					}
					if state == "outside missing date" {
						row.ReleasedBy = releasedOutsideCSM
						putRows(t, db, row)
						withHoldUsers(t)
					}
					if state == "outside damaged date" {
						damageReleaseDate(t, db, "mail:suspensions", row.ID)
					}
				case "clock moved back":
					if err := db.MarkMailboxSuspensionReleased(row.ID, now.Add(time.Hour), "admin", nil); err != nil {
						t.Fatal(err)
					}
				}
				cfg := eximAutoHoldConfig()
				t.Cleanup(func() { replayClock.Store(nil) })
				send := func(at time.Time, i int) bool {
					replayClock.Store(&at)
					ip := fmt.Sprintf("192.0.2.%d", 10+i)
					const spelling = "Real@Victim.example"
					if detector == "cloud relay" {
						return cloudRelayObserve(cfg, spelling, ip, retroTestPTR, at).respond(cfg, at)
					}
					return senderProfileAtCountry(cfg, spelling, ip, []string{"US", "BR", "VN"}[i], nil, at).respond(cfg, at)
				}
				for i := range 2 {
					if send(row.SuspendedAt.Add(time.Duration(i-1)*time.Minute), i) {
						t.Fatal("old sends suspended the mailbox")
					}
				}
				for i := range 3 {
					at := released.Add(time.Duration(i+1) * time.Minute)
					if stopped := send(at, 2-i); stopped != (i == 2) {
						t.Fatalf("suspended after %d new sends = %t, want only after three", i+1, stopped)
					}
				}
				if !mailboxSuspended(t, row.ID) {
					t.Fatal("the recorded response did not stop the mailbox")
				}
			})
		}
	}
}

func TestStalwartReplayUsesAccountRelease(t *testing.T) {
	for _, outside := range []bool{false, true} {
		t.Run(fmt.Sprintf("outside %t", outside), func(t *testing.T) {
			db := withMailboxStore(t)
			captureActionRecords(t)
			restartMailWindows()
			t.Cleanup(restartMailWindows)
			const user = "user@example.com"
			cfg := stalwartResponseConfig(t, stalwartSendConfig(), true)
			f := &fakeStalwart{accounts: []stalwartapi.Account{{ID: "c", Name: "user", Email: user}}}
			stalwartHost(t, func() *config.Config { return cfg }, f)
			now := time.Now().Truncate(time.Second)
			row := stalwartRow(user, "c")
			row.SuspendedAt = now.Add(-20 * time.Minute)
			released := now.Add(-10 * time.Minute)
			row.ReleasedAt = &released
			putRows(t, db, row)
			if outside {
				if err := db.MarkMailboxSuspensionReleased(row.ID, now, releasedOutsideCSM, nil); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { replayClock.Store(nil) })
			for i, age := range []int{22, 21, 5, 4, 3} {
				at := now.Add(-time.Duration(age) * time.Minute)
				replayClock.Store(&at)
				ip := fmt.Sprintf("203.0.113.%d", 40+i)
				d := cloudRelayObserve(cfg, "User@Example.com", ip, retroTestPTR, at)
				d.stalwartFindings(cfg, at)
				if len(f.disabled) != 0 && i < 4 {
					t.Fatalf("suspended on stale evidence after send %d", i+1)
				}
			}
			if len(f.disabled) != 1 || f.disabled[0] != "c" {
				t.Fatalf("disabled accounts = %v, want c once", f.disabled)
			}
		})
	}
}
