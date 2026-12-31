package daemon

import (
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/stalwartapi"
	"github.com/pidginhost/csm/internal/store"
)

// restartMailWindows drops what a restart drops.
func restartMailWindows() {
	resetEmailRateState()
	resetSenderProfileState()
	resetCloudRelayState()
	resetBulkRecipientState()
}

// cpanelMailboxHost is a cPanel host with one mailbox, whose restrictions
// the returned function lifts outside CSM.
func cpanelMailboxHost(t *testing.T) (db *store.DB, lift func()) {
	t.Helper()
	withMailBackendHost(t, true)
	db = withMailboxStore(t)
	withUserdomains(t, "victim.example: cpuser\n")
	stubAccountHold(t, true)
	captureActionRecords(t)
	restartMailWindows()
	t.Cleanup(restartMailWindows)
	var login, outgoing atomic.Bool
	stubUAPI(t, func(args []string) ([]byte, error) {
		switch uapiFn(args) {
		case "list_pops_with_disk":
			return listPopsReply(fmt.Sprintf(`{"email":"real@victim.example","suspended_login":%t,"suspended_outgoing":%t}`, login.Load(), outgoing.Load()))
		case "suspend_login":
			login.Store(true)
		case "suspend_outgoing":
			outgoing.Store(true)
		case "unsuspend_login":
			login.Store(false)
		case "unsuspend_outgoing":
			outgoing.Store(false)
		}
		return uapiOK()
	})
	return db, func() { login.Store(false); outgoing.Store(false) }
}

func mailboxSuspended(t *testing.T, id string) bool {
	t.Helper()
	rows, err := listMailboxSuspensions()
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(rows, func(r mailboxSuspensionStatus) bool { return r.ID == id && r.Active })
}

// The startup scan reads a day of mail, sends from before a release included.
// They must not make one later cloud send enough to suspend again.
func TestStartupScanKeepsReleaseWindow(t *testing.T) {
	const mailbox = "real@victim.example"
	spellings := []string{mailbox, "Real@Victim.Example"}
	id := store.MailboxSuspensionID("cpanel", mailbox)
	for name, release := range map[string]func(t *testing.T, lift func()){
		"released in CSM": func(t *testing.T, _ func()) {
			if err := releaseMailboxSuspension(id, "admin", false); err != nil {
				t.Fatal(err)
			}
		},
		"released outside CSM": func(t *testing.T, lift func()) {
			lift()
			if mailboxSuspended(t, id) {
				t.Fatal("still suspended")
			}
		},
		"released outside CSM, not noticed": func(_ *testing.T, lift func()) { lift() },
	} {
		for _, after := range []time.Duration{2 * time.Minute, 3 * time.Hour} {
			t.Run(fmt.Sprintf("%s, abuse after %s", name, after), func(t *testing.T) {
				_, lift := cpanelMailboxHost(t)
				cfg := eximAutoHoldConfig()
				var lines []string
				send := func(at time.Time, user string, n int) string {
					line := eximLine(at, user, retroTestPTR, fmt.Sprintf("192.0.2.%d", n), "x")
					lines = append(lines, line)
					return line
				}
				restart := func(at time.Time) []alert.Finding {
					restartMailWindows()
					found := ScanEximHistoryForCloudRelay(cfg, writeEximFixture(t, lines), at, 24*time.Hour)
					for _, f := range found {
						retroCloudRelayResponse(cfg, f)
					}
					return found
				}

				burst := time.Now().Add(-10 * time.Minute)
				for _, user := range spellings {
					for i := range 3 {
						parseEximLogLine(send(burst.Add(time.Duration(i)*time.Minute), user, 10+i), cfg)
					}
				}
				if !mailboxSuspended(t, id) {
					t.Fatal("the burst did not suspend the mailbox")
				}
				release(t, lift)

				released := time.Now()
				for _, user := range spellings {
					send(released.Add(after), user, 20)
				}
				if found := restart(released.Add(after + time.Minute)); len(found) != 0 || mailboxSuspended(t, id) {
					t.Fatalf("one send after the release: suspended %v, findings %+v", mailboxSuspended(t, id), found)
				}

				send(released.Add(after+2*time.Minute), mailbox, 21)
				send(released.Add(after+3*time.Minute), mailbox, 22)
				if found := restart(released.Add(after + 4*time.Minute)); len(found) != 1 || !mailboxSuspended(t, id) {
					t.Fatalf("a burst after the release: suspended %v, findings %+v", mailboxSuspended(t, id), found)
				}
			})
		}
	}
}

// Only a confirmed release settles older sends.
func TestStartupScanWithoutUsableRelease(t *testing.T) {
	const mailbox = "real@victim.example"
	id := store.MailboxSuspensionID("cpanel", mailbox)
	now := time.Now()
	for name, tc := range map[string]struct {
		row    func(*store.MailboxSuspension)
		broken bool // the mail server does not answer a status request
		want   bool
	}{
		"status unknown": {broken: true, row: func(*store.MailboxSuspension) {}, want: true},
		// The clock moved back after the release: report, and leave the
		// response to the release date.
		"release dated ahead": {row: func(r *store.MailboxSuspension) {
			at := now.Add(time.Hour)
			r.ReleasedAt = &at
		}},
		"clock moved back before the new burst": {want: true, row: func(r *store.MailboxSuspension) {
			at := now.Add(time.Hour)
			r.SuspendedAt, r.ReleasedAt = now.Add(-30*time.Minute), &at
		}},
		// Lifted outside CSM, abused again, and only then noticed.
		"noticed during new abuse": {want: true, row: func(r *store.MailboxSuspension) {
			at := now.Add(-8*time.Minute - 30*time.Second)
			r.SuspendedAt, r.ReleasedAt, r.ReleasedBy = now.Add(-30*time.Minute), &at, releasedOutsideCSM
		}},
		"noticed after new abuse": {want: true, row: func(r *store.MailboxSuspension) {
			at := now.Add(-time.Minute)
			r.SuspendedAt, r.ReleasedAt, r.ReleasedBy = now.Add(-30*time.Minute), &at, releasedOutsideCSM
		}},
		"another mailbox released": {want: true, row: func(r *store.MailboxSuspension) {
			r.Subject, r.ReleasedAt = "other@victim.example", &now
			r.ID = store.MailboxSuspensionID(r.Backend, r.Subject)
		}},
		"released on another mail server": {want: true, row: func(r *store.MailboxSuspension) {
			r.Backend, r.ReleasedAt = "stalwart", &now
			r.ID = store.MailboxSuspensionID(r.Backend, r.Subject)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			db, _ := cpanelMailboxHost(t)
			var suspended bool
			withLifecycleBackend(t, lifecycleBackend{
				activeFn: func(rows []store.MailboxSuspension) (map[string]bool, error) {
					if tc.broken {
						return nil, fmt.Errorf("unavailable")
					}
					return map[string]bool{rows[0].ID: false}, nil
				},
				suspendFn: func(mailboxCompromise) (store.MailboxSuspension, error) {
					suspended = true
					return cpanelRow(mailbox, store.AppliedSuspendLogin), nil
				},
			})
			row := cpanelRow(mailbox, store.AppliedSuspendLogin)
			row.SuspendedAt = now.Add(-5 * time.Minute)
			tc.row(&row)
			putRows(t, db, row)
			var lines []string
			for i := range 3 {
				lines = append(lines, eximLine(now.Add(time.Duration(i-10)*time.Minute), mailbox, retroTestPTR, fmt.Sprintf("192.0.2.%d", 10+i), "x"))
			}
			cfg := eximAutoHoldConfig()
			found := ScanEximHistoryForCloudRelay(cfg, writeEximFixture(t, lines), now, 24*time.Hour)
			if len(found) != 1 {
				t.Fatalf("findings = %+v, want the burst", found)
			}
			retroCloudRelayResponse(cfg, found[0])
			if suspended != tc.want {
				t.Fatalf("suspended = %v, want %v; row %+v", suspended, tc.want, storedRow(t, db, id))
			}
		})
	}
}

// A status request can take seconds, and a sender can vary the spelling.
func TestStartupScanAsksOncePerMailbox(t *testing.T) {
	const mailbox = "real@victim.example"
	db, _ := cpanelMailboxHost(t)
	putRows(t, db, cpanelRow(mailbox, store.AppliedSuspendLogin))
	calls := 0
	withLifecycleBackend(t, lifecycleBackend{activeFn: func(rows []store.MailboxSuspension) (map[string]bool, error) {
		calls++
		return nil, fmt.Errorf("unavailable")
	}})
	now := time.Now()
	var lines []string
	for _, user := range []string{mailbox, "Real@victim.example", "REAL@victim.example"} {
		lines = append(lines, eximLine(now.Add(-time.Minute), user, retroTestPTR, "192.0.2.10", "x"))
	}
	ScanEximHistoryForCloudRelay(eximAutoHoldConfig(), writeEximFixture(t, lines), now, 24*time.Hour)
	if calls != 1 {
		t.Fatalf("status requests = %d, want 1", calls)
	}
}

// After a crash the mail log is read again from the last saved position.
func TestReplayKeepsReleaseWindow(t *testing.T) {
	const mailbox = "real@victim.example"
	id := store.MailboxSuspensionID("cpanel", mailbox)
	countries := map[string]string{"192.0.2.10": "US", "192.0.2.11": "BR", "192.0.2.12": "VN", "192.0.2.13": "DE"}
	for name, ptr := range map[string]string{"cloud relay": retroTestPTR, "sender profile": "host.example.net"} {
		t.Run(name, func(t *testing.T) {
			// On cPanel the startup scan owns cloud relay replay.
			useHost(t, platform.PanelNone, platform.MTAExim)
			cpanelMailboxHost(t)
			if ptr != retroTestPTR {
				stubGeo(t, countries)
			}
			cfg := eximAutoHoldConfig()
			line := func(at time.Time, n int) string {
				return eximLine(at, "Real@Victim.Example", ptr, fmt.Sprintf("192.0.2.%d", n), "x")
			}
			start := time.Now().Add(-10 * time.Minute)
			for i := range 3 {
				parseEximLogLine(line(start.Add(time.Duration(i)*time.Minute), 10+i), cfg)
			}
			if !mailboxSuspended(t, id) {
				t.Fatal("the burst did not suspend the mailbox")
			}
			if err := releaseMailboxSuspension(id, "admin", false); err != nil {
				t.Fatal(err)
			}

			restartMailWindows()
			for i := range 2 {
				at := start.Add(time.Duration(i) * time.Minute)
				replayClock.Store(&at)
				t.Cleanup(func() { replayClock.Store(nil) })
				parseEximLogLine(line(at, 10+i), cfg)
			}
			replayClock.Store(nil)
			parseEximLogLine(line(time.Now(), 12), cfg)
			if mailboxSuspended(t, id) {
				t.Fatal("one send after the release suspended the mailbox again")
			}
			parseEximLogLine(line(time.Now(), 11), cfg)
			parseEximLogLine(line(time.Now(), 13), cfg)
			if !mailboxSuspended(t, id) {
				t.Fatal("a burst after the release left the mailbox open")
			}
		})
	}
}

// A release dated ahead of a clock that moved back must not hide a burst.
func TestReplayCountsSendsBeforeReleaseAhead(t *testing.T) {
	const mailbox = "real@victim.example"
	useHost(t, platform.PanelNone, platform.MTAExim)
	db, _ := cpanelMailboxHost(t)
	now := time.Now()
	if _, err := db.UpdateMailboxEvidence(mailbox, func(e *store.MailboxEvidence) { e.ClearedAt = now.Add(time.Hour) }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { replayClock.Store(nil) })
	var found []alert.Finding
	for i := range 3 {
		at := now.Add(time.Duration(i-10) * time.Minute)
		replayClock.Store(&at)
		found = append(found, parseEximLogLine(eximLine(at, mailbox, retroTestPTR, fmt.Sprintf("192.0.2.%d", 10+i), "x"), eximAutoHoldConfig())...)
	}
	if !slices.ContainsFunc(found, func(f alert.Finding) bool { return f.Check == cloudRelayCheck }) {
		t.Fatalf("findings = %+v, want the burst", found)
	}
}

func TestStalwartReplayKeepsReleaseWindow(t *testing.T) {
	for _, outside := range []bool{false, true} {
		t.Run(fmt.Sprintf("outside %v", outside), func(t *testing.T) {
			withMailboxStore(t)
			captureActionRecords(t)
			restartMailWindows()
			t.Cleanup(restartMailWindows)
			stubStalwartPTR(t, retroTestPTR)
			cfg := stalwartResponseConfig(t, stalwartSendConfig(), true)
			f := &fakeStalwart{accounts: []stalwartapi.Account{{ID: "c", Name: "user", Email: "user@example.com"}}}
			stalwartHost(t, func() *config.Config { return cfg }, f)
			d, _ := newStalwartAuthDaemon(t, cfg)
			id := stalwartSuspensionID("c")
			send := func(at time.Time, account string, n int) {
				ip := fmt.Sprintf("203.0.113.%d", n)
				for _, line := range []string{
					stalwartLine(at, "auth.success", 587, ip, fmt.Sprintf(`, accountName = "%s", accountId = 7`, account)),
					stalwartLine(at, "queue.authenticated-message-queued", 587, ip, `, queueId = 1, from = "user@example.com", to = ["a@example.org"], size = 900`),
				} {
					d.handleStalwartLine(line, alert.Observation{ObservedAt: at}, cfg)
				}
			}

			start := time.Now().Add(-10 * time.Minute)
			for i := range 3 {
				send(start.Add(time.Duration(i)*time.Minute), "user@example.com", 40+i)
			}
			if !mailboxSuspended(t, id) {
				t.Fatal("the burst did not suspend the mailbox")
			}
			if outside {
				f.accounts[0].SignInDisabled = false
				if mailboxSuspended(t, id) {
					t.Fatal("still suspended")
				}
			} else if err := releaseMailboxSuspension(id, "admin", false); err != nil {
				t.Fatal(err)
			}

			restartMailWindows()
			for i := range 2 {
				at := start.Add(time.Duration(i) * time.Minute)
				replayClock.Store(&at)
				t.Cleanup(func() { replayClock.Store(nil) })
				send(at, "User@Example.com", 40+i)
			}
			replayClock.Store(nil)
			// The log dates lines to the second.
			later := time.Now().Add(2 * time.Second)
			send(later, "User@Example.com", 42)
			if mailboxSuspended(t, id) {
				t.Fatal("one send after the release suspended the mailbox again")
			}
			send(later, "User@Example.com", 41)
			send(later, "User@Example.com", 43)
			if !mailboxSuspended(t, id) {
				t.Fatal("a burst after the release left the mailbox open")
			}
		})
	}
}
