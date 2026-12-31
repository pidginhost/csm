//go:build linux

package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/incident"
	"github.com/pidginhost/csm/internal/store"
	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

type journalSink struct{ records []actionlog.Record }

func (s *journalSink) Write(r actionlog.Record) error { s.records = append(s.records, r); return nil }
func (s *journalSink) WriteDurable(r actionlog.Record) error {
	return s.Write(r)
}
func (s *journalSink) WriteDurableBatch(rs []actionlog.Record) error {
	s.records = append(s.records, rs...)
	return nil
}

func useJournalSink(t *testing.T) *journalSink {
	t.Helper()
	sink := &journalSink{}
	actionlog.SetSink(sink, "test")
	t.Cleanup(func() { actionlog.SetSink(nil, "") })
	return sink
}

// openJournalOnly opens the database as the version before the saved rows
// moved into it left it: with a journal, no rows, and state.json unread. The
// returned function restores that layout.
func openJournalOnly(t *testing.T, statePath string) (*store.FirewallDB, func()) {
	t.Helper()
	path, work := filepath.Join(statePath, store.FirewallJournalPath), t.TempDir()
	staged := filepath.Join(work, store.FirewallJournalPath)
	if err := os.Mkdir(filepath.Dir(staged), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, staged); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	j, _, err := store.OpenFirewall(work, nil)
	if err != nil {
		t.Fatal(err)
	}
	return j, func() {
		t.Helper()
		if err := j.Close(); err != nil {
			t.Fatal(err)
		}
		db, err := bolt.Open(staged, 0o600, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = db.Update(func(tx *bolt.Tx) error {
			for _, name := range []string{"state.meta", "rows.blocked", "rows.subnets", "rows.allowed", "rows.ports"} {
				if deleteErr := tx.DeleteBucket([]byte(name)); deleteErr != nil && !errors.Is(deleteErr, bolterrors.ErrBucketNotFound) {
					return deleteErr
				}
			}
			return nil
		})
		if err = errors.Join(err, db.Close(), os.Rename(staged, path)); err != nil {
			t.Fatal(err)
		}
	}
}

// interrupted leaves an action as a crash would, optionally after its outcome.
func interrupted(t *testing.T, d *Daemon, phase string, rec firewall.JournalRecord) string {
	t.Helper()
	j, done := openJournalOnly(t, d.cfg.StatePath)
	defer done()
	var err error
	if rec.Request.ID == "" {
		rec.Request.ID = "interrupted"
	}
	rec.Phase, rec.Version, rec.CreatedAt, rec.UpdatedAt = firewall.JournalPlanned, 1, time.Now(), time.Now()
	if err = j.BeginFirewallAction(rec); err != nil {
		t.Fatal(err)
	}
	if phase != firewall.JournalPlanned {
		done, err := j.FinishFirewallAction(rec.Request.ID, phase, "", time.Now(), nil)
		if err == nil {
			err = j.AckFirewallAudit(rec.Request.ID, done.Version)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return rec.Request.ID
}

func journaled(t *testing.T, d *Daemon, id string) firewall.JournalRecord {
	t.Helper()
	rec, err := d.fwJournal.db.FirewallActionRecord(id)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestStartupSettlesOpenActions(t *testing.T) {
	const ip = "192.0.2.90"
	at := time.Now().Add(-time.Hour).UTC().Round(0)
	row := firewall.BlockedEntry{IP: ip, Reason: "abuse", Source: firewall.SourceCLI, BlockedAt: at}
	other, ended := row, row
	other.Reason = "someone else"
	ended.ExpiresAt = at.Add(time.Minute)
	rows := func(list ...firewall.BlockedEntry) firewall.JournalRows { return firewall.JournalRows{Blocked: list} }
	block := firewall.ActionRequest{Operation: "block", Target: ip, Source: firewall.SourceCLI}
	unblock := firewall.ActionRequest{Operation: "unblock", Target: ip, Source: firewall.SourceCLI}
	for _, tc := range []struct {
		name, phase   string
		request       firewall.ActionRequest
		before, after firewall.JournalRows
		saved         []firewall.BlockedEntry
		damaged       bool
		want, detail  string
	}{
		{"before the save", "planned", block, rows(), rows(row), nil, false, "failed", "interrupted"},
		{"after the save", "planned", block, rows(), rows(row), []firewall.BlockedEntry{row}, false, "applied", "hold the change"},
		{"refused and not restored", "unknown", block, rows(), rows(row), []firewall.BlockedEntry{row}, false, "applied", "hold the change"},
		{"rows changed since", "planned", block, rows(), rows(row), []firewall.BlockedEntry{other}, false, "superseded", "changed after"},
		{"nothing to remove", "planned", unblock, rows(), rows(), nil, false, "applied", "no change was needed"},
		{"ended while down", "planned", block, rows(), rows(ended), []firewall.BlockedEntry{ended}, false, "applied", "since expired"},
		{"unreadable state", "planned", block, rows(), rows(row), nil, true, "superseded", "could not be read"},
		{"interrupted apply", "planned", firewall.ActionRequest{Operation: "apply", Target: "csm"}, rows(), rows(), nil, false, "superseded", "later apply"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := useJournalSink(t)
			unproven := false
			var d *Daemon
			var id string
			applied := false
			d, state, start := gatedFirewall(t, &unproven, func(ops *firewallStartupOps) {
				ops.apply = func(*firewall.Engine) error {
					applied = true
					if !journaled(t, d, id).Open() || len(sink.records) != 0 {
						t.Error("the outcome was recorded before the rules were applied")
					}
					return nil
				}
			})
			writeStartupRows(t, state, tc.saved)
			if tc.damaged {
				if err := os.WriteFile(state, []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			rec := firewall.JournalRecord{Request: tc.request, Before: tc.before, After: tc.after}
			if tc.request.Operation == "apply" {
				rec.Summary = &firewall.JournalSummary{}
			}
			id = interrupted(t, d, tc.phase, rec)
			start()
			got := journaled(t, d, id)
			if !applied || got.Phase != tc.want || !strings.Contains(got.Detail, tc.detail) || got.AuditPending || len(sink.records) != 1 {
				t.Fatalf("%+v, %d log records", got, len(sink.records))
			}
		})
	}
}

// The first attempt can move or drop rows. The verdict must come from the
// rows the crash left.
func TestStartupRetryKeepsFirstVerdict(t *testing.T) {
	useJournalSink(t)
	unproven := false
	tries := 0
	row := firewall.BlockedEntry{IP: "192.0.2.90", Reason: "abuse", BlockedAt: time.Now().UTC().Round(0)}
	var d *Daemon
	d, state, start := gatedFirewall(t, &unproven, func(ops *firewallStartupOps) {
		ops.delays = []time.Duration{time.Millisecond}
		ops.apply = func(e *firewall.Engine) error {
			if tries++; tries > 1 {
				live, err := e.BlockedEntries()
				if err != nil || len(live) != 1 || !live[0].BlockedAt.Equal(row.BlockedAt.Add(time.Hour)) {
					t.Fatalf("the retry did not see the moved row: %+v, %v", live, err)
				}
				return nil
			}
			moved := row
			moved.BlockedAt = row.BlockedAt.Add(time.Hour)
			saveRows(t, d.fwJournal.db, firewall.FirewallState{Blocked: []firewall.BlockedEntry{moved}})
			return errors.New("fixture apply failure")
		}
	})
	writeStartupRows(t, state, []firewall.BlockedEntry{row})
	id := interrupted(t, d, "planned", firewall.JournalRecord{
		Request: firewall.ActionRequest{Operation: "block", Target: row.IP}, After: firewall.JournalRows{Blocked: []firewall.BlockedEntry{row}},
	})
	start()
	if got := journaled(t, d, id); tries != 2 || got.Phase != firewall.JournalApplied {
		t.Fatalf("%d attempts, %+v", tries, got)
	}
}

func TestStartupSettlesHeldBlockBeforeMovingIt(t *testing.T) {
	useJournalSink(t)
	unproven := false
	d, state, start := gatedFirewall(t, &unproven, func(ops *firewallStartupOps) {
		ops.clockHold = func() (time.Time, bool) { return time.Time{}, false }
	})
	at := time.Now().UTC().Add(-24 * time.Hour)
	row := firewall.BlockedEntry{
		IP: "192.0.2.90", BlockedAt: at, ExpiresAt: at.Add(time.Hour),
		Held: firewall.HeldStamp{At: at, Until: at.Add(time.Hour)},
	}
	writeStartupRows(t, state, []firewall.BlockedEntry{row})
	id := interrupted(t, d, "planned", firewall.JournalRecord{
		Request: firewall.ActionRequest{Operation: "block", Target: row.IP}, After: firewall.JournalRows{Blocked: []firewall.BlockedEntry{row}},
	})
	start()
	if rows := readStartupRows(t, state); len(rows) != 1 || !rows[0].Held.At.IsZero() ||
		!rows[0].ExpiresAt.After(time.Now()) || rows[0].ActionID != "" {
		t.Fatalf("held row after startup: %+v", rows)
	}
	if got := journaled(t, d, id); got.Phase != firewall.JournalApplied || strings.Contains(got.Detail, "expired") {
		t.Fatalf("live block recorded as %s: %s", got.Phase, got.Detail)
	}
}

func TestApplyFailureLeavesActionsOpen(t *testing.T) {
	unproven := false
	d, _, _ := gatedFirewall(t, &unproven)
	id := interrupted(t, d, "planned", firewall.JournalRecord{Request: firewall.ActionRequest{Operation: "block", Target: "192.0.2.90"}})
	d.startFirewallUsing(firewallStartupOps{newEngine: firewall.NewEngine, apply: func(*firewall.Engine) error { return errors.New("fixture apply failure") }})
	if got := journaled(t, d, id); d.fwEngine != nil || !got.Open() {
		t.Fatalf("%+v", got)
	}
}

func TestInterruptedActionsAfterAnotherRestart(t *testing.T) {
	const ip = "192.0.2.90"
	rows := firewall.JournalRows{Blocked: []firewall.BlockedEntry{{IP: ip, Reason: "abuse"}}}
	for _, tc := range []struct {
		name, file string
		undo       bool
		want       string
	}{
		{"damaged state", "{", false, firewall.JournalSuperseded},
		{"saved empty state", "{}", false, firewall.JournalFailed},
		{"missing state cannot prove an undo", "", true, firewall.JournalSuperseded},
		{"saved empty state proves the undo", "{}", true, firewall.JournalApplied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := useJournalSink(t)
			unproven := false
			d, path, _ := gatedFirewall(t, &unproven)
			if tc.file == "" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, []byte(tc.file), 0o600); err != nil {
				t.Fatal(err)
			}
			rec := firewall.JournalRecord{Request: firewall.ActionRequest{ID: "original", Operation: "block", Target: ip}, After: rows}
			if tc.undo {
				id := interrupted(t, d, firewall.JournalApplied, rec)
				rec = firewall.JournalRecord{Request: firewall.ActionRequest{Operation: "unblock", Target: ip, UndoOf: id}, Before: rows}
			}
			id := interrupted(t, d, firewall.JournalPlanned, rec)
			refused := errors.New("fixture apply failure")
			ops := firewallStartupOps{newEngine: firewall.NewEngine, apply: func(*firewall.Engine) error { return refused }}
			if _, err := d.prepareFirewall(d.cfg.Firewall, ops); !errors.Is(err, refused) {
				t.Fatalf("first start: %v", err)
			}
			if !journaled(t, d, id).Open() || len(sink.records) != 0 {
				t.Fatal("the failed start closed the action")
			}
			d.fwJournal.close()
			next := New(d.cfg, nil, nil, "")
			t.Cleanup(next.fwJournal.close)
			ops.apply = func(*firewall.Engine) error { return nil }
			if _, err := next.prepareFirewall(next.cfg.Firewall, ops); err != nil {
				t.Fatal(err)
			}
			got := journaled(t, next, id)
			if got.Phase != tc.want || (tc.want == firewall.JournalSuperseded && !strings.Contains(got.Detail, "could not be read")) ||
				got.AuditPending || len(sink.records) != 1 {
				t.Errorf("after restart: %s (%s), pending %t, %d log entries", got.Phase, got.Detail, got.AuditPending, len(sink.records))
			}
			if tc.undo {
				want := ""
				if tc.want == firewall.JournalApplied {
					want = id
				}
				if by := journaled(t, next, "original").UndoneBy; by != want {
					t.Errorf("undo recorded as %q, want %q", by, want)
				}
			}
		})
	}
}

func TestStartupWithDamagedJournal(t *testing.T) {
	unproven := false
	d, state, start := gatedFirewall(t, &unproven)
	if err := os.WriteFile(filepath.Join(filepath.Dir(state), store.FirewallJournalName), slices.Repeat([]byte("damaged "), 2048), 0o600); err != nil {
		t.Fatal(err)
	}
	start()
	status := d.AutomationStatus()
	if status.FirewallJournalError != "" || filepath.Dir(status.FirewallJournalSetAside) != filepath.Dir(state) {
		t.Fatalf("status %+v", status)
	}
	if _, err := os.Stat(status.FirewallJournalSetAside); err != nil {
		t.Fatal(err)
	}
}

// openedAtLast fails the given number of attempts to open the database.
func openedAtLast(failures int) firewallOpen {
	return func(statePath string) (*store.FirewallDB, store.FirewallSettled, error) {
		if failures > 0 {
			failures--
			return nil, store.FirewallSettled{}, errRowsFault
		}
		return openFirewallStore(statePath)
	}
}

// Without its database the firewall does not start on an empty list. The
// attempt still asks for the base rules, and the rows are left alone.
func TestStartupWithoutTheDatabase(t *testing.T) {
	unproven := false
	d, state, _ := gatedFirewall(t, &unproven)
	before, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	applied := 0
	d.startFirewallUsing(firewallStartupOps{newEngine: firewall.NewEngine, open: openedAtLast(1), apply: func(e *firewall.Engine) error {
		applied++
		if _, err := e.BlockedEntries(); !errors.Is(err, errRowsFault) {
			t.Errorf("base rules were asked for with readable rows: %v", err)
		}
		return nil
	}})
	status := d.AutomationStatus()
	if d.fwEngine != nil || applied != 1 || !strings.Contains(status.FirewallStartupError, errRowsFault.Error()) || status.FirewallJournalError == "" {
		t.Fatalf("engine %p after %d applies, status %+v", d.fwEngine, applied, status)
	}
	if after, err := os.ReadFile(state); err != nil || string(after) != string(before) {
		t.Fatalf("the failed start changed the rows: %s, %v", after, err)
	}
}

// A later attempt opens the database.
func TestJournalOpenedLater(t *testing.T) {
	useJournalSink(t)
	unproven, missing := false, 0
	var d *Daemon
	d, _, start := gatedFirewall(t, &unproven, func(ops *firewallStartupOps) {
		ops.open, ops.delays = openedAtLast(1), []time.Duration{time.Millisecond}
		ops.apply = func(*firewall.Engine) error {
			if d.AutomationStatus().FirewallJournalError != "" {
				missing++
			}
			return nil
		}
	})
	start()
	if status := d.AutomationStatus(); missing != 1 || status.FirewallJournalError != "" || d.fwJournal.db == nil {
		t.Fatalf("unavailable in %d attempts, then %q", missing, status.FirewallJournalError)
	}
}

// An attempt without the database must not gate rows either: a row the gate
// would remove still proves what the interrupted unblock did.
func TestJournalOpenedAfterStartupGate(t *testing.T) {
	useJournalSink(t)
	unproven := true
	var state string
	tries := 0
	d, state, start := gatedFirewall(t, &unproven, func(ops *firewallStartupOps) {
		ops.open, ops.delays = openedAtLast(1), []time.Duration{time.Millisecond, time.Millisecond}
		ops.apply = func(*firewall.Engine) error {
			if tries++; gatedRows(readStartupRows(t, state)) != (tries > 1) {
				t.Fatalf("attempt %d: rows %+v", tries, readStartupRows(t, state))
			}
			if tries == 2 {
				return errors.New("retry apply")
			}
			return nil
		}
	})
	row := readStartupRows(t, state)[1]
	id := interrupted(t, d, "planned", firewall.JournalRecord{
		Request: firewall.ActionRequest{Operation: "unblock", Target: row.IP},
		Before:  firewall.JournalRows{Blocked: []firewall.BlockedEntry{row}},
	})
	start()
	if got := journaled(t, d, id); tries != 3 || got.Phase != firewall.JournalFailed || got.AuditPending {
		t.Fatalf("%d attempts, outcome %s, detail %q, pending %t", tries, got.Phase, got.Detail, got.AuditPending)
	}
	rows, _, err := d.fwJournal.db.ReadFirewallState()
	if err != nil || !gatedRows(rows.Blocked) || !gatedRows(readStartupRows(t, state)) {
		t.Fatal("journal changed the rows the gate left")
	}
}

// Even without a published engine, status must distinguish a database
// that could not be opened from one that had to be replaced.
func TestJournalStatusAfterApplyFailure(t *testing.T) {
	for _, mode := range []string{"inaccessible", "damaged"} {
		t.Run(mode, func(t *testing.T) {
			unproven := false
			d, state, _ := gatedFirewall(t, &unproven)
			path := filepath.Join(filepath.Dir(state), store.FirewallJournalName)
			if mode == "damaged" {
				writeTestFile(t, path, "broken database")
			} else if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			d.startFirewallUsing(firewallStartupOps{
				newEngine: firewall.NewEngine,
				apply:     func(*firewall.Engine) error { return errors.New("apply failure") },
				delays:    []time.Duration{0},
			})
			status := d.AutomationStatus()
			if status.FirewallManaged || !strings.Contains(status.FirewallStartupError, "apply failure") ||
				(status.FirewallJournalSetAside != "") != (mode == "damaged") ||
				(status.FirewallJournalError != "") != (mode == "inaccessible") {
				t.Fatalf("managed %v, startup %q, journal %q, kept %q", status.FirewallManaged,
					status.FirewallStartupError, status.FirewallJournalError, status.FirewallJournalSetAside)
			}
			if mode == "damaged" {
				requireFileContent(t, status.FirewallJournalSetAside, "broken database")
			}
		})
	}
}

func TestJournalMaintenanceAndShutdown(t *testing.T) {
	useJournalSink(t)
	unproven := false
	d, _, start := gatedFirewall(t, &unproven)
	id := interrupted(t, d, "planned", firewall.JournalRecord{
		Request: firewall.ActionRequest{Operation: "unblock", Target: "192.0.2.90"},
	})
	actionlog.SetSink(nil, "")
	start()
	if !journaled(t, d, id).AuditPending {
		t.Fatal("no audit is due")
	}
	sink := useJournalSink(t)
	var workers sync.WaitGroup
	workers.Go(d.maintainFirewallJournal)
	workers.Go(func() {
		for range 10 {
			_ = d.AutomationStatus()
		}
	})
	workers.Wait()
	if got := journaled(t, d, id); got.Phase != firewall.JournalApplied || got.AuditPending || len(sink.records) != 1 {
		t.Fatalf("reopened journal: %s, pending %t, audits %d", got.Phase, got.AuditPending, len(sink.records))
	}
	workers.Go(d.fwJournal.close)
	workers.Go(func() { _ = d.AutomationStatus() })
	workers.Wait()
	d.maintainFirewallJournal()
	if d.fwJournal.db != nil || d.fwEngine.JournalError() != nil {
		t.Fatalf("tick used the closed journal: %v", d.fwEngine.JournalError())
	}
}

type deferredIncidentBlocker struct{ applyWiringBlocker }

func (*deferredIncidentBlocker) BlockIPOutcome(string, string, time.Duration) (firewall.BlockOutcome, error) {
	return firewall.BlockOutcomeNoop, firewall.ErrJournalUnavailable
}

func TestJournalOutageIncidentNoticeDoesNotCountAsBlock(t *testing.T) {
	d, db, dispatched := lifecycleAuditDaemon(t, firewall.BlockOutcomeNoop, nil)
	checks.SetIPBlocker(&deferredIncidentBlocker{})
	for _, entry := range []admission.Entry{admission.EntryIncident, admission.EntryIncidentSpray} {
		live, err := d.applyIncidentBlock("203.0.113.81", "observed abuse", time.Hour, "incident", incident.PreparedRoot{}, entry)
		if live || !errors.Is(err, firewall.ErrJournalUnavailable) {
			t.Fatalf("entry %s: live %t, error %v", entry, live, err)
		}
	}
	if _, total := db.ReadHistory(10, 0); total != 1 || *dispatched != 1 {
		t.Fatalf("history %d, notices %d", total, *dispatched)
	}
	if digest := d.blockDigest.Drain(); digest.Total != 0 || len(blockedTrackerIPs(t, d.cfg.StatePath)) != 0 {
		t.Fatalf("refusal recorded as a live block, digest count %d", digest.Total)
	}
}
