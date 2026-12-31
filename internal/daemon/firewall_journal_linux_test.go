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

// interrupted leaves an action without an outcome, as a crash does.
func interrupted(t *testing.T, d *Daemon, phase string, rec firewall.JournalRecord) string {
	t.Helper()
	dir := filepath.Join(d.cfg.StatePath, "firewall")
	j, _, err := store.OpenFirewallJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()
	if rec.Request.ID == "" {
		rec.Request.ID = "interrupted"
	}
	rec.Phase, rec.Version, rec.CreatedAt, rec.UpdatedAt = firewall.JournalPlanned, 1, time.Now(), time.Now()
	if err = j.BeginFirewallAction(rec); err != nil {
		t.Fatal(err)
	}
	if phase == firewall.JournalUnknown {
		done, err := j.FinishFirewallAction(rec.Request.ID, phase, "no answer", time.Now(), nil)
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
	var state string
	d, state, start := gatedFirewall(t, &unproven, func(ops *firewallStartupOps) {
		ops.delays = []time.Duration{time.Millisecond}
		ops.apply = func(*firewall.Engine) error {
			if tries++; tries > 1 {
				return nil
			}
			moved := row
			moved.BlockedAt = row.BlockedAt.Add(time.Hour)
			writeStartupRows(t, state, []firewall.BlockedEntry{moved})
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

// Without a journal the firewall still starts. The tick opens it later.
func TestJournalOpenedLater(t *testing.T) {
	useJournalSink(t)
	unproven := false
	d, state, start := gatedFirewall(t, &unproven)
	path := filepath.Join(filepath.Dir(state), store.FirewallJournalName)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	start()
	if status := d.AutomationStatus(); status.FirewallJournalError == "" {
		t.Fatal("status hides the missing journal")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	d.maintainFirewallJournal()
	if status := d.AutomationStatus(); status.FirewallJournalError != "" || d.fwJournal.db == nil {
		t.Fatalf("still unavailable: %q", status.FirewallJournalError)
	}
}

// The startup gate removes a settled ledger row while the journal is
// inaccessible. The row still proves what the interrupted unblock did.
func TestJournalOpenedAfterStartupGate(t *testing.T) {
	for _, retry := range []bool{false, true} {
		name := "heartbeat"
		if retry {
			name = "retry"
		}
		t.Run(name, func(t *testing.T) {
			useJournalSink(t)
			unproven := true
			var path, state string
			restore := func() {
				t.Helper()
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path+".saved", path); err != nil {
					t.Fatal(err)
				}
			}
			tries := 0
			d, state, start := gatedFirewall(t, &unproven, func(ops *firewallStartupOps) {
				ops.delays = []time.Duration{time.Millisecond}
				ops.apply = func(*firewall.Engine) error {
					if !gatedRows(readStartupRows(t, state)) {
						t.Fatal("startup did not gate the saved rows")
					}
					if tries++; retry && tries == 1 {
						restore()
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
			path = filepath.Join(filepath.Dir(state), store.FirewallJournalName)
			if err := os.Rename(path, path+".saved"); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			start()
			if !retry {
				restore()
				d.maintainFirewallJournal()
			}
			if got := journaled(t, d, id); got.Phase != firewall.JournalFailed || got.AuditPending {
				t.Fatalf("outcome %s, detail %q, pending %t", got.Phase, got.Detail, got.AuditPending)
			}
			if !gatedRows(readStartupRows(t, state)) {
				t.Fatal("journal changed the rows the gate left")
			}
		})
	}
}

func TestJournalStatusAfterApplyFailure(t *testing.T) {
	for _, damage := range []bool{false, true} {
		unproven := false
		d, state, _ := gatedFirewall(t, &unproven)
		path := filepath.Join(filepath.Dir(state), store.FirewallJournalName)
		if damage {
			if err := os.WriteFile(path, slices.Repeat([]byte("damaged "), 2048), 0o600); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		d.startFirewallUsing(firewallStartupOps{newEngine: firewall.NewEngine, apply: func(*firewall.Engine) error { return errors.New("apply failure") }})
		status := d.AutomationStatus()
		if status.FirewallManaged || status.FirewallStartupError == "" || (status.FirewallJournalSetAside != "") != damage ||
			(status.FirewallJournalError != "") == damage {
			t.Errorf("damage %t, startup %q, journal %q, kept %q", damage, status.FirewallStartupError, status.FirewallJournalError, status.FirewallJournalSetAside)
		}
	}
}

// The heartbeat can reopen a missing journal while status is being read.
// Shutdown drains that worker first. No later tick may use its closed DB.
func TestJournalMaintenanceAndShutdown(t *testing.T) {
	sink := useJournalSink(t)
	unproven := false
	d, state, start := gatedFirewall(t, &unproven)
	path := filepath.Join(filepath.Dir(state), store.FirewallJournalName)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	start()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	id := interrupted(t, d, "planned", firewall.JournalRecord{
		Request: firewall.ActionRequest{Operation: "unblock", Target: "192.0.2.90"},
	})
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
