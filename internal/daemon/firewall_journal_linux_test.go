//go:build linux

package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/firewall"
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
			t.Cleanup(d.fwJournal.close)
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
	t.Cleanup(d.fwJournal.close)
	writeStartupRows(t, state, []firewall.BlockedEntry{row})
	id := interrupted(t, d, "planned", firewall.JournalRecord{
		Request: firewall.ActionRequest{Operation: "block", Target: row.IP}, After: firewall.JournalRows{Blocked: []firewall.BlockedEntry{row}},
	})
	start()
	if got := journaled(t, d, id); tries != 2 || got.Phase != firewall.JournalApplied {
		t.Fatalf("%d attempts, %+v", tries, got)
	}
}

func TestApplyFailureLeavesActionsOpen(t *testing.T) {
	unproven := false
	d, _, _ := gatedFirewall(t, &unproven)
	t.Cleanup(d.fwJournal.close)
	id := interrupted(t, d, "planned", firewall.JournalRecord{Request: firewall.ActionRequest{Operation: "block", Target: "192.0.2.90"}})
	d.startFirewallUsing(firewallStartupOps{newEngine: firewall.NewEngine, apply: func(*firewall.Engine) error { return errors.New("fixture apply failure") }})
	if got := journaled(t, d, id); d.fwEngine != nil || !got.Open() {
		t.Fatalf("%+v", got)
	}
}

func TestStartupWithDamagedJournal(t *testing.T) {
	unproven := false
	d, state, start := gatedFirewall(t, &unproven)
	t.Cleanup(d.fwJournal.close)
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
	t.Cleanup(d.fwJournal.close)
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
