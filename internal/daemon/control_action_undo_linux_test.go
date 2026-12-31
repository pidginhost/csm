//go:build linux

package daemon

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

func journaledListener(t *testing.T) (*ControlListener, *journalSink) {
	t.Helper()
	sink := useJournalSink(t)
	cfg := &config.Config{StatePath: t.TempDir()}
	c := &ControlListener{d: New(cfg, nil, nil, "")}
	t.Cleanup(c.d.fwJournal.close)
	db, _, err := c.d.fwJournal.start(cfg.StatePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := firewall.NewEngine(&firewall.FirewallConfig{Enabled: true}, cfg.StatePath, db)
	if err != nil {
		t.Fatal(err)
	}
	engine.AttachJournal(db)
	c.d.fwEngine, c.d.operatorFW = engine, engine
	return c, sink
}

func (c *ControlListener) ask(t *testing.T, cmd string, args any) (control.Response, string) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err == nil {
		raw, err = json.Marshal(control.Request{Cmd: cmd, Args: raw})
	}
	if err != nil {
		t.Fatal(err)
	}
	resp := c.dispatch(raw)
	return resp, string(resp.Result)
}

// Show reads the ledger, then the journal; undo needs only the ID.
func TestActionShowLedgerThenJournal(t *testing.T) {
	c, sink := journaledListener(t)
	db, cleanup := openTestBoltStore(t, t.TempDir())
	t.Cleanup(cleanup)
	if resp, _ := c.ask(t, control.CmdFirewallAllowPort, control.FirewallPortArgs{IP: "192.0.2.10", Port: 443, Reason: "office"}); !resp.OK {
		t.Fatal(resp.Error)
	}
	saved, readErr := firewall.LoadState(c.d.cfg.StatePath)
	if readErr != nil || len(saved.PortAllowed) != 1 {
		t.Fatalf("expected one port allow before show, got %+v, %v", saved, readErr)
	}
	id := sink.records[0].ActionID
	for _, ledger := range []bool{false, true} {
		if ledger {
			c.d.startAdmissionWith(testAdmissionOptions(c.d, db))
			t.Cleanup(c.d.stopAdmission)
		}
		resp, out := c.ask(t, control.CmdActionShow, control.ActionShowArgs{ID: id})
		var rec firewall.JournalRecord
		if err := json.Unmarshal([]byte(out), &rec); !resp.OK || err != nil || rec.Request.ID != id || rec.Phase != firewall.JournalApplied || rec.Request.Reason != "office" {
			t.Fatalf("ledger running %v: %+v, %s", ledger, resp, out)
		}
		if resp, _ := c.ask(t, control.CmdActionShow, control.ActionShowArgs{ID: "nothing"}); resp.OK || !strings.Contains(resp.Error, `no action "nothing"`) {
			t.Fatalf("unknown ID: %+v", resp)
		}
	}
	if resp, _ := c.ask(t, control.CmdActionShow, control.ActionShowArgs{ID: "cand_" + strings.Repeat("0", 32)}); resp.OK || !strings.Contains(resp.Error, "admission ledger has no record") {
		t.Fatalf("unknown candidate: %+v", resp)
	}
	now, readErr := firewall.LoadState(c.d.cfg.StatePath)
	if readErr != nil || !slices.Equal(now.PortAllowed, saved.PortAllowed) {
		t.Fatalf("show changed the port allow: %+v, %v", now, readErr)
	}
}

func TestControlActionUndo(t *testing.T) {
	c, sink := journaledListener(t)
	if resp, _ := c.ask(t, control.CmdFirewallAllowPort, control.FirewallPortArgs{IP: "192.0.2.10", Port: 443, Reason: "office"}); !resp.OK {
		t.Fatal(resp.Error)
	}
	id := sink.records[0].ActionID
	resp, out := c.ask(t, control.CmdActionUndo, control.ActionUndoArgs{ID: " " + id + " "})
	if !resp.OK || !strings.Contains(out, "Undid "+id+": the allow for 192.0.2.10:443/tcp is removed") || !strings.Contains(out, "This undo is action ") {
		t.Fatalf("%+v %s", resp, out)
	}
	if undone := journaled(t, c.d, id); undone.UndoneBy == "" {
		t.Fatalf("%+v", undone)
	}
	for _, tc := range []struct{ id, want string }{
		{id, "already undone"},
		{"", "needs the action ID"},
		{"nothing", "not found"},
		{"act_" + strings.Repeat("0", 32), "csm firewall remove"},
	} {
		if resp, _ := c.ask(t, control.CmdActionUndo, control.ActionUndoArgs{ID: tc.id}); resp.OK || !strings.Contains(resp.Error, tc.want) {
			t.Fatalf("%q: %+v", tc.id, resp)
		}
	}
	c.d.operatorFW = nil
	if resp, _ := c.ask(t, control.CmdActionUndo, control.ActionUndoArgs{ID: id}); resp.OK || !strings.Contains(resp.Error, "firewall disabled") {
		t.Fatalf("%+v", resp)
	}
}

func TestActionShowReportsMissingJournal(t *testing.T) {
	c, sink := journaledListener(t)
	if resp, _ := c.ask(t, control.CmdFirewallAllowPort, control.FirewallPortArgs{IP: "192.0.2.10", Port: 443}); !resp.OK {
		t.Fatal(resp.Error)
	}
	id := sink.records[0].ActionID
	if resp, _ := c.ask(t, control.CmdActionShow, control.ActionShowArgs{ID: " " + id + " "}); !resp.OK {
		t.Errorf("show failed to find an ID that undo accepts: %s", resp.Error)
	}
	c.d.fwJournal.close()
	if resp, _ := c.ask(t, control.CmdActionShow, control.ActionShowArgs{ID: id}); resp.OK || !strings.Contains(resp.Error, firewall.ErrJournalUnavailable.Error()) {
		t.Fatalf("firewall lookup reported the wrong service: %+v", resp)
	}
}

func TestActionUndoLateAuditWarnsOnce(t *testing.T) {
	c, sink := journaledListener(t)
	if resp, _ := c.ask(t, control.CmdFirewallAllowPort, control.FirewallPortArgs{IP: "192.0.2.10", Port: 443}); !resp.OK {
		t.Fatal(resp.Error)
	}
	id := sink.records[0].ActionID
	actionlog.SetSink(nil, "")
	resp, out := c.ask(t, control.CmdActionUndo, control.ActionUndoArgs{ID: id})
	if !resp.OK || strings.Count(out, blockop.AuditPendingWarning) != 1 || !strings.Contains(out, "Undid "+id) {
		t.Fatalf("lost live undo or audit warning: %+v %s", resp, out)
	}
	if resp, _ := c.ask(t, control.CmdActionUndo, control.ActionUndoArgs{ID: id}); resp.OK || !strings.Contains(resp.Error, "already undone") {
		t.Fatalf("retry was accepted: %+v", resp)
	}
	due, err := c.d.fwJournal.db.UndeliveredFirewallActions()
	if err != nil || len(due) != 1 || due[0].Phase != firewall.JournalApplied || due[0].Request.UndoOf != id {
		t.Fatalf("pending audits: %+v, %v", due, err)
	}
}

func TestFirewallActionsListsOpenRecords(t *testing.T) {
	c := newListenerForTest(t)
	if _, err := c.handleFirewallActions(nil); !errors.Is(err, firewall.ErrJournalUnavailable) {
		t.Fatal(err)
	}
	c, _ = journaledListener(t)
	if _, out := c.ask(t, control.CmdFirewallActions, nil); !strings.Contains(out, "No firewall actions are waiting") {
		t.Fatal(out)
	}
	rec := firewall.JournalRecord{Request: firewall.ActionRequest{ID: "waiting", Operation: "block", Target: "192.0.2.10", Reason: "abuse", Actor: "cli", Source: "cli"},
		Phase: firewall.JournalPlanned, Version: 1, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := c.d.fwJournal.db.BeginFirewallAction(rec); err != nil {
		t.Fatal(err)
	}
	_, out := c.ask(t, control.CmdFirewallActions, nil)
	for _, want := range []string{"planned  block 192.0.2.10", "id waiting", "reason abuse", "csm firewall restart"} {
		if !strings.Contains(out, want) {
			t.Fatalf("%q is missing from %s", want, out)
		}
	}
}

func TestUndoTextNamesTheRestoredBlock(t *testing.T) {
	undo := firewall.JournalRecord{
		Request: firewall.ActionRequest{ID: "u1", Operation: "unblock", Target: "192.0.2.10"},
		After:   firewall.JournalRows{Blocked: []firewall.BlockedEntry{{IP: "192.0.2.11"}}},
	}
	if got, want := undoText(undo), "192.0.2.10 is no longer blocked, and the block of 192.0.2.11 it had replaced is back. This undo is action u1"; got != want {
		t.Fatalf("got %q", got)
	}
	undo.Request.Operation, undo.Request.TTL = "block", 90*time.Minute
	undo.After.Blocked[0].IP = "192.0.2.10"
	if got := undoText(undo); !strings.HasPrefix(got, "192.0.2.10 is blocked again for 1h30m0s.") {
		t.Fatalf("got %q", got)
	}
	sent := 89 * time.Minute
	undo.AppliedTTL = &sent
	if got := undoText(undo); !strings.HasPrefix(got, "192.0.2.10 is blocked again for 1h29m0s.") {
		t.Fatalf("reported more time than the kernel received: %q", got)
	}
	undo.Evicted = "192.0.2.11"
	undo.Before.Blocked = []firewall.BlockedEntry{{IP: undo.Evicted}}
	if got := undoText(undo); !strings.Contains(got, "192.0.2.11 is no longer blocked") {
		t.Fatalf("redo omitted the released address: %q", got)
	}
}

func TestUndoTextReportsRemainingAllow(t *testing.T) {
	undo := firewall.JournalRecord{
		Request: firewall.ActionRequest{ID: "u", Operation: "remove_allow", Target: "192.0.2.10"},
		After:   firewall.JournalRows{Allowed: []firewall.AllowedEntry{{IP: "192.0.2.10", Source: firewall.SourceWebUI}}},
	}
	if got := undoText(undo); !strings.Contains(got, "192.0.2.10 is still allowed") {
		t.Fatalf("remaining allow not reported: %q", got)
	}
	undo.UpdatedAt = time.Now()
	undo.After.Allowed[0].ExpiresAt = undo.UpdatedAt.Add(-time.Hour)
	if got := undoText(undo); !strings.Contains(got, "192.0.2.10 is no longer allowed") {
		t.Fatalf("expired allow reported as live: %q", got)
	}
}

func TestUndoTextReportsPartialRangeRelease(t *testing.T) {
	undo := firewall.JournalRecord{
		Request: firewall.ActionRequest{ID: "u", Operation: "unblock_subnet", Target: "192.0.2.0/24"},
		After:   firewall.JournalRows{BlockedNet: []firewall.SubnetEntry{{CIDR: "192.0.2.0/24", ActionID: "another"}}},
	}
	if got := undoText(undo); !strings.Contains(got, "one block on 192.0.2.0/24 was removed") {
		t.Fatalf("reported a full release: %q", got)
	}
}

// The daemon holds the journal open, so an export must copy it through the
// daemon's own handle.
func TestStoreExportCopiesTheOpenJournal(t *testing.T) {
	c, sink := journaledListener(t)
	_, cleanup := openTestBoltStore(t, c.d.cfg.StatePath)
	t.Cleanup(cleanup)
	st, err := state.Open(c.d.cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	c.d.store = st
	if resp, _ := c.ask(t, control.CmdFirewallAllowPort, control.FirewallPortArgs{IP: "192.0.2.10", Port: 443, Reason: "office"}); !resp.OK {
		t.Fatal(resp.Error)
	}
	archive := filepath.Join(t.TempDir(), "snapshot.csmbak")
	if _, exportErr := c.d.exportStore(c.d.cfg, archive, nil); exportErr != nil {
		t.Fatal(exportErr)
	}
	target := t.TempDir()
	if _, importErr := store.Import(store.ImportOptions{SrcPath: archive, StatePath: target}); importErr != nil {
		t.Fatal(importErr)
	}
	j, aside, err := store.OpenFirewallDB(filepath.Join(target, "firewall"))
	if err != nil || aside != "" {
		t.Fatalf("aside %q, %v", aside, err)
	}
	defer func() { _ = j.Close() }()
	if rec, err := j.FirewallActionRecord(sink.records[0].ActionID); err != nil || rec.Request.Reason != "office" {
		t.Fatalf("%+v, %v", rec, err)
	}
}

func TestStoreExportRefusesStagedJournalDestination(t *testing.T) {
	d, cfg := newBackupTestDaemon(t)
	dir := filepath.Join(cfg.StatePath, "firewall")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{store.FirewallJournalName, "state.json"} {
		args, err := json.Marshal(control.StoreExportArgs{Stage: true, DstPath: filepath.Join(alias, name)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (&ControlListener{d: d}).handleStoreExport(args); err == nil || !strings.Contains(err.Error(), "firewall journal") {
			t.Fatalf("allowed the CLI to move the export over %s: %v", name, err)
		}
	}
	if entries := dirNames(t, filepath.Join(cfg.StatePath, "exports")); len(entries) != 0 {
		t.Fatalf("refused export left staging files: %v", entries)
	}
}
