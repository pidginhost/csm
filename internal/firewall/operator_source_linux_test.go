//go:build linux

package firewall

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/nftables"

	"github.com/pidginhost/csm/internal/actionlog"
)

// An operator's free-text reason says nothing about where the change came
// from, and may even read like another source. The channel the caller names
// is what the row, the firewall audit and the action record keep.
func TestOperatorChangesKeepTheNamedSource(t *testing.T) {
	const reason = "auto-block copied by hand, see whitelist ticket"
	const ip = "203.0.113.80"
	for _, tc := range []struct {
		name   string
		source string
		actor  actionlog.Actor
		call   func(*Engine, string) error
		row    func(FirewallState) (string, bool)
	}{
		{"block", SourceCLI, actionlog.CLI,
			func(e *Engine, s string) error { return e.BlockIPForce(ip, reason, s, 0) }, blockedSource},
		{"tempban", SourceWebUI, actionlog.WebUI,
			func(e *Engine, s string) error { return e.BlockIPForce(ip, reason, s, time.Hour) }, blockedSource},
		{"timed block keeping a longer one", SourceWebUI, actionlog.WebUI,
			func(e *Engine, s string) error { return e.BlockIPForcePreserveLifetime(ip, reason, s, time.Hour) }, blockedSource},
		{"allow", SourceCLI, actionlog.CLI,
			func(e *Engine, s string) error { return e.AllowIP(ip, reason, s) }, allowedSource},
		{"temp allow", SourceWebUI, actionlog.WebUI,
			func(e *Engine, s string) error { return e.TempAllowIP(ip, reason, s, time.Hour) }, allowedSource},
		{"threat whitelist", SourceWhitelist, actionlog.WebUI,
			func(e *Engine, s string) error { return e.AllowIP(ip, reason, s) }, allowedSource},
		{"temporary threat whitelist", SourceWhitelist, actionlog.WebUI,
			func(e *Engine, s string) error { return e.TempAllowIP(ip, reason, s, time.Hour) }, allowedSource},
		{"port allow", SourceCLI, actionlog.CLI,
			func(e *Engine, s string) error { return e.AllowIPPort(ip, 443, "tcp", reason, s) }, portAllowedSource},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := withActionSink(t)
			conn, _ := nftConnReturningErrsThenOK(t)
			e := newBlockedSetWireTestEngine(t, conn)
			e.setAllowed = namedIPv4Set("allowed_ips")
			e.liveBlockedDump = func(*nftables.Set) ([]nftables.SetElement, error) { return nil, nil }
			if err := tc.call(e, tc.source); err != nil {
				t.Fatal(err)
			}
			if got, ok := tc.row(readRawFirewallState(t, e)); !ok || got != tc.source {
				t.Fatalf("row source = %q (found %t), want %q", got, ok, tc.source)
			}
			audit := readEngineAudit(t, e)
			if len(audit) != 1 || audit[0].Source != tc.source {
				t.Fatalf("audit = %+v, want one entry with source %q", audit, tc.source)
			}
			if len(sink.records) != 1 || sink.records[0].Actor != tc.actor {
				t.Fatalf("action records = %+v, want one by %q", sink.records, tc.actor)
			}
		})
	}
}

func blockedSource(s FirewallState) (string, bool) {
	for _, row := range s.Blocked {
		return row.Source, true
	}
	return "", false
}

func allowedSource(s FirewallState) (string, bool) {
	for _, row := range s.Allowed {
		return row.Source, true
	}
	return "", false
}

func portAllowedSource(s FirewallState) (string, bool) {
	for _, row := range s.PortAllowed {
		return row.Source, true
	}
	return "", false
}

func readEngineAudit(t *testing.T, e *Engine) []AuditEntry {
	t.Helper()
	f, err := os.Open(filepath.Join(e.statePath, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var entries []AuditEntry
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var entry AuditEntry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestJournaledAllowKeepsOwnerAndActor(t *testing.T) {
	for _, tc := range []struct {
		name, source, owner string
		actor               actionlog.Actor
		op                  string
	}{
		{"cli", SourceCLI, SourceCLI, actionlog.CLI, "operate.manual_firewall"},
		{"web", SourceWebUI, SourceWebUI, actionlog.WebUI, "operate.manual_firewall"},
		{"threat whitelist", SourceWhitelist, SourceWhitelist, actionlog.WebUI, "operate.manual_firewall"},
		// No operator channel is named, so the record is the daemon's own.
		{"inferred whitelist", "", SourceWhitelist, actionlog.Daemon, "respond.block_ip"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newJournalFixture(t)
			if err := f.e.AllowIP(journalFree, "whitelist ticket", tc.source); err != nil {
				t.Fatal(err)
			}
			rec := f.j.last(t)
			if len(f.sink.records) != 1 || rec.Request.Source != tc.owner || len(rec.After.Allowed) != 1 || rec.After.Allowed[0].Source != tc.owner {
				t.Fatalf("source=%q, rows=%+v, records=%+v", rec.Request.Source, rec.After.Allowed, f.sink.records)
			}
			if r := f.sink.records[0]; r.Actor != tc.actor || r.Op != tc.op {
				t.Fatalf("actor=%q, operation=%q", r.Actor, r.Op)
			}
		})
	}
}

func TestUndoRestoresBlockSource(t *testing.T) {
	for _, tc := range []struct{ name, source, reason, want string }{
		{"explicit", SourceCLI, "copied whitelist ticket", SourceCLI},
		{"legacy", "", "auto-block: earlier decision", SourceAutoResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := withActionSink(t)
			conn, _ := nftConnCapturingRules(t)
			e := newBlockedSetWireTestEngine(t, conn)
			prior := BlockedEntry{IP: "192.0.2.27", Reason: tc.reason, Source: tc.source}
			if err := e.RestoreBlockIfUnchanged(prior.IP, nil, &prior); err != nil {
				t.Fatal(err)
			}
			rows := readRawFirewallState(t, e).Blocked
			if len(rows) != 1 || rows[0].Source != tc.want {
				t.Errorf("restored rows = %+v, want source %q", rows, tc.want)
			}
			audit := readEngineAudit(t, e)
			if len(audit) != 1 || audit[0].Source != SourceWebUI {
				t.Errorf("undo audit = %+v, want Web UI", audit)
			}
			if len(sink.records) != 1 || sink.records[0].Actor != actionlog.WebUI {
				t.Errorf("undo actions = %+v, want Web UI", sink.records)
			}
		})
	}
}

func TestScanBlockKeepsDisplaySourceAndRequestSource(t *testing.T) {
	f := newJournalFixture(t)
	req := ActionRequest{Target: journalFree, Reason: "CSM auto-block: whitelist ticket", Actor: "auto", Source: "scan", Automatic: true, TTL: time.Hour}
	if _, err := f.e.BlockIPRequest(req); err != nil {
		t.Fatal(err)
	}
	rec := f.j.last(t)
	if rec.Request.Source != req.Source || len(rec.After.Blocked) != 1 || rec.After.Blocked[0].Source != SourceAutoResponse {
		t.Errorf("request source=%q, rows=%+v", rec.Request.Source, rec.After.Blocked)
	}
}
