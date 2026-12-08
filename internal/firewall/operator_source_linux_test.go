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
	for scanner := bufio.NewScanner(f); scanner.Scan(); {
		var entry AuditEntry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry)
	}
	return entries
}
