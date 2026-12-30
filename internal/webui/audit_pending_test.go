package webui

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// late reports a change that is live while its audit record is still due.
func late(err error) error {
	if err != nil {
		return err
	}
	return fmt.Errorf("%w: disk busy", firewall.ErrActionAuditPending)
}

type lateBlocker struct{ *fullBlocker }

func (b lateBlocker) UnblockIP(ip string) error { return late(b.fullBlocker.UnblockIP(ip)) }
func (b lateBlocker) AllowIP(ip, reason, source string) error {
	return late(b.fullBlocker.AllowIP(ip, reason, source))
}
func (b lateBlocker) TempAllowIP(ip, reason, source string, ttl time.Duration) error {
	return late(b.fullBlocker.TempAllowIP(ip, reason, source, ttl))
}
func (b lateBlocker) RemoveAllowIP(ip string) error { return late(b.fullBlocker.RemoveAllowIP(ip)) }
func (b lateBlocker) BlockSubnetRequest(req firewall.ActionRequest, budget *firewall.ScanAdmission) error {
	return late(b.fullBlocker.BlockSubnetRequest(req, budget))
}
func (b lateBlocker) UnblockSubnet(cidr string) error { return late(b.fullBlocker.UnblockSubnet(cidr)) }
func (b lateBlocker) FlushBlocked() error             { return late(b.fullBlocker.FlushBlocked()) }

func TestLateAuditIsDoneWithAWarning(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		call       func(*Server) http.HandlerFunc
	}{
		{"allow", `{"ip":"203.0.113.5","reason":"office"}`, func(s *Server) http.HandlerFunc { return s.apiFirewallAllowIP }},
		{"timed allow", `{"ip":"203.0.113.5","reason":"office","duration":"1h"}`, func(s *Server) http.HandlerFunc { return s.apiFirewallAllowIP }},
		{"remove allow", `{"ip":"203.0.113.5"}`, func(s *Server) http.HandlerFunc { return s.apiFirewallRemoveAllow }},
		{"range", `{"cidr":"198.51.100.0/24","reason":"abuse"}`, func(s *Server) http.HandlerFunc { return s.apiFirewallDenySubnet }},
		{"remove range", `{"cidr":"198.51.100.0/24"}`, func(s *Server) http.HandlerFunc { return s.apiFirewallRemoveSubnet }},
		{"flush", `{}`, func(s *Server) http.HandlerFunc { return s.apiFirewallFlush }},
		{"unwhitelist", `{"ip":"203.0.113.5"}`, func(s *Server) http.HandlerFunc { return s.apiThreatUnwhitelistIP }},
		{"clear", `{"ip":"203.0.113.5"}`, func(s *Server) http.HandlerFunc { return s.apiThreatClearIP }},
		{"whitelist", `{"ip":"203.0.113.5"}`, func(s *Server) http.HandlerFunc { return s.apiThreatWhitelistIP }},
		{"timed whitelist", `{"ip":"203.0.113.5","hours":2}`, func(s *Server) http.HandlerFunc { return s.apiThreatTempWhitelistIP }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServerWithBbolt(t, "tok")
			s.blocker = lateBlocker{newFullBlocker()}
			w := postJSON(tc.call(s), tc.body)
			var resp struct{ Warning string }
			if json.Unmarshal(w.Body.Bytes(), &resp) != nil || w.Code != http.StatusOK || resp.Warning != blockop.AuditPendingWarning ||
				strings.Count(w.Body.String(), "audit record") != 1 {
				t.Fatalf("status %d: %s", w.Code, w.Body)
			}
		})
	}
}

type lateCoveredBlocker struct{ lateBlocker }

func (lateCoveredBlocker) BlockedSubnetCovering(string) (string, bool) { return "203.0.113.0/24", true }

func TestLateAuditWhitelistKeepsSubnetWarning(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	b := lateCoveredBlocker{lateBlocker{newFullBlocker()}}
	s.blocker = b
	reply := postThreatJSON(t, s.apiThreatWhitelistIP, "/", map[string]any{"ip": "203.0.113.5"})
	want := blockop.AuditPendingWarning + "; " + blockop.SubnetWarning("203.0.113.0/24")
	if reply["warning"] != want || len(b.unblocked) != 1 || len(b.allowed) != 1 {
		t.Fatalf("reply %+v, unblocked %v, allowed %v", reply, b.unblocked, b.allowed)
	}
}

func TestLateAuditSurvivesCleanupFailure(t *testing.T) {
	for _, action := range []string{"flush", "clear"} {
		t.Run(action, func(t *testing.T) {
			s := newTestServerWithBbolt(t, "tok")
			s.blocker = lateBlocker{newFullBlocker()}
			handler, path, want := s.apiFirewallFlush, "blocked_ips.json", "flushed but auto-block cleanup failed"
			if action == "clear" {
				handler, path, want = s.apiThreatClearIP, "netblock_history.json", "subnet history cleanup failed"
			}
			if err := os.Mkdir(filepath.Join(s.cfg.StatePath, path), 0o700); err != nil {
				t.Fatal(err)
			}
			w := postJSON(handler, `{"ip":"203.0.113.5"}`)
			if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), want) ||
				strings.Count(w.Body.String(), blockop.AuditPendingWarning) != 1 {
				t.Fatalf("status %d: %s", w.Code, w.Body)
			}
		})
	}
}

type lateStateBlocker struct {
	*stateBlocker
	refuse string
}

func (b *lateStateBlocker) after(ip string, change func() error) error {
	if ip == b.refuse {
		return errors.New("kernel refused")
	}
	return late(change())
}

func (b *lateStateBlocker) BlockIP(ip, reason string, ttl time.Duration) error {
	return b.after(ip, func() error { return b.stateBlocker.BlockIP(ip, reason, ttl) })
}
func (b *lateStateBlocker) UnblockIP(ip string) error {
	return b.after(ip, func() error { return b.stateBlocker.UnblockIP(ip) })
}
func (b *lateStateBlocker) AllowIP(ip, reason, source string) error {
	return b.after(ip, func() error { return b.stateBlocker.AllowIP(ip, reason, source) })
}
func (b *lateStateBlocker) RestoreAllowIfUnchanged(ip, source string, expected []firewall.AllowedEntry, prior *firewall.AllowedEntry) error {
	return b.after(ip, func() error { return b.stateBlocker.RestoreAllowIfUnchanged(ip, source, expected, prior) })
}

// A bulk request counts such an address as done, warns once, and its undo
// is done too and cannot run twice.
func TestLateAuditBulkAndUndo(t *testing.T) {
	for _, tc := range []struct{ name, setup, body string }{
		{"block", "", `{"ips":["203.0.113.5","203.0.113.6","203.0.113.7"],"action":"block"}`},
		{"whitelist", "", `{"ips":["203.0.113.5","203.0.113.6","203.0.113.7"],"action":"whitelist"}`},
		{"unblock", "blocked", `{"ips":["203.0.113.5","203.0.113.6","203.0.113.7"]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServerWithBbolt(t, "tok")
			t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
			state := &stateBlocker{t: t, statePath: s.cfg.StatePath}
			writeFirewallState(t, s.cfg.StatePath, firewall.FirewallState{})
			if tc.setup != "" {
				for _, ip := range []string{"203.0.113.5", "203.0.113.6", "203.0.113.7"} {
					if err := state.BlockIP(ip, "abuse", time.Hour); err != nil {
						t.Fatal(err)
					}
				}
			}
			s.blocker = &lateStateBlocker{stateBlocker: state, refuse: "203.0.113.7"}
			handler := s.apiThreatBulkAction
			if tc.setup != "" {
				handler = s.apiUnblockBulk
			}
			w := httptest.NewRecorder()
			handler(w, bearerRequest("POST", "/", []byte(tc.body)))
			var got struct {
				Count, Succeeded int
				Warning          string
				Warnings         []string
				Failed           []bulkItemFailure
				UndoToken        string `json:"undo_token"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK {
				t.Fatalf("status %d: %s", w.Code, w.Body)
			}
			if strings.Count(w.Body.String(), blockop.BatchAuditPendingWarning) != 1 || got.UndoToken == "" {
				t.Fatalf("response %s", w.Body)
			}
			if tc.name == "unblock" {
				if got.Succeeded != 2 || got.Warning != blockop.BatchAuditPendingWarning || len(got.Failed) != 1 ||
					got.Failed[0].Item != "203.0.113.7" || got.Failed[0].Error != "kernel refused" {
					t.Fatalf("unblock response %s", w.Body)
				}
			} else if got.Count != 2 || len(got.Warnings) != 2 || !strings.Contains(got.Warnings[0], "203.0.113.7:") ||
				!strings.Contains(got.Warnings[0], "kernel refused") || got.Warnings[1] != blockop.BatchAuditPendingWarning {
				t.Fatalf("threat response %s", w.Body)
			}
			if code, resp, _ := runUndoStatus(t, s, got.UndoToken); code != http.StatusOK || resp.Count != 2 || len(resp.Warnings) != 0 || resp.Warning != blockop.BatchAuditPendingWarning {
				t.Fatalf("undo %d: %+v", code, resp)
			}
			if code, _, _ := runUndoStatus(t, s, got.UndoToken); code != http.StatusGone {
				t.Fatalf("second undo returned %d", code)
			}
		})
	}
}

func TestLateAuditUndoCommitsThreatChange(t *testing.T) {
	const ip = "192.0.2.4"
	s, b := newStateBlockerServer(t, firewall.FirewallState{})
	checks.GetThreatDB().AddPermanent(ip, "original")
	token := runBulkWhitelist(t, s, []string{ip})
	s.blocker = &lateStateBlocker{stateBlocker: b}
	if code, resp, body := runUndoStatus(t, s, token); code != http.StatusOK || resp.Count != 1 || resp.Warning != blockop.BatchAuditPendingWarning {
		t.Fatalf("undo %d: %s", code, body)
	}
	row, found := store.Global().GetPermanentBlock(ip)
	if !found || row.Reason != "original" || store.Global().IsWhitelisted(ip) || checks.GetThreatDB().IsWhitelisted(ip) || len(b.state().Allowed) != 0 {
		t.Fatalf("undo left stale state: row %+v, firewall %+v", row, b.state())
	}
}

type lostSnapshotBlocker struct{ *stateBlocker }

func (b lostSnapshotBlocker) BlockIP(ip, reason string, ttl time.Duration) error {
	if err := b.stateBlocker.BlockIP(ip, reason, ttl); err != nil {
		return err
	}
	// The fallback reads state again after the successful firewall change.
	if err := os.WriteFile(filepath.Join(b.statePath, "firewall", "state.json"), []byte("{"), 0o600); err != nil {
		b.t.Fatal(err)
	}
	return late(nil)
}

func TestLateAuditBlockSurvivesLostUndoSnapshot(t *testing.T) {
	const ip = "192.0.2.4"
	s, b := newStateBlockerServer(t, firewall.FirewallState{})
	s.blocker = lostSnapshotBlocker{b}
	reply := postThreatJSON(t, s.apiThreatBulkAction, "/", map[string]any{"action": "block", "ips": []string{ip}})
	warnings := fmt.Sprint(reply["warnings"])
	if reply["count"] != float64(1) || reply["undo_token"] != nil || !strings.Contains(warnings, "undo unavailable") ||
		strings.Count(warnings, blockop.BatchAuditPendingWarning) != 1 {
		t.Fatalf("reply %+v", reply)
	}
	if row, found := store.Global().GetPermanentBlock(ip); !found || row.Reason != bulkBlockReason {
		t.Fatalf("live block missing evidence: %+v", row)
	}
}

type lateEvidenceDuringUndo struct{ evidenceDuringUndo }

func (b lateEvidenceDuringUndo) UnblockIP(ip string) error {
	return late(b.evidenceDuringUndo.UnblockIP(ip))
}

func TestLateAuditUndoPreservesNewEvidenceAndWarning(t *testing.T) {
	const ip = "192.0.2.4"
	s, b := newStateBlockerServer(t, firewall.FirewallState{})
	reply := postThreatJSON(t, s.apiThreatBulkAction, "/", map[string]any{"action": "block", "ips": []string{ip}})
	s.blocker = lateEvidenceDuringUndo{evidenceDuringUndo{b}}
	token := reply["undo_token"].(string)
	code, resp, body := runUndoStatus(t, s, token)
	if code != http.StatusInternalServerError || !strings.Contains(body, "firewall changed") || resp.Warning != blockop.BatchAuditPendingWarning {
		t.Fatalf("undo %d: %s", code, body)
	}
	if row, found := store.Global().GetPermanentBlock(ip); !found || row.Reason != "during undo" || len(b.state().Blocked) != 0 {
		t.Fatalf("lost newer decision: row %+v, firewall %+v", row, b.state())
	}
	if code, _, _ := runUndoStatus(t, s, token); code != http.StatusGone {
		t.Fatalf("second undo returned %d", code)
	}
}

type lateRestoreBlocker struct {
	failedWhitelistBlocker
	refuseAllow bool
}

func (b lateRestoreBlocker) RestoreBlockIfUnchanged(ip string, expected, prior *firewall.BlockedEntry) error {
	err := b.failedWhitelistBlocker.RestoreBlockIfUnchanged(ip, expected, prior)
	if prior != nil {
		return late(err)
	}
	return err
}

func (b lateRestoreBlocker) RestoreAllowIfUnchanged(ip, source string, expected []firewall.AllowedEntry, prior *firewall.AllowedEntry) error {
	if b.refuseAllow {
		return errors.New("allow failed")
	}
	err := b.stateBlocker.RestoreAllowIfUnchanged(ip, source, expected, prior)
	if prior == nil {
		return late(err)
	}
	checks.GetThreatDB().AddPermanent(ip, "later decision")
	return err
}

func TestLateAuditOnWhitelistRollback(t *testing.T) {
	const ip = "192.0.2.4"
	for _, failure := range []string{"allow failed", "threat evidence changed"} {
		t.Run(failure, func(t *testing.T) {
			s, b := newStateBlockerServer(t, firewall.FirewallState{
				Blocked: []firewall.BlockedEntry{{IP: ip, Reason: "earlier", BlockedAt: time.Now()}},
			})
			s.blocker = lateRestoreBlocker{failedWhitelistBlocker{b}, failure == "allow failed"}
			w := postJSON(s.apiThreatBulkAction, `{"ips":["192.0.2.4"],"action":"whitelist"}`)
			body := w.Body.String()
			if w.Code != http.StatusUnprocessableEntity || !strings.Contains(body, failure) || strings.Contains(body, "restoring") ||
				strings.Count(body, blockop.BatchAuditPendingWarning) != 1 || strings.Contains(body, "undo_token") {
				t.Fatalf("whitelist %d: %s", w.Code, body)
			}
			if st := b.state(); len(st.Allowed) != 0 || len(st.Blocked) != 1 || st.Blocked[0].Reason != "earlier" {
				t.Fatalf("incomplete restore: %+v", st)
			}
		})
	}
}
