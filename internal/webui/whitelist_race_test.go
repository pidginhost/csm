package webui

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// Change the second address while the first one is being allowed.
type changingWhitelistBlocker struct {
	*stateBlocker
	second       string
	evidenceOnly bool
}

func (b changingWhitelistBlocker) afterFirst(ip string, err error) error {
	if ip == b.second || err != nil {
		return err
	}
	if b.evidenceOnly {
		checks.GetThreatDB().AddPermanent(b.second, "later decision")
		return nil
	}
	return b.BlockIP(b.second, "later decision", 0)
}

func (b changingWhitelistBlocker) AllowIP(ip, reason, source string) error {
	return b.afterFirst(ip, b.stateBlocker.AllowIP(ip, reason, source))
}

func (b changingWhitelistBlocker) RestoreAllowIfUnchanged(ip, source string, expected []firewall.AllowedEntry, prior *firewall.AllowedEntry) error {
	return b.afterFirst(ip, b.stateBlocker.RestoreAllowIfUnchanged(ip, source, expected, prior))
}

func TestBulkWhitelistRace(t *testing.T) {
	const second = "192.0.2.2"
	s, b := newStateBlockerServer(t, firewall.FirewallState{})
	s.blocker = changingWhitelistBlocker{stateBlocker: b, second: second}
	checks.GetThreatDB().AddPermanent(second, "prior evidence")
	token := runBulkWhitelist(t, s, []string{"192.0.2.1", second})
	if st := b.state(); len(st.Blocked) != 1 || st.Blocked[0].Reason != "later decision" || len(st.Allowed) != 1 || st.Allowed[0].IP != "192.0.2.1" {
		t.Errorf("bulk whitelist overwrote later decision: %+v", st)
	}
	if _, found := store.Global().GetPermanentBlock(second); !found || store.Global().IsWhitelisted(second) {
		t.Error("refused whitelist changed evidence")
	}
	if code, resp, body := runUndoStatus(t, s, token); code != http.StatusOK || resp.Count != 1 {
		t.Fatalf("undo: %d %s", code, body)
	}
}

type failedWhitelistBlocker struct{ *stateBlocker }

func (b failedWhitelistBlocker) AllowIP(_, _, _ string) error { return errors.New("allow failed") }

func (b failedWhitelistBlocker) RestoreAllowIfUnchanged(_, _ string, _ []firewall.AllowedEntry, _ *firewall.AllowedEntry) error {
	return errors.New("allow failed")
}

func (b failedWhitelistBlocker) RestoreBlockIfUnchanged(ip string, expected, prior *firewall.BlockedEntry) error {
	if expected != nil && prior == nil {
		return b.UnblockIP(ip)
	}
	if expected == nil && prior != nil && len(b.state().Blocked) == 0 {
		return b.BlockIP(ip, prior.Reason, 0)
	}
	return firewall.ErrBlockChanged
}

func TestBulkWhitelistRaceAllowFailure(t *testing.T) {
	const ip = "192.0.2.2"
	s, b := newStateBlockerServer(t, firewall.FirewallState{
		Blocked: []firewall.BlockedEntry{{IP: ip, Reason: "earlier", BlockedAt: time.Now()}},
	})
	s.blocker = failedWhitelistBlocker{b}
	history := filepath.Join(s.cfg.StatePath, "netblock_history.json")
	const before = `{"ips":{"192.0.2.2":"2026-01-01T00:00:00Z"},"active":{"192.0.2.2":true}}`
	if err := os.WriteFile(history, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	checks.GetThreatDB().AddPermanent(ip, "earlier")
	w := postJSON(s.apiThreatBulkAction, `{"ips":["192.0.2.2"],"action":"whitelist"}`)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "allow failed") {
		t.Fatalf("expected refusal, got %d %s", w.Code, w.Body.String())
	}
	if st := b.state(); len(st.Blocked) != 1 || st.Blocked[0].Reason != "earlier" {
		t.Error("lost block on allow failure")
	}
	if _, found := store.Global().GetPermanentBlock(ip); !found || store.Global().IsWhitelisted(ip) {
		t.Error("lost evidence on allow failure")
	}
	if data, err := os.ReadFile(history); err != nil || string(data) != before {
		t.Errorf("refused whitelist changed subnet history: %s (%v)", data, err)
	}
}

func TestUndoAfterNewThreat(t *testing.T) {
	const ip = "192.0.2.2"
	s, b := newStateBlockerServer(t, firewall.FirewallState{})
	checks.GetThreatDB().AddPermanent(ip, "earlier")
	token := runBulkWhitelist(t, s, []string{ip})
	entry, ok, err := store.Global().ConsumeUndoEntry(s.operatorKey(bearerRequest("POST", "/", nil)), token)
	if err != nil || !ok {
		t.Fatalf("consume undo: %v, %v", ok, err)
	}
	checks.GetThreatDB().AddPermanent(ip, "later decision")
	if _, err := s.runUndoEntry(entry); err == nil || !strings.Contains(err.Error(), ip) {
		t.Error("undo did not report a conflict")
	}
	if row, found := store.Global().GetPermanentBlock(ip); !found || row.Reason != "later decision" || !store.Global().IsWhitelisted(ip) || len(b.state().Allowed) != 1 {
		t.Errorf("undo changed later state: %+v", row)
	}
}

func TestBlockUndoAfterNewThreat(t *testing.T) {
	const ip = "192.0.2.3"
	for _, action := range []string{"block", "unblock"} {
		t.Run(action, func(t *testing.T) {
			s, b := threatTestServer(t)
			resp := postThreatJSON(t, s.apiThreatBulkAction, "/api/v1/threat/bulk-action", map[string]any{"action": "block", "ips": []string{ip}})
			if action == "unblock" {
				resp = postThreatJSON(t, s.apiUnblockBulk, "/api/v1/unblock-bulk", map[string]any{"ips": []string{ip}})
			}
			entry, ok, err := store.Global().ConsumeUndoEntry(s.operatorKey(bearerRequest("POST", "/", nil)), resp["undo_token"].(string))
			if err != nil || !ok {
				t.Fatalf("consume undo: %v, %v", ok, err)
			}
			checks.GetThreatDB().AddPermanent(ip, "later decision")
			if _, err := s.runUndoEntry(entry); err == nil || !strings.Contains(err.Error(), ip) {
				t.Error("undo did not report a conflict")
			}
			if row, found := store.Global().GetPermanentBlock(ip); !found || row.Reason != "later decision" {
				t.Errorf("undo changed later evidence: %+v", row)
			}
			if _, blocked := b.blocked[ip]; blocked != (action == "block") {
				t.Error("undo changed firewall state despite the conflict")
			}
		})
	}
}

func TestBulkWhitelistSkipsChangedEvidence(t *testing.T) {
	const second = "192.0.2.2"
	s, b := newStateBlockerServer(t, firewall.FirewallState{})
	s.blocker = changingWhitelistBlocker{stateBlocker: b, second: second, evidenceOnly: true}
	checks.GetThreatDB().AddPermanent(second, "prior evidence")
	runBulkWhitelist(t, s, []string{"192.0.2.1", second})
	if st := b.state(); len(st.Allowed) != 1 || st.Allowed[0].IP != "192.0.2.1" {
		t.Errorf("allowed an address with newer evidence: %+v", st)
	}
	if row, found := store.Global().GetPermanentBlock(second); !found || row.Reason != "later decision" || store.Global().IsWhitelisted(second) {
		t.Errorf("lost later evidence: %+v", row)
	}
}

func TestBulkWhitelistCanUndoAfterHistoryFailure(t *testing.T) {
	const ip = "192.0.2.3"
	s, b := newStateBlockerServer(t, firewall.FirewallState{})
	checks.GetThreatDB().AddPermanent(ip, "earlier")
	if err := os.WriteFile(filepath.Join(s.cfg.StatePath, "netblock_history.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	resp := postThreatJSON(t, s.apiThreatBulkAction, "/api/v1/threat/bulk-action", map[string]any{"action": "whitelist", "ips": []string{ip}})
	if resp["count"] != float64(1) || !strings.Contains(fmt.Sprint(resp["warnings"]), "subnet history cleanup failed") {
		t.Fatalf("expected a completed whitelist with a cleanup warning: %v", resp)
	}
	runUndo(t, s, resp["undo_token"].(string))
	if row, found := store.Global().GetPermanentBlock(ip); !found || row.Reason != "earlier" || store.Global().IsWhitelisted(ip) || len(b.state().Allowed) != 0 {
		t.Errorf("undo did not restore address: %+v", row)
	}
}

// A firewall call can finish after the daemon has recorded new evidence.
type evidenceDuringUndo struct{ *stateBlocker }

func (b evidenceDuringUndo) UnblockIP(ip string) error {
	err := b.stateBlocker.UnblockIP(ip)
	checks.GetThreatDB().AddPermanent(ip, "during undo")
	return err
}

func (b evidenceDuringUndo) RestoreAllowIfUnchanged(ip, source string, expected []firewall.AllowedEntry, prior *firewall.AllowedEntry) error {
	err := b.stateBlocker.RestoreAllowIfUnchanged(ip, source, expected, prior)
	checks.GetThreatDB().AddPermanent(ip, "during undo")
	return err
}

func TestUndoPreservesEvidenceRecordedDuringFirewallCall(t *testing.T) {
	const ip = "192.0.2.4"
	for _, action := range []string{"block", "whitelist"} {
		t.Run(action, func(t *testing.T) {
			s, b := newStateBlockerServer(t, firewall.FirewallState{})
			checks.GetThreatDB().AddPermanent(ip, "earlier")
			resp := postThreatJSON(t, s.apiThreatBulkAction, "/api/v1/threat/bulk-action", map[string]any{"action": action, "ips": []string{ip}})
			s.blocker = evidenceDuringUndo{b}
			code, _, body := runUndoStatus(t, s, resp["undo_token"].(string))
			if code != http.StatusInternalServerError || !strings.Contains(body, ip) || !strings.Contains(body, "firewall changed") {
				t.Errorf("missing partial failure: %d %s", code, body)
			}
			if row, found := store.Global().GetPermanentBlock(ip); !found || row.Reason != "during undo" {
				t.Errorf("overwrote a newer decision: %+v", row)
			}
		})
	}
}

type changeDuringAllow struct {
	*stateBlocker
	change func()
}

func (b changeDuringAllow) RestoreAllowIfUnchanged(ip, source string, expected []firewall.AllowedEntry, prior *firewall.AllowedEntry) error {
	if err := b.stateBlocker.RestoreAllowIfUnchanged(ip, source, expected, prior); err != nil {
		return err
	}
	b.change()
	return nil
}

func TestBulkWhitelistPreservesEvidenceDuringFirewallCall(t *testing.T) {
	const ip = "192.0.2.4"
	s, b := newStateBlockerServer(t, firewall.FirewallState{
		Blocked: []firewall.BlockedEntry{{IP: ip, Reason: "earlier", BlockedAt: time.Now()}},
	})
	checks.GetThreatDB().AddPermanent(ip, "earlier")
	s.blocker = changeDuringAllow{b, sync.OnceFunc(func() {
		checks.GetThreatDB().AddPermanent(ip, "during whitelist")
	})}
	w := postJSON(s.apiThreatBulkAction, `{"ips":["192.0.2.4"],"action":"whitelist"}`)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "threat evidence changed") {
		t.Errorf("missing conflict: %d %s", w.Code, w.Body.String())
	}
	if row, found := store.Global().GetPermanentBlock(ip); !found || row.Reason != "during whitelist" || store.Global().IsWhitelisted(ip) || checks.GetThreatDB().IsWhitelisted(ip) {
		t.Error("overwrote a newer decision")
	}
	if st := b.state(); len(st.Allowed) != 0 || len(st.Blocked) != 1 || st.Blocked[0].Reason != "earlier" {
		t.Errorf("did not roll back firewall change: %+v", st)
	}
}

func TestBulkWhitelistKeepsNewerWhitelistDeadline(t *testing.T) {
	const ip = "192.0.2.5"
	for _, action := range []string{"apply", "undo"} {
		t.Run(action, func(t *testing.T) {
			s, b := newStateBlockerServer(t, firewall.FirewallState{})
			var token string
			if action == "undo" {
				token = runBulkWhitelist(t, s, []string{ip})
			}
			s.blocker = changeDuringAllow{b, sync.OnceFunc(func() {
				checks.GetThreatDB().TempWhitelist(ip, time.Hour)
			})}
			if action == "undo" {
				if code, _, body := runUndoStatus(t, s, token); code != http.StatusInternalServerError || !strings.Contains(body, "whitelist entry changed") {
					t.Errorf("missing undo conflict: %d %s", code, body)
				}
			} else {
				w := postJSON(s.apiThreatBulkAction, `{"ips":["192.0.2.5"],"action":"whitelist"}`)
				if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "whitelist entry changed") {
					t.Errorf("missing whitelist conflict: %d %s", w.Code, w.Body.String())
				}
			}
			entries := store.Global().ListWhitelist()
			if len(entries) != 1 || entries[0].IP != ip || !entries[0].ExpiresAt.After(time.Now()) || !whitelistDeadlines()[ip].Equal(entries[0].ExpiresAt) {
				t.Errorf("lost timed whitelist: %+v", entries)
			}
		})
	}
}
