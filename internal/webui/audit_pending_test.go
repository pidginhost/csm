package webui

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServerWithBbolt(t, "tok")
			s.blocker = lateBlocker{newFullBlocker()}
			w := postJSON(tc.call(s), tc.body)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "audit record") || !strings.Contains(w.Body.String(), "still pending") {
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
			if got.Count+got.Succeeded != 2 || len(got.Warnings)+len(got.Failed) != 1+min(len(got.Warnings), 1) ||
				strings.Count(w.Body.String(), blockop.BatchAuditPendingWarning) != 1 || got.UndoToken == "" {
				t.Fatalf("response %s", w.Body)
			}

			undo := func() (undoRunResponse, int) {
				rec := httptest.NewRecorder()
				s.apiUndoRun(rec, bearerRequest("POST", "/", fmt.Appendf(nil, `{"id":%q}`, got.UndoToken)))
				var resp undoRunResponse
				_ = json.Unmarshal(rec.Body.Bytes(), &resp)
				return resp, rec.Code
			}
			if resp, code := undo(); code != http.StatusOK || resp.Count != 2 || len(resp.Warnings) != 0 || resp.Warning != blockop.BatchAuditPendingWarning {
				t.Fatalf("undo %d: %+v", code, resp)
			}
			if _, code := undo(); code == http.StatusOK {
				t.Fatal("the undo ran twice")
			}
		})
	}
}
