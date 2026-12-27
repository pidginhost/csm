package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

// Undoing a bulk whitelist must not override a later decision about an
// address, wherever it came from. The other addresses are still put back.
func TestUndoBulkWhitelistKeepsLaterDecision(t *testing.T) {
	const ip, other = "203.0.113.7", "203.0.113.8"
	for name, tc := range map[string]struct {
		later       func(*testing.T, *stateBlocker)
		blocked     bool
		allowed     []string // reasons of the rules that remain for ip
		whitelisted bool
	}{
		"blocked": {
			later: func(t *testing.T, b *stateBlocker) {
				if err := b.BlockIP(ip, "attack", 0); err != nil {
					t.Fatal(err)
				}
			},
			blocked: true, allowed: []string{"CSM bulk whitelist"}, whitelisted: true,
		},
		"revoked": {
			later: func(t *testing.T, b *stateBlocker) {
				if err := b.RemoveAllowIP(ip); err != nil {
					t.Fatal(err)
				}
			},
			whitelisted: true,
		},
		"allowed again": {
			later: func(t *testing.T, b *stateBlocker) {
				if err := b.AllowIP(ip, "partner", firewall.SourceCLI); err != nil {
					t.Fatal(err)
				}
			},
			allowed: []string{"CSM bulk whitelist", "partner"}, whitelisted: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, b := newStateBlockerServer(t, firewall.FirewallState{
				Allowed: []firewall.AllowedEntry{
					{IP: ip, Reason: "office", Source: firewall.SourceWhitelist},
					{IP: other, Reason: "office", Source: firewall.SourceWhitelist},
				},
			})
			token := runBulkWhitelist(t, s, []string{ip, other})
			tc.later(t, b)

			code, resp, body := runUndoStatus(t, s, token)
			if code != http.StatusOK || resp.Count != 1 || len(resp.Warnings) != 1 || !strings.Contains(resp.Warnings[0], ip) {
				t.Errorf("undo = %d %s, want one address undone and a warning for %s", code, body, ip)
			}
			st := b.state()
			if got := len(st.Blocked) == 1 && st.Blocked[0].Reason == "attack"; got != tc.blocked || len(st.Blocked) > 1 {
				t.Errorf("blocked = %+v, want later block kept: %v", st.Blocked, tc.blocked)
			}
			var allowed []string
			for _, e := range st.Allowed {
				switch {
				case e.IP == ip:
					allowed = append(allowed, e.Reason)
				case e.Reason != "office":
					t.Errorf("unchanged address not put back: %+v", e)
				}
			}
			if strings.Join(allowed, ",") != strings.Join(tc.allowed, ",") {
				t.Errorf("allow rules = %v, want %v", allowed, tc.allowed)
			}
			if got := store.Global().IsWhitelisted(ip); got != tc.whitelisted {
				t.Errorf("whitelisted = %v, want %v", got, tc.whitelisted)
			}
		})
	}
}

func TestUndoBulkWhitelistKeepsLaterWhitelistEntry(t *testing.T) {
	const ip = "203.0.113.7"
	s, b := newStateBlockerServer(t, firewall.FirewallState{
		Blocked: []firewall.BlockedEntry{{IP: ip, Reason: "old", Source: firewall.SourceWebUI, BlockedAt: time.Now()}},
	})
	token := runBulkWhitelist(t, s, []string{ip})
	entry, ok, err := store.Global().ConsumeUndoEntry(s.operatorKey(bearerRequest("POST", "/", nil)), token)
	if err != nil || !ok {
		t.Fatalf("undo entry = %v, %v", ok, err)
	}
	checks.GetThreatDB().TempWhitelist(ip, time.Hour)
	if _, err := s.runUndoEntry(entry); err == nil || !strings.Contains(err.Error(), ip) {
		t.Errorf("undo = %v, want a refusal that names %s", err, ip)
	}
	if st := b.state(); len(st.Blocked) != 0 || len(st.Allowed) != 1 {
		t.Errorf("firewall changed by a refused undo: %+v", st)
	}
	if until, listed := whitelistDeadlines()[ip]; !listed || until.IsZero() {
		t.Errorf("later whitelist entry replaced: %v, %v", until, listed)
	}
}

// Each Web UI firewall action on an address retires an older bulk undo of it.
func TestWebFirewallActionsRetireOlderUndo(t *testing.T) {
	const ip = "203.0.113.7"
	for name, handler := range map[string]func(*Server) http.HandlerFunc{
		"block":        func(s *Server) http.HandlerFunc { return s.apiBlockIP },
		"unblock":      func(s *Server) http.HandlerFunc { return s.apiUnblockIP },
		"unban":        func(s *Server) http.HandlerFunc { return s.apiFirewallUnban },
		"allow":        func(s *Server) http.HandlerFunc { return s.apiFirewallAllowIP },
		"remove allow": func(s *Server) http.HandlerFunc { return s.apiFirewallRemoveAllow },
		"unwhitelist":  func(s *Server) http.HandlerFunc { return s.apiThreatUnwhitelistIP },
		"clear":        func(s *Server) http.HandlerFunc { return s.apiThreatClearIP },
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := newStateBlockerServer(t, firewall.FirewallState{})
			token := runBulkWhitelist(t, s, []string{ip})
			w := httptest.NewRecorder()
			handler(s)(w, bearerRequest("POST", "/", []byte(`{"ip":"`+ip+`"}`)))
			if w.Code != http.StatusOK {
				t.Fatalf("action = %d %s", w.Code, w.Body.String())
			}
			if code, _, body := runUndoStatus(t, s, token); code != http.StatusGone {
				t.Errorf("undo = %d %s, want 410", code, body)
			}
		})
	}
	t.Run("temporary allow", func(t *testing.T) {
		s, _ := newStateBlockerServer(t, firewall.FirewallState{})
		token := runBulkWhitelist(t, s, []string{ip})
		w := httptest.NewRecorder()
		s.apiFirewallAllowIP(w, bearerRequest("POST", "/", []byte(`{"ip":"`+ip+`","duration":"1h"}`)))
		if code, _, body := runUndoStatus(t, s, token); w.Code != http.StatusOK || code != http.StatusGone {
			t.Errorf("action %d, undo = %d %s, want 410", w.Code, code, body)
		}
	})
}
