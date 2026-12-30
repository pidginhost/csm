package webui

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/firewall/rollback"
	"github.com/pidginhost/csm/internal/integrity"
	"github.com/pidginhost/csm/internal/store"
)

// slowBody reports when the handler starts to read and then waits for the
// test to supply the bytes, like a client that sends its body slowly.
type slowBody struct {
	reading chan struct{}
	*io.PipeReader
}

func (b *slowBody) Read(p []byte) (int, error) {
	select {
	case b.reading <- struct{}{}:
	default:
	}
	return b.PipeReader.Read(p)
}

// Operator actions run one at a time, but one waiting for its request body
// must not hold up the others.
func TestSlowRequestBodyDoesNotHoldOperatorActions(t *testing.T) {
	const one = `{"ip":"203.0.113.7"}`
	for name, tc := range map[string]struct {
		handler func(*Server) http.HandlerFunc
		body    string
	}{
		"block":           {func(s *Server) http.HandlerFunc { return s.apiBlockIP }, one},
		"unblock":         {func(s *Server) http.HandlerFunc { return s.apiUnblockIP }, one},
		"unban":           {func(s *Server) http.HandlerFunc { return s.apiFirewallUnban }, one},
		"unblock bulk":    {func(s *Server) http.HandlerFunc { return s.apiUnblockBulk }, `{"ips":["203.0.113.7"]}`},
		"allow":           {func(s *Server) http.HandlerFunc { return s.apiFirewallAllowIP }, one},
		"remove allow":    {func(s *Server) http.HandlerFunc { return s.apiFirewallRemoveAllow }, one},
		"unwhitelist":     {func(s *Server) http.HandlerFunc { return s.apiThreatUnwhitelistIP }, one},
		"threat block":    {func(s *Server) http.HandlerFunc { return s.apiThreatBlockIP }, one},
		"permanent block": {func(s *Server) http.HandlerFunc { return s.apiThreatBlockIPPermanent }, one},
		"bulk action":     {func(s *Server) http.HandlerFunc { return s.apiThreatBulkAction }, `{"ips":["203.0.113.7"],"action":"block"}`},
		"undo":            {func(s *Server) http.HandlerFunc { return s.apiUndoRun }, `{}`},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := threatTestServer(t)
			pr, pw := io.Pipe()
			body := &slowBody{reading: make(chan struct{}, 1), PipeReader: pr}
			req := bearerRequest("POST", "/", nil)
			req.Body = body
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { defer close(done); tc.handler(s)(w, req) }()
			<-body.reading

			free := blockop.ActionMutex().TryLock()
			if !free {
				t.Error("other operator actions wait for this request body")
			}
			if _, err := fmt.Fprint(pw, tc.body); err != nil {
				t.Fatal(err)
			}
			_ = pw.Close()
			if free {
				select {
				case <-done:
					t.Errorf("ran while another action held the lock: %d %s", w.Code, w.Body.String())
				case <-time.After(50 * time.Millisecond):
				}
				blockop.ActionMutex().Unlock()
			}
			<-done
		})
	}
}

// A configuration save that waits for its request body must not hold up the
// other saves.
func TestSlowRequestBodyDoesNotHoldConfigWrites(t *testing.T) {
	for name, handler := range map[string]func(*Server) http.HandlerFunc{
		"settings":        func(s *Server) http.HandlerFunc { return s.apiSettingsPost },
		"verified bots":   func(s *Server) http.HandlerFunc { return s.apiVerifiedBotsApply },
		"tentative apply": func(s *Server) http.HandlerFunc { return s.apiFirewallTentativeApply },
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestServerWithBbolt(t, "tok")
			rollback.SetGlobal(rollback.NewManager(store.Global(), s.cfg.ConfigFile, func(context.Context) error { return nil }, nil))
			t.Cleanup(func() { rollback.SetGlobal(nil) })
			pr, pw := io.Pipe()
			body := &slowBody{reading: make(chan struct{}, 1), PipeReader: pr}
			req := bearerRequest("POST", settingsURLPrefix+"firewall", nil)
			req.Header.Set("If-Match", "etag")
			req.Body = body
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { defer close(done); handler(s)(w, req) }()
			select {
			case <-body.reading:
			case <-done:
				t.Fatalf("did not read the body: %d %s", w.Code, w.Body.String())
			}

			mu := integrity.ConfigWriteMutex()
			if mu.TryLock() {
				mu.Unlock()
			} else {
				t.Error("other configuration saves wait for this request body")
			}
			_, _ = fmt.Fprint(pw, `{`)
			_ = pw.Close()
			<-done
		})
	}
}

func TestModSecApplyReadsBeforeLocking(t *testing.T) {
	s := newTestServer(t, "tok")
	s.cfg.ModSec.RulesFile, s.cfg.ModSec.OverridesFile, s.cfg.ModSec.ReloadCommand = "rules", "overrides", "true"
	pr, pw := io.Pipe()
	body := &slowBody{reading: make(chan struct{}, 1), PipeReader: pr}
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.apiModSecRulesApply(w, httptest.NewRequest(http.MethodPost, "/", body))
	}()
	select {
	case <-body.reading:
	case <-done:
		t.Fatalf("body not read: %d", w.Code)
	}
	if s.modSecApplyMu.TryLock() {
		s.modSecApplyMu.Unlock()
	} else {
		t.Error("waiting for body with apply lock held")
	}
	_ = pw.Close()
	<-done
	if w.Code != http.StatusBadRequest {
		t.Fatalf("empty body: %d", w.Code)
	}
}
