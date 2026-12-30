package webui

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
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

// A response can block on a slow client as soon as the headers go out.
type actionResponseWriter struct {
	*httptest.ResponseRecorder
	locked bool
}

func (w *actionResponseWriter) WriteHeader(code int) {
	mu := blockop.ActionMutex()
	if mu.TryLock() {
		mu.Unlock()
	} else {
		w.locked = true
	}
	w.ResponseRecorder.WriteHeader(code)
}

func TestOperatorActionsReleaseBeforeReply(t *testing.T) {
	const one = `{"ip":"203.0.113.7"}`
	for _, tc := range []struct {
		name    string
		handler func(*Server, http.ResponseWriter, *http.Request)
		body    string
		off     bool
		want    int
	}{
		{"block", (*Server).apiBlockIP, one, false, http.StatusOK},
		{"invalid block", (*Server).apiBlockIP, `{"ip":"invalid"}`, false, http.StatusBadRequest},
		{"unblock", (*Server).apiUnblockIP, one, false, http.StatusOK},
		{"unblock off", (*Server).apiUnblockIP, one, true, http.StatusServiceUnavailable},
		{"unban", (*Server).apiFirewallUnban, one, false, http.StatusOK},
		{"threat block", (*Server).apiThreatBlockIP, one, false, http.StatusOK},
		{"permanent block", (*Server).apiThreatBlockIPPermanent, one, false, http.StatusOK},
		{"threat block off", (*Server).apiThreatBlockIP, one, true, http.StatusServiceUnavailable},
		{"allow", (*Server).apiFirewallAllowIP, one, false, http.StatusOK},
		{"temp allow", (*Server).apiFirewallAllowIP, `{"ip":"203.0.113.7","duration":"1h"}`, false, http.StatusOK},
		{"remove allow", (*Server).apiFirewallRemoveAllow, one, false, http.StatusOK},
		{"flush", (*Server).apiFirewallFlush, `{}`, false, http.StatusOK},
		{"unwhitelist", (*Server).apiThreatUnwhitelistIP, one, false, http.StatusOK},
		{"bulk unblock off", (*Server).apiUnblockBulk, `{"ips":["203.0.113.7"]}`, true, http.StatusServiceUnavailable},
		{"bulk block off", (*Server).apiThreatBulkAction, `{"ips":["203.0.113.7"],"action":"block"}`, true, http.StatusServiceUnavailable},
		{"expired undo", (*Server).apiUndoRun, `{}`, false, http.StatusGone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := threatTestServer(t)
			if tc.off {
				s.blocker = nil
			} else {
				s.blocker = newFullBlocker()
			}
			w := &actionResponseWriter{ResponseRecorder: httptest.NewRecorder()}
			tc.handler(s, w, bearerRequest(http.MethodPost, "/", []byte(tc.body)))
			if w.Code != tc.want || w.locked {
				t.Fatalf("status = %d, operator lock held = %v, want %d and unlocked: %s", w.Code, w.locked, tc.want, w.Body)
			}
		})
	}
}

// A failed undo write is diagnostic. Waiting for the log sink must not
// prevent another operator from changing the firewall.
type undoFailureLog struct {
	locked bool
	lines  int
}

func (l *undoFailureLog) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("webui: invalidate IP undo:")) || bytes.Contains(p, []byte("webui: record undo entry:")) {
		l.lines++
		mu := blockop.ActionMutex()
		if mu.TryLock() {
			mu.Unlock()
		} else {
			l.locked = true
		}
	}
	return len(p), nil
}

func TestOperatorActionsLogUndoFailuresAfterUnlock(t *testing.T) {
	const one = `{"ip":"203.0.113.7"}`
	for _, tc := range []struct {
		name    string
		handler func(*Server, http.ResponseWriter, *http.Request)
		body    string
		lines   int
	}{
		{"allow", (*Server).apiFirewallAllowIP, one, 1},
		{"remove allow", (*Server).apiFirewallRemoveAllow, one, 1},
		{"bulk unblock", (*Server).apiUnblockBulk, `{"ips":["203.0.113.7"]}`, 1},
		{"bulk block", (*Server).apiThreatBulkAction, `{"ips":["203.0.113.7"],"action":"block"}`, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := threatTestServer(t)
			s.blocker = newFullBlocker()
			if err := store.Global().Close(); err != nil {
				t.Fatal(err)
			}
			var sink undoFailureLog
			previous := log.Writer()
			log.SetOutput(&sink)
			t.Cleanup(func() { log.SetOutput(previous) })
			w := httptest.NewRecorder()
			tc.handler(s, w, bearerRequest(http.MethodPost, "/", []byte(tc.body)))
			if w.Code != http.StatusOK || sink.lines != tc.lines || sink.locked {
				t.Fatalf("status = %d, undo errors = %d, lock held = %t, want 200 and %d errors after unlock", w.Code, sink.lines, sink.locked, tc.lines)
			}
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
