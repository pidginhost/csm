package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall/rollback"
	"github.com/pidginhost/csm/internal/integrity"
	"github.com/pidginhost/csm/internal/store"
)

// installRollbackManager wires a manager backed by a fresh per-test bbolt
// so each test has independent state. EnsureOpen uses sync.Once which
// would otherwise leak state across tests in the same package.
func installRollbackManager(t *testing.T, statePath, configPath string) *rollback.Manager {
	t.Helper()
	db, err := store.Open(statePath)
	if err != nil {
		t.Fatal(err)
	}
	m := rollback.NewManager(db, configPath, func(_ context.Context) error { return nil }, time.Now)
	rollback.SetGlobal(m)
	t.Cleanup(func() {
		_ = m.Confirm()
		rollback.SetGlobal(nil)
		_ = db.Close()
	})
	return m
}

func TestRollbackDurationUsesSecondsSuffix(t *testing.T) {
	s, cfgPath := newSettingsTestServer(t, "tok", firewallSettingsTestYAML())
	mgr := installRollbackManager(t, s.cfg.StatePath, cfgPath)
	if _, err := mgr.Apply([]byte("old"), []byte("new"), 2*time.Minute, "operator"); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.apiFirewallRollbackStatus(w, httptest.NewRequest(http.MethodGet, "/api/v1/settings/firewall/rollback", nil))
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	secs, ok := body["remaining_seconds"].(float64)
	if !ok || secs < 100 || secs > 120 || body["seconds_remaining"] != nil {
		t.Fatalf("rollback duration: %s", w.Body.String())
	}
}

func TestAPIFirewallTentativeApplyAndConfirm(t *testing.T) {
	s, cfgPath := newSettingsTestServer(t, "tok", firewallSettingsTestYAML())
	mgr := installRollbackManager(t, s.cfg.StatePath, cfgPath)
	s.restartDaemon = func() ([]byte, error) { return nil, nil }

	getReq := settingsAuthedReq("GET", "/api/v1/settings/firewall", "tok", "")
	getW := httptest.NewRecorder()
	s.apiSettingsGet(getW, getReq)
	etag := getW.Header().Get("ETag")

	postBody := `{"changes":{"enabled":true,"tcp_in":[80,443],"conn_limit":500},"timeout_min":2}`
	postReq := settingsAuthedReq("POST", "/api/v1/settings/firewall/tentative-apply", "tok", postBody)
	postReq.Header.Set("If-Match", etag)
	setSessionCSRF(s, postReq)
	postW := httptest.NewRecorder()
	s.apiFirewallTentativeApply(postW, postReq)
	if postW.Code != 200 {
		t.Fatalf("tentative-apply code = %d, body = %s", postW.Code, postW.Body.String())
	}
	var applyResp struct {
		Warnings []fieldError `json:"warnings"`
	}
	if err := json.Unmarshal(postW.Body.Bytes(), &applyResp); err != nil {
		t.Fatal(err)
	}
	lockoutWarnings := 0
	for _, warning := range applyResp.Warnings {
		if warning.Field == "tcp_in" && strings.Contains(warning.Message, "9443") {
			lockoutWarnings++
		}
	}
	if lockoutWarnings != 1 {
		t.Fatalf("tentative apply lockout warning count = %d, want 1; warnings=%+v", lockoutWarnings, applyResp.Warnings)
	}

	st := mgr.Status()
	if !st.Pending {
		t.Fatal("manager should report pending after tentative-apply")
	}
	if st.SecondsRemaining < 60 || st.SecondsRemaining > 130 {
		t.Errorf("SecondsRemaining = %d, want around 120", st.SecondsRemaining)
	}

	// Reading status via the API should match.
	statusReq := settingsAuthedReq("GET", "/api/v1/settings/firewall/rollback", "tok", "")
	statusW := httptest.NewRecorder()
	s.apiFirewallRollbackStatus(statusW, statusReq)
	if statusW.Code != 200 {
		t.Fatalf("rollback status code = %d", statusW.Code)
	}
	var got rollback.Status
	if err := json.Unmarshal(statusW.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Pending {
		t.Error("API rollback status should be pending")
	}

	// Confirm.
	confirmReq := settingsAuthedReq("POST", "/api/v1/settings/firewall/confirm", "tok", "")
	setSessionCSRF(s, confirmReq)
	confirmW := httptest.NewRecorder()
	s.apiFirewallRollbackConfirm(confirmW, confirmReq)
	if confirmW.Code != 200 {
		t.Fatalf("confirm code = %d, body = %s", confirmW.Code, confirmW.Body.String())
	}
	if mgr.Status().Pending {
		t.Error("manager should be empty after confirm")
	}
}

func TestAPIFirewallTentativeApplyRefusesWhenAlreadyPending(t *testing.T) {
	s, cfgPath := newSettingsTestServer(t, "tok", firewallSettingsTestYAML())
	mgr := installRollbackManager(t, s.cfg.StatePath, cfgPath)
	s.restartDaemon = func() ([]byte, error) { return nil, nil }

	if _, err := mgr.Apply([]byte("a"), []byte("b"), time.Minute, "seed"); err != nil {
		t.Fatal(err)
	}

	getReq := settingsAuthedReq("GET", "/api/v1/settings/firewall", "tok", "")
	getW := httptest.NewRecorder()
	s.apiSettingsGet(getW, getReq)
	etag := getW.Header().Get("ETag")

	postReq := settingsAuthedReq("POST", "/api/v1/settings/firewall/tentative-apply", "tok",
		`{"changes":{"conn_limit":500}}`)
	postReq.Header.Set("If-Match", etag)
	setSessionCSRF(s, postReq)
	postW := httptest.NewRecorder()
	s.apiFirewallTentativeApply(postW, postReq)
	if postW.Code != 409 {
		t.Errorf("expected 409 Conflict, got %d body=%s", postW.Code, postW.Body.String())
	}
}

// scheduleDaemonRestart must respect server shutdown so a tentative-apply
// issued just before Shutdown does not race a freshly-stopped HTTP server
// or, in the worst case, restart the daemon after the operator killed it.
func TestScheduleDaemonRestartAbortsOnShutdown(t *testing.T) {
	s, _ := newSettingsTestServer(t, "tok", firewallSettingsTestYAML())
	var calls int32
	s.restartDaemon = func() ([]byte, error) {
		atomic.AddInt32(&calls, 1)
		return nil, nil
	}
	if err := s.Shutdown(context.Background()); err != nil {
		// httpSrv.Shutdown returns ErrServerClosed-ish errors when never
		// served. Either is acceptable here; the call must close pruneDone.
		t.Logf("Shutdown returned: %v", err)
	}
	s.scheduleDaemonRestart(50 * time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Errorf("restartDaemon called %d times after shutdown, want 0", got)
	}
}

// scheduleDaemonRestart must still fire the restart in the happy path.
// The delay-then-restart pattern lets the HTTP response flush first; this
// test pins the contract that the goroutine does eventually fire.
func TestScheduleDaemonRestartFiresAfterDelay(t *testing.T) {
	s, _ := newSettingsTestServer(t, "tok", firewallSettingsTestYAML())
	fired := make(chan struct{}, 1)
	s.restartDaemon = func() ([]byte, error) {
		fired <- struct{}{}
		return nil, nil
	}
	s.scheduleDaemonRestart(20 * time.Millisecond)
	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("restartDaemon not called within 1s")
	}
}

// scheduleRollbackRevert must not let the daemon shutdown triggered by
// the revert's own restart cancel that restart context. Otherwise the
// config can be restored while the rollback record remains pending.
func TestScheduleRollbackRevertKeepsOwnRestartContextOnShutdown(t *testing.T) {
	s, cfgPath := newSettingsTestServer(t, "tok", firewallSettingsTestYAML())
	restartErr := make(chan error, 1)
	db, err := store.Open(s.cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	mgr := rollback.NewManager(db, cfgPath, func(ctx context.Context) error {
		if err := s.Shutdown(context.Background()); err != nil {
			t.Logf("Shutdown returned: %v", err)
		}
		select {
		case <-ctx.Done():
			restartErr <- ctx.Err()
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
			restartErr <- nil
			return nil
		}
	}, time.Now)
	rollback.SetGlobal(mgr)
	t.Cleanup(func() {
		_ = mgr.Confirm()
		rollback.SetGlobal(nil)
	})
	if _, err := mgr.Apply([]byte("a"), []byte("b"), time.Minute, "seed"); err != nil {
		t.Fatal(err)
	}

	s.scheduleRollbackRevert(mgr, mgr.Status(), 30*time.Second)
	select {
	case err := <-restartErr:
		if err != nil {
			t.Fatalf("restart context was canceled during revert shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("revert restart did not run")
	}
	deadline := time.Now().Add(2 * time.Second)
	for mgr.Status().Pending {
		if time.Now().After(deadline) {
			t.Fatal("rollback record stayed pending after successful revert")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestScheduleRollbackRevertDoesNotStartAfterShutdown(t *testing.T) {
	s, cfgPath := newSettingsTestServer(t, "tok", firewallSettingsTestYAML())
	var calls int32
	db, err := store.Open(s.cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	mgr := rollback.NewManager(db, cfgPath, func(context.Context) error {
		atomic.AddInt32(&calls, 1)
		return nil
	}, time.Now)
	t.Cleanup(func() { _ = mgr.Confirm() })
	if _, err := mgr.Apply([]byte("a"), []byte("b"), time.Minute, "seed"); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(context.Background()); err != nil {
		t.Logf("Shutdown returned: %v", err)
	}

	s.scheduleRollbackRevert(mgr, mgr.Status(), 30*time.Second)
	time.Sleep(200 * time.Millisecond)
	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Errorf("revert restart called %d times after shutdown, want 0", got)
	}
	if !mgr.Status().Pending {
		t.Error("rollback record should stay pending when revert was not started")
	}
}

// Server.Shutdown must be idempotent; the prior code panicked on a second
// close of pruneDone when tests (or callers that reuse a Server) invoke it
// twice. Guarding the close with sync.Once is the minimum fix.
func TestServerShutdownIdempotent(t *testing.T) {
	s, _ := newSettingsTestServer(t, "tok", firewallSettingsTestYAML())
	if err := s.Shutdown(context.Background()); err != nil {
		t.Logf("first Shutdown returned: %v", err)
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("second Shutdown panicked: %v", r)
		}
	}()
	if err := s.Shutdown(context.Background()); err != nil {
		t.Logf("second Shutdown returned: %v", err)
	}
}

func TestAPIFirewallRollbackConfirmWithNoneReturns409(t *testing.T) {
	s, cfgPath := newSettingsTestServer(t, "tok", firewallSettingsTestYAML())
	installRollbackManager(t, s.cfg.StatePath, cfgPath)

	req := settingsAuthedReq("POST", "/api/v1/settings/firewall/confirm", "tok", "")
	setSessionCSRF(s, req)
	w := httptest.NewRecorder()
	s.apiFirewallRollbackConfirm(w, req)
	if w.Code != 409 {
		t.Errorf("expected 409, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "no pending") {
		t.Errorf("expected 'no pending' in body, got %s", w.Body.String())
	}
}

// Timer and explicit rollback restoration rewrite the same csm.yaml as the
// settings endpoints. They must take the shared writer lock too or a revert
// can interleave with an ETag-protected save and silently clobber it.
func TestFirewallRollbackRevertSharesConfigWriterLock(t *testing.T) {
	s, cfgPath := newSettingsTestServer(t, "tok", firewallSettingsTestYAML())
	mgr := installRollbackManager(t, s.cfg.StatePath, cfgPath)
	previous, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Apply(previous, []byte("hostname: changed\n"), time.Minute, "test"); err != nil {
		t.Fatal(err)
	}

	configMu := integrity.ConfigWriteMutex()
	configMu.Lock()
	done := make(chan error, 1)
	go func() { done <- mgr.Revert(context.Background()) }()
	select {
	case err := <-done:
		configMu.Unlock()
		t.Fatalf("rollback bypassed the shared config writer lock: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	configMu.Unlock()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("rollback after releasing config writer lock: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("rollback did not proceed after releasing config writer lock")
	}
}

func TestConfigWritersRejectSavesWhileFirewallRollbackIsPending(t *testing.T) {
	s, cfgPath := newSettingsTestServer(t, "tok", firewallSettingsTestYAML())
	mgr := installRollbackManager(t, s.cfg.StatePath, cfgPath)
	previous, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Apply(previous, []byte("changed"), time.Minute, "test"); err != nil {
		t.Fatal(err)
	}

	tests := map[string]func(*httptest.ResponseRecorder){
		"settings": func(w *httptest.ResponseRecorder) {
			req := httptest.NewRequest("POST", settingsURLPrefix+"thresholds", strings.NewReader(`{"changes":{}}`))
			req.Header.Set("If-Match", "irrelevant")
			s.apiSettingsPost(w, req)
		},
		"verified_bots": func(w *httptest.ResponseRecorder) {
			req := httptest.NewRequest("POST", "/api/v1/verified-bots/apply", strings.NewReader(`{"bots":[]}`))
			req.Header.Set("If-Match", "irrelevant")
			s.apiVerifiedBotsApply(w, req)
		},
	}
	for name, run := range tests {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			run(w)
			if w.Code != http.StatusConflict {
				t.Fatalf("status = %d, want 409 while rollback is pending: %s", w.Code, w.Body.String())
			}
		})
	}
}

// A tentative firewall apply restarts the daemon, which ends every browser
// session. The operator signs in again and must land on the Confirm banner,
// not on a dashboard that does not show the pending rollback.
func TestLoginLandsOnFirewallSettingsWhileRollbackPending(t *testing.T) {
	token := randomBrowserCredential()
	s := newTestServerWithTemplates(t, token)
	cfgPath := filepath.Join(t.TempDir(), "csm.yaml")
	if err := os.WriteFile(cfgPath, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	login := func() string {
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(url.Values{"token": {token}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.handleLogin(w, req)
		if w.Code != http.StatusFound {
			t.Fatalf("login status = %d", w.Code)
		}
		return w.Header().Get("Location")
	}
	if got := login(); got != "/dashboard" {
		t.Fatalf("no rollback: Location = %q, want /dashboard", got)
	}
	mgr := installRollbackManager(t, s.cfg.StatePath, cfgPath)
	if _, err := mgr.Apply([]byte("old"), []byte("new"), 2*time.Minute, "operator"); err != nil {
		t.Fatal(err)
	}
	if got := login(); got != "/settings?section=firewall" {
		t.Fatalf("pending rollback: Location = %q, want /settings?section=firewall", got)
	}
	readToken := randomBrowserCredential()
	s.cfg.WebUI.Tokens = append(s.cfg.WebUI.Tokens, config.WebUIToken{Name: "reader", Scope: "read", Token: readToken})
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req := httptest.NewRequest(method, "/login", strings.NewReader(url.Values{"token": {readToken}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", "Bearer "+readToken)
		w := httptest.NewRecorder()
		s.handleLogin(w, req)
		if w.Code != http.StatusOK || w.Header().Get("Location") != "" || len(w.Result().Cookies()) != 0 {
			t.Errorf("%s with read scope must stay at login without issuing a session", method)
		}
	}
}

// The daemon starts on csm.yaml merged with conf.d and exits on an invalid
// result, so tentative apply must refuse what the plain save refuses.
func TestAPIFirewallTentativeApplyValidatesMergedConfig(t *testing.T) {
	main := strings.Replace(firewallSettingsTestYAML(), "webui:\n", "webui:\n  auth_token: tok\n", 1) +
		"  passive_ftp_start: 30000\n  passive_ftp_end: 50000\n"
	for _, path := range []string{"/api/v1/settings/firewall", "/api/v1/settings/firewall/tentative-apply"} {
		t.Run(path, func(t *testing.T) {
			s, cfgPath, _ := newMergedSettingsTestServer(t, main, "firewall:\n  passive_ftp_end: 35000\n")
			mgr := installRollbackManager(t, s.cfg.StatePath, cfgPath)
			s.restartDaemon = func() ([]byte, error) { return nil, nil }
			before, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}

			post := func(start int) *httptest.ResponseRecorder {
				getW := httptest.NewRecorder()
				s.apiSettingsGet(getW, settingsAuthedReq("GET", "/api/v1/settings/firewall", "tok", ""))
				req := settingsAuthedReq("POST", path, "tok", fmt.Sprintf(`{"changes":{"passive_ftp_start":%d}}`, start))
				req.Header.Set("If-Match", getW.Header().Get("ETag"))
				w := httptest.NewRecorder()
				if strings.HasSuffix(path, "/tentative-apply") {
					s.apiFirewallTentativeApply(w, req)
				} else {
					s.apiSettingsPost(w, req)
				}
				return w
			}

			w := post(40000)
			if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "firewall.passive_ftp_start") {
				t.Fatalf("invalid merged range: status=%d body=%s", w.Code, w.Body.String())
			}
			after, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("refused change was written to csm.yaml")
			}
			if mgr.Status().Pending {
				t.Fatal("refused change armed a rollback")
			}
			if w := post(31000); w.Code != http.StatusOK {
				t.Fatalf("valid merged range: status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

// A hand edit without a rehash leaves the stored hash behind the file. The
// page reads the hash of the bytes, so the save must compare the same one.
func TestConfigSavesMatchETagAgainstFileBytes(t *testing.T) {
	for _, tc := range []struct{ name, get, post, body string }{
		{"tentative apply", "/api/v1/settings/firewall", "/api/v1/settings/firewall/tentative-apply", `{"changes":{"conn_limit":500}}`},
		{"verified bots", "/api/v1/verified-bots", "/api/v1/verified-bots/apply", `{"bots":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, cfgPath := newSettingsTestServer(t, "tok", firewallSettingsTestYAML())
			installRollbackManager(t, s.cfg.StatePath, cfgPath)
			s.restartDaemon = func() ([]byte, error) { return nil, nil }
			etag := func() string {
				w := httptest.NewRecorder()
				if tc.get == "/api/v1/verified-bots" {
					tag, _ := vbotsGet(t, s, "tok")
					return tag
				}
				s.apiSettingsGet(w, settingsAuthedReq("GET", tc.get, "tok", ""))
				return w.Header().Get("ETag")
			}
			post := func(tag string) *httptest.ResponseRecorder {
				req := settingsAuthedReq("POST", tc.post, "tok", tc.body)
				req.Header.Set("If-Match", tag)
				w := httptest.NewRecorder()
				if tc.get == "/api/v1/verified-bots" {
					s.apiVerifiedBotsApply(w, req)
				} else {
					s.apiFirewallTentativeApply(w, req)
				}
				return w
			}

			stale := etag()
			data, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			edited := strings.Replace(string(data), "log_rate: 5", "log_rate: 6", 1)
			if edited == string(data) {
				t.Fatal("hand edit did not apply")
			}
			if err := os.WriteFile(cfgPath, []byte(edited), 0o600); err != nil {
				t.Fatal(err)
			}
			if w := post(stale); w.Code != http.StatusPreconditionFailed {
				t.Fatalf("stale page: status=%d body=%s", w.Code, w.Body.String())
			}
			if w := post(etag()); w.Code != http.StatusOK {
				t.Fatalf("reloaded page: status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}
