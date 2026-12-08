package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/session"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/webmfa"
	"github.com/pidginhost/csm/internal/webui"
)

type mfaFixture struct {
	t        *testing.T
	d        *Daemon
	c        *ControlListener
	dir      string
	sessions *session.Manager // nil with the Web UI off
}

func newMFAFixture(t *testing.T, webUI bool) *mfaFixture {
	t.Helper()
	dir := t.TempDir()
	sdb, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	prevStore := store.Global()
	store.SetGlobal(sdb)
	t.Cleanup(func() { store.SetGlobal(prevStore); _ = sdb.Close() })

	cfg := &config.Config{StatePath: dir, Hostname: "server.example.com"}
	cfg.WebUI.Enabled = webUI
	cfg.WebUI.UIDir = filepath.Join(t.TempDir(), "ui-missing")
	cfg.WebUI.Tokens = []config.WebUIToken{
		{Name: "ops", Token: "ops-token-0123456789abcdef", Scope: "admin"},
		{Name: "other", Token: "other-token-0123456789abcdef", Scope: "admin"},
		{Name: "viewer", Token: "viewer-token-0123456789abcdef", Scope: "read"},
	}
	prevCfg := config.Active()
	config.SetActive(cfg)
	t.Cleanup(func() { config.SetActive(prevCfg) })

	d := &Daemon{cfg: cfg}
	d.initWebMFA()
	f := &mfaFixture{t: t, d: d, c: &ControlListener{d: d}, dir: dir}
	if !webUI {
		return f
	}
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv, err := webui.New(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	srv.SetMFA(d.webMFA)
	d.mfaWebServer.Store(srv)
	// A second manager over the same bucket stands in for browser logins.
	f.sessions, err = session.New(sdb, 24*time.Hour, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *mfaFixture) call(cmd string, args any) (json.RawMessage, error) {
	f.t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		f.t.Fatal(err)
	}
	line, err := json.Marshal(control.Request{Cmd: cmd, Args: raw})
	if err != nil {
		f.t.Fatal(err)
	}
	resp := f.c.dispatch(line)
	if !resp.OK {
		return nil, errors.New(resp.Error)
	}
	return resp.Result, nil
}

func (f *mfaFixture) begin(name string) control.WebUIMFABeginResult {
	f.t.Helper()
	raw, err := f.call(control.CmdWebUIMFABegin, control.WebUIMFABeginArgs{Name: name})
	if err != nil {
		f.t.Fatalf("begin %s: %v", name, err)
	}
	var res control.WebUIMFABeginResult
	if err := json.Unmarshal(raw, &res); err != nil {
		f.t.Fatal(err)
	}
	return res
}

func (f *mfaFixture) currentCode(b32 string) string {
	f.t.Helper()
	secret, err := webmfa.DecodeSecret(b32)
	if err != nil {
		f.t.Fatal(err)
	}
	return webmfa.Code(secret, webmfa.Step(time.Now()))
}

func (f *mfaFixture) enroll(name string) (control.WebUIMFAConfirmResult, string) {
	f.t.Helper()
	b := f.begin(name)
	raw, err := f.call(control.CmdWebUIMFAConfirm, control.WebUIMFAConfirmArgs{ID: b.ID, Code: f.currentCode(b.Secret)})
	if err != nil {
		f.t.Fatalf("confirm %s: %v", name, err)
	}
	var res control.WebUIMFAConfirmResult
	if err := json.Unmarshal(raw, &res); err != nil {
		f.t.Fatal(err)
	}
	return res, b.Secret
}

func (f *mfaFixture) login(name string) {
	f.t.Helper()
	if _, _, err := f.sessions.Create(name, session.Hash(name+"-credential"), "", "192.0.2.10", "test", time.Now()); err != nil {
		f.t.Fatal(err)
	}
}

func (f *mfaFixture) audit() string {
	f.t.Helper()
	data, err := os.ReadFile(filepath.Join(f.dir, "ui_audit.jsonl"))
	if err != nil && !os.IsNotExist(err) {
		f.t.Fatal(err)
	}
	return string(data)
}

func (f *mfaFixture) auditEntries(action string) []webui.UIAuditEntry {
	f.t.Helper()
	var out []webui.UIAuditEntry
	for _, line := range strings.Split(strings.TrimSpace(f.audit()), "\n") {
		if line == "" {
			continue
		}
		var e webui.UIAuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			f.t.Fatal(err)
		}
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

func (f *mfaFixture) requireCLIAudit(action, target, details string) {
	f.t.Helper()
	entries := f.auditEntries(action)
	if len(entries) != 1 {
		f.t.Fatalf("%s audit entries = %+v, want one", action, entries)
	}
	e := entries[0]
	if e.Target != target || e.Actor != "root" || e.Via != "cli" || e.SourceIP != "" || e.Details != details {
		f.t.Fatalf("%s audit entry = %+v", action, e)
	}
}

func TestMFABeginRefusesUnknownAndReadScope(t *testing.T) {
	f := newMFAFixture(t, true)
	for name, want := range map[string]string{
		"nobody": `no webui token named "nobody"`,
		"viewer": `webui token "viewer" has scope "read"; only admin tokens can enroll`,
	} {
		raw, err := f.call(control.CmdWebUIMFABegin, control.WebUIMFABeginArgs{Name: name})
		if err == nil || err.Error() != want {
			t.Fatalf("begin %s: err = %v, want %q", name, err, want)
		}
		if raw != nil {
			t.Fatalf("begin %s returned a result: %s", name, raw)
		}
	}

	b := f.begin("ops")
	secret, err := webmfa.DecodeSecret(b.Secret)
	if err != nil || len(secret) != 20 {
		t.Fatalf("secret %d bytes, err %v", len(secret), err)
	}
	if want := webmfa.URI(secret, "ops@server.example.com"); b.URI != want {
		t.Fatalf("uri = %q, want %q", b.URI, want)
	}
	if b.ID == "" {
		t.Fatal("begin returned no id")
	}
	if res, _ := f.enroll("ops"); res.Name != "ops" {
		t.Fatalf("enroll ops = %+v", res)
	}
	_, err = f.call(control.CmdWebUIMFABegin, control.WebUIMFABeginArgs{Name: "ops"})
	if err == nil || err.Error() != "already enrolled; enroll again with --replace to change device" {
		t.Fatalf("begin on enrolled ops: err = %v", err)
	}
	if _, err := f.call(control.CmdWebUIMFABegin, control.WebUIMFABeginArgs{Name: "ops", Replace: true}); err != nil {
		t.Fatalf("begin with replace: %v", err)
	}
}

func TestMFAConfirmRevokesCredentialSessions(t *testing.T) {
	f := newMFAFixture(t, true)
	f.login("ops")
	f.login("ops")
	f.login("other")

	b := f.begin("ops")
	_, err := f.call(control.CmdWebUIMFAConfirm, control.WebUIMFAConfirmArgs{ID: b.ID, Code: "000000x"})
	if err == nil || !strings.Contains(err.Error(), "code did not match") {
		t.Fatalf("wrong code: err = %v", err)
	}
	raw, err := f.call(control.CmdWebUIMFAConfirm, control.WebUIMFAConfirmArgs{ID: b.ID, Code: f.currentCode(b.Secret)})
	if err != nil {
		t.Fatal(err)
	}
	var res control.WebUIMFAConfirmResult
	if uErr := json.Unmarshal(raw, &res); uErr != nil {
		t.Fatal(uErr)
	}
	if res.Name != "ops" || res.SessionsRevoked != 2 {
		t.Fatalf("confirm = %+v, want ops with 2 sessions revoked", res)
	}
	left, err := f.sessions.List(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 || left[0].Name != "other" {
		t.Fatalf("sessions left = %+v, want only other", left)
	}
	f.requireCLIAudit("mfa_enroll", "ops", "sessions_revoked=2")
	if strings.Contains(f.audit(), b.Secret) {
		t.Fatal("audit log carries the secret")
	}
}

func TestMFARemoveRevokesAndAudits(t *testing.T) {
	f := newMFAFixture(t, true)
	_, secret := f.enroll("ops")
	f.login("ops")
	f.login("other")

	raw, err := f.call(control.CmdWebUIMFARemove, control.WebUIMFARemoveArgs{Name: "ops"})
	if err != nil {
		t.Fatal(err)
	}
	var res control.WebUIMFARemoveResult
	if uErr := json.Unmarshal(raw, &res); uErr != nil {
		t.Fatal(uErr)
	}
	if !res.Removed || res.SessionsRevoked != 1 {
		t.Fatalf("remove = %+v, want removed with 1 session revoked", res)
	}
	if f.d.webMFA.Enrolled("ops") {
		t.Fatal("ops still enrolled")
	}
	f.requireCLIAudit("mfa_remove", "ops", "sessions_revoked=1")
	if strings.Contains(f.audit(), secret) {
		t.Fatal("audit log carries the secret")
	}

	// Nothing left to remove: no revocation and no second audit entry.
	raw, err = f.call(control.CmdWebUIMFARemove, control.WebUIMFARemoveArgs{Name: "ops"})
	if err != nil {
		t.Fatal(err)
	}
	res = control.WebUIMFARemoveResult{}
	if uErr := json.Unmarshal(raw, &res); uErr != nil {
		t.Fatal(uErr)
	}
	if res.Removed || res.SessionsRevoked != 0 {
		t.Fatalf("second remove = %+v", res)
	}
	f.requireCLIAudit("mfa_remove", "ops", "sessions_revoked=1")
	left, err := f.sessions.List(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 {
		t.Fatalf("second remove revoked sessions: %+v", left)
	}

	if _, err := f.call(control.CmdWebUIMFARemove, control.WebUIMFARemoveArgs{}); err == nil {
		t.Fatal("remove without a name succeeded")
	}
}

func TestMFAConfirmAfterRestartExpired(t *testing.T) {
	f := newMFAFixture(t, false)
	b := f.begin("ops")
	// A restart builds a fresh manager over the same state db.
	f.d.initWebMFA()
	_, err := f.call(control.CmdWebUIMFAConfirm, control.WebUIMFAConfirmArgs{ID: b.ID, Code: f.currentCode(b.Secret)})
	if err == nil || err.Error() != "enrollment expired or unknown; run csm webui mfa enroll again" {
		t.Fatalf("confirm after restart: err = %v", err)
	}
	if f.d.webMFA.Enrolled("ops") {
		t.Fatal("expired enrollment was activated")
	}
}

func TestMFAControlWorksWithWebUIDisabled(t *testing.T) {
	f := newMFAFixture(t, false)
	res, secret := f.enroll("ops")
	if res.Name != "ops" || res.SessionsRevoked != 0 {
		t.Fatalf("confirm = %+v", res)
	}
	f.requireCLIAudit("mfa_enroll", "ops", "sessions_revoked=0")

	raw, err := f.call(control.CmdWebUIMFAList, struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	var list control.WebUIMFAListResult
	if uErr := json.Unmarshal(raw, &list); uErr != nil {
		t.Fatal(uErr)
	}
	if len(list.Enrolled) != 1 || list.Enrolled[0].Name != "ops" {
		t.Fatalf("list = %+v", list)
	}

	raw, err = f.call(control.CmdWebUIMFARemove, control.WebUIMFARemoveArgs{Name: "ops"})
	if err != nil {
		t.Fatal(err)
	}
	var rm control.WebUIMFARemoveResult
	if err := json.Unmarshal(raw, &rm); err != nil {
		t.Fatal(err)
	}
	if !rm.Removed || rm.SessionsRevoked != 0 {
		t.Fatalf("remove = %+v", rm)
	}
	f.requireCLIAudit("mfa_remove", "ops", "sessions_revoked=0")
	if strings.Contains(f.audit(), secret) {
		t.Fatal("audit log carries the secret")
	}
}

func TestMFAListShowsNoSecret(t *testing.T) {
	f := newMFAFixture(t, true)
	before := time.Now().Add(-time.Second)
	_, secret := f.enroll("ops")
	raw, err := f.call(control.CmdWebUIMFAList, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatalf("list carries the secret: %s", raw)
	}
	var list control.WebUIMFAListResult
	if err = json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Enrolled) != 1 || list.Enrolled[0].Name != "ops" || list.Enrolled[0].EnrolledAt.Before(before) {
		t.Fatalf("list = %+v", list)
	}
	if list.LoadError != "" {
		t.Fatalf("load error = %q", list.LoadError)
	}
	if list.RequireMFA {
		t.Fatal("list reports require_mfa on while the config has it off")
	}

	f.d.currentCfg().WebUI.RequireMFA = true
	raw, err = f.call(control.CmdWebUIMFAList, nil)
	if err != nil {
		t.Fatal(err)
	}
	list = control.WebUIMFAListResult{}
	if err = json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	if !list.RequireMFA {
		t.Fatal("list reports require_mfa off while the config has it on")
	}
}

func TestMFAListMarksUnusable(t *testing.T) {
	f := newMFAFixture(t, false)
	f.enroll("ops")
	if err := store.Global().PutWebUIMFA("other", webmfa.Enrollment{}); err != nil {
		t.Fatal(err)
	}
	f.d.initWebMFA()
	raw, err := f.call(control.CmdWebUIMFAList, nil)
	if err != nil {
		t.Fatal(err)
	}
	var list control.WebUIMFAListResult
	if err = json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Enrolled) != 2 || list.Enrolled[0].Name != "ops" || list.Enrolled[0].Unusable || list.Enrolled[1].Name != "other" || !list.Enrolled[1].Unusable {
		t.Fatalf("list = %+v", list)
	}
}

func TestMFAWithoutStateDBFailsClosed(t *testing.T) {
	f := newMFAFixture(t, false)
	prev := store.Global()
	store.SetGlobal(nil)
	t.Cleanup(func() { store.SetGlobal(prev) })
	f.d.initWebMFA()

	if !f.d.webMFA.Enrolled("ops") {
		t.Fatal("manager without a state db does not fail closed")
	}
	raw, err := f.call(control.CmdWebUIMFAList, nil)
	if err != nil {
		t.Fatal(err)
	}
	var list control.WebUIMFAListResult
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	if list.LoadError == "" {
		t.Fatal("list hides the load error")
	}
	if _, err := f.call(control.CmdWebUIMFABegin, control.WebUIMFABeginArgs{Name: "ops"}); err == nil {
		t.Fatal("begin succeeded without a state db")
	}
}

func TestMFAConfirmRacingEnrollmentGivesReplaceHint(t *testing.T) {
	f := newMFAFixture(t, false)
	first := f.begin("ops")
	second := f.begin("ops")
	if _, err := f.call(control.CmdWebUIMFAConfirm, control.WebUIMFAConfirmArgs{ID: first.ID, Code: f.currentCode(first.Secret)}); err != nil {
		t.Fatal(err)
	}
	_, err := f.call(control.CmdWebUIMFAConfirm, control.WebUIMFAConfirmArgs{ID: second.ID, Code: f.currentCode(second.Secret)})
	if err == nil || err.Error() != "already enrolled; enroll again with --replace to change device" {
		t.Fatalf("second confirm: err = %v", err)
	}
}

func TestMFAHandlersWithoutManagerRefuse(t *testing.T) {
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.WebUI.Tokens = []config.WebUIToken{{Name: "ops", Token: "ops-token-0123456789abcdef", Scope: "admin"}}
	prevCfg := config.Active()
	config.SetActive(cfg)
	t.Cleanup(func() { config.SetActive(prevCfg) })
	f := &mfaFixture{t: t, c: &ControlListener{d: &Daemon{cfg: cfg}}}
	for cmd, args := range map[string]any{
		control.CmdWebUIMFABegin:   control.WebUIMFABeginArgs{Name: "ops"},
		control.CmdWebUIMFAConfirm: control.WebUIMFAConfirmArgs{ID: "x", Code: "123456"},
		control.CmdWebUIMFARemove:  control.WebUIMFARemoveArgs{Name: "ops"},
		control.CmdWebUIMFAList:    nil,
	} {
		if _, err := f.call(cmd, args); err == nil || err.Error() != "MFA is not available" {
			t.Fatalf("%s: err = %v", cmd, err)
		}
	}
}
