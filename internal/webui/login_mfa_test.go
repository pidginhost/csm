package webui

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/webmfa"
)

const (
	mfaOpsToken     = "ops-token-0123456789abcdef"
	mfaSpareToken   = "spare-token-0123456789abcdef"
	mfaReaderToken  = "reader-token-0123456789abcdef"
	mfaUnknownToken = "unknown-token-0123456789abcdef"
)

type mfaClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *mfaClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *mfaClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// mfaServer is a Web UI server with the real login page, two admin tokens,
// a read token and an MFA manager on a real state db.
type mfaServer struct {
	t   *testing.T
	s   *Server
	m   *webmfa.Manager
	clk *mfaClock
}

func newMFAServer(t *testing.T, requireMFA bool) *mfaServer {
	t.Helper()
	s := newTestServer(t, "")
	issued := time.Now().UTC().Format(time.RFC3339)
	s.cfg.WebUI.Tokens = []config.WebUIToken{
		{Name: "ops", Token: mfaOpsToken, Scope: "admin", IssuedAt: issued},
		{Name: "spare", Token: mfaSpareToken, Scope: "admin", IssuedAt: issued},
		{Name: "reader", Token: mfaReaderToken, Scope: "read", IssuedAt: issued},
	}
	s.cfg.WebUI.RequireMFA = requireMFA
	tmpl, err := template.New("login.html").Funcs(s.templateFuncs()).ParseFiles("../../ui/templates/login.html")
	if err != nil {
		t.Fatal(err)
	}
	s.templates = map[string]*template.Template{"login.html": tmpl}
	s.hasUI = true

	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	clk := &mfaClock{t: time.Unix(1_800_000_000, 0)}
	m, err := webmfa.New(db, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	s.SetMFA(m)
	return &mfaServer{t: t, s: s, m: m, clk: clk}
}

// enroll confirms an enrollment for name and moves the clock past the
// confirming code's step.
func (f *mfaServer) enroll(name string) []byte {
	f.t.Helper()
	p, err := f.m.Begin(name, false)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.m.Confirm(p.ID, webmfa.Code(p.Secret, webmfa.Step(f.clk.now()))); err != nil {
		f.t.Fatal(err)
	}
	f.clk.advance(2 * webmfa.StepSeconds * time.Second)
	return p.Secret
}

func (f *mfaServer) code(secret []byte) string {
	return webmfa.Code(secret, webmfa.Step(f.clk.now()))
}

// wrongCode is a well-formed code that matches none of the accepted steps.
func (f *mfaServer) wrongCode(secret []byte) string {
	for i := 0; ; i++ {
		c := fmt.Sprintf("%06d", i)
		if _, ok := webmfa.MatchStep(secret, c, f.clk.now()); !ok {
			return c
		}
	}
}

func (f *mfaServer) login(remote string, form url.Values) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = remote
	w := httptest.NewRecorder()
	f.s.handleLogin(w, req)
	return w
}

func (f *mfaServer) loginPage() string {
	f.t.Helper()
	w := httptest.NewRecorder()
	f.s.handleLogin(w, httptest.NewRequest(http.MethodGet, "/login", nil))
	if w.Code != http.StatusOK {
		f.t.Fatalf("GET /login = %d", w.Code)
	}
	return w.Body.String()
}

func auditFile(t *testing.T, s *Server) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(s.cfg.StatePath, uiAuditFile))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func sessionCookie(w *httptest.ResponseRecorder) string {
	for _, c := range w.Result().Cookies() {
		if c.Name == "csm_auth" && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

// requireLoginRefused checks a refused login: the login page again, no
// session cookie, no redirect.
func requireLoginRefused(t *testing.T, w *httptest.ResponseRecorder, wantError string) {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if sessionCookie(w) != "" || w.Header().Get("Location") != "" {
		t.Fatalf("refused login set a session or redirect: %v", w.Header())
	}
	if !strings.Contains(w.Body.String(), wantError) {
		t.Fatalf("body lacks %q:\n%s", wantError, w.Body.String())
	}
}

func (f *mfaServer) sessionsOf(name string) int {
	f.t.Helper()
	records, err := f.s.sessions.List(f.s.sessionNow())
	if err != nil {
		f.t.Fatal(err)
	}
	n := 0
	for _, r := range records {
		if r.Name == name {
			n++
		}
	}
	return n
}

func TestLoginEnrolledNeedsCode(t *testing.T) {
	f := newMFAServer(t, false)
	secret := f.enroll("ops")

	noCode := f.login("192.0.2.10:1000", url.Values{"token": {mfaOpsToken}})
	requireLoginRefused(t, noCode, "Invalid token or code")
	wrong := f.login("192.0.2.10:1000", url.Values{"token": {mfaOpsToken}, "code": {f.wrongCode(secret)}})
	requireLoginRefused(t, wrong, "Invalid token or code")
	if noCode.Body.String() != wrong.Body.String() {
		t.Fatalf("missing and wrong code differ:\n%s\n---\n%s", noCode.Body.String(), wrong.Body.String())
	}
	if n := f.sessionsOf("ops"); n != 0 {
		t.Fatalf("%d sessions after refused logins", n)
	}

	right := f.login("192.0.2.10:1000", url.Values{"token": {mfaOpsToken}, "code": {" " + f.code(secret) + " "}})
	if right.Code != http.StatusFound || sessionCookie(right) == "" {
		t.Fatalf("right code: status %d, cookie %q", right.Code, sessionCookie(right))
	}
	e := requireAudit(t, f.s, "login", "ops")
	if !strings.Contains(e.Details, "mfa") {
		t.Fatalf("login audit details = %q, want a note of mfa", e.Details)
	}
	if strings.Contains(auditFile(t, f.s), f.code(secret)) {
		t.Fatal("audit log carries the code")
	}
}

func TestLoginWrongTokenAndWrongCodeIdentical(t *testing.T) {
	f := newMFAServer(t, false)
	secret := f.enroll("ops")

	wrongToken := f.login("192.0.2.20:1000", url.Values{"token": {mfaUnknownToken}, "code": {f.code(secret)}})
	requireLoginRefused(t, wrongToken, "Invalid token or code")

	same := func(label string, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != wrongToken.Code || w.Body.String() != wrongToken.Body.String() || !reflect.DeepEqual(w.Header(), wrongToken.Header()) {
			t.Fatalf("%s differs from a wrong token:\n%d %v\n%s\n---\n%d %v\n%s", label,
				w.Code, w.Header(), w.Body.String(), wrongToken.Code, wrongToken.Header(), wrongToken.Body.String())
		}
	}
	same("wrong code", f.login("192.0.2.21:1000", url.Values{"token": {mfaOpsToken}, "code": {f.wrongCode(secret)}}))
	same("missing code", f.login("192.0.2.22:1000", url.Values{"token": {mfaOpsToken}}))

	// Lock the credential with wrong codes from other clients, so the
	// per-client budget does not answer first, then try the right code.
	for i := 0; i < 5; i++ {
		f.login(fmt.Sprintf("198.51.100.%d:1000", i+1), url.Values{"token": {mfaOpsToken}, "code": {f.wrongCode(secret)}})
	}
	same("locked", f.login("192.0.2.23:1000", url.Values{"token": {mfaOpsToken}, "code": {f.code(secret)}}))
	if n := f.sessionsOf("ops"); n != 0 {
		t.Fatalf("%d sessions after refused logins", n)
	}
}

type failingMFAStore struct{}

func (failingMFAStore) LoadWebUIMFA() (map[string]webmfa.Enrollment, error) {
	return nil, errors.New("bolt read failed")
}
func (failingMFAStore) PutWebUIMFA(string, webmfa.Enrollment) error { return errors.New("no store") }
func (failingMFAStore) DeleteWebUIMFA(string) (bool, error)         { return false, errors.New("no store") }

// A manager that could not load enrollments treats every name as enrolled:
// no admin token logs in, and the page asks for the code.
func TestLoginFailClosedManagerRefusesAdmin(t *testing.T) {
	f := newMFAServer(t, false)
	m, err := webmfa.New(failingMFAStore{}, f.clk.now)
	if err == nil {
		t.Fatal("failing store loaded")
	}
	f.s.SetMFA(m)

	if !strings.Contains(f.loginPage(), `name="code"`) {
		t.Fatal("login page hides the code field while enrollments are unknown")
	}
	wrongToken := f.login("192.0.2.30:1000", url.Values{"token": {mfaUnknownToken}, "code": {"123456"}})
	failed := f.login("192.0.2.31:1000", url.Values{"token": {mfaOpsToken}, "code": {"123456"}})
	requireLoginRefused(t, failed, "Invalid token or code")
	if failed.Body.String() != wrongToken.Body.String() {
		t.Fatal("a failed check differs from a wrong token")
	}
}

func TestLoginRequireMFANotEnrolled(t *testing.T) {
	f := newMFAServer(t, true)
	secret := f.enroll("ops")

	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	w := f.login("192.0.2.40:1000", url.Values{"token": {mfaSpareToken}, "code": {"123456"}})
	requireLoginRefused(t, w, "This credential requires MFA. Enroll it on the server: csm webui mfa enroll spare")
	if n := f.sessionsOf("spare"); n != 0 {
		t.Fatalf("%d sessions for the unenrolled credential", n)
	}
	logged := buf.String()
	if !strings.Contains(logged, "192.0.2.40") || !strings.Contains(logged, `credential "spare"`) {
		t.Fatalf("require_mfa refusal not logged with client and credential: %q", logged)
	}
	if strings.Contains(logged, mfaSpareToken) || strings.Contains(logged, "123456") {
		t.Fatalf("refusal log carries the token or code: %q", logged)
	}

	ok := f.login("192.0.2.40:1000", url.Values{"token": {mfaOpsToken}, "code": {f.code(secret)}})
	if ok.Code != http.StatusFound || sessionCookie(ok) == "" {
		t.Fatalf("enrolled login under require_mfa: status %d", ok.Code)
	}
}

func TestLoginNoMFAUnchanged(t *testing.T) {
	for _, tc := range []struct {
		name  string
		noMFA bool
	}{{"no manager", true}, {"no enrollment", false}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMFAServer(t, false)
			if tc.noMFA {
				f.s.SetMFA(nil)
			}
			if page := f.loginPage(); strings.Contains(page, `name="code"`) {
				t.Fatal("login page shows a code field with no MFA")
			}
			bad := f.login("192.0.2.50:1000", url.Values{"token": {mfaUnknownToken}})
			requireLoginRefused(t, bad, ">Invalid token<")
			if strings.Contains(bad.Body.String(), `name="code"`) {
				t.Fatal("error page shows a code field with no MFA")
			}

			ok := f.login("192.0.2.50:1000", url.Values{"token": {mfaOpsToken}})
			if ok.Code != http.StatusFound || sessionCookie(ok) == "" {
				t.Fatalf("token login: status %d", ok.Code)
			}
			if e := requireAudit(t, f.s, "login", "ops"); e.Details != "browser session started" {
				t.Fatalf("login audit details = %q", e.Details)
			}
		})
	}
}

func TestLoginReplayRefused(t *testing.T) {
	f := newMFAServer(t, false)
	secret := f.enroll("ops")
	code := f.code(secret)

	first := f.login("192.0.2.60:1000", url.Values{"token": {mfaOpsToken}, "code": {code}})
	if first.Code != http.StatusFound || sessionCookie(first) == "" {
		t.Fatalf("first login: status %d", first.Code)
	}
	replay := f.login("192.0.2.60:1000", url.Values{"token": {mfaOpsToken}, "code": {code}})
	requireLoginRefused(t, replay, "Invalid token or code")
	if n := f.sessionsOf("ops"); n != 1 {
		t.Fatalf("%d sessions after a replay, want 1", n)
	}
}

func TestShowCodeField(t *testing.T) {
	for _, tc := range []struct {
		name       string
		requireMFA bool
		enroll     bool
		want       bool
	}{
		{"off", false, false, false},
		{"require_mfa", true, false, true},
		{"enrollment", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMFAServer(t, tc.requireMFA)
			if tc.enroll {
				f.enroll("ops")
			}
			page := f.loginPage()
			for _, attr := range []string{`name="code"`, `inputmode="numeric"`, `autocomplete="one-time-code"`} {
				if got := strings.Contains(page, attr); got != tc.want {
					t.Errorf("page has %s = %v, want %v", attr, got, tc.want)
				}
			}
			// A refused login renders the page again with the same field.
			w := f.login("192.0.2.70:1000", url.Values{"token": {mfaUnknownToken}})
			if got := strings.Contains(w.Body.String(), `name="code"`); got != tc.want {
				t.Errorf("error page has the code field = %v, want %v", got, tc.want)
			}
		})
	}
}

// A login that saw the credential unenrolled must not keep a session when
// an enrollment is confirmed, and its sessions revoked, before the login
// creates its own.
func TestLoginEnrollRaceRevokesSession(t *testing.T) {
	f := newMFAServer(t, false)
	f.s.loginSessionHook = func() {
		f.enroll("ops")
		if _, err := f.s.RevokeCredentialSessions("ops", "mfa_enroll"); err != nil {
			t.Error(err)
		}
	}

	w := f.login("192.0.2.80:1000", url.Values{"token": {mfaOpsToken}})
	requireLoginRefused(t, w, "Invalid token or code")
	if n := f.sessionsOf("ops"); n != 0 {
		t.Fatalf("%d token-only sessions left for the enrolled credential", n)
	}
	for _, e := range auditActions(t, f.s) {
		if e.Action == "login" {
			t.Fatalf("refused login audited: %+v", e)
		}
	}
}

// A login that passed its code check must not keep a session when the
// enrollment is removed, and its sessions revoked, before the login creates
// its own: Check then said OK for a name it no longer knew, so the session
// would rest on the token alone.
func TestLoginRemoveRaceRevokesSession(t *testing.T) {
	for _, requireMFA := range []bool{true, false} {
		t.Run(fmt.Sprintf("require_mfa=%v", requireMFA), func(t *testing.T) {
			f := newMFAServer(t, requireMFA)
			secret := f.enroll("ops")
			f.s.loginSessionHook = func() {
				if _, err := f.m.Remove("ops"); err != nil {
					t.Error(err)
				}
				if _, err := f.s.RevokeCredentialSessions("ops", "mfa_remove"); err != nil {
					t.Error(err)
				}
			}

			w := f.login("192.0.2.81:1000", url.Values{"token": {mfaOpsToken}, "code": {f.code(secret)}})
			requireLoginRefused(t, w, "Invalid token or code")
			if n := f.sessionsOf("ops"); n != 0 {
				t.Fatalf("%d sessions left for the removed enrollment", n)
			}
			for _, e := range auditActions(t, f.s) {
				if e.Action == "login" {
					t.Fatalf("refused login audited: %+v", e)
				}
			}
		})
	}
}

func TestLoginReplaceRaceRefusesOldFactor(t *testing.T) {
	f := newMFAServer(t, true)
	secret := f.enroll("ops")
	f.s.loginSessionHook = func() {
		p, err := f.m.Begin("ops", true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.m.Confirm(p.ID, f.code(p.Secret)); err != nil {
			t.Fatal(err)
		}
		if _, err = f.s.RevokeCredentialSessions("ops", "mfa_enroll"); err != nil {
			t.Fatal(err)
		}
	}
	w := f.login("192.0.2.81:1000", url.Values{"token": {mfaOpsToken}, "code": {f.code(secret)}})
	if sessionCookie(w) != "" {
		t.Fatal("login issued a cookie after the factor changed")
	}
	requireLoginRefused(t, w, "Invalid token or code")
	if f.sessionsOf("ops") != 0 {
		t.Fatal("stale login retained a session")
	}
}

func TestSessionInvalidAsSoonAsMFAChanges(t *testing.T) {
	f := newMFAServer(t, false)
	requireCookie := func(token string) string {
		t.Helper()
		w := f.login("192.0.2.82:1000", url.Values{"token": {token}})
		c := sessionCookie(w)
		if c == "" {
			t.Fatal("login did not issue a cookie")
		}
		return c
	}
	ops, spare := requireCookie(mfaOpsToken), requireCookie(mfaSpareToken)
	f.enroll("ops") // The session store has not performed the revocations yet.
	if _, ok := f.s.sessionCredential(ops, "admin", false); ok {
		t.Error("old cookie remained valid")
	}
	if _, ok := f.s.sessionCredential(spare, "admin", false); !ok {
		t.Error("unrelated credential lost its session")
	}
}

func TestEnrollmentCleanupKeepsNewlyVerifiedLogin(t *testing.T) {
	f := newMFAServer(t, false)
	before := f.login("192.0.2.83:1000", url.Values{"token": {mfaOpsToken}})
	if sessionCookie(before) == "" {
		t.Fatal("initial login failed")
	}
	secret := f.enroll("ops")
	after := f.login("192.0.2.83:1000", url.Values{"token": {mfaOpsToken}, "code": {f.code(secret)}})
	cookie := sessionCookie(after)
	if cookie == "" {
		t.Fatal("MFA login failed")
	}
	n, err := f.s.RevokeCredentialSessions("ops", "mfa_enroll")
	if err != nil || n != 1 {
		t.Fatalf("cleanup revoked %d sessions, want one: %v", n, err)
	}
	if _, ok := f.s.sessionCredential(cookie, "admin", false); !ok {
		t.Fatal("cleanup revoked the new login")
	}
}
