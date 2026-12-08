package webui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/session"
	"github.com/pidginhost/csm/internal/webmfa"
)

type findingRecorder struct {
	mu sync.Mutex
	fs []alert.Finding
}

func (r *findingRecorder) add(f alert.Finding) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fs = append(r.fs, f)
}

func (r *findingRecorder) all() []alert.Finding {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]alert.Finding(nil), r.fs...)
}

func (r *findingRecorder) of(check string) []alert.Finding {
	var out []alert.Finding
	for _, f := range r.all() {
		if f.Check == check {
			out = append(out, f)
		}
	}
	return out
}

func recordFindings(f *mfaServer) *findingRecorder {
	rec := &findingRecorder{}
	f.s.SetFindingSink(rec.add)
	return rec
}

// mfaLogin posts one login from its own client address, so the per-client
// credential budget never decides the outcome.
func (f *mfaServer) mfaLogin(i int, token, code string) {
	f.t.Helper()
	form := url.Values{"token": {token}}
	if code != "" {
		form.Set("code", code)
	}
	if w := f.login(fmt.Sprintf("198.51.100.%d:4000", i+1), form); sessionCookie(w) != "" {
		f.t.Fatalf("login %d started a session", i+1)
	}
}

func TestWrongCodeRaisesHighOnce(t *testing.T) {
	f := newMFAServer(t, false)
	rec := recordFindings(f)
	secret := f.enroll("ops")

	for i := 0; i < 3; i++ {
		f.mfaLogin(i, mfaOpsToken, f.wrongCode(secret))
	}
	got := rec.of("webui_mfa_failed")
	if len(got) != 1 || len(rec.all()) != 1 {
		t.Fatalf("3 wrong codes raised %d webui_mfa_failed of %d findings, want exactly 1: %+v", len(got), len(rec.all()), rec.all())
	}
	fd := got[0]
	if fd.Severity != alert.High {
		t.Errorf("severity = %v, want High", fd.Severity)
	}
	if want := `Admin credential "ops" was used with a wrong MFA code`; fd.Message != want {
		t.Errorf("message = %q, want %q", fd.Message, want)
	}
	if !strings.Contains(fd.Details, "198.51.100.1") || !strings.Contains(fd.Details, "ops") {
		t.Errorf("details %q lack the client address or the credential name", fd.Details)
	}
	if fd.SourceIP != "" {
		t.Errorf("SourceIP = %q, want empty", fd.SourceIP)
	}
	if fd.Timestamp.IsZero() {
		t.Error("finding has no timestamp")
	}
	// An unknown token is not a leaked credential.
	f.mfaLogin(10, mfaUnknownToken, f.wrongCode(secret))
	if n := len(rec.all()); n != 1 {
		t.Fatalf("an unknown token raised a finding: %d findings", n)
	}
}

func TestWrongCodeDedupExpires(t *testing.T) {
	f := newMFAServer(t, false)
	rec := recordFindings(f)
	secret := f.enroll("ops")
	now := time.Now()
	f.s.sessionNow = func() time.Time { return now }

	f.mfaLogin(0, mfaOpsToken, f.wrongCode(secret))
	if got := rec.of("webui_mfa_failed"); len(got) != 1 || !got[0].Timestamp.Equal(now) {
		t.Fatalf("finding timestamp is not the server clock %v: %+v", now, got)
	}
	now = now.Add(9 * time.Minute)
	f.mfaLogin(1, mfaOpsToken, f.wrongCode(secret))
	if n := len(rec.of("webui_mfa_failed")); n != 1 {
		t.Fatalf("inside 10 minutes: %d findings, want 1", n)
	}
	now = now.Add(2 * time.Minute)
	f.mfaLogin(2, mfaOpsToken, f.wrongCode(secret))
	if n := len(rec.of("webui_mfa_failed")); n != 2 {
		t.Fatalf("after 10 minutes: %d findings, want 2", n)
	}
	// Each credential has its own window.
	spare := f.enroll("spare")
	f.mfaLogin(3, mfaSpareToken, f.wrongCode(spare))
	if n := len(rec.of("webui_mfa_failed")); n != 3 {
		t.Fatalf("a second credential was deduplicated with the first: %d findings, want 3", n)
	}
}

func TestLockoutRaisesCritical(t *testing.T) {
	f := newMFAServer(t, false)
	rec := recordFindings(f)
	secret := f.enroll("ops")

	// Four wrong codes stay under the lock.
	for i := 0; i < 4; i++ {
		f.mfaLogin(i, mfaOpsToken, f.wrongCode(secret))
	}
	if n := len(rec.of("webui_mfa_lockout")); n != 0 {
		t.Fatalf("lockout raised before the lock: %d", n)
	}
	f.mfaLogin(4, mfaOpsToken, f.wrongCode(secret))
	got := rec.of("webui_mfa_lockout")
	if len(got) != 1 {
		t.Fatalf("lock raised %d webui_mfa_lockout, want 1: %+v", len(got), rec.all())
	}
	if got[0].Severity != alert.Critical {
		t.Errorf("severity = %v, want Critical", got[0].Severity)
	}
	if !strings.Contains(got[0].Message, `"ops"`) || !strings.Contains(got[0].Details, "198.51.100.5") {
		t.Errorf("lockout finding lacks the name or address: %+v", got[0])
	}
	if got[0].SourceIP != "" {
		t.Errorf("SourceIP = %q, want empty", got[0].SourceIP)
	}
	// A locked credential, even with the right code, adds nothing.
	f.mfaLogin(5, mfaOpsToken, f.wrongCode(secret))
	f.mfaLogin(6, mfaOpsToken, f.code(secret))
	if len(rec.of("webui_mfa_lockout")) != 1 || len(rec.of("webui_mfa_failed")) != 1 {
		t.Fatalf("attempts on a locked credential raised more findings: %+v", rec.all())
	}
}

func TestEnrolledBearerRaisesHigh(t *testing.T) {
	f := newMFAServer(t, false)
	rec := recordFindings(f)
	f.enroll("ops")

	f.serve(http.MethodGet, "/api/v1/sessions", mfaOpsToken, "192.0.2.120:4000")
	got := rec.of("webui_mfa_failed")
	if len(got) != 1 || len(rec.all()) != 1 {
		t.Fatalf("one enrolled bearer request raised %d webui_mfa_failed of %d findings, want 1: %+v", len(got), len(rec.all()), rec.all())
	}
	if got[0].Severity != alert.High {
		t.Errorf("severity = %v, want High", got[0].Severity)
	}
	if want := `Admin credential "ops" requires MFA but was sent as an API token`; got[0].Message != want {
		t.Errorf("message = %q, want %q", got[0].Message, want)
	}
	if !strings.Contains(got[0].Details, "192.0.2.120") || got[0].SourceIP != "" {
		t.Errorf("address belongs in Details, not SourceIP: %+v", got[0])
	}
	f.serve(http.MethodGet, "/api/v1/status", mfaOpsToken, "192.0.2.121:4000")
	if n := len(rec.all()); n != 1 {
		t.Fatalf("a second bearer request inside 10 minutes raised more: %d findings", n)
	}
	// Unenrolled and unknown bearers raise nothing.
	f.serve(http.MethodGet, "/api/v1/status", mfaSpareToken, "192.0.2.122:4000")
	f.serve(http.MethodGet, "/api/v1/status", mfaUnknownToken, "192.0.2.123:4000")
	if n := len(rec.all()); n != 1 {
		t.Fatalf("unenrolled or unknown bearers raised findings: %d", n)
	}
}

func TestMissingCodeRaisesNothing(t *testing.T) {
	f := newMFAServer(t, false)
	rec := recordFindings(f)
	f.enroll("ops")

	for i := 0; i < 6; i++ {
		f.mfaLogin(i, mfaOpsToken, "")
	}
	if n := len(rec.all()); n != 0 {
		t.Fatalf("missing codes raised %d findings: %+v", n, rec.all())
	}
}

func TestFindingsCarryNoTokenOrCode(t *testing.T) {
	f := newMFAServer(t, false)
	rec := recordFindings(f)
	secret := f.enroll("ops")
	spare := f.enroll("spare")

	codes := make([]string, 0, 5)
	for i := 0; i < 5; i++ {
		c := f.wrongCode(secret)
		codes = append(codes, c)
		f.mfaLogin(i, mfaOpsToken, c)
		f.clk.advance(webmfa.StepSeconds * time.Second)
	}
	f.serve(http.MethodGet, "/api/v1/status", mfaSpareToken, "192.0.2.130:4000")
	all := rec.all()
	if len(all) != 3 {
		t.Fatalf("want a wrong-code, a lockout and a bearer finding, got %+v", all)
	}
	secrets := append([]string{
		mfaOpsToken, session.Hash(mfaOpsToken), string(secret), webmfa.EncodeSecret(secret),
		mfaSpareToken, session.Hash(mfaSpareToken), string(spare), webmfa.EncodeSecret(spare),
	}, codes...)
	for _, fd := range all {
		// The timestamp is digits the codes could collide with by chance.
		fd.Timestamp = time.Time{}
		raw, err := json.Marshal(fd)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw) + fd.Context + fd.DedupKey
		for _, s := range secrets {
			if strings.Contains(text, s) {
				t.Errorf("%s finding carries %q: %s", fd.Check, s, text)
			}
		}
	}
}

func TestNoFindingSinkDropsSilently(t *testing.T) {
	f := newMFAServer(t, false)
	secret := f.enroll("ops")
	f.mfaLogin(0, mfaOpsToken, f.wrongCode(secret))
	if w := f.serve(http.MethodGet, "/api/v1/status", mfaOpsToken, "192.0.2.140:4000"); w.Code != http.StatusUnauthorized {
		t.Fatalf("enrolled bearer without a sink = %d, want 401", w.Code)
	}
}

func TestFailClosedManagerRaisesNoBearerFinding(t *testing.T) {
	f := newMFAServer(t, false)
	rec := recordFindings(f)
	m, err := webmfa.New(failingMFAStore{}, f.clk.now)
	if err == nil {
		t.Fatal("load error not returned")
	}
	f.s.SetMFA(m)

	if w := f.serve(http.MethodGet, "/api/v1/sessions", mfaOpsToken, "192.0.2.150:4000"); w.Code != http.StatusUnauthorized {
		t.Fatalf("admin bearer on a fail-closed manager = %d, want 401", w.Code)
	}
	if n := len(rec.all()); n != 0 {
		t.Fatalf("a store fault raised %d bearer findings: %+v", n, rec.all())
	}
	if w := f.serve(http.MethodGet, "/api/v1/status", mfaReaderToken, "192.0.2.151:4000"); w.Code != http.StatusOK {
		t.Fatalf("read bearer on a fail-closed manager = %d %s, want 200", w.Code, w.Body.String())
	}
	f.mfaLogin(0, mfaOpsToken, "123456")
	if n := len(rec.all()); n != 0 {
		t.Fatalf("a store fault raised %d findings: %+v", n, rec.all())
	}
}

func TestDoubleSubmitRaisesNothing(t *testing.T) {
	f := newMFAServer(t, false)
	rec := recordFindings(f)
	secret := f.enroll("ops")
	form := url.Values{"token": {mfaOpsToken}, "code": {f.code(secret)}}

	if w := f.login("192.0.2.160:4000", form); sessionCookie(w) == "" {
		t.Fatalf("first submit started no session: %d", w.Code)
	}
	if w := f.login("192.0.2.160:4000", form); sessionCookie(w) != "" {
		t.Fatal("second submit of the same code started a session")
	}
	if n := f.sessionsOf("ops"); n != 1 {
		t.Fatalf("%d sessions, want 1", n)
	}
	if n := len(rec.all()); n != 0 {
		t.Fatalf("a double submit raised %d findings: %+v", n, rec.all())
	}
}

func TestReplayLockoutRaisesCriticalOnly(t *testing.T) {
	f := newMFAServer(t, false)
	rec := recordFindings(f)
	secret := f.enroll("ops")
	code := f.code(secret)
	if w := f.login("192.0.2.170:4000", url.Values{"token": {mfaOpsToken}, "code": {code}}); sessionCookie(w) == "" {
		t.Fatalf("first login started no session: %d", w.Code)
	}
	for i := 0; i < 5; i++ {
		f.mfaLogin(20+i, mfaOpsToken, code)
	}
	if n := len(rec.of("webui_mfa_failed")); n != 0 {
		t.Fatalf("replays raised %d webui_mfa_failed, want 0", n)
	}
	if n := len(rec.of("webui_mfa_lockout")); n != 1 {
		t.Fatalf("a lock from replays raised %d webui_mfa_lockout, want 1: %+v", n, rec.all())
	}
}
