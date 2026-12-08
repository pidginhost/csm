package webui

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func (f *mfaServer) serve(method, path, bearer, remote string) *httptest.ResponseRecorder {
	f.t.Helper()
	// The event stream never ends for an accepted token; bound it.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req := httptest.NewRequest(method, path, nil).WithContext(ctx)
	req.RemoteAddr = remote
	req.Header.Set("Authorization", "Bearer "+bearer)
	w := httptest.NewRecorder()
	f.s.httpSrv.Handler.ServeHTTP(w, req)
	return w
}

func TestBearerRefusedForEnrolled(t *testing.T) {
	f := newMFAServer(t, false)
	f.enroll("ops")
	if _, _, err := f.s.sessions.Create("spare", "spare-credential", "", "192.0.2.90", "test", f.s.sessionNow()); err != nil {
		t.Fatal(err)
	}

	routes := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/status"},   // read
		{http.MethodGet, "/api/v1/sessions"}, // admin
		{http.MethodGet, "/api/v1/events"},
		{http.MethodDelete, "/api/v1/sessions"}, // session revoke
	}
	for i, rt := range routes {
		enrolled := f.serve(rt.method, rt.path, mfaOpsToken, fmt.Sprintf("198.51.100.%d:4000", i+1))
		unknown := f.serve(rt.method, rt.path, mfaUnknownToken, fmt.Sprintf("203.0.113.%d:4000", i+1))
		if unknown.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s with an unknown token = %d, want 401", rt.method, rt.path, unknown.Code)
		}
		if enrolled.Code != unknown.Code || enrolled.Body.String() != unknown.Body.String() {
			t.Errorf("%s %s with an enrolled token = %d %q, want %d %q like an unknown token",
				rt.method, rt.path, enrolled.Code, enrolled.Body.String(), unknown.Code, unknown.Body.String())
		}
	}
	if n := f.sessionsOf("spare"); n != 1 {
		t.Fatalf("an enrolled bearer revoked sessions: %d left, want 1", n)
	}

	// Enrolled bearers are guesses for the per-client budget, a second
	// enrolled credential included.
	f.enroll("spare")
	const client = "192.0.2.91:5000"
	for i := 0; i < credentialAttemptsPerMinute; i++ {
		tok := mfaOpsToken
		if i%2 == 1 {
			tok = mfaSpareToken
		}
		if w := f.serve(http.MethodGet, "/api/v1/status", tok, client); w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401", i+1, w.Code)
		}
	}
	if w := f.serve(http.MethodGet, "/api/v1/status", mfaReaderToken, client); w.Code != http.StatusTooManyRequests {
		t.Fatalf("after %d enrolled bearers the client got %d, want 429", credentialAttemptsPerMinute, w.Code)
	}
}

func TestUnenrolledAdminBearerStillWorksWithRequireMFA(t *testing.T) {
	f := newMFAServer(t, true)
	f.enroll("ops")

	if w := f.serve(http.MethodGet, "/api/v1/sessions", mfaSpareToken, "192.0.2.100:4000"); w.Code != http.StatusOK {
		t.Fatalf("unenrolled admin bearer on an admin route = %d %s", w.Code, w.Body.String())
	}
	if w := f.serve(http.MethodGet, "/api/v1/status", mfaReaderToken, "192.0.2.100:4000"); w.Code != http.StatusOK {
		t.Fatalf("read bearer = %d %s", w.Code, w.Body.String())
	}
}

func TestBearerRefusalLoggedOncePerMinute(t *testing.T) {
	f := newMFAServer(t, false)
	f.enroll("ops")
	now := time.Now()
	f.s.sessionNow = func() time.Time { return now }

	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	line := `webui: bearer refused: credential "ops" is browser-only (MFA)`

	f.serve(http.MethodGet, "/api/v1/status", mfaOpsToken, "192.0.2.110:4000")
	f.serve(http.MethodGet, "/api/v1/sessions", mfaOpsToken, "192.0.2.110:4000")
	if n := strings.Count(buf.String(), line); n != 1 {
		t.Fatalf("refusal logged %d times in a minute, want 1:\n%s", n, buf.String())
	}
	now = now.Add(time.Minute + time.Second)
	f.serve(http.MethodGet, "/api/v1/status", mfaOpsToken, "192.0.2.110:4000")
	if n := strings.Count(buf.String(), line); n != 2 {
		t.Fatalf("refusal logged %d times after a minute, want 2:\n%s", n, buf.String())
	}
}
