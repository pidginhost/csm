package challenge

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func servedChallenge(t *testing.T, s *Server, ip string) url.Values {
	t.Helper()
	r := httptest.NewRequest("GET", "/challenge", nil)
	r.RemoteAddr = ip + ":1"
	w := httptest.NewRecorder()
	s.handleChallenge(w, r)
	pick := func(name string) string {
		m := regexp.MustCompile(`var ` + name + ` = "([^"]+)"`).FindStringSubmatch(w.Body.String())
		if m == nil {
			t.Fatalf("no %s in the page (%d)", name, w.Code)
		}
		return m[1]
	}
	return url.Values{"nonce": {pick("nonce")}, "token": {pick("token")}, "solution": {"0"}}
}

func submitChallenge(s *Server, ip string, form url.Values) int {
	r := httptest.NewRequest("POST", "/challenge/verify", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = ip + ":1"
	w := httptest.NewRecorder()
	s.handleVerify(w, r)
	return w.Code
}

func TestSpentChallengeStaysSpent(t *testing.T) {
	const ip = "192.0.2.44"
	t.Run("after the nonce memory", func(t *testing.T) {
		s, list := newTestServer(t, baseCfg())
		list.Add(ip, "test", time.Hour)
		form := servedChallenge(t, s, ip)
		if code := submitChallenge(s, ip, form); code != http.StatusOK {
			t.Fatalf("first pass = %d", code)
		}
		s.verifiedMu.Lock()
		for k := range s.verified {
			s.verified[k] = time.Now().Add(-4*time.Hour - time.Minute)
		}
		s.verifiedMu.Unlock()
		s.started = s.started.Add(-4*time.Hour - time.Minute)
		s.CleanExpired()
		list.Add(ip, "test", time.Hour)
		if code := submitChallenge(s, ip, form); code != http.StatusForbidden || !list.Contains(ip) {
			t.Fatalf("replay after 4h = %d, still listed %v; want 403, true", code, list.Contains(ip))
		}
	})
	t.Run("after a restart", func(t *testing.T) {
		s, list := newTestServer(t, baseCfg())
		list.Add(ip, "test", time.Hour)
		form := servedChallenge(t, s, ip)
		if code := submitChallenge(s, ip, form); code != http.StatusOK {
			t.Fatalf("first pass = %d", code)
		}
		s2, list2 := newTestServer(t, baseCfg())
		list2.Add(ip, "test", time.Hour)
		if code := submitChallenge(s2, ip, form); code != http.StatusForbidden || !list2.Contains(ip) {
			t.Fatalf("replay after restart = %d, still listed %v; want 403, true", code, list2.Contains(ip))
		}
	})
}

// A page left open for an hour, across an epoch boundary included, still
// passes; one older than the nonce memory does not.
func TestChallengeTokenAge(t *testing.T) {
	const ip = "192.0.2.45"
	for _, tc := range []struct {
		uptime, age time.Duration
		want        int
	}{
		{0, time.Hour, http.StatusOK},
		{tokenEpoch - time.Minute, tokenEpoch, http.StatusOK},
		{0, 2 * tokenEpoch, http.StatusForbidden},
		{tokenEpoch - time.Minute, 2 * tokenEpoch, http.StatusForbidden},
	} {
		s, list := newTestServer(t, baseCfg())
		s.started = s.started.Add(-tc.uptime)
		list.Add(ip, "test", time.Hour)
		form := servedChallenge(t, s, ip)
		s.started = s.started.Add(-tc.age)
		if code := submitChallenge(s, ip, form); code != tc.want {
			t.Errorf("token issued %s after start and %s old = %d, want %d", tc.uptime, tc.age, code, tc.want)
		}
	}
}
