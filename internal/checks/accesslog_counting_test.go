package checks

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func newDomlogStatsAt(at time.Time) *domlogStats {
	return newDomlogStatsWithClock(func() time.Time { return at })
}

func TestDomlogCountsClientFieldsWithoutChangingFraming(t *testing.T) {
	for name, fields := range map[string]struct {
		user, referer, ua, extra string
	}{
		"username timestamp":   {user: "[01/Jan/2000:00:00:00 +0000]", referer: "-", ua: "Mozilla"},
		"username brackets":    {user: "a[1]", referer: "-", ua: "Mozilla"},
		"quoted referer":       {user: "-", referer: `https://example.com/\"`, ua: "Mozilla"},
		"quoted UA":            {user: "-", referer: "-", ua: `agent \"quoted\"`},
		"UA address text":      {user: "-", referer: "-", ua: `agent \" \"127.0.0.1\"`},
		"referer address text": {user: "-", referer: `https://example.com/\" \"127.0.0.1\"`, ua: "Mozilla"},
		"later address field":  {user: "-", referer: "-", ua: "Mozilla", extra: ` "127.0.0.1"`},
		"quoted extension":     {user: "-", referer: "-", ua: "Mozilla", extra: ` "client \"text\""`},
	} {
		t.Run(name, func(t *testing.T) {
			line := fmt.Sprintf(`192.0.2.85 - %s [02/Oct/2026:12:00:00 +0000] "POST /wp-login.php HTTP/1.1" 401 10 "%s" "%s" "203.0.113.7"%s`, fields.user, fields.referer, fields.ua, fields.extra)
			cfg := &config.Config{}
			cfg.WebServer.TrustedProxies = []string{"192.0.2.85"}
			for _, central := range []bool{true, false} {
				rec, ok := parseAccessLogRecord(line)
				if !ok {
					t.Fatal("valid log line was rejected")
				}
				rec.Central = central
				stats := newDomlogStatsAt(time.Date(2026, 10, 2, 12, 0, 30, 0, time.UTC))
				stats.scan(rec, cfg, nopBotClassifier{})
				if stats.wpLogin["203.0.113.7"] != 1 || stats.httpReqs["203.0.113.7"] != 1 {
					t.Fatalf("central=%v: got logins=%v requests=%v, want one of each for 203.0.113.7", central, stats.wpLogin, stats.httpReqs)
				}
			}
		})
	}
}

func TestDomlogFreshnessDuringScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stats := newDomlogStats()
		const ip = "192.0.2.19"
		var offset int64
		feed := func(at time.Time, request string) {
			line := fmt.Sprintf(`%s - - [%s] "%s HTTP/1.1" 200 10 "-" "Mozilla"`, ip, at.Format("02/Jan/2006:15:04:05 -0700"), request)
			rec, ok := parseDomlogScanRecord(line)
			if !ok {
				t.Fatal("valid log line was rejected")
			}
			rec.ref = syslogRecord{text: line, offset: offset, stream: alert.FileStream(1, 2)}
			offset += int64(len(line)) + 1
			stats.scan(rec, nil, nopBotClassifier{})
		}
		const elapsed = 3 * time.Second
		cutoff := time.Now().Add(elapsed - admission.RootFreshness)
		for i := 0; i < wpLoginThreshold; i++ {
			feed(cutoff.Add(-time.Minute), "POST /wp-login.php")
			feed(cutoff, "GET /?author=1")
		}
		time.Sleep(elapsed)
		feed(time.Now(), "POST /wp-login.php")

		findings := stats.emitLegacy(nil)
		for _, f := range findings {
			if f.Check == "wp_user_enumeration" {
				t.Error("enumeration evidence expired during the scan")
			}
		}
		f := oneScanFinding(t, findings, "wp_login_bruteforce")
		if !f.Observation.ObservedAt.Equal(time.Now()) || !strings.HasSuffix(f.Message, fmt.Sprintf(": %d attempts", wpLoginThreshold+1)) {
			t.Errorf("got %q observed at %v, want the whole count observed at %v", f.Message, f.Observation.ObservedAt, time.Now())
		}
	})
}

// Only the forwarded field names the client of a trusted proxy's request;
// later extensions are client text. Without a usable forwarded field the
// request counts against nobody, never against the proxy (L6).
func TestDomlogExtensionAttributionUsesOnlyTheForwardedField(t *testing.T) {
	for _, tc := range []struct {
		extra, want string
	}{
		{` "203.0.113.7" "127.0.0.1"`, "203.0.113.7"},
		{` "-" "127.0.0.1"`, ""},
		{` "client text" "127.0.0.1"`, ""},
		{` "example.com:443" "203.0.113.7" "127.0.0.1"`, "203.0.113.7"},
		{` "127.0.0.1, invalid"`, ""},
	} {
		t.Run(tc.extra, func(t *testing.T) {
			line := `192.0.2.85 - - [02/Oct/2026:12:00:00 +0000] "POST /wp-login.php HTTP/1.1" 401 10 "-" "Mozilla"` + tc.extra
			rec, ok := parseAccessLogRecord(line)
			if !ok {
				t.Fatal("valid log line was rejected")
			}
			cfg := &config.Config{}
			cfg.WebServer.TrustedProxies = []string{"192.0.2.85"}
			stats := newDomlogStatsAt(time.Date(2026, 10, 2, 12, 0, 30, 0, time.UTC))
			stats.scan(rec, cfg, nopBotClassifier{})
			if tc.want == "" {
				if len(stats.wpLogin) != 0 || len(stats.httpReqs) != 0 {
					t.Fatalf("got logins=%v requests=%v, want none", stats.wpLogin, stats.httpReqs)
				}
				return
			}
			if stats.wpLogin[tc.want] != 1 || stats.httpReqs[tc.want] != 1 {
				t.Fatalf("got logins=%v requests=%v, want one of each for %s", stats.wpLogin, stats.httpReqs, tc.want)
			}
		})
	}
}

// Admission refuses a response whose newest evidence is older than
// admission.RootFreshness. An address whose newest counted line in a quiet
// site's tail is that old gets no login, XML-RPC or user-enumeration
// finding; one recent line keeps the whole count.
func TestDomlogLoginFindingsNeedEvidenceRecentEnoughToAnswer(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	stats := newDomlogStatsAt(now)
	cfg := &config.Config{}
	cfg.Thresholds.XMLRPCThreshold = xmlrpcThreshold
	var offset int64
	feed := func(ip string, at time.Time, request string) {
		line := fmt.Sprintf(`%s - - [%s] "%s HTTP/1.1" 200 10 "-" "Mozilla"`, ip, at.Format("02/Jan/2006:15:04:05 -0700"), request)
		rec, ok := parseAccessLogRecord(line)
		if !ok {
			t.Fatalf("valid log line was rejected: %s", line)
		}
		rec.ref = syslogRecord{text: line, offset: offset, stream: alert.FileStream(1, 2)}
		offset += int64(len(line)) + 1
		stats.scan(rec, cfg, nopBotClassifier{})
	}
	requests := []string{"POST /wp-login.php", "POST /xmlrpc.php", "GET /?author=1"}
	old := now.Add(-admission.RootFreshness - time.Minute)
	attempts := xmlrpcThreshold
	for i := 0; i < attempts; i++ {
		for _, request := range requests {
			feed("203.0.113.7", old, request)
			feed("203.0.113.8", old, request)
		}
	}
	for _, request := range requests {
		feed("203.0.113.8", now.Add(-admission.RootFreshness+time.Minute), request)
	}
	got := map[string]bool{}
	for _, f := range stats.emitLegacy(cfg) {
		got[f.Check+" "+f.SourceIP] = true
		if f.SourceIP == "203.0.113.8" && !strings.Contains(f.Message, fmt.Sprint(attempts+1)) {
			t.Errorf("%s lost the older lines from its count: %s", f.Check, f.Message)
		}
	}
	for _, check := range []string{"wp_login_bruteforce", "xmlrpc_abuse", "wp_user_enumeration"} {
		if got[check+" 203.0.113.7"] {
			t.Errorf("%s raised for an address whose newest line is too old to answer", check)
		}
		if !got[check+" 203.0.113.8"] {
			t.Errorf("%s missing for an address with a recent line", check)
		}
	}
}
