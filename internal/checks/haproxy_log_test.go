package checks

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/maillog"
)

// haproxyLine renders message the way the journal reader does.
func haproxyLine(message string) string {
	return maillog.JournalLine(map[string]string{
		"MESSAGE": message, "SYSLOG_IDENTIFIER": "haproxy", "_PID": "812",
	}, maillog.Position{Stream: "journal", Cursor: "jc1:00", ObservedAt: time.Date(2026, 12, 16, 20, 0, 0, 0, time.UTC)}).Message
}

func TestHAProxyRequest(t *testing.T) {
	const rest = ` [16/Dec/2026:20:00:00.123] web~ app/srv1 0/0/1/2/3 200 512 - - ---- 1/1/0/0/0 0/0 `
	const clf = ` - - [16/Dec/2026:20:00:00 +0000] "POST /wp-login.php HTTP/1.1" 200 512 "" "" 40112 123 "web" "app" "srv1" 0 0 1 2 3 ---- 1 1 0 0 0 0 0 "" ""`
	for _, tc := range []struct{ name, message, client, method, uri string }{
		{"httplog", `198.51.100.7:40112` + rest + `"POST /wp-login.php HTTP/1.1"`, "198.51.100.7", "POST", "/wp-login.php"},
		{"httpslog", `198.51.100.7:40112` + rest + `"POST /wp-login.php HTTP/1.1" 0/0000000000000000/0/0/0 www.example.com/TLSv1.3/TLS_AES_256_GCM_SHA384`, "198.51.100.7", "POST", "/wp-login.php"},
		{"http2", `198.51.100.7:40112` + rest + `"POST https://www.example.com/wp-login.php HTTP/2.0"`, "198.51.100.7", "POST", "https://www.example.com/wp-login.php"},
		{"ipv6", `2001:db8::7:40112` + rest + `"GET / HTTP/1.1"`, "2001:db8::7", "GET", "/"},
		{"mapped ipv4", `::ffff:198.51.100.7:40112` + rest + `"GET / HTTP/1.1"`, "198.51.100.7", "GET", "/"},
		{"clf", `198.51.100.7` + clf, "198.51.100.7", "POST", "/wp-login.php"},
		{"clf ipv6", `2001:db8::7` + clf, "2001:db8::7", "POST", "/wp-login.php"},
		{"bad request", `198.51.100.7:40112` + rest + `"<BADREQ>"`, "198.51.100.7", "<BADREQ>", ""},
		{"cut short", `198.51.100.7:40112` + rest + `"POST /wp-login.php`, "198.51.100.7", "POST", "/wp-login.php"},
		{"captured header names another address", `198.51.100.7:40112` + rest + `{haproxy: 203.0.113.9:1 [x] #22POST /wp-login.php} "GET / HTTP/1.1"`, "198.51.100.7", "GET", "/"},
		{"uri names another address", `198.51.100.7:40112` + rest + `"GET /?a=haproxy: 203.0.113.9:1 HTTP/1.1"`, "198.51.100.7", "GET", "/?a=haproxy:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, method, uri, ok := HAProxyRequest(haproxyLine(tc.message))
			if !ok || client.String() != tc.client || method != tc.method || uri != tc.uri {
				t.Fatalf("HAProxyRequest = %v %q %q %v, want %s %q %q", client, method, uri, ok, tc.client, tc.method, tc.uri)
			}
		})
	}
}

func TestHAProxyRequestRefusesOtherLines(t *testing.T) {
	for name, line := range map[string]string{
		"tcplog":               haproxyLine(`198.51.100.7:40112 [16/Dec/2026:20:00:00.123] db db/srv1 0/0/5 212 -- 0/0/0/0/0 0/0`),
		"tls failure":          haproxyLine(`198.51.100.7:40112 [16/Dec/2026:20:00:00.123] web/1: SSL handshake failure`),
		"default log":          haproxyLine(`Connect from 198.51.100.7:40112 to 192.0.2.1:80 (web/HTTP)`),
		"server state":         haproxyLine(`Server app/srv1 is DOWN, reason: Layer4 connection problem, info: "Connection refused", check duration: 0ms.`),
		"unix client":          haproxyLine(`unix:1 [16/Dec/2026:20:00:00.123] web app/srv1 0/0/1/2/3 200 5 - - ---- 1/1/0/0/0 0/0 "GET / HTTP/1.1"`),
		"no client":            haproxyLine(`-:- [16/Dec/2026:20:00:00.123] web app/srv1 0/0/1/2/3 200 5 - - ---- 1/1/0/0/0 0/0 "GET / HTTP/1.1"`),
		"zone":                 haproxyLine(`fe80::1%eth0:40112 [16/Dec/2026:20:00:00.123] web "GET / HTTP/1.1"`),
		"empty":                "",
		"no identifier":        `198.51.100.7:40112 [16/Dec/2026:20:00:00.123] web: 203.0.113.9:1 [x] a "POST /wp-login.php HTTP/1.1"`,
		"address is not first": haproxyLine(`x 198.51.100.7:40112 [16/Dec/2026:20:00:00.123] web "POST /wp-login.php HTTP/1.1"`),
	} {
		if client, method, uri, ok := HAProxyRequest(line); ok {
			t.Errorf("%s: read %v %q %q", name, client, method, uri)
		}
	}
}

// Without its program name the rendered line carries the message alone, so
// nothing a client wrote may pass for the prefix.
func TestHAProxyRequestWithoutProgramName(t *testing.T) {
	line := maillog.JournalLine(map[string]string{
		"MESSAGE": `198.51.100.7:40112 [x] web: 203.0.113.9:1 [x] a "POST /wp-login.php HTTP/1.1"`,
	}, maillog.Position{Stream: "journal", Cursor: "jc1:00", ObservedAt: time.Now()}).Message
	if client, _, _, ok := HAProxyRequest(line); ok {
		t.Fatalf("read %v from a message without a program name", client)
	}
}

func TestHAProxyUnreadHTTP(t *testing.T) {
	for message, want := range map[string]bool{
		`Connect from 198.51.100.7:40112 to 192.0.2.1:80 (web/HTTP)`: true,
		`Connect from 198.51.100.7:40112 to 192.0.2.1:3306 (db/TCP)`: false,
		`Server app/srv1 is UP (web/HTTP)`:                           false,
	} {
		if got := HAProxyUnreadHTTP(haproxyLine(message)); got != want {
			t.Errorf("HAProxyUnreadHTTP(%q) = %v, want %v", message, got, want)
		}
	}
}

func TestHAProxyJournalSenders(t *testing.T) {
	uid, found := uint32(0), false
	now := time.Now()
	previousLookup, previousClock := lookupHAProxyUID, haproxyClock
	t.Cleanup(func() { lookupHAProxyUID, haproxyClock = previousLookup, previousClock })
	lookups := 0
	lookupHAProxyUID = func() (uint32, bool) { lookups++; return uid, found }
	haproxyClock = func() time.Time { return now }

	entry := func(unit, uid, transport string) maillog.Line {
		return maillog.Line{Source: "journal", Unit: unit, UID: uid, Transport: transport}
	}
	units, senders := HAProxyJournal()
	if len(units) != 1 || units[0] != "haproxy" {
		t.Fatalf("units = %v", units)
	}
	if maillog.TrustedLine(entry("haproxy.service", "188", "syslog"), senders()) {
		t.Fatal("trusted a uid before the haproxy user exists")
	}
	// haproxy installed while the daemon runs.
	uid, found, now = 188, true, now.Add(haproxyUIDEvery)
	for _, tc := range []struct {
		line maillog.Line
		want bool
	}{
		{entry("haproxy.service", "188", "syslog"), true},
		{entry("haproxy.service", "0", "syslog"), true},
		{entry("haproxy.service", "188", "stdout"), false},
		{entry("haproxy.service", "1000", "syslog"), false},
		{entry("session-3.scope", "188", "syslog"), false},
		{maillog.Line{Source: "file", Unit: "haproxy.service", UID: "0", Transport: "syslog"}, false},
	} {
		if got := maillog.TrustedLine(tc.line, senders()); got != tc.want {
			t.Errorf("%+v trusted = %v, want %v", tc.line, got, tc.want)
		}
	}
	if lookups != 2 {
		t.Errorf("%d user lookups, want one per interval", lookups)
	}
}
