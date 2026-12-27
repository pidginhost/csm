package checks

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRequestPathsNameScript(t *testing.T) {
	for uri, want := range map[string]bool{
		"/wp-login.php":                 true,
		"/blog/wp-login.php/x?a=1":      true,
		"/wp-login.ph%70":               true,
		"/%77p-login%2Ephp?x=%zz":       true,
		"/wp-login.ph%70/%zz":           true,
		"/wp-login.ph%2570":             false,
		"/?next=wp-login.ph%70":         false,
		"/wp-login.html":                false,
		"/%zz/wp-logi":                  false,
		"/shop/100%25-cotton/?ref=mail": false,
	} {
		if got := PathsNameScript(RequestPaths(uri), "wp-login.php"); got != want {
			t.Errorf("script named by %q: %v, want %v", uri, got, want)
		}
	}
}

// Encoding or padding the path must not hide a flood from the scheduled scan.
func TestDomlogScanCountsEncodedLoginAndXMLRPC(t *testing.T) {
	for request, check := range map[string]string{
		"/wp-login.ph%70": "wp_login_bruteforce",
		"/" + strings.Repeat("a", accessLogURILimit) + "/../wp-login.ph%70": "wp_login_bruteforce",
		"/xmlrpc%2ephp": "xmlrpc_abuse",
	} {
		stats := newDomlogStats()
		for range xmlrpcThreshold {
			line := fmt.Sprintf(`192.0.2.19 - - [%s] "POST %s HTTP/1.1" 200 10 "-" "Mozilla"`, time.Now().Format("02/Jan/2006:15:04:05 -0700"), request)
			rec, ok := parseDomlogScanRecord(line)
			if !ok {
				t.Fatal("valid log line was rejected")
			}
			stats.scan(rec, nil, nopBotClassifier{})
		}
		findings := stats.emitLegacy(nil)
		if len(findings) != 1 || findings[0].Check != check {
			t.Errorf("%.40s: findings = %+v, want %s", request, findings, check)
		}
	}
}
