//go:build linux

package daemon

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

func TestCredentialLogsUnderAnyKitNameAreReported(t *testing.T) {
	const site = "/home/alice/public_html/"
	logins := strings.Repeat("alice@example.com:Dummy1pass<br>\n", 12)
	contacts := "<table>\n" + strings.Repeat("<tr><td>Alice</td><td>alice@example.com</td></tr>\n", 40) + "</table>\n"
	const perl = "#!/usr/bin/perl\nuse CGI; my $c = param('cmd'); print `$c`; sys" + "tem($c); read(STDIN, $b, $ENV{CONTENT_LENGTH});\n"
	for _, tc := range []struct {
		name, content string
		want          []string
	}{
		{"results.html", logins, []string{"credential_log_realtime"}},
		{"results.html", strings.Repeat("alice@example.com:Dummy1pass<br>", 12), []string{"credential_log_realtime"}},
		{"RESULTS.HTML", logins, []string{"credential_log_realtime"}},
		{"victims.htm", logins, []string{"credential_log_realtime"}},
		{"stolen-2026.dat", logins, []string{"credential_log_realtime"}},
		{"victims", logins, []string{"credential_log_realtime"}},
		{"results.txt", strings.Repeat("alice@example.com|Dummy1pass\n", 3), []string{"credential_log_realtime"}},
		{"data.csv", strings.Repeat("\"alice@example.com\",\"Dummy1pass\"\n", 5), []string{"credential_log_realtime"}},
		// The other checks of the same file still run.
		{"results.html", phishingBody, []string{"phishing_realtime"}},
		{"result.png", string(testPNG(t)) + remoteFetchPayload, []string{"php_in_image_realtime"}},
		{"creds.pl", perl, []string{"cgi_backdoor_realtime"}},
		// Ordinary content under such a name.
		{"exam-results.html", contacts, nil},
		{"exam-results.html", strings.Repeat("Alice: alice@example.com<br>", 40), nil},
		{"results.html", "<html><body>ok</body></html>", nil},
		{"search-results.js", strings.Repeat("/** @param {string} a */\n", 30), nil},
		{"search-results.css", strings.Repeat("@media (max-width:1px) { a { top:0 } }\n", 30), nil},
		{"exam-results.csv", strings.Repeat("Alice;alice@example.com\n", 30), nil},
	} {
		got := analyzeConfigDirProbe(t, site+tc.name, tc.content, 0o644)
		if len(got) != len(tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
			continue
		}
		for _, check := range tc.want {
			if got[check] != alert.Critical {
				t.Errorf("%s: got %v, want critical %s", tc.name, got, check)
			}
		}
	}
}

func TestCredentialLogNamesOutsideSitesAreNotAnalyzed(t *testing.T) {
	fm := &FileMonitor{accountRootPatterns: []string{"/home/*"}}
	for _, path := range []string{"/var/lib/app/query-result.cache", "/home/alice/app/test-results.json"} {
		if fm.isInteresting(path) {
			t.Errorf("%s admitted for analysis", path)
		}
	}
}
