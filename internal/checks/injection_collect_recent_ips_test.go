package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// writeMockLog stores `content` at path `name` inside a temp dir and
// returns a mockOS that serves that path by name. All other paths resolve
// to ErrNotExist.
func writeMockLog(t *testing.T, path, content string) *mockOS {
	t.Helper()
	return writeMockLogs(t, map[string]string{path: content})
}

func writeMockLogs(t *testing.T, logs map[string]string) *mockOS {
	t.Helper()
	tmp := t.TempDir()
	files := make(map[string]string, len(logs))
	for path, content := range logs {
		name := strings.NewReplacer("/", "_").Replace(strings.TrimPrefix(path, "/"))
		f := filepath.Join(tmp, name)
		if err := os.WriteFile(f, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		files[path] = f
	}
	return &mockOS{
		open: func(name string) (*os.File, error) {
			if f, ok := files[name]; ok {
				return os.Open(f)
			}
			return nil, os.ErrNotExist
		},
		stat: func(name string) (os.FileInfo, error) {
			if f, ok := files[name]; ok {
				return os.Stat(f)
			}
			return nil, os.ErrNotExist
		},
	}
}

func TestCollectRecentIPsSSHLogins(t *testing.T) {
	content := recentStamp(time.Stamp) + " host sshd[1]: Accepted publickey for root from 203.0.113.5 port 22 ssh2\n" +
		recentStamp(time.Stamp) + " host sshd[2]: Failed password for root from 198.51.100.7 port 22 ssh2\n"
	withMockOS(t, writeMockLogs(t, map[string]string{
		"/var/log/auth.log": content,
		"/var/log/secure":   content,
	}))
	ips := collectRecentIPs(&config.Config{})
	if src, ok := ips["203.0.113.5"]; !ok || src != "SSH login" {
		t.Errorf("expected Accepted IP with source=SSH login, got %v", ips)
	}
	if _, has := ips["198.51.100.7"]; has {
		t.Errorf("Failed-password line should not contribute (only Accepted), got %v", ips)
	}
}

func TestCollectRecentIPsEximSMTPAuthFailure(t *testing.T) {
	// cPanel hosts always check exim_mainlog, even before the file exists.
	forceCPanelPlatform(t)
	// The connecting client is the bracketed address inside the H= field.
	content := recentStamp(time.DateTime) + " H=client [198.51.100.9]:1234 F=<spam@x> rejected RCPT <victim@host>: relay not permitted\n" +
		recentStamp(time.DateTime) + " dovecot_login authenticator failed for (client) [203.0.113.50]:2222: 535 Incorrect authentication data (set_id=bad)\n"
	withMockOS(t, writeMockLog(t, "/var/log/exim_mainlog", content))
	ips := collectRecentIPs(&config.Config{})
	if src := ips["198.51.100.9"]; src != "SMTP auth failure" {
		t.Errorf("expected SMTP auth failure source for rejected-RCPT, got %q (full map %v)", src, ips)
	}
	if src := ips["203.0.113.50"]; src != "SMTP auth failure" {
		t.Errorf("expected SMTP auth failure source, got %q (full map %v)", src, ips)
	}
}

func TestCollectRecentIPsDovecotAuthFailure(t *testing.T) {
	content := recentStamp(time.Stamp) + " host dovecot: imap-login: Aborted login (auth failed, 1 attempts in 3 secs): " +
		"user=<alice@x>, method=PLAIN, rip=198.51.100.99, lip=10.0.0.1\n"
	withMockOS(t, writeMockLog(t, "/custom/mail.log", content))
	cfg := &config.Config{}
	cfg.MailLogs.Source = "file"
	cfg.MailLogs.File = "/custom/mail.log"
	ips := collectRecentIPs(cfg)
	if src := ips["198.51.100.99"]; src != "Dovecot IMAP/POP3 auth failure" {
		t.Errorf("expected Dovecot auth-failure source, got %q (full map %v)", src, ips)
	}
}

func TestCollectRecentIPsSkipsLocalhostAndEmptyIPs(t *testing.T) {
	content := recentStamp(time.Stamp) + " host sshd[1]: Accepted publickey for root from 127.0.0.1 port 22 ssh2\n" +
		recentStamp(time.Stamp) + " host sshd[2]: Accepted publickey for root from ::1 port 22 ssh2\n"
	withMockOS(t, writeMockLogs(t, map[string]string{
		"/var/log/auth.log": content,
		"/var/log/secure":   content,
	}))
	ips := collectRecentIPs(&config.Config{})
	if _, ok := ips["127.0.0.1"]; ok {
		t.Errorf("localhost should be skipped, got %v", ips)
	}
	if _, ok := ips["::1"]; ok {
		t.Errorf("IPv6 localhost should be skipped, got %v", ips)
	}
}

func TestCollectRecentIPsSkipsInfraIPs(t *testing.T) {
	content := recentStamp(time.Stamp) + " host sshd[1]: Accepted publickey for root from 192.168.1.5 port 22 ssh2\n" +
		recentStamp(time.Stamp) + " host sshd[2]: Accepted publickey for root from 203.0.113.99 port 22 ssh2\n"
	withMockOS(t, writeMockLogs(t, map[string]string{
		"/var/log/auth.log": content,
		"/var/log/secure":   content,
	}))
	ips := collectRecentIPs(&config.Config{InfraIPs: []string{"192.168.1.0/24"}})
	if _, ok := ips["192.168.1.5"]; ok {
		t.Errorf("infra-range IP should be skipped, got %v", ips)
	}
	if _, ok := ips["203.0.113.99"]; !ok {
		t.Errorf("non-infra IP should be kept, got %v", ips)
	}
}

func TestCollectRecentIPsWebAccessLogPreferred(t *testing.T) {
	// Web access logs come from platform.Detect().AccessLogPaths; declare the
	// path the test serves so detection points the check at it.
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	platform.SetOverrides(platform.Overrides{AccessLogPaths: []string{"/usr/local/apache/logs/access_log"}})
	// Apache access log with a real Combined Log Format line.
	content := "203.0.113.42 - - [" + recentStamp(accessLogStamp) + "] \"GET /index.php HTTP/1.1\" 200 1234 \"-\" \"-\"\n"
	withMockOS(t, writeMockLog(t, "/usr/local/apache/logs/access_log", content))
	ips := collectRecentIPs(&config.Config{})
	if src := ips["203.0.113.42"]; src != "HTTP request" {
		t.Errorf("expected HTTP request source, got %q (full map %v)", src, ips)
	}
}

func TestCollectRecentIPsScansEveryWebAccessLogCandidate(t *testing.T) {
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	platform.SetOverrides(platform.Overrides{
		AccessLogPaths: []string{
			"/var/log/apache2/access.log",
			"/var/log/apache2/other_vhosts_access.log",
		},
	})

	withMockOS(t, writeMockLogs(t, map[string]string{
		"/var/log/apache2/access.log":              "192.0.2.10 - - [" + recentStamp(accessLogStamp) + "] \"GET /server-status HTTP/1.1\" 200 1234 \"-\" \"-\"\n",
		"/var/log/apache2/other_vhosts_access.log": "203.0.113.42 - - [" + recentStamp(accessLogStamp) + "] \"GET /index.php HTTP/1.1\" 200 1234 \"-\" \"-\"\n",
	}))

	ips := collectRecentIPs(&config.Config{})
	if src := ips["192.0.2.10"]; src != "HTTP request" {
		t.Errorf("expected first access-log IP with source HTTP request, got %q (full map %v)", src, ips)
	}
	if src := ips["203.0.113.42"]; src != "HTTP request" {
		t.Errorf("expected second access-log IP with source HTTP request, got %q (full map %v)", src, ips)
	}
}

func TestCollectRecentIPsClassifiesWHMAccessAsCPanelSource(t *testing.T) {
	panel := platform.PanelCPanel
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	platform.SetOverrides(platform.Overrides{
		Panel:          &panel,
		AccessLogPaths: []string{"/usr/local/cpanel/logs/access_log"},
	})

	at := time.Now().Add(-time.Minute).Truncate(time.Second)
	content := sightingLines("203.0.113.88", at)["cPanel access"] + "\n"
	withMockOS(t, writeMockLog(t, reputationWHMAccessLog, content))

	ips, records, _ := collectRecentSightings(context.Background(), &config.Config{}, time.Now())
	if got := records["203.0.113.88"].at; !got.Equal(at) {
		t.Errorf("cPanel sighting at %v, want %v", got, at)
	}
	if src := ips["203.0.113.88"]; src != "cPanel/WHM access" {
		t.Errorf("expected cPanel/WHM access source, got %q (full map %v)", src, ips)
	}
}

func TestCollectRecentIPsEximSMTPAuthFailureOnNonCPanelWhenLogExists(t *testing.T) {
	panel := platform.PanelNone
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	platform.SetOverrides(platform.Overrides{Panel: &panel})

	content := recentStamp(time.DateTime) + " H=client [198.51.100.20]:1234 F=<spam@x> rejected RCPT <victim@host>: relay not permitted\n"
	withMockOS(t, writeMockLog(t, "/var/log/exim_mainlog", content))

	ips := collectRecentIPs(&config.Config{})
	if src := ips["198.51.100.20"]; src != "SMTP auth failure" {
		t.Errorf("expected non-cPanel exim auth failure source, got %q (full map %v)", src, ips)
	}
}

func TestCollectRecentIPsDedupesAcrossSources(t *testing.T) {
	// Same IP appears in SSH and cPanel logs. cpsrvd wrote its log; any local
	// user can write the auth log file, so cPanel must win regardless of
	// collection order.
	forceCPanelPlatform(t)
	const ip = "203.0.113.77"
	now := time.Now()
	panelAt := now.Add(-time.Hour).Truncate(time.Second)
	login := sshAt(now.Add(-time.Minute), ip) + "\n"
	withMockOS(t, writeMockLogs(t, map[string]string{
		"/var/log/auth.log":    login,
		"/var/log/secure":      login,
		reputationWHMAccessLog: sightingLines(ip, panelAt)["cPanel access"] + "\n",
	}))
	ips, records, _ := collectRecentSightings(context.Background(), &config.Config{}, now)
	if got := records[ip].at; !got.Equal(panelAt) {
		t.Errorf("winning sighting at %v, want cPanel access at %v", got, panelAt)
	}
	if src := ips[ip]; src != "cPanel/WHM access" {
		t.Errorf("trusted cPanel access should win, got %q (full map %v)", src, ips)
	}
}

// --- firstField (no existing test) ------------------------------------

func TestFirstField(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"203.0.113.5 - - [" + recentStamp(accessLogStamp) + "] \"GET /\"", "203.0.113.5"},
		{"2001:db8::1 rest of line", "2001:db8::1"},
		{"not-an-ip first field here", ""},
		{"", ""},
		{"   ", ""},
	}
	for _, c := range cases {
		if got := firstField(c.in); got != c.want {
			t.Errorf("firstField(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
