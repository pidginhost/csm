package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/maillog"
)

func TestHAProxyDoctorChecks(t *testing.T) {
	now := time.Date(2026, 12, 16, 20, 0, 0, 0, time.UTC)
	entry := func(age time.Duration, message string) maillog.Line {
		return maillog.JournalLine(map[string]string{"MESSAGE": message, "SYSLOG_IDENTIFIER": "haproxy", "_PID": "8"},
			maillog.Position{Stream: "journal", Cursor: "jc1:00", ObservedAt: now.Add(-age)})
	}
	request := `198.51.100.7:40112 [16/Dec/2026:20:00:00.123] web app/srv1 0/0/1/2/3 200 5 - - ---- 1/1/0/0/0 0/0 "GET / HTTP/1.1"`
	plain := "Connect from 198.51.100.7:40112 to 192.0.2.1:80 (shop/HTTP)"
	tcp := "Connect from 198.51.100.7:40112 to 192.0.2.1:3306 (db/TCP)"
	packaged := checks.HAProxyHost{Running: true, Configs: []string{"/etc/haproxy/haproxy.cfg"}}
	good := haproxyView{host: packaged, journal: true, lines: []maillog.Line{entry(time.Minute, request)}}
	with := func(change func(*haproxyView)) haproxyView {
		v := good
		change(&v)
		return v
	}
	for _, tc := range []struct {
		name, status, message string
		view                  haproxyView
	}{
		{"read", "ok", "reads haproxy's requests", good},
		{"tcp next to http", "ok", "reads haproxy's requests", with(func(v *haproxyView) {
			v.lines = append(v.lines, entry(0, tcp))
		})},
		{"container", "warn", "outside haproxy.service", haproxyView{host: checks.HAProxyHost{Outside: true}, journal: true}},
		{"container next to the service", "warn", "outside haproxy.service", with(func(v *haproxyView) { v.host.Outside = true })},
		{"no journal", "warn", "does not go through journald", with(func(v *haproxyView) { v.journal, v.lines = false, nil })},
		{"unreadable journal", "warn", "permission denied", with(func(v *haproxyView) { v.lines, v.err = nil, errors.New("permission denied") })},
		{"nothing logged", "warn", "no haproxy entry", with(func(v *haproxyView) { v.lines = nil })},
		{"nothing since the configuration changed", "warn", "no haproxy entry", with(func(v *haproxyView) { v.changed = now.Add(-time.Second) })},
		{"no request", "warn", "no HTTP request", with(func(v *haproxyView) { v.lines = []maillog.Line{entry(0, tcp)} })},
		{"frontend without httplog", "warn", "without its request", with(func(v *haproxyView) { v.lines = append(v.lines, entry(0, plain)) })},
		{"fixed frontend", "ok", "reads haproxy's requests", with(func(v *haproxyView) {
			v.changed = now.Add(-2 * time.Minute)
			v.lines = append([]maillog.Line{entry(time.Hour, plain)}, v.lines...)
		})},
		{"dropped entries", "warn", "dropped", with(func(v *haproxyView) { v.dropped = true })},
		{"rewritten", "warn", "accept-proxy in /etc/haproxy/haproxy.cfg:9", with(func(v *haproxyView) {
			v.host.Rewrite = "accept-proxy in /etc/haproxy/haproxy.cfg:9"
		})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := haproxyDoctorChecks(tc.view)
			if len(got) != 1 || got[0].Status != tc.status || !strings.Contains(got[0].Message, tc.message) {
				t.Fatalf("got %+v, want %s %q", got, tc.status, tc.message)
			}
			if (got[0].Fix != "") != (tc.status == "warn") {
				t.Fatalf("fix %q for status %s", got[0].Fix, tc.status)
			}
		})
	}
	if got := haproxyDoctorChecks(haproxyView{journal: true}); len(got) != 0 {
		t.Fatalf("a host without haproxy: %+v", got)
	}
}

func TestHAProxyDroppedEntries(t *testing.T) {
	now := time.Now()
	entry := func(transport, message string, age time.Duration) maillog.Line {
		return maillog.JournalLine(map[string]string{"MESSAGE": message, "SYSLOG_IDENTIFIER": "systemd-journald", "_PID": "1", "_TRANSPORT": transport},
			maillog.Position{Stream: "journal", Cursor: "jc1:00", ObservedAt: now.Add(-age)})
	}
	for _, tc := range []struct {
		line maillog.Line
		want bool
	}{
		{entry("driver", "Suppressed 812 messages from haproxy.service", time.Hour), true},
		{entry("driver", "Suppressed 812 messages from /system.slice/haproxy.service", time.Hour), true},
		{entry("driver", "Suppressed 812 messages from nginx.service", time.Hour), false},
		{entry("driver", "Suppressed 812 messages from haproxy.service", 25*time.Hour), false},
		{entry("syslog", "Suppressed 812 messages from haproxy.service", time.Hour), false},
	} {
		if got := haproxyEntriesDropped([]maillog.Line{tc.line}, now); got != tc.want {
			t.Errorf("%s %q: %v, want %v", tc.line.Transport, tc.line.Message, got, tc.want)
		}
	}
}

func TestAccessLogDoctorChecks(t *testing.T) {
	combined := `198.51.100.7 - - [16/Dec/2026:20:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "-"` + "\n"
	haproxyFile := `Dec 16 20:00:00 lb haproxy[8]: 198.51.100.7:40112 [16/Dec/2026:20:00:00.123] web app/srv1 0/0/1/2/3 200 5 - - ---- 1/1/0/0/0 0/0 "GET / HTTP/1.1"` + "\n"
	for _, tc := range []struct{ name, body, status, message string }{
		{"combined", combined, "ok", "reads requests"},
		{"one readable line", strings.Repeat("garbage\n", 5) + combined, "ok", "reads requests"},
		{"empty", "", "ok", "is empty"},
		{"haproxy's file", strings.Repeat(haproxyFile, 500), "warn", "no request"},
		{"virtual host first", "www.example.com:443 " + combined, "warn", "no request"},
		{"json", `{"remote_addr":"198.51.100.7","request":"GET / HTTP/1.1"}` + "\n", "warn", "no request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "access.log")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			got := accessLogDoctorChecks(path)
			if len(got) != 1 || got[0].Status != tc.status || !strings.Contains(got[0].Message, tc.message) || !strings.Contains(got[0].Message, path) {
				t.Fatalf("got %+v, want %s %q", got, tc.status, tc.message)
			}
		})
	}
	if got := accessLogDoctorChecks(""); len(got) != 0 {
		t.Fatalf("no access log watched: %+v", got)
	}
	if got := accessLogDoctorChecks(filepath.Join(t.TempDir(), "gone")); len(got) != 1 || got[0].Status != "warn" {
		t.Fatalf("unreadable log: %+v", got)
	}
}
