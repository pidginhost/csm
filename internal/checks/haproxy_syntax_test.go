package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/maillog"
)

func TestHAProxyConfigSyntax(t *testing.T) {
	for _, line := range []string{
		`bind :80 accept\x2dproxy`,
		`http-request "set\x2Dsrc" src`,
		"tcp-request\vconnection\fexpect-proxy\vlayer4",
		`bind :80 "accept-proxy\x00"`,
		`bind :80 "$.SECTION"`,
		`log-format "%ci:%[capture.req.hdr(0)] [%tr] %{+Q}r"`,
		`log-format "%ci:%cp%[capture.req.hdr(0)] [%tr] %{+Q}r"`,
		`log-format "%ci [%tr] %{+Q}r"`,
		`log-format "%ci:%cp - - [%trg] %{+Q}r"`,
		`bind :80 name "${OPTIONS[*]}"`,
		`log-forward collector`,
		`log-format-sd "- %[capture.req.hdr(0)]"`,
		`log-tag "edge 192.0.2.1:123"`,
		`resetenv LANG`,
		`setenv HAPROXY_HTTP_LOG_FMT "%[var(txn.ip)] - - [%trg] %r"`,
		`bind :80 "accept\x2"`,
	} {
		overrides := make(haproxyOverrides)
		got := overrides.lineRewrite(line)
		if strings.HasPrefix(line, "resetenv ") || strings.HasPrefix(line, "setenv ") {
			got = overrides.lineRewrite(`log-format "$HAPROXY_HTTP_LOG_FMT"`)
		}
		if got == "" {
			t.Errorf("unverified setting accepted: %q", line)
		}
	}
	for _, line := range []string{
		`http-request set-header X-Mode "set-src"`,
		`acl label hdr(x) -i accept-proxy`,
		`http-request set-src-port int(4000)`,
		`log-format "$HAPROXY_HTTP_LOG_FMT extra"`,
		`bind :80 name accept-proxy`,
		`http-request deny if { path '\x23' }`,
	} {
		if got := make(haproxyOverrides).lineRewrite(line); got != "" {
			t.Errorf("direct %q refused: %s", line, got)
		}
	}
}

func TestHAProxyEscapes(t *testing.T) {
	words, ok := haproxyWords(`x "\x41\n\t\r\d\#\$" '\x41' \$ \# # end`)
	if !ok || len(words) != 5 || words[1].env || words[1].text != "A\n\t\r\\d#$" || words[2].text != `\x41` || words[3].text != `\$` || words[4].text != "#" {
		t.Fatalf("got %+v ok=%v", words, ok)
	}
}

func TestHAProxyStaleConfig(t *testing.T) {
	path := haproxyConfig(t, "global\n")
	changed := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, changed, changed); err != nil {
		t.Fatal(err)
	}
	if got := DetectHAProxy(); got.Rewrite == "" {
		t.Fatal("trusted configuration edited after startup")
	}
}

func TestHAProxyIncompleteConfig(t *testing.T) {
	path := haproxyConfig(t, "global\n")
	for _, args := range [][]string{{"-f", t.TempDir()}, {"-f", path, "-f"}} {
		haproxyProcs(t, haproxyProc{10, 0, "/usr/sbin/haproxy", haproxyServiceCgroup, append([]string{"haproxy"}, args...)})
		if got := DetectHAProxy(); got.Rewrite == "" {
			t.Errorf("trusted incomplete configuration %v", args)
		}
	}
}

func TestHAProxyJournalEnvelope(t *testing.T) {
	const body = `198.51.100.7:40112 [16/Dec/2026:20:00:00.123] web app/srv1 0/0/1/2/3 200 512 - - ---- 1/1/0/0/0 0/0 "POST /wp-login.php HTTP/1.1"`
	for _, msg := range []string{body, "1 2026-12-16T20:00:00Z - edge 812 - - " + body} {
		line := strings.Replace(haproxyLine(msg), "haproxy[", "edge[", 1)
		if ip, method, path, ok := HAProxyRequest(line); !ok || ip.String() != "198.51.100.7" || method != "POST" || path != "/wp-login.php" {
			t.Errorf("request = %v %q %q %v", ip, method, path, ok)
		}
	}
	for _, line := range []string{
		"bad tag]: " + body,
		"2026-12-16T20:00:00Z edge[bad]: " + body,
		haproxyLine(`192.0.2.8:90 [time] web {text "POST /wp-login.php HTTP/1.1"} "GET / HTTP/1.1"`),
		haproxyLine(`192.0.2.8:90 [time] web "TCP " 000`),
		haproxyLine(`192.0.2.8 - - [time] "TCP " 000`),
		haproxyLine(`192.0.2.8:90 [time] web "POST`),
		haproxyLine("1 2026-12-16T20:00:00Z - edge 812 - [meta] " + body),
	} {
		if ip, method, uri, ok := HAProxyRequest(line); ok {
			t.Errorf("unexpected %v %q %q from %q", ip, method, uri, line)
		}
	}
}

func TestHAProxyWorkerIdentity(t *testing.T) {
	haproxyConfig(t, "global\n")
	host := DetectHAProxy()
	entry := func(pid string, at time.Time) maillog.Line {
		return maillog.JournalLine(map[string]string{"_PID": pid, "SYSLOG_PID": "10"}, maillog.Position{ObservedAt: at})
	}
	at := time.Now().Add(time.Minute)
	if why := host.RewriteFor(entry("10", at)); why != "" {
		t.Fatal(why)
	}
	for _, line := range []maillog.Line{entry("10", at.Add(-time.Hour)), entry("11", at), entry("", at)} {
		if host.RewriteFor(line) == "" {
			t.Error("trusted entry outside the worker lifetime")
		}
	}
	if err := os.WriteFile(filepath.Join(haproxyProcPath, "10", "stat"), []byte("10 (haproxy) S "+strings.Repeat("0 ", 18)+"6300\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if host.RewriteFor(entry("10", at)) == "" {
		t.Error("trusted a reused pid")
	}
}

func TestHAProxyRecentReload(t *testing.T) {
	path := haproxyConfig(t, "global\n")
	now := time.Now()
	changed := now.Add(-500 * time.Millisecond)
	if err := os.Chtimes(path, changed, changed); err != nil {
		t.Fatal(err)
	}
	// The process began a quarter second ago. Whole-second boot time
	// alone cannot establish that it started after the edit.
	if err := os.WriteFile(filepath.Join(haproxyProcPath, "stat"), []byte(fmt.Sprintf("btime %d\n", now.Unix()-63)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(haproxyProcPath, "uptime"), []byte("62.25 0.00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DetectHAProxy(); got.Rewrite != "" {
		t.Fatal(got.Rewrite)
	}
}

func TestHAProxyFormatEnvironment(t *testing.T) {
	for _, tc := range []struct {
		env, format string
		direct      bool
	}{
		{"resetenv LANG", "option httplog", true},
		{"resetenv LANG", `log-format "$HAPROXY_HTTP_LOG_FMT"`, false},
		{"setenv HAPROXY_HTTP_LOG_FMT custom", `log-format "$HAPROXY_HTTPS_LOG_FMT"`, true},
		{"setenv HAPROXY_HTTP_LOG_FMT custom", `log-format "${HAPROXY_HTTP_LOG_FMT}"`, false},
		{"unsetenv HAPROXY_HTTP_LOG_FMT", `log-format "$HAPROXY_HTTP_LOG_FMT"`, false},
	} {
		haproxyConfig(t, "global\n "+tc.env+"\nfrontend web\n "+tc.format+"\n")
		if got := DetectHAProxy(); (got.Rewrite == "") != tc.direct {
			t.Errorf("%s with %s: %q", tc.env, tc.format, got.Rewrite)
		}
	}
}
