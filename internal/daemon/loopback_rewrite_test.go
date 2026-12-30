package daemon

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
)

func TestRewrittenLoopbackIsNotALocalPeer(t *testing.T) {
	resetAccessLogTrackerState()
	t.Cleanup(resetAccessLogTrackerState)
	cfg := &config.Config{}
	setHAProxyRewrite(t, "accept-proxy")
	line := haproxyEntry("haproxy.service", "0", "syslog", "127.0.0.2", "POST /wp-login.php")
	got := haproxyFindings(t, cfg, line, accessLogWPLoginThreshold)
	if len(got) != 1 || got[0].Observation.Producer != string(checkpolicy.ProducerHAProxyRewritten) || got[0].SourceIP != "" {
		t.Error("expected an unattributed alert for rewritten HAProxy loopback")
	}

	prev := checks.CurrentHTTPRewrite()
	t.Cleanup(func() { checks.SetHTTPRewrite(prev) })
	checks.SetHTTPRewrite(checks.HTTPRewrite{State: checks.RewriteActive, Format: true})
	for range accessLogWPLoginThreshold {
		got = parseAccessLogBruteForce(`127.0.0.2 - - [09/Nov/2026:12:00:00 +0000] "POST /wp-login.php HTTP/1.1" 200 123 "-" "agent"`, cfg)
	}
	if len(got) != 1 || got[0].SourceIP != "" || got[0].Attribution.Valid() || strings.Contains(got[0].Details, "127.0.0.2") {
		t.Error("expected an unattributed alert for rewritten access log loopback")
	}
	resetModSecCounters()
	t.Cleanup(resetModSecCounters)
	got = parseModSecLogLineDeduped(`[client 127.0.0.2] ModSecurity: Access denied with code 403, [id "942100"]`, cfg)
	if len(got) != 1 || got[0].SourceIP != "" || got[0].Attribution.Valid() || strings.Contains(got[0].Details, "127.0.0.2") {
		t.Error("expected an unattributed alert for rewritten ModSecurity loopback")
	}
	if _, ok := modsecBlockCount.Load("127.0.0.2"); ok {
		t.Error("recorded an escalation against loopback")
	}
	checks.SetHTTPRewrite(checks.HTTPRewrite{State: checks.RewriteUnknown})
	if got := parseModSecLogLine(`[client ::1] ModSecurity: Access denied with code 403, [id "942100"]`, cfg); len(got) != 1 || got[0].SourceIP != "" {
		t.Error("unknown rewrite treated as direct")
	}
}
