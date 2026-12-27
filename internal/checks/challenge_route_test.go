package checks

import (
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func TestIsHardBlockCheck(t *testing.T) {
	hardChecks := []string{
		"signature_match_realtime",
		"yara_match_realtime",
		"webshell",
		"backdoor_binary",
		"c2_connection",
		"backdoor_port",
		"htaccess_injection",
		"phishing_page",
		"spam_outbreak",
		"outgoing_mail_hold",
		"waf_attack_blocked",
	}
	for _, check := range hardChecks {
		if !isHardBlockCheck(check) {
			t.Errorf("isHardBlockCheck(%q) = false, want true", check)
		}
	}

	// modsec checks are now hard-blocked (modsec already handles the request)
	modsecChecks := []string{
		"modsec_block_escalation",
		"modsec_csm_block_escalation",
		"modsec_attack_detected",
	}
	for _, check := range modsecChecks {
		if !isHardBlockCheck(check) {
			t.Errorf("isHardBlockCheck(%q) = false, want true (modsec should be hard-blocked)", check)
		}
	}

	challengeChecks := []string{
		"wp_login_bruteforce",
		"xmlrpc_abuse",
		"ftp_bruteforce",
		"cpanel_login_realtime",
		"ip_reputation",
		"webmail_bruteforce",
	}
	for _, check := range challengeChecks {
		if isHardBlockCheck(check) {
			t.Errorf("isHardBlockCheck(%q) = true, want false (should be challenge-eligible)", check)
		}
	}
}

type mockIPList struct {
	ips           map[string]bool
	nonEscalating map[string]bool
}

func (m *mockIPList) Add(ip, reason string, dur time.Duration) {
	m.ips[ip] = true
}

func (m *mockIPList) AddNonEscalating(ip, reason string, dur time.Duration) {
	m.ips[ip] = true
	if m.nonEscalating == nil {
		m.nonEscalating = make(map[string]bool)
	}
	m.nonEscalating[ip] = true
}

func (m *mockIPList) Remove(ip string) {
	delete(m.ips, ip)
	delete(m.nonEscalating, ip)
}

func (m *mockIPList) Contains(ip string) bool {
	return m.ips[ip]
}

// LiftCentral finds nothing to lift: the mock holds only local challenges.
func (m *mockIPList) LiftCentral(string) bool { return false }
func (m *mockIPList) CentralIPs() []string    { return nil }

func TestChallengeRouteIPsDisabled(t *testing.T) {
	cfg := &config.Config{}
	cfg.Challenge.Enabled = false

	findings := []alert.Finding{{Check: "wp_login_bruteforce", SourceIP: "203.0.113.34", Message: "brute force from 203.0.113.34"}}
	actions := ChallengeRouteIPs(cfg, findings)
	if len(actions) != 0 {
		t.Error("should return nil when challenge disabled")
	}
}

func TestChallengeRouteIPsSkipsHardBlock(t *testing.T) {
	mock := &mockIPList{ips: make(map[string]bool)}
	old := challengeIPList
	SetChallengeIPList(mock)
	defer SetChallengeIPList(old)

	cfg := &config.Config{}
	cfg.Challenge.Enabled = true

	findings := []alert.Finding{
		{Check: "webshell", SourceIP: "203.0.113.34", Message: "webshell detected from 203.0.113.34"},
		{Check: "signature_match_realtime", SourceIP: "198.51.100.78", Message: "malware from 198.51.100.78"},
	}
	actions := ChallengeRouteIPs(cfg, findings)
	if len(actions) != 0 {
		t.Error("hard-block checks should not produce challenge actions")
	}
	if len(mock.ips) != 0 {
		t.Error("no IPs should be added to challenge list for hard-block checks")
	}
}

func TestChallengeRouteIPsRoutesEligible(t *testing.T) {
	mock := &mockIPList{ips: make(map[string]bool)}
	old := challengeIPList
	SetChallengeIPList(mock)
	defer SetChallengeIPList(old)

	cfg := &config.Config{}
	cfg.Challenge.Enabled = true

	findings := []alert.Finding{
		{Check: "wp_login_bruteforce", SourceIP: "203.0.113.34", Message: "brute force from 203.0.113.34"},
	}
	actions := ChallengeRouteIPs(cfg, findings)
	if len(actions) != 1 {
		t.Fatalf("expected 1 challenge action, got %d", len(actions))
	}
	if !mock.ips["203.0.113.34"] {
		t.Error("203.0.113.34 should be on challenge list")
	}
}

func TestChallengeRoute_DoesNotRouteSMTPChecks(t *testing.T) {
	for _, check := range []string{"smtp_bruteforce", "smtp_subnet_spray"} {
		if isChallengeableCheck(check) {
			t.Errorf("check %q must be hard-blocked, not challenge-routed", check)
		}
		if !isHardBlockCheck(check) {
			t.Errorf("check %q must be registered never-challenge (defense-in-depth)", check)
		}
	}
}

func TestChallengeRoute_DoesNotRouteMailChecks(t *testing.T) {
	for _, check := range []string{"mail_bruteforce", "mail_subnet_spray", "mail_account_compromised"} {
		if isChallengeableCheck(check) {
			t.Errorf("check %q must be hard-blocked, not challenge-routed", check)
		}
		if !isHardBlockCheck(check) {
			t.Errorf("check %q must be registered never-challenge (defense-in-depth)", check)
		}
	}
}

func TestChallengeRoute_DoesNotRoutePAMChecks(t *testing.T) {
	for _, check := range []string{"pam_bruteforce", "credential_stuffing"} {
		if isChallengeableCheck(check) {
			t.Errorf("check %q must be hard-blocked, not challenge-routed", check)
		}
		if !isHardBlockCheck(check) {
			t.Errorf("check %q must be registered never-challenge (defense-in-depth)", check)
		}
	}
}

// A logged-in administrator's work reaches this check too, so a browser gets
// to answer before a block.
func TestChallengeRoute_AdminPanelIsChallengedFirst(t *testing.T) {
	if !isChallengeableCheck("admin_panel_bruteforce") {
		t.Error("admin_panel_bruteforce must be challenge-routed")
	}
	if isHardBlockCheck("admin_panel_bruteforce") {
		t.Error("admin_panel_bruteforce must not be registered never-challenge")
	}
}

// http_scanner_profile carries a client IP probing public URLs over
// HTTP, so a browser can answer the challenge. Default action routes it
// to the challenge; the operator can demand a hard block instead.
func TestChallengeRoute_ScannerProfileRoutedByDefault(t *testing.T) {
	mock := &mockIPList{ips: make(map[string]bool)}
	old := challengeIPList
	SetChallengeIPList(mock)
	defer SetChallengeIPList(old)

	cfg := &config.Config{}
	cfg.Challenge.Enabled = true

	findings := []alert.Finding{
		{Check: "http_scanner_profile", SourceIP: "192.0.2.10", Message: "URL scanner profile from 192.0.2.10"},
	}
	actions := ChallengeRouteIPs(cfg, findings)
	if len(actions) != 1 {
		t.Fatalf("expected 1 challenge action, got %d", len(actions))
	}
	if !mock.ips["192.0.2.10"] {
		t.Error("192.0.2.10 should be on challenge list")
	}
}

func TestChallengeRoute_ScannerProfileBlockActionSkipsChallenge(t *testing.T) {
	mock := &mockIPList{ips: make(map[string]bool)}
	old := challengeIPList
	SetChallengeIPList(mock)
	defer SetChallengeIPList(old)

	cfg := &config.Config{}
	cfg.Challenge.Enabled = true
	cfg.AutoResponse.HTTPScannerAction = "block"

	findings := []alert.Finding{
		{Check: "http_scanner_profile", SourceIP: "192.0.2.10", Message: "URL scanner profile from 192.0.2.10"},
	}
	actions := ChallengeRouteIPs(cfg, findings)
	if len(actions) != 0 {
		t.Fatalf("block action must skip challenge routing, got %d actions", len(actions))
	}
	if mock.ips["192.0.2.10"] {
		t.Error("192.0.2.10 must not be on challenge list when action is block")
	}
}

func TestChallengeRoute_JSKeyloggerIsHardBlocked(t *testing.T) {
	if isChallengeableCheck("js_keylogger_dataflow") {
		t.Error("js_keylogger_dataflow must not be challenge-routed (hard-block only)")
	}
	if !isHardBlockCheck("js_keylogger_dataflow") {
		t.Error("js_keylogger_dataflow must be registered never-challenge")
	}
}

func TestChallengeRoute_ScannerProfileNotHardBlocked(t *testing.T) {
	if isHardBlockCheck("http_scanner_profile") {
		t.Error("http_scanner_profile must not be registered never-challenge")
	}
	if !isChallengeableCheck("http_scanner_profile") {
		t.Error("http_scanner_profile must be challenge-eligible")
	}
}

// Regression guard: routing post-auth audit events or non-browser
// protocols to the PoW challenge produces guaranteed timeout
// hard-blocks because the IP has no browser session for the gate to
// catch. Real-world fallout observed in production: legitimate
// customer cPanel logins from non-local IPs and recursive DNS resolver
// IPs both ended up in 24h temporary blocks.
func TestChallengeRoute_AuditAndNonBrowserChecksAreNotChallengeable(t *testing.T) {
	for _, check := range []string{
		"cpanel_login",
		"cpanel_login_realtime",
		"cpanel_multi_ip_login",
		"cpanel_file_upload",
		"cpanel_file_upload_realtime",
		"ftp_login",
		"ssh_login_unknown_ip",
		"webmail_login_realtime",
		"whm_password_change",
		"dns_connection",
		"user_outbound_connection",
		"api_auth_failure",
		"brute_force",
	} {
		if isChallengeableCheck(check) {
			t.Errorf("check %q must NOT be challenge-routed: no browser at the other end", check)
		}
	}
}

func TestResponseActionForCheck(t *testing.T) {
	cases := []struct {
		name          string
		check         string
		scannerAction string
		want          string
	}{
		{"challengeable defaults to challenge", "wp_login_bruteforce", "", responseChallenge},
		{"scanner profile challenges by default", "http_scanner_profile", "", responseChallenge},
		{"scanner profile blocks when configured", "http_scanner_profile", responseBlock, responseBlock},
		{"scanner action only overrides scanner check", "wp_login_bruteforce", responseBlock, responseChallenge},
		{"non-challengeable hard-blocks", "webshell", "", responseBlock},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Challenge.Enabled = true
			cfg.AutoResponse.HTTPScannerAction = tc.scannerAction
			if got := responseActionForCheck(cfg, tc.check); got != tc.want {
				t.Errorf("responseActionForCheck(%q, action=%q) = %q, want %q",
					tc.check, tc.scannerAction, got, tc.want)
			}
		})
	}
}

// A pending-claimed-bot abuse finding must be reversible: it routes to the
// challenge while challenge is enabled (a real crawler clears itself, a spoofer
// cannot) and hard-blocks only when challenge is disabled.
func TestChallengeRoute_ClaimedBotUnverifiedRoutesThenBlocks(t *testing.T) {
	if isHardBlockCheck("http_claimed_bot_unverified") {
		t.Error("http_claimed_bot_unverified must not be registered never-challenge")
	}
	if !isChallengeableCheck("http_claimed_bot_unverified") {
		t.Error("http_claimed_bot_unverified must be challenge-eligible")
	}
	enabled := &config.Config{}
	enabled.Challenge.Enabled = true
	if got := responseActionForCheck(enabled, "http_claimed_bot_unverified"); got != responseChallenge {
		t.Errorf("with challenge enabled = %q, want %q", got, responseChallenge)
	}
	disabled := &config.Config{}
	disabled.Challenge.Enabled = false
	if got := responseActionForCheck(disabled, "http_claimed_bot_unverified"); got != responseBlock {
		t.Errorf("with challenge disabled = %q, want %q", got, responseBlock)
	}
}

func TestChallengeRoute_ClaimedBotUnverifiedIsNonEscalating(t *testing.T) {
	mock := &mockIPList{ips: make(map[string]bool)}
	old := challengeIPList
	SetChallengeIPList(mock)
	defer SetChallengeIPList(old)

	cfg := &config.Config{}
	cfg.Challenge.Enabled = true

	actions := ChallengeRouteIPs(cfg, []alert.Finding{{
		Check:    "http_claimed_bot_unverified",
		Severity: alert.High,
		SourceIP: "203.0.113.47",
		Message:  "Unverified claimed bot from 203.0.113.47: request flood",
	}})
	if len(actions) != 1 {
		t.Fatalf("challenge actions = %d, want 1", len(actions))
	}
	if !mock.ips["203.0.113.47"] {
		t.Fatal("claimed bot IP was not added to challenge list")
	}
	if !mock.nonEscalating["203.0.113.47"] {
		t.Fatal("claimed bot challenge must not timeout-escalate to a hard block")
	}
}

func TestResponseActionForCheckFallsBackToBlockWhenChallengeDisabled(t *testing.T) {
	cfg := &config.Config{}
	cfg.Challenge.Enabled = false

	for _, check := range []string{"wp_login_bruteforce", "http_scanner_profile", "ip_reputation"} {
		if got := responseActionForCheck(cfg, check); got != responseBlock {
			t.Errorf("responseActionForCheck(%q) = %q, want %q", check, got, responseBlock)
		}
	}
}

// shouldSkipAutoBlockForChallenge must stay the exact inverse of a resolved
// block action: an IP is left for the challenge gate only while the finding
// resolves to "challenge".
func TestShouldSkipAutoBlockForChallengeMatchesResponseAction(t *testing.T) {
	for _, check := range []string{"wp_login_bruteforce", "http_scanner_profile", "webshell", "ip_reputation"} {
		for _, action := range []string{"", "block"} {
			for _, sev := range []alert.Severity{alert.Warning, alert.High, alert.Critical} {
				cfg := &config.Config{}
				cfg.Challenge.Enabled = true
				cfg.AutoResponse.HTTPScannerAction = action
				f := alert.Finding{Check: check, Severity: sev}
				wantSkip := responseActionForFinding(cfg, f) == responseChallenge
				if got := shouldSkipAutoBlockForChallenge(cfg, f); got != wantSkip {
					t.Errorf("shouldSkipAutoBlockForChallenge(%q, action=%q, sev=%v) = %v, want %v",
						check, action, sev, got, wantSkip)
				}
			}
		}
	}
}

// Challenge routing must record a per-check metric so operators can graph how
// many IPs each detector (e.g. http_scanner_profile) sent to the challenge.
func TestChallengeRouteIPsRecordsRoutedMetric(t *testing.T) {
	cfg := &config.Config{}
	cfg.Challenge.Enabled = true

	oldList := GetChallengeIPList()
	SetChallengeIPList(&staticChallengeIPList{ips: make(map[string]bool)})
	t.Cleanup(func() { SetChallengeIPList(oldList) })

	route := func(ip string) {
		ChallengeRouteIPs(cfg, []alert.Finding{{
			Check:    "http_scanner_profile",
			Severity: alert.High,
			SourceIP: ip,
			Message:  "URL scanner profile from " + ip,
		}})
	}

	route("203.0.113.50") // first route registers the metric and increments it
	before := challengeRoutedMetric.With("http_scanner_profile").Value()
	route("203.0.113.51") // a distinct IP is not deduplicated by the challenge list
	after := challengeRoutedMetric.With("http_scanner_profile").Value()

	if after != before+1 {
		t.Errorf("csm_challenge_routed_total{check=http_scanner_profile} delta = %v, want 1", after-before)
	}
}
