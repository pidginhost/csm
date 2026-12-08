package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	"gopkg.in/yaml.v3"
)

func TestLoadDefaults(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "csm-config-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	_, err = tmpFile.WriteString("hostname: test\n")
	if err != nil {
		t.Fatal(err)
	}
	tmpFile.Close()

	cfg, err := Load(tmpFile.Name())
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.Hostname != "test" {
		t.Errorf("hostname = %q, want 'test'", cfg.Hostname)
	}
	if cfg.Thresholds.MailQueueWarn != 500 {
		t.Errorf("mail_queue_warn = %d, want 500", cfg.Thresholds.MailQueueWarn)
	}
	if cfg.Thresholds.DeepScanIntervalMin != 60 {
		t.Errorf("deep_scan_interval = %d, want 60", cfg.Thresholds.DeepScanIntervalMin)
	}
	if cfg.Thresholds.ExposedFileScanDepth != 2 {
		t.Errorf("exposed_file_scan_depth = %d, want 2", cfg.Thresholds.ExposedFileScanDepth)
	}
	if cfg.Thresholds.DomlogMaxFiles != 1000 {
		t.Errorf("domlog_max_files = %d, want 1000", cfg.Thresholds.DomlogMaxFiles)
	}
	if cfg.Thresholds.FTPFailWindowMin != 30 {
		t.Errorf("ftp_fail_window_min = %d, want 30", cfg.Thresholds.FTPFailWindowMin)
	}
	if cfg.Thresholds.AccountScanMaxFiles != 10000 {
		t.Errorf("account_scan_max_files = %d, want 10000", cfg.Thresholds.AccountScanMaxFiles)
	}
	if cfg.Thresholds.CrontabBase64BlobMaxBytes != 16384 {
		t.Errorf("crontab_base64_blob_max_bytes = %d, want 16384", cfg.Thresholds.CrontabBase64BlobMaxBytes)
	}
	if cfg.Thresholds.DomlogTailLines != 500 {
		t.Errorf("domlog_tail_lines = %d, want 500", cfg.Thresholds.DomlogTailLines)
	}
	if cfg.Thresholds.DomlogMaxAgeMin != 30 {
		t.Errorf("domlog_max_age_min = %d, want 30", cfg.Thresholds.DomlogMaxAgeMin)
	}
	if cfg.Thresholds.MailLogTailLines != 500 {
		t.Errorf("mail_log_tail_lines = %d, want 500", cfg.Thresholds.MailLogTailLines)
	}
	if cfg.Thresholds.SyslogMessagesTailLines != 200 {
		t.Errorf("syslog_messages_tail_lines = %d, want 200", cfg.Thresholds.SyslogMessagesTailLines)
	}
	if cfg.Thresholds.CredStuffingDistinctAccounts != 5 {
		t.Errorf("cred_stuffing_distinct_accounts = %d, want 5", cfg.Thresholds.CredStuffingDistinctAccounts)
	}
	if cfg.Thresholds.HTTPFloodWindowMin != 5 {
		t.Errorf("http_flood_window_min = %d, want 5", cfg.Thresholds.HTTPFloodWindowMin)
	}
	if cfg.Thresholds.HTTPFloodThreshold != 0 {
		t.Errorf("http_flood_threshold = %d, want 0 (disabled by default)", cfg.Thresholds.HTTPFloodThreshold)
	}
	if cfg.Thresholds.HTTPUASpoofThreshold != 30 {
		t.Errorf("http_ua_spoof_threshold = %d, want 30", cfg.Thresholds.HTTPUASpoofThreshold)
	}
	if cfg.Thresholds.HTTPDistributedMinIPs != 0 {
		t.Errorf("http_distributed_min_ips = %d, want 0 (disabled when unset)", cfg.Thresholds.HTTPDistributedMinIPs)
	}
	if cfg.Thresholds.HTTPScannerMinRequests != 0 {
		t.Errorf("http_scanner_min_requests = %d, want 0 (disabled by default)", cfg.Thresholds.HTTPScannerMinRequests)
	}
	if cfg.Thresholds.HTTPScannerErrorPct != 90 {
		t.Errorf("http_scanner_error_pct = %d, want 90", cfg.Thresholds.HTTPScannerErrorPct)
	}
	if cfg.Thresholds.HTTPScannerMinDistinctPaths != 10 {
		t.Errorf("http_scanner_min_distinct_paths = %d, want 10", cfg.Thresholds.HTTPScannerMinDistinctPaths)
	}
	if !reflect.DeepEqual(cfg.Thresholds.HTTPScannerStatusCodes, []int{404, 403}) {
		t.Errorf("http_scanner_status_codes = %v, want [404 403]", cfg.Thresholds.HTTPScannerStatusCodes)
	}
	if cfg.AutoResponse.HTTPScannerAction != "challenge" {
		t.Errorf("auto_response.http_scanner_action = %q, want 'challenge'", cfg.AutoResponse.HTTPScannerAction)
	}
	if cfg.AutoResponse.MailAuthRecovery.DownGrace != "10m" {
		t.Errorf("auto_response.mail_auth_recovery.down_grace = %q, want 10m", cfg.AutoResponse.MailAuthRecovery.DownGrace)
	}
	if cfg.AutoResponse.MailAuthRecovery.MaxRestartsPerHour != 3 {
		t.Errorf("auto_response.mail_auth_recovery.max_restarts_per_hour = %d, want 3", cfg.AutoResponse.MailAuthRecovery.MaxRestartsPerHour)
	}
	if cfg.AutoResponse.MailAuthRecovery.RestartCommand != "/usr/local/cpanel/scripts/restartsrv_dovecot" {
		t.Errorf("auto_response.mail_auth_recovery.restart_command = %q, want cPanel restartsrv_dovecot", cfg.AutoResponse.MailAuthRecovery.RestartCommand)
	}
	if cfg.Alerts.MaxPerHour != 30 {
		t.Errorf("max_per_hour = %d, want 30", cfg.Alerts.MaxPerHour)
	}
	if cfg.StatePath != "/var/lib/csm/state" {
		t.Errorf("state_path = %q, want '/var/lib/csm/state'", cfg.StatePath)
	}
	// Challenge listener defaults to loopback so a fresh install never
	// exposes the PoW listener to the public internet without an
	// operator's deliberate opt-in via listen_addr: 0.0.0.0.
	if cfg.Challenge.ListenAddr != "127.0.0.1" {
		t.Errorf("challenge.listen_addr = %q, want '127.0.0.1'", cfg.Challenge.ListenAddr)
	}
	if cfg.Challenge.ListenPort != 8439 {
		t.Errorf("challenge.listen_port = %d, want 8439", cfg.Challenge.ListenPort)
	}
}

func TestLoadPreservesInvalidExposedFileScanDepthForValidation(t *testing.T) {
	cfg, err := LoadBytes([]byte("hostname: test\nthresholds:\n  exposed_file_scan_depth: -1\n"))
	if err != nil {
		t.Fatalf("LoadBytes failed: %v", err)
	}
	if cfg.Thresholds.ExposedFileScanDepth != -1 {
		t.Fatalf("exposed_file_scan_depth = %d, want invalid value preserved", cfg.Thresholds.ExposedFileScanDepth)
	}
	if !hasResult(Validate(cfg), "error", "thresholds.exposed_file_scan_depth") {
		t.Fatal("negative exposed_file_scan_depth must fail validation")
	}
}

func TestPHPRelayFanoutDistinctRecipientsDefaultAndExplicitZero(t *testing.T) {
	cfg, err := LoadBytes([]byte(""))
	if err != nil {
		t.Fatalf("LoadBytes default: %v", err)
	}
	if got := cfg.EmailProtection.PHPRelay.FanoutDistinctRecipients; got != 5 {
		t.Fatalf("default fanout_distinct_recipients = %d, want 5", got)
	}

	cfg, err = LoadBytes([]byte(`
email_protection:
  php_relay:
    fanout_distinct_recipients: 0
`))
	if err != nil {
		t.Fatalf("LoadBytes explicit zero: %v", err)
	}
	if got := cfg.EmailProtection.PHPRelay.FanoutDistinctRecipients; got != 0 {
		t.Fatalf("explicit fanout_distinct_recipients = %d, want 0", got)
	}
}

func TestApplyDefaults_PHPRelayIPRecipientSpread(t *testing.T) {
	cfg, err := LoadBytes([]byte(""))
	if err != nil {
		t.Fatalf("LoadBytes default: %v", err)
	}
	if got := cfg.EmailProtection.PHPRelay.IPRecipientSpread; got != 5 {
		t.Fatalf("default ip_recipient_spread = %d, want 5", got)
	}

	cfg, err = LoadBytes([]byte(`
email_protection:
  php_relay:
    ip_recipient_spread: 0
`))
	if err != nil {
		t.Fatalf("LoadBytes explicit zero: %v", err)
	}
	if got := cfg.EmailProtection.PHPRelay.IPRecipientSpread; got != 0 {
		t.Fatalf("explicit ip_recipient_spread = %d, want 0", got)
	}
}

func TestApplyDefaults_PHPRelayIPRecipientMode(t *testing.T) {
	cfg, err := LoadBytes([]byte(""))
	if err != nil {
		t.Fatalf("LoadBytes default: %v", err)
	}
	if got := cfg.EmailProtection.PHPRelay.IPRecipientMode; got != "observe" {
		t.Fatalf("default ip_recipient_mode = %q, want observe", got)
	}
	cfg, err = LoadBytes([]byte("email_protection:\n  php_relay:\n    ip_recipient_mode: enforce\n"))
	if err != nil {
		t.Fatalf("LoadBytes enforce: %v", err)
	}
	if got := cfg.EmailProtection.PHPRelay.IPRecipientMode; got != "enforce" {
		t.Fatalf("explicit ip_recipient_mode = %q, want enforce", got)
	}
}

func TestApplyDefaults_PHPRelayIPRecipientSpreadBlankUsesDefault(t *testing.T) {
	for name, value := range map[string]string{
		"empty": "",
		"tilde": " ~",
		"null":  " null",
	} {
		cfg, err := LoadBytes([]byte("email_protection:\n  php_relay:\n    ip_recipient_spread:" + value + "\n"))
		if err != nil {
			t.Fatalf("%s: LoadBytes: %v", name, err)
		}
		if got := cfg.EmailProtection.PHPRelay.IPRecipientSpread; got != 5 {
			t.Errorf("%s: blank ip_recipient_spread = %d, want default 5", name, got)
		}
	}
}

func TestApplyDefaults_PHPRelayIPRecipientWindowHours(t *testing.T) {
	for name, data := range map[string]string{
		"unset": "",
		"zero":  "email_protection:\n  php_relay:\n    ip_recipient_window_hours: 0\n",
	} {
		cfg, err := LoadBytes([]byte(data))
		if err != nil {
			t.Fatalf("%s: LoadBytes: %v", name, err)
		}
		if got := cfg.EmailProtection.PHPRelay.IPRecipientWindowHours; got != 24 {
			t.Errorf("%s: ip_recipient_window_hours = %d, want 24", name, got)
		}
	}
}

func TestChallengeListenAddrHonorsOperatorOverride(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "csm-config-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()
	_, err = tmpFile.WriteString("challenge:\n  listen_addr: 0.0.0.0\n")
	if err != nil {
		t.Fatal(err)
	}
	tmpFile.Close()

	cfg, err := Load(tmpFile.Name())
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Challenge.ListenAddr != "0.0.0.0" {
		t.Errorf("operator override lost; got %q want 0.0.0.0", cfg.Challenge.ListenAddr)
	}
}

func TestDomlogMaxAgeMinHonorsOperatorOverride(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "csm-config-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()
	_, err = tmpFile.WriteString("thresholds:\n  domlog_max_age_min: 90\n")
	if err != nil {
		t.Fatal(err)
	}
	if closeErr := tmpFile.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}

	cfg, err := Load(tmpFile.Name())
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Thresholds.DomlogMaxAgeMin != 90 {
		t.Errorf("domlog_max_age_min override = %d, want 90", cfg.Thresholds.DomlogMaxAgeMin)
	}
}

func TestIncidentAutoCloseDefaultThresholdsUseIncidentKinds(t *testing.T) {
	got := defaultIncidentAutoCloseThresholds()
	want := map[string]time.Duration{
		"mailbox_takeover":       24 * time.Hour,
		"mailbox_bruteforce":     24 * time.Hour,
		"credential_spray":       24 * time.Hour,
		"web_account_compromise": 7 * 24 * time.Hour,
		"web_attack":             24 * time.Hour,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("defaultIncidentAutoCloseThresholds = %#v, want %#v", got, want)
	}
	if _, ok := got["pam_failure"]; ok {
		t.Fatal("default thresholds must not include check name pam_failure")
	}
	if _, ok := got["wp_login_bruteforce"]; ok {
		t.Fatal("default thresholds must not include check name wp_login_bruteforce")
	}
	if _, ok := got["host_takeover"]; ok {
		t.Fatal("default thresholds must not auto-close host_takeover")
	}
}

func TestPackagedDefaultAutoCloseIncludesAttackerKindThresholds(t *testing.T) {
	data, err := os.ReadFile("../../build/packaging/csm.yaml.default")
	if err != nil {
		t.Skipf("packaged default config not readable from this layout: %v", err)
	}
	assertAutoCloseAttackerKindThresholds(t, data, "packaged default")
}

func TestProductionReferenceAutoCloseIncludesAttackerKindThresholds(t *testing.T) {
	data, err := os.ReadFile("../../configs/csm.yaml.production.example")
	if err != nil {
		t.Skipf("production reference config not readable from this layout: %v", err)
	}
	assertAutoCloseAttackerKindThresholds(t, data, "production reference")
}

func assertAutoCloseAttackerKindThresholds(t *testing.T, data []byte, label string) {
	t.Helper()

	cfg, err := LoadBytes(data)
	if err != nil {
		t.Fatalf("LoadBytes %s: %v", label, err)
	}
	for kind, want := range map[string]time.Duration{
		"mailbox_bruteforce": 24 * time.Hour,
		"web_attack":         24 * time.Hour,
	} {
		if got := cfg.IncidentsAutoCloseThresholds()[kind]; got != want {
			t.Fatalf("%s %s auto-close = %v, want %v", label, kind, got, want)
		}
	}

	var raw struct {
		Incidents struct {
			AutoClose struct {
				ByKind map[string]string `yaml:"by_kind"`
			} `yaml:"auto_close"`
		} `yaml:"incidents"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatalf("yaml.Unmarshal %s: %v", label, err)
	}
	for _, kind := range []string{"mailbox_bruteforce", "web_attack"} {
		if raw.Incidents.AutoClose.ByKind[kind] != "24h" {
			t.Fatalf("%s missing incidents.auto_close.by_kind.%s: 24h", label, kind)
		}
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name      string
		cfg       Config
		wantError int
	}{
		{
			name: "empty hostname",
			cfg: func() Config {
				c := Config{Hostname: ""}
				c.Alerts.MaxPerHour = 10
				return c
			}(),
			wantError: 1, // hostname; no alert method only warns
		},
		{
			name: "placeholder hostname",
			cfg: func() Config {
				c := Config{Hostname: "SET_HOSTNAME_HERE"}
				c.Alerts.MaxPerHour = 10
				return c
			}(),
			wantError: 1,
		},
		{
			name: "email enabled no recipients",
			cfg: func() Config {
				c := Config{Hostname: "test"}
				c.Alerts.Email.Enabled = true
				c.Alerts.Email.SMTP = "localhost:25"
				c.Alerts.Email.From = "csm@test.com"
				c.Alerts.MaxPerHour = 10
				return c
			}(),
			wantError: 1,
		},
		{
			name: "webhook enabled no URL",
			cfg: func() Config {
				c := Config{Hostname: "test"}
				c.Alerts.Webhook.Enabled = true
				c.Alerts.MaxPerHour = 10
				return c
			}(),
			wantError: 1,
		},
		{
			name: "valid config",
			cfg: func() Config {
				c := Config{Hostname: "test"}
				c.Alerts.Email.Enabled = true
				c.Alerts.Email.To = []string{"admin@test.com"}
				c.Alerts.Email.SMTP = "localhost:25"
				c.Alerts.Email.From = "csm@test.com"
				c.Alerts.MaxPerHour = 10
				return c
			}(),
			wantError: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results := Validate(&tt.cfg)
			errors := 0
			for _, r := range results {
				if r.Level == "error" {
					errors++
				}
			}
			if errors != tt.wantError {
				t.Errorf("Validate() returned %d errors, want %d: %v", errors, tt.wantError, results)
			}
		})
	}
}

func TestIntegrityImmutableDefaultsTrueWhenAbsent(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want bool
	}{
		{name: "absent-integrity-block", yaml: "hostname: test\n", want: true},
		{name: "integrity-without-immutable", yaml: "integrity:\n  binary_hash: \"abc\"\n", want: true},
		{name: "explicit-false", yaml: "integrity:\n  immutable: false\n", want: false},
		{name: "explicit-true", yaml: "integrity:\n  immutable: true\n", want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte(tc.yaml))
			if err != nil {
				t.Fatalf("LoadBytes: %v", err)
			}
			if cfg.Integrity.Immutable != tc.want {
				t.Errorf("Integrity.Immutable = %t, want %t", cfg.Integrity.Immutable, tc.want)
			}
		})
	}
}

func TestLoadInvalidYAML(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "csm-config-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	_, _ = tmpFile.WriteString("invalid: [yaml: {{{\n")
	tmpFile.Close()

	_, err = Load(tmpFile.Name())
	if err == nil {
		t.Error("expected error for invalid YAML")
	}
}

func TestLoadMissing(t *testing.T) {
	_, err := Load("/nonexistent/path/csm.yaml")
	if err == nil {
		t.Error("expected error for missing file")
	}
}

func TestConfig_SMTPBruteForceDefaultsApplied(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "csm.yaml")
	if err := os.WriteFile(path, []byte("hostname: \"\"\n"), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := map[string]int{
		"SMTPBruteForceThreshold":     5,
		"SMTPBruteForceWindowMin":     10,
		"SMTPBruteForceSuppressMin":   60,
		"SMTPBruteForceSubnetThresh":  8,
		"SMTPAccountSprayThreshold":   12,
		"SMTPBruteForceMaxTracked":    20000,
		"SMTPBruteForceSlowThreshold": 40,
		"SMTPBruteForceSlowWindowMin": 360,
	}
	got := map[string]int{
		"SMTPBruteForceThreshold":     cfg.Thresholds.SMTPBruteForceThreshold,
		"SMTPBruteForceWindowMin":     cfg.Thresholds.SMTPBruteForceWindowMin,
		"SMTPBruteForceSuppressMin":   cfg.Thresholds.SMTPBruteForceSuppressMin,
		"SMTPBruteForceSubnetThresh":  cfg.Thresholds.SMTPBruteForceSubnetThresh,
		"SMTPAccountSprayThreshold":   cfg.Thresholds.SMTPAccountSprayThreshold,
		"SMTPBruteForceMaxTracked":    cfg.Thresholds.SMTPBruteForceMaxTracked,
		"SMTPBruteForceSlowThreshold": cfg.Thresholds.SMTPBruteForceSlowThreshold,
		"SMTPBruteForceSlowWindowMin": cfg.Thresholds.SMTPBruteForceSlowWindowMin,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %d, want %d", k, got[k], v)
		}
	}
}

func TestConfig_SMTPProbeDefaultsAppliedWhenOmitted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "csm.yaml")
	if err := os.WriteFile(path, []byte("hostname: \"\"\n"), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.Thresholds.SMTPProbeThreshold != 100 {
		t.Errorf("SMTPProbeThreshold = %d, want 100", cfg.Thresholds.SMTPProbeThreshold)
	}
	if cfg.Thresholds.SMTPProbeWindowMin != 5 {
		t.Errorf("SMTPProbeWindowMin = %d, want 5", cfg.Thresholds.SMTPProbeWindowMin)
	}
	if cfg.Thresholds.SMTPProbeSuppressMin != 60 {
		t.Errorf("SMTPProbeSuppressMin = %d, want 60", cfg.Thresholds.SMTPProbeSuppressMin)
	}
	if cfg.Thresholds.SMTPProbeMaxTracked != 20000 {
		t.Errorf("SMTPProbeMaxTracked = %d, want 20000", cfg.Thresholds.SMTPProbeMaxTracked)
	}
}

func TestConfig_SMTPProbeThresholdExplicitZeroDisables(t *testing.T) {
	path := filepath.Join(t.TempDir(), "csm.yaml")
	body := []byte("thresholds:\n  smtp_probe_threshold: 0\n")
	if err := os.WriteFile(path, body, 0644); err != nil {
		t.Fatalf("write: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.Thresholds.SMTPProbeThreshold != 0 {
		t.Errorf("SMTPProbeThreshold = %d, want 0", cfg.Thresholds.SMTPProbeThreshold)
	}
	if cfg.Thresholds.SMTPProbeWindowMin != 5 {
		t.Errorf("SMTPProbeWindowMin = %d, want 5", cfg.Thresholds.SMTPProbeWindowMin)
	}
}

func TestConfig_SMTPProbeThresholdDropInZeroDisables(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "csm.yaml")
	confd := filepath.Join(dir, "conf.d")
	if err := os.Mkdir(confd, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(main, []byte("hostname: \"\"\n"), 0644); err != nil {
		t.Fatalf("write main: %v", err)
	}
	if err := os.WriteFile(filepath.Join(confd, "10-disable-smtp-probe.yaml"),
		[]byte("thresholds:\n  smtp_probe_threshold: 0\n"), 0644); err != nil {
		t.Fatalf("write drop-in: %v", err)
	}

	cfg, err := LoadWithDir(main, confd)
	if err != nil {
		t.Fatalf("LoadWithDir: %v", err)
	}
	if cfg.Thresholds.SMTPProbeThreshold != 0 {
		t.Errorf("SMTPProbeThreshold = %d, want 0", cfg.Thresholds.SMTPProbeThreshold)
	}
}

func TestPackagedDefaultFirewallMatchesRuntimeDefaults(t *testing.T) {
	data, err := os.ReadFile("../../build/packaging/csm.yaml.default")
	if err != nil {
		t.Skipf("packaged default config not readable from this layout: %v", err)
	}
	cfg, err := LoadBytes(data)
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	want := firewall.DefaultConfig()

	if cfg.Firewall.ConnLimit != want.ConnLimit {
		t.Errorf("packaged conn_limit = %d, want runtime default %d", cfg.Firewall.ConnLimit, want.ConnLimit)
	}
	if len(cfg.Firewall.PortFlood) != len(want.PortFlood) {
		t.Fatalf("packaged port_flood len = %d, want %d", len(cfg.Firewall.PortFlood), len(want.PortFlood))
	}
	for i := range want.PortFlood {
		if cfg.Firewall.PortFlood[i] != want.PortFlood[i] {
			t.Errorf("packaged port_flood[%d] = %+v, want %+v", i, cfg.Firewall.PortFlood[i], want.PortFlood[i])
		}
	}

	// DoS-exempt defaults: effective values must match the runtime defaults.
	// Provider ranges are NOT compared here -- they are sourced from SPF at
	// runtime, never stored in YAML.
	if len(cfg.Firewall.DOSExemptRanges) != len(want.DOSExemptRanges) {
		t.Errorf("packaged dos_exempt_ranges len = %d, want runtime default %d", len(cfg.Firewall.DOSExemptRanges), len(want.DOSExemptRanges))
	}
	if cfg.Firewall.ExemptKnownMailProviders() != want.ExemptKnownMailProviders() {
		t.Errorf("packaged dos_exempt_known_mail_providers effective = %v, want runtime default %v", cfg.Firewall.ExemptKnownMailProviders(), want.ExemptKnownMailProviders())
	}
	if cfg.Firewall.DropIPv4Options != want.DropIPv4Options {
		t.Errorf("packaged drop_ipv4_options = %v, want runtime default %v", cfg.Firewall.DropIPv4Options, want.DropIPv4Options)
	}
	if cfg.Firewall.BlockForwarded != want.BlockForwarded {
		t.Errorf("packaged block_forwarded = %v, want runtime default %v", cfg.Firewall.BlockForwarded, want.BlockForwarded)
	}

	// The toggle must be explicitly documented in the packaged YAML so operators
	// can discover and disable it; absence causes silent three-source drift.
	var rawFW struct {
		Firewall map[string]yaml.Node `yaml:"firewall"`
	}
	if err := yaml.Unmarshal(data, &rawFW); err != nil {
		t.Fatalf("yaml.Unmarshal for firewall raw check: %v", err)
	}
	if _, ok := rawFW.Firewall["dos_exempt_known_mail_providers"]; !ok {
		t.Error("packaged default must explicitly document firewall.dos_exempt_known_mail_providers (three-source drift)")
	}
	if _, ok := rawFW.Firewall["dos_exempt_ranges"]; !ok {
		t.Error("packaged default must explicitly document firewall.dos_exempt_ranges (three-source drift)")
	}
	if _, ok := rawFW.Firewall["drop_ipv4_options"]; !ok {
		t.Error("packaged default must explicitly document firewall.drop_ipv4_options (three-source drift)")
	}
	if _, ok := rawFW.Firewall["block_forwarded"]; !ok {
		t.Error("packaged default must explicitly document firewall.block_forwarded (three-source drift)")
	}
}

// The packaged default config must ship bot_ranges with the same auto-update
// posture as the production reference and the installer template, so the three
// default-config sources do not drift.
func TestPackagedDefaultConfigEnablesBotRangesAutoUpdate(t *testing.T) {
	data, err := os.ReadFile("../../build/packaging/csm.yaml.default")
	if err != nil {
		t.Skipf("packaged default config not readable from this layout: %v", err)
	}
	cfg, err := LoadBytes(data)
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if cfg.Reputation.BotRanges.AutoUpdate == nil || !*cfg.Reputation.BotRanges.AutoUpdate {
		t.Fatal("packaged default reputation.bot_ranges.auto_update must be explicitly true")
	}
	if cfg.Reputation.BotRanges.UpdateInterval != "24h" {
		t.Fatalf("packaged default reputation.bot_ranges.update_interval = %q, want 24h", cfg.Reputation.BotRanges.UpdateInterval)
	}
	assertRawBotRangesAutoUpdate(t, data, "packaged default")
}

func TestPackagedDefaultFeatureSamplesPreserveEffectiveDefaults(t *testing.T) {
	data, err := os.ReadFile("../../build/packaging/csm.yaml.default")
	if err != nil {
		t.Skipf("packaged default config not readable from this layout: %v", err)
	}
	cfg, err := LoadBytes(data)
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}

	if cfg.MailLogs.Source != "auto" {
		t.Errorf("mail_logs.source = %q, want auto", cfg.MailLogs.Source)
	}
	if cfg.MailLogs.File != "" {
		t.Errorf("mail_logs.file = %q, want empty", cfg.MailLogs.File)
	}
	if want := []string{"postfix", "postfix@-", "dovecot"}; !reflect.DeepEqual(cfg.MailLogs.Units, want) {
		t.Errorf("mail_logs.units = %v, want %v", cfg.MailLogs.Units, want)
	}
	if cfg.Stalwart.LogDir != "/var/log/stalwart" || cfg.Stalwart.LogPrefix != "stalwart.log" || len(cfg.Stalwart.Ports) != 0 {
		t.Errorf("stalwart = %+v, want the built-in defaults", cfg.Stalwart)
	}

	direct := cfg.Detection.DirectSMTPEgress
	if cfg.Detection.VulnerablePluginScanning == nil || !*cfg.Detection.VulnerablePluginScanning {
		t.Fatal("detection.vulnerable_plugin_scanning must be explicitly true in the packaged default")
	}
	if !cfg.VulnerablePluginScanningEnabled() {
		t.Fatal("packaged vulnerable-plugin detector must remain enabled")
	}
	if len(cfg.Detection.VulnerablePluginAllow) != 0 {
		t.Fatalf("packaged vulnerable_plugin_allow = %v, want empty", cfg.Detection.VulnerablePluginAllow)
	}
	if direct.Enabled {
		t.Fatal("detection.direct_smtp_egress.enabled must stay false in the packaged default")
	}
	if direct.Backend != "auto" {
		t.Errorf("detection.direct_smtp_egress.backend = %q, want auto", direct.Backend)
	}
	if direct.DryRun == nil || !*direct.DryRun {
		t.Fatalf("detection.direct_smtp_egress.dry_run = %v, want explicit true", direct.DryRun)
	}
	if !cfg.DirectSMTPEgressDryRunEnabled() {
		t.Fatal("direct SMTP egress sample must remain effectively dry-run")
	}
	if want := []int{25, 465, 587}; !reflect.DeepEqual(direct.Ports, want) {
		t.Errorf("detection.direct_smtp_egress.ports = %v, want %v", direct.Ports, want)
	}

	if cfg.BPFEnforcement.Enabled {
		t.Fatal("bpf_enforcement.enabled must stay false in the packaged default")
	}
	if cfg.BPFEnforcement.DirectSMTPEgress {
		t.Fatal("bpf_enforcement.direct_smtp_egress must stay false in the packaged default")
	}
	if cfg.BPFEnforcement.VerdictCallback {
		t.Fatal("bpf_enforcement.verdict_callback must stay false in the packaged default")
	}
	if cfg.BPFEnforcement.DryRun == nil || !*cfg.BPFEnforcement.DryRun {
		t.Fatalf("bpf_enforcement.dry_run = %v, want explicit true", cfg.BPFEnforcement.DryRun)
	}
	if !cfg.BPFEnforcementDryRunEnabled() {
		t.Fatal("BPF enforcement sample must remain effectively dry-run")
	}

	// Cron frequency only bounds task latency (WordPress keeps its own event
	// schedule); 15 minutes is the load-friendly default, and the packaged
	// sample must match the runtime default.
	if cfg.Performance.WPCronFix.IntervalMinutes != 15 {
		t.Errorf("performance.wp_cron_fix.interval_minutes = %d, want 15", cfg.Performance.WPCronFix.IntervalMinutes)
	}

	// Full-scan defaults must appear in the packaged config so operators
	// can tune them without guessing magic values.
	if cfg.Thresholds.FullScanMaxFileMB != 16 {
		t.Errorf("thresholds.full_scan_max_file_mb = %d, want 16", cfg.Thresholds.FullScanMaxFileMB)
	}
	if cfg.Thresholds.ScanJobRetention != 20 {
		t.Errorf("thresholds.scan_job_retention = %d, want 20", cfg.Thresholds.ScanJobRetention)
	}
	if cfg.Thresholds.XMLRPCThreshold != DefaultXMLRPCThreshold {
		t.Errorf("thresholds.xmlrpc_threshold = %d, want %d", cfg.Thresholds.XMLRPCThreshold, DefaultXMLRPCThreshold)
	}
	var raw struct {
		Thresholds map[string]yaml.Node `yaml:"thresholds"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	if _, ok := raw.Thresholds["xmlrpc_threshold"]; !ok {
		t.Error("packaged default config missing thresholds.xmlrpc_threshold")
	}
}

func TestSignatureRescanEnabledTriState(t *testing.T) {
	cases := []struct {
		name   string
		setter func(*Config)
		want   bool
	}{
		{"nil cfg defaults on", func(*Config) {}, true},
		{"nil pointer defaults on", func(*Config) {}, true},
		{"explicit true", func(c *Config) {
			on := true
			c.Detection.RescanOnSignatureUpdate = &on
		}, true},
		{"explicit false disables", func(c *Config) {
			off := false
			c.Detection.RescanOnSignatureUpdate = &off
		}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := &Config{}
			c.setter(cfg)
			if got := cfg.SignatureRescanEnabled(); got != c.want {
				t.Errorf("SignatureRescanEnabled = %v, want %v", got, c.want)
			}
		})
	}

	var unset *Config
	if !unset.SignatureRescanEnabled() {
		t.Error("nil Config SignatureRescanEnabled = false, want true")
	}
}

func TestVulnerablePluginScanningConfig(t *testing.T) {
	if !(&Config{}).VulnerablePluginScanningEnabled() {
		t.Fatal("omitted vulnerable_plugin_scanning must default to enabled")
	}
	cfg, err := LoadBytes([]byte("detection:\n  vulnerable_plugin_scanning: false\n  vulnerable_plugin_allow:\n    - Ultimate-Member@2.4.1\n"))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if cfg.VulnerablePluginScanningEnabled() {
		t.Fatal("explicit false did not disable vulnerable-plugin scanning")
	}
	if want := []string{"Ultimate-Member@2.4.1"}; !reflect.DeepEqual(cfg.Detection.VulnerablePluginAllow, want) {
		t.Fatalf("vulnerable_plugin_allow = %v, want %v", cfg.Detection.VulnerablePluginAllow, want)
	}
}

func TestWPCronFixIntervalDefaultsTo15(t *testing.T) {
	cfg, err := LoadBytes([]byte("auto_response:\n  enabled: true\n"))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if cfg.Performance.WPCronFix.IntervalMinutes != 15 {
		t.Errorf("default interval_minutes = %d, want 15", cfg.Performance.WPCronFix.IntervalMinutes)
	}
}

func TestProductionReferenceConfigExposesTunableThresholds(t *testing.T) {
	data, err := os.ReadFile("../../configs/csm.yaml.production.example")
	if err != nil {
		t.Skipf("production reference config not readable from this layout: %v", err)
	}

	cfg, err := LoadBytes(data)
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if cfg.Thresholds.HTTPFloodWindowMin != 5 {
		t.Errorf("http_flood_window_min = %d, want 5", cfg.Thresholds.HTTPFloodWindowMin)
	}
	if cfg.Thresholds.HTTPFloodThreshold != 0 {
		t.Errorf("http_flood_threshold = %d, want 0", cfg.Thresholds.HTTPFloodThreshold)
	}
	if cfg.Thresholds.HTTPUASpoofThreshold != 30 {
		t.Errorf("http_ua_spoof_threshold = %d, want 30", cfg.Thresholds.HTTPUASpoofThreshold)
	}
	if cfg.Thresholds.XMLRPCThreshold != DefaultXMLRPCThreshold {
		t.Errorf("xmlrpc_threshold = %d, want %d", cfg.Thresholds.XMLRPCThreshold, DefaultXMLRPCThreshold)
	}
	if cfg.Thresholds.HTTPDistributedMinIPs != 10 {
		t.Errorf("http_distributed_min_ips = %d, want 10", cfg.Thresholds.HTTPDistributedMinIPs)
	}
	if cfg.Thresholds.HTTPScannerMinRequests != 0 {
		t.Errorf("http_scanner_min_requests = %d, want 0 (disabled by default)", cfg.Thresholds.HTTPScannerMinRequests)
	}
	if cfg.Thresholds.HTTPScannerErrorPct != 90 {
		t.Errorf("http_scanner_error_pct = %d, want 90", cfg.Thresholds.HTTPScannerErrorPct)
	}
	if cfg.Thresholds.HTTPScannerMinDistinctPaths != 10 {
		t.Errorf("http_scanner_min_distinct_paths = %d, want 10", cfg.Thresholds.HTTPScannerMinDistinctPaths)
	}
	if len(cfg.Thresholds.HTTPScannerStatusCodes) != 2 ||
		cfg.Thresholds.HTTPScannerStatusCodes[0] != 404 ||
		cfg.Thresholds.HTTPScannerStatusCodes[1] != 403 {
		t.Errorf("http_scanner_status_codes = %v, want [404 403]", cfg.Thresholds.HTTPScannerStatusCodes)
	}
	if cfg.Reputation.BotVerifyEnabled == nil || !*cfg.Reputation.BotVerifyEnabled {
		t.Fatal("reputation.bot_verify_enabled must be explicitly true in production reference config")
	}
	if cfg.Reputation.BotRanges.AutoUpdate == nil || !*cfg.Reputation.BotRanges.AutoUpdate {
		t.Fatal("reputation.bot_ranges.auto_update must be explicitly true in production reference config")
	}
	if cfg.Reputation.BotRanges.UpdateInterval != "24h" {
		t.Fatalf("reputation.bot_ranges.update_interval = %q, want 24h", cfg.Reputation.BotRanges.UpdateInterval)
	}
	assertRawBotRangesAutoUpdate(t, data, "production reference config")
	if cfg.AutoResponse.MaxBlocksPerHour != DefaultMaxBlocksPerHour {
		t.Errorf("auto_response.max_blocks_per_hour = %d, want %d", cfg.AutoResponse.MaxBlocksPerHour, DefaultMaxBlocksPerHour)
	}
	if cfg.AutoResponse.HTTPScannerAction != "challenge" {
		t.Errorf("auto_response.http_scanner_action = %q, want 'challenge'", cfg.AutoResponse.HTTPScannerAction)
	}

	var raw struct {
		Thresholds   map[string]yaml.Node `yaml:"thresholds"`
		Reputation   map[string]yaml.Node `yaml:"reputation"`
		AutoResponse map[string]yaml.Node `yaml:"auto_response"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	for _, key := range []string{
		"cred_stuffing_distinct_accounts",
		"http_flood_threshold",
		"http_flood_window_min",
		"http_ua_spoof_threshold",
		"xmlrpc_threshold",
		"http_distributed_min_ips",
		"http_scanner_min_requests",
		"http_scanner_error_pct",
		"http_scanner_min_distinct_paths",
		"http_scanner_status_codes",
		"http_ua_scripting_enabled",
		"http_ua_headless_enabled",
		"http_ua_empty_enabled",
		"crontab_base64_blob_max_bytes",
		"ftp_fail_window_min",
	} {
		if _, ok := raw.Thresholds[key]; !ok {
			t.Errorf("production reference config missing thresholds.%s", key)
		}
	}
	if _, ok := raw.Reputation["bot_verify_enabled"]; !ok {
		t.Error("production reference config missing reputation.bot_verify_enabled")
	}
	if _, ok := raw.Reputation["verified_bots"]; !ok {
		t.Error("production reference config missing reputation.verified_bots")
	}
	if _, ok := raw.Reputation["bot_ranges"]; !ok {
		t.Error("production reference config missing reputation.bot_ranges")
	}
	// An explicit value also lowers the admission ceiling from its default.
	if _, ok := raw.AutoResponse["max_blocks_per_hour"]; ok {
		t.Error("production reference config sets auto_response.max_blocks_per_hour")
	}
	if limit, source := cfg.AdmissionCeiling(); limit != DefaultAdmissionCeiling || source != CeilingDefault {
		t.Errorf("production reference admission ceiling = %d (%s), want the default %d", limit, source, DefaultAdmissionCeiling)
	}
	if _, ok := raw.AutoResponse["http_scanner_action"]; !ok {
		t.Error("production reference config missing auto_response.http_scanner_action")
	}
	if _, ok := raw.AutoResponse["mail_auth_recovery"]; !ok {
		t.Error("production reference config missing auto_response.mail_auth_recovery")
	}
}

func TestLoadBytesAppliesSameDefaultsAsLoad(t *testing.T) {
	yamlBody := []byte("hostname: example.com\n")

	tmp := filepath.Join(t.TempDir(), "csm.yaml")
	if err := os.WriteFile(tmp, yamlBody, 0o600); err != nil {
		t.Fatal(err)
	}
	fromDisk, err := Load(tmp)
	if err != nil {
		t.Fatal(err)
	}

	fromBytes, err := LoadBytes(yamlBody)
	if err != nil {
		t.Fatal(err)
	}

	fromDisk.ConfigFile = ""
	fromBytes.ConfigFile = ""

	if !reflect.DeepEqual(fromDisk, fromBytes) {
		t.Fatalf("LoadBytes drifted from Load:\n  disk  = %#v\n  bytes = %#v", fromDisk, fromBytes)
	}
	if fromBytes.StatePath != "/var/lib/csm/state" {
		t.Errorf("default StatePath not applied: %q", fromBytes.StatePath)
	}
	if fromBytes.AutoResponse.MaxBlocksPerHour != DefaultMaxBlocksPerHour {
		t.Errorf("default AutoResponse.MaxBlocksPerHour = %d, want %d", fromBytes.AutoResponse.MaxBlocksPerHour, DefaultMaxBlocksPerHour)
	}
}

func TestConfig_MailBruteForceDefaultsApplied(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "csm.yaml")
	if err := os.WriteFile(path, []byte("hostname: \"\"\n"), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := map[string]int{
		"MailBruteForceThreshold":     5,
		"MailBruteForceWindowMin":     10,
		"MailBruteForceSuppressMin":   60,
		"MailBruteForceSubnetThresh":  8,
		"MailAccountSprayThreshold":   12,
		"MailBruteForceMaxTracked":    20000,
		"MailBruteForceSlowThreshold": 40,
		"MailBruteForceSlowWindowMin": 360,
	}
	got := map[string]int{
		"MailBruteForceThreshold":     cfg.Thresholds.MailBruteForceThreshold,
		"MailBruteForceWindowMin":     cfg.Thresholds.MailBruteForceWindowMin,
		"MailBruteForceSuppressMin":   cfg.Thresholds.MailBruteForceSuppressMin,
		"MailBruteForceSubnetThresh":  cfg.Thresholds.MailBruteForceSubnetThresh,
		"MailAccountSprayThreshold":   cfg.Thresholds.MailAccountSprayThreshold,
		"MailBruteForceMaxTracked":    cfg.Thresholds.MailBruteForceMaxTracked,
		"MailBruteForceSlowThreshold": cfg.Thresholds.MailBruteForceSlowThreshold,
		"MailBruteForceSlowWindowMin": cfg.Thresholds.MailBruteForceSlowWindowMin,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %d, want %d", k, got[k], v)
		}
	}
}

func TestConfig_SlowBruteExplicitZeroDisables(t *testing.T) {
	cfg, err := LoadBytes([]byte("thresholds:\n  smtp_bruteforce_slow_threshold: 0\n  mail_bruteforce_slow_threshold: 0\n"))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if cfg.Thresholds.SMTPBruteForceSlowThreshold != 0 {
		t.Errorf("SMTPBruteForceSlowThreshold = %d, want disabled (0)", cfg.Thresholds.SMTPBruteForceSlowThreshold)
	}
	if cfg.Thresholds.MailBruteForceSlowThreshold != 0 {
		t.Errorf("MailBruteForceSlowThreshold = %d, want disabled (0)", cfg.Thresholds.MailBruteForceSlowThreshold)
	}
}

func TestConfig_SlowBruteNullKeepsDefaults(t *testing.T) {
	cfg, err := LoadBytes([]byte("thresholds:\n  smtp_bruteforce_slow_threshold: null\n  mail_bruteforce_slow_threshold: null\n"))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if cfg.Thresholds.SMTPBruteForceSlowThreshold != 40 {
		t.Errorf("SMTPBruteForceSlowThreshold = %d, want default 40", cfg.Thresholds.SMTPBruteForceSlowThreshold)
	}
	if cfg.Thresholds.MailBruteForceSlowThreshold != 40 {
		t.Errorf("MailBruteForceSlowThreshold = %d, want default 40", cfg.Thresholds.MailBruteForceSlowThreshold)
	}
}

func TestConfig_MailSprayDefaults(t *testing.T) {
	cfg, err := LoadBytes([]byte("thresholds: {}\n"))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	th := cfg.Thresholds
	if th.MailSprayMode != "observe" || th.MailSprayWindowMin != 10080 ||
		th.MailSprayBreadthMailboxes != 2 || th.MailSprayMissingNetworks != 3 ||
		th.MailSprayBlockExpiry != "720h" {
		t.Errorf("mail spray defaults = %q/%d/%d/%d/%q, want observe/10080/2/3/720h",
			th.MailSprayMode, th.MailSprayWindowMin, th.MailSprayBreadthMailboxes, th.MailSprayMissingNetworks, th.MailSprayBlockExpiry)
	}
}

func TestConfig_MailSprayExplicitZeroDisables(t *testing.T) {
	cfg, err := LoadBytes([]byte("thresholds:\n  mail_spray_breadth_mailboxes: 0\n  mail_spray_missing_networks: 0\n"))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if cfg.Thresholds.MailSprayBreadthMailboxes != 0 {
		t.Errorf("MailSprayBreadthMailboxes = %d, want disabled (0)", cfg.Thresholds.MailSprayBreadthMailboxes)
	}
	if cfg.Thresholds.MailSprayMissingNetworks != 0 {
		t.Errorf("MailSprayMissingNetworks = %d, want disabled (0)", cfg.Thresholds.MailSprayMissingNetworks)
	}
}

func TestConfig_MailSprayNullKeepsDefaults(t *testing.T) {
	cfg, err := LoadBytes([]byte("thresholds:\n  mail_spray_breadth_mailboxes: null\n  mail_spray_missing_networks: null\n"))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if cfg.Thresholds.MailSprayBreadthMailboxes != 2 {
		t.Errorf("MailSprayBreadthMailboxes = %d, want default 2", cfg.Thresholds.MailSprayBreadthMailboxes)
	}
	if cfg.Thresholds.MailSprayMissingNetworks != 3 {
		t.Errorf("MailSprayMissingNetworks = %d, want default 3", cfg.Thresholds.MailSprayMissingNetworks)
	}
}

func TestLoadWithConfDir_Override(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "csm.yaml")
	confd := filepath.Join(dir, "conf.d")
	must(t, os.MkdirAll(confd, 0o700))
	must(t, os.WriteFile(main, []byte("hostname: main-host\nstate_path: /opt/csm/state\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(confd, "10-phpanel.yaml"),
		[]byte("hostname: phpanel-host\n"), 0o600))

	cfg, err := LoadWithDir(main, confd)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Hostname != "phpanel-host" {
		t.Fatalf("expected conf.d override, got %q", cfg.Hostname)
	}
	if cfg.StatePath != "/opt/csm/state" {
		t.Fatalf("expected main state_path retained, got %q", cfg.StatePath)
	}
}

func TestLoadWithConfDir_NoDirIsLoadEquivalent(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "csm.yaml")
	must(t, os.WriteFile(main, []byte("hostname: solo\n"), 0o600))

	cfg, err := LoadWithDir(main, filepath.Join(dir, "absent"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Hostname != "solo" {
		t.Fatalf("expected solo, got %q", cfg.Hostname)
	}
}

func TestWebUITokens_BackwardCompatLegacyAuthToken(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
webui:
  enabled: true
  auth_token: "legacy-secret"
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.WebUI.Tokens) != 1 {
		t.Fatalf("expected legacy auth_token to migrate into tokens slice, got %d entries", len(cfg.WebUI.Tokens))
	}
	if cfg.WebUI.Tokens[0].Scope != "admin" {
		t.Fatalf("expected admin scope, got %q", cfg.WebUI.Tokens[0].Scope)
	}
	if cfg.WebUI.Tokens[0].Token != "legacy-secret" {
		t.Fatalf("expected legacy token preserved, got %q", cfg.WebUI.Tokens[0].Token)
	}
	// Legacy field must still be set so callers reading it directly during the migration window see no diff.
	if cfg.WebUI.AuthToken != "legacy-secret" {
		t.Fatalf("expected legacy AuthToken preserved, got %q", cfg.WebUI.AuthToken)
	}
}

func TestWebUITokens_MixedAdminAndRead(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
webui:
  enabled: true
  tokens:
    - name: admin
      token: "admin-secret"
      scope: admin
    - name: phpanel
      token: "panel-secret"
      scope: read
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.WebUI.Tokens) != 2 {
		t.Fatalf("expected 2 tokens, got %d", len(cfg.WebUI.Tokens))
	}
	if cfg.WebUI.Tokens[1].Scope != "read" {
		t.Fatalf("expected read scope on phpanel token, got %q", cfg.WebUI.Tokens[1].Scope)
	}
}

func TestWebUITokens_RejectsUnknownScope(t *testing.T) {
	_, err := LoadBytes([]byte(`
webui:
  enabled: true
  tokens:
    - name: bad
      token: "x"
      scope: superuser
`))
	if err == nil {
		t.Fatal("expected error for unknown scope")
	}
}

func TestWebUITokens_RejectsEmptyToken(t *testing.T) {
	_, err := LoadBytes([]byte(`
webui:
  enabled: true
  tokens:
    - name: empty
      token: ""
      scope: read
`))
	if err == nil {
		t.Fatal("expected error for empty token")
	}
}

func TestWebUITokens_RejectsEmptyName(t *testing.T) {
	_, err := LoadBytes([]byte(`
webui:
  enabled: true
  tokens:
    - name: ""
      token: "x"
      scope: read
`))
	if err == nil {
		t.Fatal("expected error for empty token name")
	}
}

func TestWebUITokens_RejectsDuplicateToken(t *testing.T) {
	_, err := LoadBytes([]byte(`
webui:
  enabled: true
  tokens:
    - name: admin
      token: "same"
      scope: admin
    - name: phpanel
      token: "same"
      scope: read
`))
	if err == nil {
		t.Fatal("expected error for duplicate token")
	}
}

func TestMailLogs_DefaultsToAuto(t *testing.T) {
	cfg, err := LoadBytes([]byte(``))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MailLogs.Source != "auto" {
		t.Fatalf("expected default source=auto, got %q", cfg.MailLogs.Source)
	}
}

// Debian and Ubuntu run the Postfix daemons in the postfix@- instance unit;
// postfix.service there only starts it. Other distributions run them in
// postfix.service. The journal matches unit names exactly, so the default
// names both.
func TestMailLogs_DefaultUnitsCoverPostfixInstance(t *testing.T) {
	cfg, err := LoadBytes([]byte(``))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"postfix", "postfix@-", "dovecot"}; !reflect.DeepEqual(cfg.MailLogs.Units, want) {
		t.Fatalf("default mail_logs.units = %v, want %v", cfg.MailLogs.Units, want)
	}
}

func TestMailLogs_AcceptsExplicitJournal(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
mail_logs:
  source: journal
  units:
    - postfix
    - dovecot
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MailLogs.Source != "journal" {
		t.Fatalf("expected journal, got %q", cfg.MailLogs.Source)
	}
	if len(cfg.MailLogs.Units) != 2 {
		t.Fatalf("expected 2 units, got %v", cfg.MailLogs.Units)
	}
}

func TestMailLogs_RejectsUnknownSource(t *testing.T) {
	_, err := LoadBytes([]byte(`mail_logs: { source: kafka }`))
	if err == nil {
		t.Fatal("expected error for unknown source")
	}
}

func TestMailLogs_RejectsEmptyJournalUnit(t *testing.T) {
	_, err := LoadBytes([]byte(`
mail_logs:
  source: journal
  units:
    - postfix
    - ""
`))
	if err == nil {
		t.Fatal("expected error for empty journal unit")
	}
}

func TestStalwartDefaults(t *testing.T) {
	cfg, err := LoadBytes([]byte(``))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Stalwart.LogDir != "/var/log/stalwart" || cfg.Stalwart.LogPrefix != "stalwart.log" {
		t.Fatalf("stalwart defaults = %+v", cfg.Stalwart)
	}
}

func TestValidateStalwartPorts(t *testing.T) {
	_, err := LoadBytes([]byte("stalwart:\n  ports: [\"10465:smtp\", \"25:ftp\"]\n"))
	if err == nil || !strings.Contains(err.Error(), "stalwart.ports[1]") {
		t.Fatalf("bad port mapping: err = %v, want one naming stalwart.ports[1]", err)
	}
	cfg, err := LoadBytes([]byte("stalwart:\n  ports: [\"10465:smtp\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.Stalwart.Ports, []string{"10465:smtp"}) {
		t.Fatalf("ports = %v", cfg.Stalwart.Ports)
	}
}

func TestMailBrute_DefaultsToBuiltinDovecotUser(t *testing.T) {
	cfg, err := LoadBytes([]byte(``))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Thresholds.MailBruteAccountKey != "builtin:dovecot-user" {
		t.Fatalf("expected builtin:dovecot-user, got %q", cfg.Thresholds.MailBruteAccountKey)
	}
}

func TestMailBrute_AcceptsCustomRegex(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
thresholds:
  mail_brute_account_key: 'regex:user=([^,\s]+)'
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Thresholds.MailBruteAccountKey == "" {
		t.Fatal("expected regex value preserved")
	}
}

func TestMailBrute_RejectsInvalidRegex(t *testing.T) {
	_, err := LoadBytes([]byte(`
thresholds:
  mail_brute_account_key: 'regex:[unclosed'
`))
	if err == nil {
		t.Fatal("expected error for unclosed regex")
	}
}

func TestMailBrute_RejectsRegexWithoutCapture(t *testing.T) {
	_, err := LoadBytes([]byte(`
thresholds:
  mail_brute_account_key: 'regex:user=[^,\s]+'
`))
	if err == nil {
		t.Fatal("expected error for regex without capture group")
	}
}

func TestMailBrute_RejectsUnknownPrefix(t *testing.T) {
	_, err := LoadBytes([]byte(`
thresholds:
  mail_brute_account_key: 'something-weird'
`))
	if err == nil {
		t.Fatal("expected error for unknown prefix")
	}
}

func TestAutoResponse_DryRunDefaultsTrueForSafety(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
auto_response:
  enabled: true
  block_ips: true
`))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AutoResponseDryRunEnabled() {
		t.Fatal("expected dry_run default=true (safety) when not specified")
	}
}

func TestAutoResponse_ExplicitFalseAllowsLiveBlock(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
auto_response:
  enabled: true
  block_ips: true
  dry_run: false
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutoResponseDryRunEnabled() {
		t.Fatal("explicit false must allow live blocking")
	}
}

func TestAutoResponse_ExplicitTrueIsDryRun(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
auto_response:
  enabled: true
  block_ips: true
  dry_run: true
`))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AutoResponseDryRunEnabled() {
		t.Fatal("explicit true must dry-run")
	}
}

func TestUpstreamTI_DisabledByDefault(t *testing.T) {
	cfg, err := LoadBytes([]byte(``))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Reputation.Upstream.Enabled {
		t.Fatal("expected upstream disabled by default")
	}
}

func TestBotRangesDefaultsToAutoUpdateDaily(t *testing.T) {
	cfg, err := LoadBytes([]byte(``))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.BotRangesAutoUpdate() {
		t.Fatal("bot range auto-update should default on")
	}
	if cfg.Reputation.BotRanges.UpdateInterval != "24h" {
		t.Fatalf("bot range update interval = %q, want 24h", cfg.Reputation.BotRanges.UpdateInterval)
	}

	cfg, err = LoadBytes([]byte(`
reputation:
  bot_ranges:
    auto_update: false
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BotRangesAutoUpdate() {
		t.Fatal("explicit false must disable bot range auto-update")
	}
	if cfg.Reputation.BotRanges.UpdateInterval != "24h" {
		t.Fatalf("explicit auto_update-only interval = %q, want 24h", cfg.Reputation.BotRanges.UpdateInterval)
	}

	cfg, err = LoadBytes([]byte(`
reputation:
  bot_ranges:
    update_interval: "2h"
`))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.BotRangesAutoUpdate() {
		t.Fatal("omitted auto_update should still default on")
	}
	if cfg.Reputation.BotRanges.UpdateInterval != "2h" {
		t.Fatalf("explicit interval = %q, want 2h", cfg.Reputation.BotRanges.UpdateInterval)
	}
}

func TestUpstreamTI_AcceptsURLAndToken(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
reputation:
  upstream:
    enabled: true
    url: https://panel.example.com/api/csm/ti
    token_env: CSM_UPSTREAM_TOKEN
    cache_ttl_min: 30
    timeout_sec: 4
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Reputation.Upstream.URL != "https://panel.example.com/api/csm/ti" {
		t.Fatalf("URL not preserved")
	}
	if cfg.Reputation.Upstream.CacheTTLMin != 30 {
		t.Fatalf("cache TTL not preserved")
	}
	if cfg.Reputation.Upstream.TimeoutSec != 4 {
		t.Fatalf("timeout not preserved")
	}
}

func TestUpstreamTI_RejectsEnabledWithoutURL(t *testing.T) {
	_, err := LoadBytes([]byte(`
reputation:
  upstream:
    enabled: true
`))
	if err == nil {
		t.Fatal("expected error: upstream enabled but URL missing")
	}
}

func TestUpstreamTI_RejectsEnabledWithInvalidURL(t *testing.T) {
	_, err := LoadBytes([]byte(`
reputation:
  upstream:
    enabled: true
    url: panel.example.com/api/csm/ti
`))
	if err == nil {
		t.Fatal("expected error: upstream URL must include scheme and host")
	}
}

func TestUpstreamTI_RejectsInvalidCacheTTL(t *testing.T) {
	_, err := LoadBytes([]byte(`
reputation:
  upstream:
    enabled: true
    url: https://panel.example.com/api/csm/ti
    cache_ttl_min: -1
`))
	if err == nil {
		t.Fatal("expected error for negative cache_ttl_min")
	}
}

func TestUpstreamTI_RejectsInvalidTimeout(t *testing.T) {
	_, err := LoadBytes([]byte(`
reputation:
  upstream:
    enabled: true
    url: https://panel.example.com/api/csm/ti
    timeout_sec: -1
`))
	if err == nil {
		t.Fatal("expected error for negative timeout_sec")
	}
}

func TestUpstreamTI_DefaultsApply(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
reputation:
  upstream:
    enabled: true
    url: http://127.0.0.1:8080/ti
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Reputation.Upstream.CacheTTLMin != 15 {
		t.Fatalf("expected default cache_ttl_min=15, got %d", cfg.Reputation.Upstream.CacheTTLMin)
	}
	if cfg.Reputation.Upstream.TimeoutSec != 5 {
		t.Fatalf("expected default timeout_sec=5, got %d", cfg.Reputation.Upstream.TimeoutSec)
	}
}

func TestUpstreamTI_RejectsNonLoopbackHTTP(t *testing.T) {
	_, err := LoadBytes([]byte(`
reputation:
  upstream:
    enabled: true
    url: http://panel.example.com/api/csm/ti
`))
	if err == nil {
		t.Fatal("expected error: non-loopback http upstream URL must be refused")
	}
}

func TestUpstreamTI_AcceptsLoopbackHTTP(t *testing.T) {
	for _, addr := range []string{
		"http://127.0.0.1:8080/ti",
		"http://localhost:8080/ti",
		"http://LOCALHOST:8080/ti",
		"http://[::1]:8080/ti",
	} {
		t.Run(addr, func(t *testing.T) {
			if _, err := LoadBytes([]byte(`
reputation:
  upstream:
    enabled: true
    url: ` + addr + `
`)); err != nil {
				t.Fatalf("loopback http should be accepted, got %v", err)
			}
		})
	}
}

func TestVerdictCallback_DisabledByDefault(t *testing.T) {
	cfg, err := LoadBytes([]byte(``))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutoResponse.VerdictCallback.Enabled {
		t.Fatal("expected verdict_callback disabled by default")
	}
}

func TestVerdictCallback_AcceptsURLAndSecret(t *testing.T) {
	t.Setenv("CSM_VERDICT_HMAC", "test-secret")
	cfg, err := LoadBytes([]byte(`
auto_response:
  verdict_callback:
    enabled: true
    url: https://panel.example.com/api/csm/verdict
    hmac_secret_env: CSM_VERDICT_HMAC
    timeout_sec: 2
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutoResponse.VerdictCallback.URL == "" {
		t.Fatal("URL not preserved")
	}
	if cfg.AutoResponse.VerdictCallback.TimeoutSec != 2 {
		t.Fatalf("timeout not preserved")
	}
}

func TestVerdictCallback_AcceptsResponseSignatureOptOut(t *testing.T) {
	t.Setenv("CSM_VERDICT_HMAC", "test-secret")
	cfg, err := LoadBytes([]byte(`
auto_response:
  verdict_callback:
    enabled: true
    url: https://panel.example.com/api/csm/verdict
    hmac_secret_env: CSM_VERDICT_HMAC
    require_response_signature: false
`))
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.AutoResponse.VerdictCallback.RequireResponseSignature
	if got == nil || *got {
		t.Fatalf("RequireResponseSignature = %v, want explicit false", got)
	}
}

func TestVerdictCallback_RejectsEnabledWithoutSecret(t *testing.T) {
	t.Setenv("CSM_VERDICT_HMAC", "")
	_, err := LoadBytes([]byte(`
auto_response:
  verdict_callback:
    enabled: true
    url: https://panel.example.com/api/csm/verdict
    hmac_secret_env: CSM_VERDICT_HMAC
`))
	if err == nil {
		t.Fatal("verdict callback with empty env secret must be rejected")
	}
}

// AllowUnsetSecretEnv only excuses an unset *_env variable; every other
// check, including a callback with no secret configured at all, still runs.
func TestLoadOptionsAllowUnsetSecretEnv(t *testing.T) {
	t.Setenv("CSM_VERDICT_HMAC", "")
	opts := LoadOptions{AllowUnsetSecretEnv: true}
	envOnly := []byte(`
auto_response:
  verdict_callback:
    enabled: true
    url: https://panel.example.com/api/csm/verdict
    hmac_secret_env: CSM_VERDICT_HMAC
`)
	if _, err := LoadBytesWithOptions(envOnly, opts); err != nil {
		t.Fatalf("unset env secret with AllowUnsetSecretEnv: %v", err)
	}
	if _, err := LoadBytes(envOnly); err == nil {
		t.Fatal("default load must still reject an unset env secret")
	}
	cfg, err := LoadBytesWithOptions(envOnly, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateVerdictCallbackField(cfg, LoadOptions{}); err == nil {
		t.Fatal("Validate must still report an unset env secret")
	}

	for name, body := range map[string]string{
		"no secret configured": "auto_response:\n  verdict_callback:\n    enabled: true\n    url: https://panel.example.com/api/csm/verdict\n",
		"bad url":              "auto_response:\n  verdict_callback:\n    enabled: true\n    url: ftp://panel.example.com/\n    hmac_secret_env: CSM_VERDICT_HMAC\n",
		"unknown key":          "auto_response:\n  verdict_callback:\n    enabled: true\n    bogus: 1\n",
		"yaml syntax":          "auto_response: [\n",
	} {
		if _, err := LoadBytesWithOptions([]byte(body), opts); err == nil {
			t.Errorf("%s: AllowUnsetSecretEnv must not skip this check", name)
		}
	}
}

func TestVerdictCallback_AllowsExplicitUnsignedOptIn(t *testing.T) {
	t.Setenv("CSM_VERDICT_HMAC", "")
	_, err := LoadBytes([]byte(`
auto_response:
  verdict_callback:
    enabled: true
    url: https://panel.example.com/api/csm/verdict
    hmac_secret_env: CSM_VERDICT_HMAC
    allow_unsigned: true
`))
	if err != nil {
		t.Fatalf("explicit allow_unsigned should permit empty secret, got %v", err)
	}
}

func TestVerdictCallback_RejectsEnabledWithoutAnySecretConfig(t *testing.T) {
	_, err := LoadBytes([]byte(`
auto_response:
  verdict_callback:
    enabled: true
    url: https://panel.example.com/api/csm/verdict
`))
	if err == nil {
		t.Fatal("verdict callback without hmac_secret or hmac_secret_env must be rejected")
	}
}

func TestVerdictCallback_RejectsEnabledWithoutURL(t *testing.T) {
	_, err := LoadBytes([]byte(`
auto_response:
  verdict_callback:
    enabled: true
`))
	if err == nil {
		t.Fatal("expected error: enabled but URL missing")
	}
}

func TestVerdictCallback_RejectsInvalidURL(t *testing.T) {
	_, err := LoadBytes([]byte(`
auto_response:
  verdict_callback:
    enabled: true
    url: panel.example.com/api/csm/verdict
`))
	if err == nil {
		t.Fatal("expected error: URL must include scheme")
	}
}

func TestVerdictCallback_RejectsURLWithoutHost(t *testing.T) {
	_, err := LoadBytes([]byte(`
auto_response:
  verdict_callback:
    enabled: true
    url: https:///api/csm/verdict
`))
	if err == nil {
		t.Fatal("expected error: URL must include host")
	}
}

func TestVerdictCallback_RejectsInvalidTimeout(t *testing.T) {
	_, err := LoadBytes([]byte(`
auto_response:
  verdict_callback:
    enabled: true
    url: https://panel.example.com/v
    timeout_sec: -1
`))
	if err == nil {
		t.Fatal("expected error for negative timeout_sec")
	}
}

func TestConfig_DirectSMTPEgressRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "csm.yaml")
	yaml := []byte(`hostname: ""
detection:
  direct_smtp_egress:
    enabled: true
    backend: bpf
    dry_run: false
    ports: [25, 465, 587, 2525]
`)
	if err := os.WriteFile(path, yaml, 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Detection.DirectSMTPEgress.Enabled {
		t.Errorf("Enabled: want true")
	}
	if cfg.Detection.DirectSMTPEgress.Backend != "bpf" {
		t.Errorf("Backend: %q", cfg.Detection.DirectSMTPEgress.Backend)
	}
	if cfg.Detection.DirectSMTPEgress.DryRun == nil || *cfg.Detection.DirectSMTPEgress.DryRun {
		t.Errorf("DryRun: want explicit false, got %v", cfg.Detection.DirectSMTPEgress.DryRun)
	}
	if len(cfg.Detection.DirectSMTPEgress.Ports) != 4 || cfg.Detection.DirectSMTPEgress.Ports[3] != 2525 {
		t.Errorf("Ports: %+v", cfg.Detection.DirectSMTPEgress.Ports)
	}
}

func TestConfig_DirectSMTPEgressDefaultPortsAreStandard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "csm.yaml")
	yaml := []byte(`hostname: ""
detection:
  direct_smtp_egress:
    enabled: true
`)
	if err := os.WriteFile(path, yaml, 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []int{25, 465, 587}
	got := cfg.Detection.DirectSMTPEgress.Ports
	if len(got) != len(want) {
		t.Fatalf("default ports len: want %d, got %d (%v)", len(want), len(got), got)
	}
	for i, p := range want {
		if got[i] != p {
			t.Errorf("Ports[%d]: want %d, got %d", i, p, got[i])
		}
	}
	if cfg.Detection.DirectSMTPEgress.Backend != "auto" {
		t.Errorf("default Backend: want auto, got %q", cfg.Detection.DirectSMTPEgress.Backend)
	}
}

func TestConfig_DirectSMTPEgressDryRunDefaultsTrue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "csm.yaml")
	yaml := []byte(`hostname: ""
detection:
  direct_smtp_egress:
    enabled: true
`)
	if err := os.WriteFile(path, yaml, 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.DirectSMTPEgressDryRunEnabled() {
		t.Errorf("DryRun should default to true when omitted (safety default)")
	}
}

func TestConfig_DirectSMTPEgressRejectsInvalidPort(t *testing.T) {
	_, err := LoadBytes([]byte(`
detection:
  direct_smtp_egress:
    enabled: true
    ports: [25, 65561]
`))
	if err == nil {
		t.Fatal("expected invalid direct_smtp_egress port to fail config load")
	}
}

func TestConfig_DirectSMTPEgressRejectsInvalidBackend(t *testing.T) {
	_, err := LoadBytes([]byte(`
detection:
  direct_smtp_egress:
    enabled: true
    backend: sideways
`))
	if err == nil {
		t.Fatal("expected invalid direct_smtp_egress backend to fail config load")
	}
}

func TestConfig_BPFEnforcementRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "csm.yaml")
	yaml := []byte(`hostname: ""
detection:
  direct_smtp_egress:
    enabled: true
bpf_enforcement:
  enabled: true
  dry_run: false
  direct_smtp_egress: true
  verdict_callback: false
`)
	if err := os.WriteFile(path, yaml, 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.BPFEnforcement.Enabled {
		t.Errorf("Enabled: want true")
	}
	if cfg.BPFEnforcement.DryRun == nil || *cfg.BPFEnforcement.DryRun {
		t.Errorf("DryRun: want explicit false; got %v", cfg.BPFEnforcement.DryRun)
	}
	if !cfg.BPFEnforcement.DirectSMTPEgress {
		t.Errorf("DirectSMTPEgress: want true")
	}
	if cfg.BPFEnforcement.VerdictCallback {
		t.Errorf("VerdictCallback: want false")
	}
}

func TestConfig_BPFEnforcementDryRunDefaultsTrue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "csm.yaml")
	yaml := []byte(`hostname: ""
detection:
  direct_smtp_egress:
    enabled: true
bpf_enforcement:
  enabled: true
  direct_smtp_egress: true
`)
	if err := os.WriteFile(path, yaml, 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.BPFEnforcementDryRunEnabled() {
		t.Errorf("DryRun should default true (safety) when omitted")
	}
}

func TestConfig_BPFEnforcementDryRunExplicitTrueUnmarshalsPointer(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
bpf_enforcement:
  dry_run: true
`))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if cfg.BPFEnforcement.DryRun == nil {
		t.Fatal("bpf_enforcement.dry_run=true must unmarshal to a non-nil pointer")
	}
	if !*cfg.BPFEnforcement.DryRun {
		t.Fatal("bpf_enforcement.dry_run=true must preserve true")
	}
}

func TestConfig_BPFEnforcementDryRunAnyLayerWins(t *testing.T) {
	cfg := &Config{}
	cfg.BPFEnforcement.Enabled = true
	cfg.BPFEnforcement.DirectSMTPEgress = true
	cfg.Detection.DirectSMTPEgress.Enabled = true
	falseValue := false
	cfg.AutoResponse.DryRun = &falseValue
	cfg.Detection.DirectSMTPEgress.DryRun = &falseValue
	cfg.BPFEnforcement.DryRun = &falseValue
	if cfg.BPFEnforcementDryRunEnabled() {
		t.Fatal("all three dry_run layers explicit false should allow live enforcement")
	}

	trueValue := true
	cfg.Detection.DirectSMTPEgress.DryRun = &trueValue
	if !cfg.BPFEnforcementDryRunEnabled() {
		t.Fatal("detector dry_run=true must force BPF dry-run")
	}
	cfg.Detection.DirectSMTPEgress.DryRun = &falseValue
	cfg.AutoResponse.DryRun = &trueValue
	if !cfg.BPFEnforcementDryRunEnabled() {
		t.Fatal("global auto_response dry_run=true must force BPF dry-run")
	}
}

func TestConfig_BPFEnforcementDefaultsAllOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "csm.yaml")
	if err := os.WriteFile(path, []byte("hostname: \"\"\n"), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.BPFEnforcement.Enabled {
		t.Errorf("default Enabled must be false")
	}
	if cfg.BPFEnforcement.DirectSMTPEgress {
		t.Errorf("default DirectSMTPEgress must be false")
	}
}

func TestBotVerifyEnabled_DefaultTrue(t *testing.T) {
	cfg := &Config{}
	if !cfg.BotVerifyEnabled() {
		t.Error("default must be true")
	}
}

func TestBotVerifyEnabled_ExplicitFalse(t *testing.T) {
	f := false
	cfg := &Config{}
	cfg.Reputation.BotVerifyEnabled = &f
	if cfg.BotVerifyEnabled() {
		t.Error("explicit false must be honored")
	}
}

func assertRawBotRangesAutoUpdate(t *testing.T, data []byte, source string) {
	t.Helper()

	var raw struct {
		Reputation map[string]yaml.Node `yaml:"reputation"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatalf("%s yaml.Unmarshal: %v", source, err)
	}
	botRanges, ok := raw.Reputation["bot_ranges"]
	if !ok {
		t.Fatalf("%s missing reputation.bot_ranges", source)
	}
	var fields map[string]yaml.Node
	if err := botRanges.Decode(&fields); err != nil {
		t.Fatalf("%s reputation.bot_ranges decode: %v", source, err)
	}

	autoUpdateNode, ok := fields["auto_update"]
	if !ok {
		t.Fatalf("%s missing reputation.bot_ranges.auto_update", source)
	}
	var autoUpdate bool
	if err := autoUpdateNode.Decode(&autoUpdate); err != nil {
		t.Fatalf("%s reputation.bot_ranges.auto_update decode: %v", source, err)
	}
	if !autoUpdate {
		t.Fatalf("%s reputation.bot_ranges.auto_update = false, want true", source)
	}

	intervalNode, ok := fields["update_interval"]
	if !ok {
		t.Fatalf("%s missing reputation.bot_ranges.update_interval", source)
	}
	var interval string
	if err := intervalNode.Decode(&interval); err != nil {
		t.Fatalf("%s reputation.bot_ranges.update_interval decode: %v", source, err)
	}
	if interval != "24h" {
		t.Fatalf("%s reputation.bot_ranges.update_interval = %q, want 24h", source, interval)
	}
}

func TestFullScanDefaults(t *testing.T) {
	cfg, err := LoadBytes(nil)
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if cfg.Thresholds.FullScanMaxFileMB != 16 {
		t.Errorf("FullScanMaxFileMB = %d, want 16", cfg.Thresholds.FullScanMaxFileMB)
	}
	if cfg.Thresholds.ScanJobRetention != 20 {
		t.Errorf("ScanJobRetention = %d, want 20", cfg.Thresholds.ScanJobRetention)
	}
	// rolling_coverage defaults on when the key is absent.
	if !cfg.Thresholds.RollingCoverage {
		t.Error("RollingCoverage = false, want true (absent key must default to true)")
	}
}

// TestRollingCoverageAbsent verifies the key defaults to true when omitted.
func TestRollingCoverageAbsent(t *testing.T) {
	cfg, err := LoadBytes([]byte("auto_response:\n  enabled: true\n"))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if !cfg.Thresholds.RollingCoverage {
		t.Error("RollingCoverage = false, want true (absent key must default to true)")
	}
}

// TestRollingCoverageExplicitFalse is load-bearing: an operator's explicit
// rolling_coverage: false must survive — presence tracking must prevent the
// default-true from overwriting it.
func TestRollingCoverageExplicitFalse(t *testing.T) {
	cfg, err := LoadBytes([]byte("thresholds:\n  rolling_coverage: false\n"))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if cfg.Thresholds.RollingCoverage {
		t.Error("RollingCoverage = true, want false (explicit false must survive presence gate)")
	}
}

// TestRollingCoverageExplicitTrue verifies an explicit true also round-trips.
func TestRollingCoverageExplicitTrue(t *testing.T) {
	cfg, err := LoadBytes([]byte("thresholds:\n  rolling_coverage: true\n"))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if !cfg.Thresholds.RollingCoverage {
		t.Error("RollingCoverage = false, want true (explicit true must be kept)")
	}
}

// TestPackagedDefaultRollingCoverage is the drift test: the packaged default
// must ship rolling_coverage: true so all three default sources are aligned.
func TestPackagedDefaultRollingCoverage(t *testing.T) {
	data, err := os.ReadFile("../../build/packaging/csm.yaml.default")
	if err != nil {
		t.Skipf("packaged default config not readable from this layout: %v", err)
	}
	cfg, err := LoadBytes(data)
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if !cfg.Thresholds.RollingCoverage {
		t.Error("packaged default thresholds.rolling_coverage must be true")
	}
	// Verify it is explicitly present (not just defaulted), so the three
	// default-config sources cannot drift silently.
	var raw struct {
		Thresholds map[string]yaml.Node `yaml:"thresholds"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	if _, ok := raw.Thresholds["rolling_coverage"]; !ok {
		t.Error("packaged default must explicitly set thresholds.rolling_coverage (key absent — three-source drift)")
	}
}

// TestSpraySuppressionDefaultPerCheckUsesEmittedCheckNames guards the
// credential-spray default per_check list against drift. The detector gates
// eligibility on Finding.Check equality (incident.sprayDetector.Decide), so a
// default name that no producer ever emits silently removes that source from
// spray collapse. Every default must be a Check name emitted in production
// code: email_auth_failure_realtime (daemon/watcher.go), pam_bruteforce and
// credential_stuffing (daemon/pam_listener.go).
func TestSpraySuppressionDefaultPerCheckUsesEmittedCheckNames(t *testing.T) {
	cfg := &Config{}
	assertSpraySuppressionPerCheckUsesEmittedCheckNames(t, cfg, "runtime default")
}

func TestSpraySuppressionPackagedPerCheckUsesEmittedCheckNames(t *testing.T) {
	for _, tc := range []struct {
		label string
		path  string
	}{
		{
			label: "packaged default",
			path:  "../../build/packaging/csm.yaml.default",
		},
		{
			label: "production reference",
			path:  "../../configs/csm.yaml.production.example",
		},
	} {
		t.Run(tc.label, func(t *testing.T) {
			data, err := os.ReadFile(tc.path)
			if err != nil {
				t.Skipf("%s config not readable from this layout: %v", tc.label, err)
			}
			cfg, err := LoadBytes(data)
			if err != nil {
				t.Fatalf("LoadBytes %s: %v", tc.label, err)
			}
			assertSpraySuppressionPerCheckUsesEmittedCheckNames(t, cfg, tc.label)
		})
	}
}

func assertSpraySuppressionPerCheckUsesEmittedCheckNames(t *testing.T, cfg *Config, label string) {
	t.Helper()

	got := cfg.IncidentsSpraySuppressionPerCheck()

	want := map[string]bool{
		"email_auth_failure_realtime": true,
		"pam_bruteforce":              true,
		"credential_stuffing":         true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s spray per_check = %v, want %v", label, got, want)
	}

	// Names that were shipped as defaults but match no emitted finding. Their
	// presence is the bug this test exists to prevent recurring.
	for _, dead := range []string{"pam_auth_failure", "ssh_bruteforce"} {
		if got[dead] {
			t.Errorf("%s spray per_check contains %q, which no producer emits", label, dead)
		}
	}
}

// An unset critical size must land above the warning size, or every bloated
// error_log would be High and page the operator. An explicit value is kept.
func TestPerformanceErrorLogCriticalSizeDefault(t *testing.T) {
	cfg, err := LoadBytes([]byte("hostname: test\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Performance.ErrorLogCriticalSizeMB <= cfg.Performance.ErrorLogWarnSizeMB {
		t.Fatalf("default critical %d MB is not above warning %d MB",
			cfg.Performance.ErrorLogCriticalSizeMB, cfg.Performance.ErrorLogWarnSizeMB)
	}

	cfg, err = LoadBytes([]byte("hostname: test\nperformance:\n  error_log_critical_size_mb: 300\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Performance.ErrorLogCriticalSizeMB != 300 {
		t.Fatalf("explicit critical size = %d, want 300", cfg.Performance.ErrorLogCriticalSizeMB)
	}
}

func TestStalwartAPIURLDefaultAndValidation(t *testing.T) {
	cfg, err := LoadBytes([]byte(``))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Stalwart.APIURL != "http://127.0.0.1:8080" {
		t.Fatalf("api_url default = %q", cfg.Stalwart.APIURL)
	}
	for _, ok := range []string{"http://127.0.0.1:8080", "https://[::1]:443/", "http://localhost:8080", "http://[::1]:8080", "https://mail.example.org", "https://mail.example.org/admin/"} {
		if _, err := LoadBytes([]byte("stalwart:\n  api_url: \"" + ok + "\"\n")); err != nil {
			t.Fatalf("%s refused: %v", ok, err)
		}
	}
	// Plain http would carry the admin login in the clear past this host.
	for _, bad := range []string{"ftp://x", "http://", "127.0.0.1:8080", "http://admin:pw@127.0.0.1:8080", "http://mail.example.org:8080", "http://192.0.2.10:8080"} {
		_, err := LoadBytes([]byte("stalwart:\n  api_url: \"" + bad + "\"\n"))
		if err == nil || !strings.Contains(err.Error(), "stalwart.api_url") {
			t.Errorf("%s: err = %v, want a stalwart.api_url error", bad, err)
		}
	}
}

func TestStalwartConfigDefaults(t *testing.T) {
	builtIn, err := LoadBytes([]byte(``))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../../build/packaging/csm.yaml.default")
	if err != nil {
		t.Fatal(err)
	}
	packaged, err := LoadBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	if builtIn.Stalwart.APIKeyFile != "/etc/csm/stalwart-api.key" || packaged.Stalwart.APIKeyFile != builtIn.Stalwart.APIKeyFile {
		t.Fatalf("api_key_file: built-in %q, packaged %q", builtIn.Stalwart.APIKeyFile, packaged.Stalwart.APIKeyFile)
	}
}

func TestStalwartKeyFileValidation(t *testing.T) {
	if _, err := LoadBytes([]byte("stalwart:\n  api_key_file: /etc/csm/stalwart-api.key\n")); err != nil {
		t.Fatalf("default path refused: %v", err)
	}
	for _, bad := range []string{"relative/key", "/", "/etc/csm/../csm/stalwart-api.key", "/etc/csm/"} {
		_, err := LoadBytes([]byte("stalwart:\n  api_key_file: \"" + bad + "\"\n"))
		if err == nil || !strings.Contains(err.Error(), "stalwart.api_key_file") {
			t.Errorf("%s: err = %v, want a stalwart.api_key_file error", bad, err)
		}
	}
}

func TestStalwartAPIURLRejectsAmbiguousOrigin(t *testing.T) {
	for _, address := range []string{"https://mail.example.org/?q=x", "https://mail.example.org/#x"} {
		if _, err := LoadBytes([]byte("stalwart:\n  api_url: " + address + "\n")); err == nil {
			t.Fatal("ambiguous API origin accepted")
		}
	}
}
