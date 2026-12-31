package webui

import (
	"fmt"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/firewall"
)

// OptionGroup is an ordered label + values pair used to render grouped
// multi-select options (e.g. "Authentication & Login" → [cpanel_login, ...]).
type OptionGroup struct {
	Label  string   `json:"label"`
	Values []string `json:"values"`
}

// SettingsField describes a single editable leaf within a settings
// section. YAMLPath is the dotted key path relative to the section's
// YAMLPath. For example inside the Alerts section, the field with
// YAMLPath "email.enabled" has full path "alerts.email.enabled".
//
// For Type "[]enum" fields, Options and/or OptionGroups are resolved at
// request time. A field may either declare a static Options list or set
// OptionsSource to have the handler populate Options/OptionGroups from a
// registry ("check_names", "geoip_editions").
type SettingsField struct {
	YAMLPath      string        `json:"yaml_path"`
	Type          string        `json:"type"`
	Label         string        `json:"label"`
	Help          string        `json:"help,omitempty"`
	Secret        bool          `json:"secret,omitempty"`
	Nullable      bool          `json:"nullable,omitempty"`
	Min           *int64        `json:"min,omitempty"`
	Max           *int64        `json:"max,omitempty"`
	Options       []string      `json:"options,omitempty"`
	OptionGroups  []OptionGroup `json:"option_groups,omitempty"`
	OptionsSource string        `json:"options_source,omitempty"`
	Placeholder   string        `json:"placeholder,omitempty"`
	// FieldGroup is the inner subdivider label rendered as a fieldset
	// inside a single section (e.g. firewall fields split into Access
	// ports / Rate limits / Logging). Empty string means the field
	// renders ungrouped under the section's flat grid.
	FieldGroup string `json:"field_group,omitempty"`
	// Feature names the platform feature (see uiFeatures) this field needs.
	// A host without it does not show the field and cannot set it; the
	// value in csm.yaml is left alone. Empty means every host.
	Feature string `json:"-"`
	// PHPHelp goes before Help on hosts with PHP.
	PHPHelp string `json:"-"`
	// FileOnly fields are shown but can only be changed in csm.yaml. They
	// name a command, executable, path, socket or environment variable the
	// root daemon acts on, so a browser session must not be able to set them.
	FileOnly bool `json:"file_only,omitempty"`
	// CredentialField and CredentialEnvField name the secret this URL field
	// sends to its address. A web UI change of the URL must re-enter that
	// secret, so a session cannot point a stored credential at a host of its
	// choosing; a secret read from the environment can only move in csm.yaml.
	CredentialField    string `json:"-"`
	CredentialEnvField string `json:"-"`
}

// SettingsSection groups the fields of one top-level Config sub-tree.
// YAMLPath is the root key in csm.yaml (e.g. "auto_response"). ID is
// the URL-path identifier used by the API. Restart is a UI hint based
// on the current hotreload struct tag; final safe-vs-restart authority
// comes from config.Diff at runtime. Icon is a Tabler icon suffix (e.g.
// "bell" for "ti ti-bell"); Group is the nav category the section lives
// in ("Alerting", "Detection", "Integrations", "Ops").
type SettingsSection struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	YAMLPath  string `json:"yaml_path"`
	Restart   bool   `json:"restart_hint"`
	ReloadTag string `json:"reload_tag,omitempty"`
	Icon      string `json:"icon,omitempty"`
	Group     string `json:"group,omitempty"`
	// Feature hides the whole section on hosts without it; see
	// SettingsField.Feature.
	Feature string          `json:"-"`
	Fields  []SettingsField `json:"fields"`
}

// Section groups for the sidebar. Order here defines order in the UI.
const (
	SectionGroupAlerting     = "Alerting"
	SectionGroupDetection    = "Detection"
	SectionGroupFirewall     = "Firewall"
	SectionGroupIntegrations = "Integrations"
	SectionGroupOps          = "Operations"
)

// SectionGroupOrder is the display order of sidebar group headers.
var SectionGroupOrder = []string{
	SectionGroupAlerting,
	SectionGroupDetection,
	SectionGroupFirewall,
	SectionGroupIntegrations,
	SectionGroupOps,
}

// Field-group labels used to subdivide large sections. Reuse via
// constants so Phase 6 does not scatter free strings through the
// schema and the static test can lock them in.
const (
	FieldGroupAccessPorts     = "Access ports"
	FieldGroupIPv6            = "IPv6"
	FieldGroupRateLimits      = "Rate limits"
	FieldGroupFloodProtection = "Flood protection"
	FieldGroupGeoDynDNS       = "Geo and DynDNS"
	FieldGroupSMTPControls    = "SMTP controls"
	FieldGroupLogging         = "Logging"
	FieldGroupLimits          = "Limits"

	FieldGroupScanIntervals  = "Scan intervals"
	FieldGroupWebBruteForce  = "Web brute force" // #nosec G101 -- UI label, not a credential.
	FieldGroupMailBruteForce = "Mail brute force"
	FieldGroupSMTPBruteForce = "SMTP brute force"
	FieldGroupAccountSpray   = "Account spray"
	FieldGroupStateRetention = "State retention"

	FieldGroupAbuseReporting = "Abuse reporting"
	FieldGroupCentralDB      = "Central database"
	FieldGroupBlockDigest    = "Block digest"
)

func int64p(v int64) *int64 { return &v }

var settingsSections = []SettingsSection{
	{
		ID:       "alerts",
		Title:    "Alerts",
		YAMLPath: "alerts",
		Icon:     "bell",
		Group:    SectionGroupAlerting,
		Restart:  false,
		Fields: []SettingsField{
			{YAMLPath: "email.enabled", Type: "bool", Label: "Email alerts enabled"},
			{YAMLPath: "email.to", Type: "[]string", Label: "Recipients", Help: "One email address per line"},
			{YAMLPath: "email.from", Type: "string", Label: "From address"},
			{YAMLPath: "email.smtp", Type: "string", Label: "SMTP server", Placeholder: "smtp.example.com:587", Help: "Port 465 uses TLS from the start. Other ports need STARTTLS unless the relay is on this host."},
			{YAMLPath: "email.smtp_ca_file", Type: "string", Label: "SMTP CA file", Placeholder: "/etc/csm/smtp-ca.pem", Help: "PEM file with the relay's CA or self-signed certificate, trusted in addition to the system roots.", FileOnly: true},
			{YAMLPath: "email.disabled_checks", Type: "[]enum", Label: "Disabled check names", OptionsSource: "check_names", Help: "Findings with these check names never trigger email alerts."},
			{YAMLPath: "webhook.enabled", Type: "bool", Label: "Webhook alerts enabled"},
			{YAMLPath: "webhook.url", Type: "string", Label: "Webhook URL"},
			{YAMLPath: "webhook.type", Type: "enum", Label: "Webhook type", Options: []string{"slack", "discord", "generic", "phpanel"}},
			{YAMLPath: "webhook.hmac_secret", Type: "string", Label: "Webhook HMAC secret", Secret: true},
			{YAMLPath: "webhook.hmac_secret_env", Type: "string", Label: "Webhook HMAC secret env", FileOnly: true},
			{YAMLPath: "heartbeat.enabled", Type: "bool", Label: "Heartbeat enabled"},
			{YAMLPath: "heartbeat.url", Type: "string", Label: "Heartbeat URL"},
			{YAMLPath: "max_per_hour", Type: "int", Label: "Max alerts per hour", Min: int64p(0), Max: int64p(10000)},
			{YAMLPath: "block_digest.enabled", Type: "bool", Label: "Watch blocks by country", Help: "Adds watched-country block counts to the daily summary and allows live block alerts.", FieldGroup: FieldGroupBlockDigest},
			{YAMLPath: "block_digest.countries", Type: "[]string", Label: "Watched countries", Help: "Two-letter country codes, one per line. Empty falls back to trusted countries, then all countries.", FieldGroup: FieldGroupBlockDigest},
			{YAMLPath: "block_digest.interval", Type: "string", Label: "Summary save interval", Placeholder: "1h", Help: "How often the daily summary is saved and watched blocks fold into it, and how long a live alert for one address waits before it can repeat. Below 1m runs as 1m.", FieldGroup: FieldGroupBlockDigest},
			{YAMLPath: "block_digest.live", Type: "bool", Label: "Send live block alerts", Help: "Also send one alert per qualifying watched-country block.", FieldGroup: FieldGroupBlockDigest},
			{YAMLPath: "block_digest.send_on", Type: "enum", Label: "Live alert policy", Options: []string{"any", "customer"}, Help: "Live alerts only. With customer, only blocks classed as a likely customer alert.", FieldGroup: FieldGroupBlockDigest},
			{YAMLPath: "block_digest.channel", Type: "enum", Label: "Live alert channel", Options: []string{"", "email", "webhook"}, Help: "Live alerts only. Empty uses every enabled alert channel. The daily summary uses every enabled channel except a phpanel webhook.", FieldGroup: FieldGroupBlockDigest},
			{YAMLPath: "block_digest.min_block", Type: "int", Label: "Minimum watched blocks", Min: int64p(0), Max: int64p(100000), Help: "Watched blocks needed to show the summary section. 0 always shows it.", FieldGroup: FieldGroupBlockDigest},
		},
	},
	{
		ID:       "thresholds",
		Title:    "Thresholds",
		YAMLPath: "thresholds",
		Icon:     "adjustments",
		Group:    SectionGroupAlerting,
		Restart:  false,
		Fields: []SettingsField{
			{YAMLPath: "mail_queue_warn", Type: "int", Label: "Mail queue warn", Min: int64p(1), FieldGroup: FieldGroupScanIntervals},
			{YAMLPath: "mail_queue_crit", Type: "int", Label: "Mail queue critical", Min: int64p(1), FieldGroup: FieldGroupScanIntervals},
			{YAMLPath: "deep_scan_interval_min", Type: "int", Label: "Deep scan interval (min)", Min: int64p(1), FieldGroup: FieldGroupScanIntervals},
			{YAMLPath: "multi_ip_login_threshold", Type: "int", Label: "Multi-IP login threshold", Min: int64p(1), FieldGroup: FieldGroupAccountSpray},
			{YAMLPath: "multi_ip_login_window_min", Type: "int", Label: "Multi-IP login window (min)", Min: int64p(1), FieldGroup: FieldGroupAccountSpray},
			{YAMLPath: "cred_stuffing_distinct_accounts", Type: "int", Label: "Credential stuffing distinct accounts", Min: int64p(2), Max: int64p(200), FieldGroup: FieldGroupAccountSpray, Help: "Distinct failed accounts from one source IP inside the auth window before credential_stuffing fires. Default 5."},
			{YAMLPath: "pam_bruteforce_threshold", Type: "int", Label: "PAM brute-force threshold", Min: int64p(2), Max: int64p(1000), FieldGroup: FieldGroupAccountSpray, Help: "PAM authentication failures from one source IP inside the window before pam_bruteforce fires and the address is auto-blocked. Default 5."},
			{YAMLPath: "pam_bruteforce_window_min", Type: "int", Label: "PAM brute-force window (min)", Min: int64p(1), Max: int64p(1440), FieldGroup: FieldGroupAccountSpray, Help: "Minutes over which PAM failures from one source IP are counted. Default 10."},
			{YAMLPath: "plugin_check_interval_min", Type: "int", Label: "Plugin check interval (min)", Min: int64p(1), FieldGroup: FieldGroupScanIntervals},
			{YAMLPath: "brute_force_window", Type: "int", Label: "Brute force window", Min: int64p(1), FieldGroup: FieldGroupWebBruteForce},
			{YAMLPath: "domlog_max_files", Type: "int", Label: "Domlog max files", Min: int64p(1), Max: int64p(100000), FieldGroup: FieldGroupWebBruteForce},
			{YAMLPath: "domlog_tail_lines", Type: "int", Label: "Domlog tail lines", Min: int64p(10), Max: int64p(100000), FieldGroup: FieldGroupWebBruteForce, Help: "Trailing lines tailed from each per-domain access log per WP brute-force cycle. Default 500 covers ~10 minutes of traffic on a busy site."},
			{YAMLPath: "domlog_max_age_min", Type: "int", Label: "Domlog max age (min)", Min: int64p(1), Max: int64p(1440), FieldGroup: FieldGroupWebBruteForce, Help: "Skip per-domain access logs untouched for this many minutes. Default 30. Raise on low-traffic hosts where a slow-burn dictionary attack against a quiet domain still needs to fall inside the freshness window."},
			{YAMLPath: "mail_log_tail_lines", Type: "int", Label: "Mail log tail lines", Min: int64p(10), Max: int64p(100000), FieldGroup: FieldGroupMailBruteForce, Help: "Trailing lines of /var/log/exim_mainlog read by the per-account mail rate scanner. Default 500. Raise on busy mail hosts where a single account's spam burst spreads across more than 500 lines per cycle."},
			{YAMLPath: "syslog_messages_tail_lines", Type: "int", Label: "Syslog messages tail lines", Min: int64p(10), Max: int64p(100000), FieldGroup: FieldGroupScanIntervals, Help: "Trailing lines of /var/log/messages read only by the legacy direct-check FTP path. The daemon's FTP brute-force detector follows the log forward-only and uses ftp_fail_window_min instead. Default 200."},
			{YAMLPath: "ftp_fail_window_min", Type: "int", Label: "FTP fail window (min)", Min: int64p(1), Max: int64p(1440), FieldGroup: FieldGroupScanIntervals, Help: "Sliding window in minutes over which the FTP brute-force detector accumulates per-IP pure-ftpd auth failures before raising ftp_bruteforce. Default 30."},
			{YAMLPath: "exposed_file_scan_depth", Type: "int", Label: "Exposed-file scan depth", Min: int64p(1), Max: int64p(int64(config.MaxExposedFileScanDepth)), FieldGroup: FieldGroupLimits, Help: "Directory levels below each web document root inspected for downloadable sensitive files. Default 2; maximum 10."},
			{YAMLPath: "account_scan_max_files", Type: "int", Label: "Account scan max files", Min: int64p(1), Max: int64p(100000), FieldGroup: FieldGroupLimits, Help: "Per-cycle cap for account and mail-domain scanner paths. Default 10000. Raise on very large multi-tenant hosts."},
			{YAMLPath: "crontab_base64_blob_max_bytes", Type: "int", Label: "Crontab base64 blob max bytes", Min: int64p(1024), Max: int64p(1048576), FieldGroup: FieldGroupLimits, Help: "Encoded-byte cap for one crontab base64 candidate before decoded-content matching. Default 16384. Must be a multiple of 4."},
			{YAMLPath: "http_flood_threshold", Type: "int", Label: "HTTP flood threshold", Min: int64p(0), FieldGroup: FieldGroupWebBruteForce, Help: "Per-IP requests per window that emits http_request_flood. 0 disables. Sample baseline first."},
			{YAMLPath: "http_flood_window_min", Type: "int", Label: "HTTP flood window (min)", Min: int64p(1), FieldGroup: FieldGroupWebBruteForce},
			{YAMLPath: "http_ua_spoof_threshold", Type: "int", Label: "UA spoof threshold", Min: int64p(1), FieldGroup: FieldGroupWebBruteForce},
			{YAMLPath: "xmlrpc_threshold", Type: "int", Label: "XML-RPC threshold", Min: int64p(0), FieldGroup: FieldGroupWebBruteForce, Help: "Per-IP POST /xmlrpc.php count before access-log xmlrpc_abuse. 0 disables.", Feature: "php"},
			{YAMLPath: "http_distributed_min_ips", Type: "int", Label: "Distributed HTTP min IPs", Min: int64p(0), FieldGroup: FieldGroupWebBruteForce, Help: "Distinct already-abusive source IPs per vhost before the distributed HTTP flood rollup fires. 0 disables."},
			{YAMLPath: "http_scanner_min_requests", Type: "int", Label: "URL scanner min requests", Min: int64p(0), FieldGroup: FieldGroupWebBruteForce, Help: "Per-IP request volume before http_scanner_profile evaluates. 0 disables."},
			{YAMLPath: "http_scanner_error_pct", Type: "int", Label: "URL scanner error percent", Min: int64p(1), Max: int64p(100), FieldGroup: FieldGroupWebBruteForce, Help: "Minimum percentage of requests that must return a probe-error status. Default 90."},
			{YAMLPath: "http_scanner_min_distinct_paths", Type: "int", Label: "URL scanner distinct paths", Min: int64p(1), Max: int64p(int64(config.HTTPScannerMaxDistinctPaths)), FieldGroup: FieldGroupWebBruteForce, Help: "Minimum distinct error paths after query strings are stripped. Default 10."},
			{YAMLPath: "http_scanner_status_codes", Type: "[]int", Label: "URL scanner status codes", Min: int64p(100), Max: int64p(599), FieldGroup: FieldGroupWebBruteForce, Help: "HTTP statuses counted as probe errors. Default 404 and 403; add redirects only when legitimate traffic cannot be redirect-heavy."},
			{YAMLPath: "smtp_bruteforce_threshold", Type: "int", Label: "SMTP bruteforce threshold", Min: int64p(1), FieldGroup: FieldGroupSMTPBruteForce},
			{YAMLPath: "smtp_bruteforce_window_min", Type: "int", Label: "SMTP bruteforce window (min)", Min: int64p(1), FieldGroup: FieldGroupSMTPBruteForce},
			{YAMLPath: "smtp_bruteforce_suppress_min", Type: "int", Label: "SMTP bruteforce suppress (min)", Min: int64p(1), FieldGroup: FieldGroupSMTPBruteForce},
			{YAMLPath: "smtp_bruteforce_subnet_threshold", Type: "int", Label: "SMTP bruteforce /24 threshold", Min: int64p(1), FieldGroup: FieldGroupSMTPBruteForce},
			{YAMLPath: "smtp_account_spray_threshold", Type: "int", Label: "SMTP account spray threshold", Min: int64p(1), FieldGroup: FieldGroupAccountSpray},
			{YAMLPath: "smtp_bruteforce_max_tracked", Type: "int", Label: "SMTP bruteforce max tracked", Min: int64p(100), FieldGroup: FieldGroupStateRetention},
			{YAMLPath: "smtp_bruteforce_slow_threshold", Type: "int", Label: "SMTP slow bruteforce threshold", Min: int64p(0), Max: int64p(int64(config.SlowBruteMaxThreshold)), FieldGroup: FieldGroupSMTPBruteForce, Help: "Failed auths from one IP across at least three mailboxes inside the slow window; 10 distinct mailboxes trigger on breadth alone. Default 40; 0 disables; nonzero values must be at least 3."},
			{YAMLPath: "smtp_bruteforce_slow_window_min", Type: "int", Label: "SMTP slow bruteforce window (min)", Min: int64p(1), Max: int64p(int64(config.SlowBruteMaxWindowMin)), FieldGroup: FieldGroupSMTPBruteForce, Help: "Long-horizon sliding window for paced SMTP auth failures. Default 360; maximum one week."},
			{YAMLPath: "mail_bruteforce_threshold", Type: "int", Label: "Mail bruteforce threshold", Min: int64p(1), FieldGroup: FieldGroupMailBruteForce},
			{YAMLPath: "mail_bruteforce_window_min", Type: "int", Label: "Mail bruteforce window (min)", Min: int64p(1), FieldGroup: FieldGroupMailBruteForce},
			{YAMLPath: "mail_bruteforce_suppress_min", Type: "int", Label: "Mail bruteforce suppress (min)", Min: int64p(1), FieldGroup: FieldGroupMailBruteForce},
			{YAMLPath: "mail_bruteforce_subnet_threshold", Type: "int", Label: "Mail bruteforce /24 threshold", Min: int64p(1), FieldGroup: FieldGroupMailBruteForce},
			{YAMLPath: "mail_account_spray_threshold", Type: "int", Label: "Mail account spray threshold", Min: int64p(1), FieldGroup: FieldGroupAccountSpray},
			{YAMLPath: "mail_bruteforce_max_tracked", Type: "int", Label: "Mail bruteforce max tracked", Min: int64p(100), FieldGroup: FieldGroupStateRetention},
			{YAMLPath: "mail_bruteforce_slow_threshold", Type: "int", Label: "Mail slow bruteforce threshold", Min: int64p(0), Max: int64p(int64(config.SlowBruteMaxThreshold)), FieldGroup: FieldGroupMailBruteForce, Help: "Failed auths from one IP across at least three mailboxes inside the slow window; 10 distinct mailboxes trigger on breadth alone. Default 40; 0 disables; nonzero values must be at least 3."},
			{YAMLPath: "mail_bruteforce_slow_window_min", Type: "int", Label: "Mail slow bruteforce window (min)", Min: int64p(1), Max: int64p(int64(config.SlowBruteMaxWindowMin)), FieldGroup: FieldGroupMailBruteForce, Help: "Long-horizon sliding window for paced IMAP, POP3, and ManageSieve auth failures. Default 360; maximum one week."},
			{YAMLPath: "mail_spray_mode", Type: "enum", Label: "Mail login spray mode", Options: []string{"off", "observe", "enforce"}, FieldGroup: FieldGroupMailBruteForce, Help: "Long-memory SMTP and IMAP/POP3 login spray rules. observe (default) reports findings without blocking; enforce blocks; off stops the rules but still records failures and clean logins."},
			{YAMLPath: "mail_spray_window_min", Type: "int", Label: "Mail login spray window (min)", Min: int64p(60), Max: int64p(int64(config.SlowBruteMaxWindowMin)), FieldGroup: FieldGroupMailBruteForce, Help: "How long failed and clean logins are remembered per IP. Default 10080 (one week)."},
			{YAMLPath: "mail_spray_breadth_mailboxes", Type: "int", Label: "Mail login spray mailboxes", Min: int64p(0), Max: int64p(10), FieldGroup: FieldGroupMailBruteForce, Help: "An IP is flagged once it has failed on this many mailboxes, the current one included, not counting those it has logged in to cleanly. Default 2; 0 disables; nonzero values must be at least 2."},
			{YAMLPath: "mail_spray_missing_networks", Type: "int", Label: "Mail login spray missing-name networks", Min: int64p(0), Max: int64p(50), FieldGroup: FieldGroupMailBruteForce, Help: "A failure on a non-existent mailbox is flagged once this many networks, the current one included, have tried that mailbox. Default 3; 0 disables."},
			{YAMLPath: "mail_spray_block_expiry", Type: "string", Label: "Mail login spray block length", Placeholder: config.DefaultMailSprayBlockExpiry, FieldGroup: FieldGroupMailBruteForce, Help: fmt.Sprintf("How long an enforce mode spray block lasts, from 24h to 2160h. Default %s (30 days). Other blocks keep the auto-response block expiry.", config.DefaultMailSprayBlockExpiry)},
			{YAMLPath: "mail_brute_account_key", Type: "string", Label: "Mail brute account-key extractor", FieldGroup: FieldGroupMailBruteForce, Placeholder: "builtin:dovecot-user", Help: "How to derive the account from a dovecot/postfix log line: builtin:dovecot-user (default), builtin:postfix-sasl, or regex:<pattern> where group 1 is the account."},
		},
	},
	{
		ID:       "mail_logs",
		Title:    "Mail logs",
		YAMLPath: "mail_logs",
		Icon:     "mail",
		Group:    SectionGroupDetection,
		Restart:  true,
		Fields: []SettingsField{
			{YAMLPath: "source", Type: "enum", Label: "Log source", Options: []string{"auto", "file", "journal"}, Help: "auto: try platform default file then fall back to journal. file: require log file. journal: read systemd-journald (needs journal build tag)."},
			{YAMLPath: "file", Type: "string", Label: "Log file override", Placeholder: "/var/log/maillog", Help: "Override the platform-default file path. Leave blank to keep the default.", FileOnly: true},
			{YAMLPath: "units", Type: "[]string", Label: "Journal units", Help: "Systemd units to match when source=journal. One per line (e.g. postfix, dovecot)."},
		},
	},
	{
		ID:       "stalwart",
		Title:    "Stalwart mail server",
		YAMLPath: "stalwart",
		Icon:     "mail",
		Group:    SectionGroupDetection,
		Restart:  true,
		Fields: []SettingsField{
			{YAMLPath: "log_dir", Type: "string", Label: "Log directory", Placeholder: "/var/log/stalwart", Help: "Where Stalwart writes its daily log files.", FileOnly: true},
			{YAMLPath: "log_prefix", Type: "string", Label: "Log file prefix", Placeholder: "stalwart.log", Help: "Name of the daily log files before the date suffix."},
			{YAMLPath: "ports", Type: "[]string", Label: "Listener ports", Help: "Listener ports CSM cannot map by default, as PORT:PROTOCOL with protocol smtp, imap, pop3, sieve or http. One per line (e.g. 10465:smtp)."},
			{YAMLPath: "api_url", Type: "string", Label: "Admin API address", Placeholder: "http://127.0.0.1:8080", Help: "Where csm stalwart setup reaches Stalwart's admin API. Supply the admin login when running setup.", FileOnly: true},
			{YAMLPath: "api_key_file", Type: "string", Label: "API key file", Placeholder: "/etc/csm/stalwart-api.key", Help: "File holding the API key CSM acts on Stalwart with. It must be a regular file owned by root with no group or other access.", FileOnly: true},
		},
	},
	{
		ID:       "suppressions",
		Title:    "Suppressions",
		YAMLPath: "suppressions",
		Icon:     "volume-off",
		Group:    SectionGroupAlerting,
		Restart:  false,
		Fields: []SettingsField{
			{YAMLPath: "upcp_window_start", Type: "string", Label: "UPCP window start (HH:MM)"},
			{YAMLPath: "upcp_window_end", Type: "string", Label: "UPCP window end (HH:MM)"},
			{YAMLPath: "known_api_tokens", Type: "[]string", Label: "Known API tokens (hashed)", Feature: "cpanel"},
			{YAMLPath: "ignore_paths", Type: "[]string", Label: "Ignore paths"},
			{YAMLPath: "suppress_webmail_alerts", Type: "bool", Label: "Suppress webmail login alerts", Feature: "cpanel"},
			{YAMLPath: "suppress_cpanel_login_alerts", Type: "bool", Label: "Suppress cPanel login alerts", Feature: "cpanel"},
			{YAMLPath: "trusted_countries", Type: "[]string", Label: "Trusted countries (ISO 3166-1 alpha-2)"},
		},
	},
	{
		ID:       "auto_response",
		Title:    "Auto-Response",
		YAMLPath: "auto_response",
		Icon:     "bolt",
		Group:    SectionGroupDetection,
		Restart:  false,
		Fields: []SettingsField{
			{YAMLPath: "enabled", Type: "bool", Label: "Auto-response enabled"},
			{YAMLPath: "kill_processes", Type: "bool", Label: "Kill malicious processes"},
			{YAMLPath: "quarantine_files", Type: "bool", Label: "Quarantine malicious files", Help: "Also removes a new entry from /etc/ld.so.preload when no package owns the library. Needs dry run off."},
			{YAMLPath: "block_ips", Type: "bool", Label: "Block attacker IPs"},
			{YAMLPath: "block_expiry", Type: "string", Label: "Block expiry", Placeholder: config.DefaultBlockExpiry, Help: fmt.Sprintf("Positive temporary-block duration. Default %s. Admission caps new automatic lifetimes at this duration. Retries keep their first expiry. Existing blocking keeps its own lifetimes.", config.DefaultBlockExpiry)},
			{YAMLPath: "max_blocks_per_hour", Type: "int", Label: "Max IP blocks per hour", Min: int64p(0), Help: fmt.Sprintf("Admission applies this ceiling to scan, challenge, central and incident IP blocks. Legacy blocking limits only scan-driven blocks. 0 uses the defaults: %d for scan-driven blocks and %d for the admission ledger, which caps any value at %d.", config.DefaultMaxBlocksPerHour, config.DefaultAdmissionCeiling, admission.MaxCeiling)},
			{YAMLPath: "enforce_permissions", Type: "bool", Label: "Fix unsafe file permissions", PHPHelp: "With dry run off, set world-writable and group-writable PHP files to 644.", Help: "With dry run off, remove setuid and setgid bits that system packages do not ship. A suppression rule for the file keeps its bit."},
			{YAMLPath: "fix_wp_cron", Type: "bool", Label: "Auto-disable WP-Cron + install system cron", Help: "On perf_wp_cron findings, edit wp-config.php and add a per-user cron. Tune interval/php under Performance.", Feature: "php"},
			{YAMLPath: "block_cpanel_logins", Type: "bool", Label: "Block webmail brute force and failed API or FTP logins", Feature: "cpanel", Help: "CSM counts webmail login attempts regardless of outcome and can challenge the address first. For FTP, this setting covers realtime failures only. Successful cPanel logins never block or challenge an address."},
			{YAMLPath: "suspend_mailboxes", Type: "bool", Label: "Suspend compromised mailboxes", Nullable: true, Help: "Suspend a mailbox when its compromise evidence adds up or it is caught sending abuse. Default on. Off keeps every finding and incident."},
			{YAMLPath: "http_scanner_action", Type: "enum", Label: "URL scanner response", Options: []string{"challenge", "block"}, Help: "Response to http_scanner_profile findings. challenge routes the IP to the PoW challenge when the challenge subsystem is enabled, falling back to a block when it is not; block always hard-blocks."},
			{YAMLPath: "netblock", Type: "bool", Label: "Auto-block /24 on threshold"},
			{YAMLPath: "netblock_threshold", Type: "int", Label: "Netblock threshold", Min: int64p(config.MinBlockEscalationCount), Help: "Blocked addresses in one IPv4 /24 or IPv6 /64 before the subnet itself is blocked. Default 3."},
			{YAMLPath: "netblock_window", Type: "string", Label: "Netblock window", Placeholder: "168h", Help: "Positive window in which blocked addresses count toward the netblock threshold, including blocks that already expired. Default 168h. Admission counts at most 168h."},
			{YAMLPath: "permblock", Type: "bool", Label: "Lengthen repeat offenders to 30 days"},
			{YAMLPath: "permblock_count", Type: "int", Label: "Temp blocks before the 30-day block", Min: int64p(config.MinBlockEscalationCount), Help: "Temporary blocks inside the window before the address is blocked for 30 days. Default 4."},
			{YAMLPath: "permblock_interval", Type: "string", Label: "Permblock window", Placeholder: "168h", Help: "Positive window for counting temporary blocks. Default 168h. It must be longer than the number of blocks times the block length. Admission counts at most 168h."},
			{YAMLPath: "clean_database", Type: "bool", Label: "Auto-clean DB injections"},
			{YAMLPath: "virtual_patch_exposed_files", Type: "enum", Label: "Virtual-patch web-exposed files", Options: []string{"off", "manual", "auto"}, Help: "Write .htaccess 'Require all denied' rules for confirmed web-exposed files. off: detect only. manual: apply via `csm virtual-patch`. auto: apply each scan except warning-only sample SQL (gated by dry_run)."},
			{YAMLPath: "dry_run", Type: "bool", Label: "Auto-response dry run", Nullable: true, Help: "Default on. Record what automatic response would do in the action log without changing anything: IP blocks, quarantine, cleaning, permission and cron fixes, database cleanup and process kills. It also covers mailbox suspensions and account mail holds. Email attachment quarantine, PHP relay freezes and challenges have their own switches."},
			{YAMLPath: "verdict_callback.enabled", Type: "bool", Label: "Verdict callback hook"},
			{YAMLPath: "verdict_callback.url", Type: "string", Label: "Verdict callback URL"},
			{YAMLPath: "verdict_callback.hmac_secret", Type: "string", Label: "Verdict callback HMAC secret", Secret: true},
			{YAMLPath: "verdict_callback.hmac_secret_env", Type: "string", Label: "Verdict callback HMAC secret env", FileOnly: true},
			{YAMLPath: "verdict_callback.allow_unsigned", Type: "bool", Label: "Allow unsigned verdict callback"},
			{YAMLPath: "verdict_callback.require_response_signature", Type: "bool", Label: "Require signed verdict response", Nullable: true, Help: "Default on. Off accepts callback replies that carry no signature."},
			{YAMLPath: "verdict_callback.timeout_sec", Type: "int", Label: "Verdict callback timeout (sec)", Min: int64p(1), Max: int64p(30)},
		},
	},
	{
		ID:       "reputation",
		Title:    "Reputation",
		YAMLPath: "reputation",
		Icon:     "shield-check",
		Group:    SectionGroupIntegrations,
		Restart:  false,
		Fields: []SettingsField{
			{YAMLPath: "abuseipdb_key", Type: "string", Label: "AbuseIPDB API key", Secret: true},
			{YAMLPath: "whitelist", Type: "[]string", Label: "Whitelisted IPs", Help: "Never flagged as malicious"},
			{YAMLPath: "bot_verify_enabled", Type: "bool", Label: "Verify search-engine bots via rDNS", Nullable: true},
			{YAMLPath: "rspamd.enabled", Type: "bool", Label: "Rspamd threat-intel"},
			// #nosec G101 -- names of the config fields that hold the credential, not a credential.
			{YAMLPath: "rspamd.url", Type: "string", Label: "Rspamd controller URL", CredentialField: "rspamd.token", CredentialEnvField: "rspamd.token_env"},
			{YAMLPath: "rspamd.token", Type: "string", Label: "Rspamd controller password", Secret: true},
			{YAMLPath: "rspamd.token_env", Type: "string", Label: "Rspamd password env var", FileOnly: true},
			{YAMLPath: "upstream.enabled", Type: "bool", Label: "Upstream threat-intel cache"},
			// #nosec G101 -- names of the config fields that hold the credential, not a credential.
			{YAMLPath: "upstream.url", Type: "string", Label: "Upstream URL", CredentialField: "upstream.token", CredentialEnvField: "upstream.token_env"},
			{YAMLPath: "upstream.token", Type: "string", Label: "Upstream bearer token", Secret: true},
			{YAMLPath: "upstream.token_env", Type: "string", Label: "Upstream token env var", FileOnly: true},
			{YAMLPath: "upstream.cache_ttl_min", Type: "int", Label: "Upstream cache TTL (min)", Min: int64p(1), Max: int64p(1440)},
			{YAMLPath: "upstream.timeout_sec", Type: "int", Label: "Upstream request timeout (sec)", Min: int64p(1), Max: int64p(60)},

			{YAMLPath: "report.enabled", Type: "bool", Label: "Report confirmed abuse", Help: "Send signed, minimized reports for confirmed-abuse IPs. Targets are configured in YAML.", FieldGroup: FieldGroupAbuseReporting},
			{YAMLPath: "report.classes", Type: "[]string", Label: "Reported classes", Help: "bruteforce, credential_stuffing, bad_asn_egress, spam, web_attack. php_relay is accepted but not reported at present. Restart CSM after changing this list.", FieldGroup: FieldGroupAbuseReporting},
			{YAMLPath: "report.spool_max", Type: "int", Label: "Report spool size", Min: int64p(0), FieldGroup: FieldGroupAbuseReporting},

			{YAMLPath: "central.enabled", Type: "bool", Label: "Consume central abuse database", FieldGroup: FieldGroupCentralDB},
			{YAMLPath: "central.set_url", Type: "string", Label: "Scored-set URL", FieldGroup: FieldGroupCentralDB},
			{YAMLPath: "central.pubkey_env", Type: "string", Label: "Central public-key env var", FieldGroup: FieldGroupCentralDB, FileOnly: true},
			{YAMLPath: "central.auth_target", Type: "string", Label: "Signing report target", Help: "Name of the report target whose node key signs downloads; required by the central abuse database", FieldGroup: FieldGroupCentralDB},
			{YAMLPath: "central.action", Type: "string", Label: "Action on listed IPs", Help: "off | challenge | block_if_local_corroborated", FieldGroup: FieldGroupCentralDB},
			{YAMLPath: "central.block_threshold", Type: "int", Label: "Block score threshold", Min: int64p(0), Max: int64p(100), FieldGroup: FieldGroupCentralDB},
			{YAMLPath: "central.refresh_interval", Type: "string", Label: "Refresh interval", Help: "e.g. 6h", FieldGroup: FieldGroupCentralDB},
		},
	},
	{
		ID:       "email_protection",
		Title:    "Email Protection",
		YAMLPath: "email_protection",
		Icon:     "mail-shield",
		Group:    SectionGroupDetection,
		Restart:  false,
		Fields: []SettingsField{
			{YAMLPath: "password_check_interval_min", Type: "int", Label: "Password check interval (min)", Min: int64p(1)},
			{YAMLPath: "high_volume_senders", Type: "[]string", Label: "High-volume senders"},
			{YAMLPath: "rate_warn_threshold", Type: "int", Label: "Rate warn threshold", Min: int64p(1)},
			{YAMLPath: "rate_crit_threshold", Type: "int", Label: "Rate critical threshold", Min: int64p(1)},
			{YAMLPath: "rate_window_min", Type: "int", Label: "Rate window (min)", Min: int64p(1)},
			{YAMLPath: "known_forwarders", Type: "[]string", Label: "Known forwarders"},
		},
	},
	{
		ID:       "challenge",
		Title:    "Challenge",
		YAMLPath: "challenge",
		Icon:     "user-question",
		Group:    SectionGroupDetection,
		Restart:  true,
		Fields: []SettingsField{
			{YAMLPath: "enabled", Type: "bool", Label: "Challenge pages enabled"},
			{YAMLPath: "listen_port", Type: "int", Label: "Listen port", Min: int64p(1), Max: int64p(65535)},
			{YAMLPath: "difficulty", Type: "int", Label: "PoW difficulty (1-5)", Min: int64p(1), Max: int64p(5)},
			{YAMLPath: "trusted_proxies", Type: "[]string", Label: "Trusted proxy IPs"},
			// challenge.secret is auto-generated at daemon startup; intentionally
			// omitted so the UI cannot overwrite or leak the HMAC key.
		},
	},
	{
		ID:       "php_shield",
		Title:    "PHP Shield",
		YAMLPath: "php_shield",
		Feature:  "phpShield",
		Icon:     "brand-php",
		Group:    SectionGroupDetection,
		Restart:  true,
		Fields: []SettingsField{
			{YAMLPath: "enabled", Type: "bool", Label: "PHP Shield enabled", Help: "Report PHP Shield events. If the Shield is installed, CSM also loads it into every supported PHP version that lacks it and restarts that PHP. Takes effect after a restart."},
			{YAMLPath: "exempt_accounts", Type: "[]string", Label: "Exempt accounts", Help: "Hosting accounts where the Shield logs what it would block instead of blocking it. One per line. Takes effect after a restart."},
		},
	},
	{
		ID:       "detection",
		Title:    "Detection",
		YAMLPath: "detection",
		Icon:     "radar",
		Group:    SectionGroupDetection,
		Restart:  false,
		Fields: []SettingsField{
			{YAMLPath: "placement_backend", Type: "enum", Label: "Moved and linked file backend", Options: []string{"auto", "bpf", "legacy", "none"}, Help: "How realtime protection sees files renamed or hard-linked into a site. auto tries BPF, then fanotify (kernel 5.9 or newer), then none. bpf requires BPF. legacy uses fanotify only. none leaves those files to the deep scan. Takes effect after a restart."},
		},
	},
	{
		ID:       "signatures",
		Title:    "Signatures",
		YAMLPath: "signatures",
		Icon:     "scan",
		Group:    SectionGroupDetection,
		Restart:  true,
		Fields: []SettingsField{
			{YAMLPath: "auto_update", Type: "bool", Label: "Auto-update rules"},
			{YAMLPath: "update_interval", Type: "string", Label: "Update interval", Placeholder: "24h"},
			{YAMLPath: "yara_forge.enabled", Type: "bool", Label: "YARA-Forge enabled"},
			{YAMLPath: "yara_forge.tier", Type: "enum", Label: "YARA-Forge tier", Options: []string{"core", "extended", "full"}},
			{YAMLPath: "yara_forge.update_interval", Type: "string", Label: "YARA-Forge interval", Placeholder: "168h"},
			{YAMLPath: "yara_forge.download_url", Type: "string", Label: "YARA-Forge signed ZIP URL"},
			{YAMLPath: "disabled_rules", Type: "[]string", Label: "Disabled rule names"},
			{YAMLPath: "yara_worker_enabled", Type: "bool", Label: "Run YARA-X in a locked-down worker", Nullable: true, Help: "Default on. Off runs the scanner inside the root daemon."},
		},
	},
	{
		ID:       "advisories",
		Title:    "Vulnerability data",
		YAMLPath: "advisories",
		Icon:     "bug",
		Group:    SectionGroupDetection,
		Restart:  true,
		Fields: []SettingsField{
			{YAMLPath: "enabled", Type: "bool", Label: "Download vulnerability data", Nullable: true, Help: "Default on. Signed daily data on vulnerable WordPress plugins and on npm and Composer packages. Off leaves only the list built into CSM and your own file."},
			{YAMLPath: "url", Type: "string", Label: "Mirror URL", Help: "The project feed has a built-in verification key. Other HTTPS mirrors need a {version} directory and advisories.signing_key in csm.yaml or a drop-in."},
			{YAMLPath: "max_age", Type: "string", Label: "Warn when older than", Placeholder: "168h"},
		},
	},
	{
		ID:       "email_av",
		Title:    "Email AV",
		YAMLPath: "email_av",
		Feature:  "emailAV",
		Icon:     "virus",
		Group:    SectionGroupDetection,
		Restart:  true,
		Fields: []SettingsField{
			{YAMLPath: "enabled", Type: "bool", Label: "Email AV enabled"},
			{YAMLPath: "clamd_socket", Type: "string", Label: "clamd socket", FileOnly: true},
			{YAMLPath: "scan_timeout", Type: "string", Label: "Scan timeout", Placeholder: "30s"},
			{YAMLPath: "max_attachment_size", Type: "int", Label: "Max attachment bytes", Min: int64p(1024)},
			{YAMLPath: "max_archive_depth", Type: "int", Label: "Max archive depth", Min: int64p(1)},
			{YAMLPath: "max_archive_files", Type: "int", Label: "Max archive files", Min: int64p(1)},
			{YAMLPath: "max_extraction_size", Type: "int", Label: "Max extraction bytes", Min: int64p(1024)},
			{YAMLPath: "quarantine_infected", Type: "bool", Label: "Quarantine infected"},
			{YAMLPath: "scan_concurrency", Type: "int", Label: "Scan concurrency", Min: int64p(1), Max: int64p(64)},
		},
	},
	{
		ID:       "modsec",
		Title:    "ModSecurity",
		YAMLPath: "modsec",
		Icon:     "shield-lock",
		Group:    SectionGroupDetection,
		Restart:  true,
		Fields: []SettingsField{
			{YAMLPath: "rules_file", Type: "string", Label: "Rules file path", FileOnly: true},
			{YAMLPath: "overrides_file", Type: "string", Label: "Overrides file path", FileOnly: true},
			{YAMLPath: "reload_command", Type: "string", Label: "Reload command", FileOnly: true},
		},
	},
	{
		ID:       "performance",
		Title:    "Performance",
		YAMLPath: "performance",
		Icon:     "activity",
		Group:    SectionGroupOps,
		Restart:  true,
		Fields: []SettingsField{
			{YAMLPath: "enabled", Type: "bool", Label: "Performance checks", Nullable: true, Help: "Leave unset to inherit default (on)"},
			{YAMLPath: "load_high_multiplier", Type: "float", Label: "Load high multiplier"},
			{YAMLPath: "load_critical_multiplier", Type: "float", Label: "Load critical multiplier"},
			{YAMLPath: "php_process_warn_per_user", Type: "int", Label: "PHP process warn per user", Min: int64p(1), Feature: "php"},
			{YAMLPath: "php_process_critical_total_multiplier", Type: "int", Label: "PHP process crit multiplier", Min: int64p(1), Feature: "php"},
			{YAMLPath: "error_log_warn_size_mb", Type: "int", Label: "Error log warn size (MB)", Min: int64p(1)},
			{YAMLPath: "error_log_critical_size_mb", Type: "int", Label: "Error log critical size (MB)", Min: int64p(1), Help: "A bloated error_log over this size is High and alerts; smaller ones only show on the Performance page. Default 1024."},
			{YAMLPath: "mysql_join_buffer_max_mb", Type: "int", Label: "MySQL join buffer max (MB)", Min: int64p(1)},
			{YAMLPath: "mysql_wait_timeout_max", Type: "int", Label: "MySQL wait timeout max (s)", Min: int64p(1)},
			{YAMLPath: "mysql_max_connections_per_user", Type: "int", Label: "MySQL max connections per user", Min: int64p(1)},
			{YAMLPath: "redis_bgsave_min_interval", Type: "int", Label: "Redis bgsave min interval (s)", Min: int64p(1)},
			{YAMLPath: "redis_large_dataset_gb", Type: "int", Label: "Redis large dataset (GB)", Min: int64p(1)},
			{YAMLPath: "wp_memory_limit_max_mb", Type: "int", Label: "WP memory limit max (MB)", Min: int64p(32), Feature: "php"},
			{YAMLPath: "wp_transient_warn_mb", Type: "int", Label: "WP transient warn (MB)", Min: int64p(1), Feature: "php"},
			{YAMLPath: "wp_transient_critical_mb", Type: "int", Label: "WP transient critical (MB)", Min: int64p(1), Feature: "php"},
			{YAMLPath: "wp_cron_fix.interval_minutes", Type: "int", Label: "WP-Cron fix: system cron interval (min)", Min: int64p(1), Max: int64p(60), Help: "How often the installed system cron runs wp-cron.php. Only bounds task latency; WordPress keeps its own event schedule. Default 15.", Feature: "php"},
			{YAMLPath: "wp_cron_fix.php_bin", Type: "string", Label: "WP-Cron fix: PHP binary", Placeholder: "/usr/local/bin/php", Help: "Overrides the cron interpreter for every site. Leave empty to use the unambiguous cPanel MultiPHP version, then auto-detect.", FileOnly: true, Feature: "php"},
		},
	},
	{
		ID:       "cloudflare",
		Title:    "Cloudflare",
		YAMLPath: "cloudflare",
		Icon:     "cloud",
		Group:    SectionGroupIntegrations,
		Restart:  true,
		Fields: []SettingsField{
			{YAMLPath: "enabled", Type: "bool", Label: "Cloudflare integration"},
			{YAMLPath: "refresh_hours", Type: "int", Label: "Refresh interval (hours)", Min: int64p(1), Max: int64p(168)},
		},
	},
	{
		ID:       "geoip",
		Title:    "GeoIP",
		YAMLPath: "geoip",
		Icon:     "world",
		Group:    SectionGroupIntegrations,
		Restart:  true,
		Fields: []SettingsField{
			{YAMLPath: "account_id", Type: "string", Label: "MaxMind account ID"},
			{YAMLPath: "license_key", Type: "string", Label: "MaxMind license key", Secret: true},
			{YAMLPath: "editions", Type: "[]enum", Label: "Database editions", OptionsSource: "geoip_editions", Help: "Which MaxMind databases to download. GeoLite2-* are free; GeoIP2-* require a paid subscription."},
			{YAMLPath: "auto_update", Type: "bool", Label: "Auto-update databases", Nullable: true},
			{YAMLPath: "update_interval", Type: "string", Label: "Update interval", Placeholder: "24h"},
		},
	},
	{
		ID:       "infra_ips",
		Title:    "Infra IPs",
		YAMLPath: "infra_ips",
		Icon:     "server",
		Group:    SectionGroupOps,
		Restart:  true,
		Fields: []SettingsField{
			{YAMLPath: "", Type: "[]string", Label: "Trusted infra IPs and CIDRs"},
		},
	},
	{
		ID:       "disabled_checks",
		Title:    "Disabled checks",
		YAMLPath: "disabled_checks",
		Icon:     "x-circle",
		Group:    SectionGroupOps,
		Restart:  false,
		Fields: []SettingsField{
			{YAMLPath: "", Type: "[]enum", Label: "Skip scheduled check runners", OptionsSource: "disabled_check_names", Help: "Selecting a finding name skips the scheduled check runner or runners that emit it, including sibling findings from the same runner. Realtime findings are not affected. For email-only suppression, use Alerts > Disabled check names instead."},
		},
	},
	{
		ID:       "sentry",
		Title:    "Sentry",
		YAMLPath: "sentry",
		Icon:     "bug",
		Group:    SectionGroupIntegrations,
		Restart:  true,
		Fields: []SettingsField{
			{YAMLPath: "enabled", Type: "bool", Label: "Sentry enabled"},
			{YAMLPath: "dsn", Type: "string", Label: "Sentry DSN", Secret: true},
			{YAMLPath: "environment", Type: "string", Label: "Environment", Placeholder: "production"},
			{YAMLPath: "sample_rate", Type: "float", Label: "Sample rate (0 to 1.0)"},
			{YAMLPath: "debug", Type: "bool", Label: "Debug logging"},
		},
	},
	{
		ID:       "firewall",
		Title:    "Firewall",
		YAMLPath: "firewall",
		Icon:     "shield-lock",
		Group:    SectionGroupFirewall,
		Restart:  true,
		Fields: []SettingsField{
			{YAMLPath: "enabled", Type: "bool", Label: "Firewall enabled", Help: "Activates the nftables-based firewall on next daemon restart. Verify port lists below before enabling to avoid lockout.", FieldGroup: FieldGroupAccessPorts},
			{YAMLPath: "ipv6", Type: "bool", Label: "IPv6 dual-stack", FieldGroup: FieldGroupIPv6},

			{YAMLPath: "tcp_in", Type: "[]int", Label: "Inbound TCP ports", Help: "List ports that should accept public connections. The shipped list includes SSH (22). For private access, exclude the port from public lists and configure trusted sources. WebUI port must be present or you will lose remote access on restart.", FieldGroup: FieldGroupAccessPorts},
			{YAMLPath: "tcp_out", Type: "[]int", Label: "Outbound TCP ports", FieldGroup: FieldGroupAccessPorts},
			{YAMLPath: "udp_in", Type: "[]int", Label: "Inbound UDP ports", FieldGroup: FieldGroupAccessPorts},
			{YAMLPath: "udp_out", Type: "[]int", Label: "Outbound UDP ports", Help: "Includes 6277/24441 by default for SpamAssassin DCC/Pyzor; do not remove unless rspamd-only.", FieldGroup: FieldGroupAccessPorts},
			{YAMLPath: "tcp6_in", Type: "[]int", Label: "Inbound TCP6 ports", Help: "Empty inherits tcp_in. Only set when IPv6 should differ from IPv4.", FieldGroup: FieldGroupIPv6},
			{YAMLPath: "tcp6_out", Type: "[]int", Label: "Outbound TCP6 ports", Help: "Empty inherits tcp_out.", FieldGroup: FieldGroupIPv6},
			{YAMLPath: "udp6_in", Type: "[]int", Label: "Inbound UDP6 ports", Help: "Empty inherits udp_in.", FieldGroup: FieldGroupIPv6},
			{YAMLPath: "udp6_out", Type: "[]int", Label: "Outbound UDP6 ports", Help: "Empty inherits udp_out.", FieldGroup: FieldGroupIPv6},

			{YAMLPath: "restricted_tcp", Type: "[]int", Label: "Restricted TCP ports", Help: "Excludes ports from both public TCP lists. Trusted sources can still connect. Keep these ports outside the passive FTP range.", FieldGroup: FieldGroupAccessPorts},
			{YAMLPath: "required_tcp_out", Type: "[]int", Label: "Required outbound TCP ports", Help: "Checked only, never added to the policy: validation warns when an effective outbound family omits one. Integrations declare the ports they dial in their own conf.d fragment.", FieldGroup: FieldGroupAccessPorts},
			{YAMLPath: "passive_ftp_start", Type: "int", Label: "Passive FTP range start", Min: int64p(1024), Max: int64p(65535), FieldGroup: FieldGroupAccessPorts},
			{YAMLPath: "passive_ftp_end", Type: "int", Label: "Passive FTP range end", Min: int64p(1024), Max: int64p(65535), FieldGroup: FieldGroupAccessPorts},
			{YAMLPath: "drop_nolog", Type: "[]int", Label: "Silent-drop ports", Help: "Dropped without logging to keep scanner noise out of the log.", FieldGroup: FieldGroupLogging},

			{YAMLPath: "conn_rate_limit", Type: "int", Label: "Conn rate limit (per IP/min)", Min: int64p(0), Max: int64p(100000), Help: "0 disables. 200 tolerates shared CGNAT egress. IPv6 metered per /64.", FieldGroup: FieldGroupRateLimits},
			{YAMLPath: "conn_limit", Type: "int", Label: "Concurrent connections per IPv4", Min: int64p(0), Max: int64p(100000), Help: "0 disables. IPv4 only (no IPv6).", FieldGroup: FieldGroupRateLimits},
			{YAMLPath: "syn_flood_protection", Type: "bool", Label: "SYN flood protection", Help: "Dual-stack; IPv6 metered per /64.", FieldGroup: FieldGroupFloodProtection},
			{YAMLPath: "udp_flood", Type: "bool", Label: "UDP flood protection", Help: "Dual-stack; IPv6 metered per /64.", FieldGroup: FieldGroupFloodProtection},
			{YAMLPath: "udp_flood_rate", Type: "int", Label: "UDP packets/sec", Min: int64p(1), Max: int64p(100000), Help: "Per source; IPv6 metered per /64.", FieldGroup: FieldGroupFloodProtection},
			{YAMLPath: "udp_flood_burst", Type: "int", Label: "UDP burst allowance", Min: int64p(1), Max: int64p(1000000), Help: "Per source; IPv6 metered per /64.", FieldGroup: FieldGroupFloodProtection},

			{YAMLPath: "deny_ip_limit", Type: "int", Label: "Permanent block cap", Min: int64p(0), Max: int64p(1000000), Help: fmt.Sprintf("0 = unlimited. Default %d.", firewall.DefaultConfig().DenyIPLimit), FieldGroup: FieldGroupLimits},
			{YAMLPath: "deny_temp_ip_limit", Type: "int", Label: "Temporary block cap", Min: int64p(0), Max: int64p(1000000), Help: fmt.Sprintf("0 = unlimited for existing blocking; automatic admission then plans for %d slots. Default %d.", admission.TemporaryCapacity, firewall.DefaultConfig().DenyTempIPLimit), FieldGroup: FieldGroupLimits},

			{YAMLPath: "country_block", Type: "[]string", Label: "Country block (ISO-3166)", Help: "Two-letter codes, one per line.", FieldGroup: FieldGroupGeoDynDNS},
			{YAMLPath: "country_db_path", Type: "string", Label: "Country DB path override", Placeholder: "(default: <state_path>/geoip)", FieldGroup: FieldGroupGeoDynDNS, FileOnly: true},
			{YAMLPath: "dyndns_hosts", Type: "[]string", Label: "DynDNS hosts", Help: "Resolved every 5 minutes and merged into the trusted set.", FieldGroup: FieldGroupGeoDynDNS},

			{YAMLPath: "smtp_block", Type: "bool", Label: "Block outbound SMTP", Help: "When enabled, only smtp_allow_users may originate outbound mail. Verify allow list first.", FieldGroup: FieldGroupSMTPControls},
			{YAMLPath: "smtp_allow_users", Type: "[]string", Label: "SMTP allow users", Help: "root and the mail server's own users are always allowed.", FieldGroup: FieldGroupSMTPControls},
			{YAMLPath: "smtp_ports", Type: "[]int", Label: "SMTP ports", FieldGroup: FieldGroupSMTPControls},
			{YAMLPath: "local_port_locks", Type: "[]string", Label: "Local port locks", Help: "PORT:user,user. Only these users and root may open new connections to the port on this host.", FieldGroup: FieldGroupSMTPControls},

			{YAMLPath: "log_dropped", Type: "bool", Label: "Log dropped packets", FieldGroup: FieldGroupLogging},
			{YAMLPath: "log_rate", Type: "int", Label: "Log entries per minute", Min: int64p(0), Max: int64p(10000), FieldGroup: FieldGroupLogging},
		},
	},
}

// SettingsSectionIDs returns the ordered list of section IDs.
func SettingsSectionIDs() []string {
	out := make([]string, 0, len(settingsSections))
	for _, s := range settingsSections {
		out = append(out, s.ID)
	}
	return out
}

// LookupSettingsSection returns the section with the given ID.
func LookupSettingsSection(id string) (SettingsSection, bool) {
	for _, s := range settingsSections {
		if s.ID == id {
			return withReloadPolicy(s), true
		}
	}
	return SettingsSection{}, false
}

// AllSettingsSections returns the list of sections. Intended for
// read-only consumers such as the dashboard navigation.
func AllSettingsSections() []SettingsSection {
	out := make([]SettingsSection, len(settingsSections))
	for i, s := range settingsSections {
		out[i] = withReloadPolicy(s)
	}
	return out
}

func withReloadPolicy(section SettingsSection) SettingsSection {
	for _, policy := range config.HotReloadManifest() {
		if policy.Field == section.YAMLPath {
			section.Restart = policy.RestartRequired
			section.ReloadTag = policy.Tag
			break
		}
	}
	return section
}
