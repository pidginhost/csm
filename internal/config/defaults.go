package config

import (
	"fmt"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pidginhost/csm/internal/antispam"
	"github.com/pidginhost/csm/internal/firewall"
)

// keyDefault is one key with a built-in default. The loader takes both the
// value and the ways of writing the key that still mean "use the default" from
// here only. A key without an entry loads as unset when omitted; if unset means
// anything but off, such as a nil *bool, the code reading it says what.
type keyDefault struct {
	key string
	// value has exactly the type of the config field.
	value any
	unset unsetRule
}

// unsetRule says when a key takes its default.
type unsetRule int

const (
	// zeroIsUnset is for keys where 0, "" and [] have no meaning of their own.
	zeroIsUnset unsetRule = iota
	// negativeIsUnset is zeroIsUnset for keys that also read a negative as
	// unset.
	negativeIsUnset
	// auditFileOn and auditSyslogOn are zeroIsUnset once that sink is on.
	auditFileOn
	auditSyslogOn
	// A custom mirror without a key must stay offline on upgrade.
	projectAdvisoryFeed

	// The rules from here on look at what the operator wrote.

	// nullIsUnset keeps every written value except null, so an explicit 0,
	// false or [] is the operator's choice.
	nullIsUnset
	// aliasOfNullIsZero is nullIsUnset, except that an alias of a null loads
	// as the zero value.
	aliasOfNullIsZero
	// nullIsZero keeps every written value and loads a null as the zero value.
	nullIsZero
)

func (r unsetRule) readsNode() bool { return r >= nullIsUnset }

// takesDefault applies the rule to a decoded field and the node it came from,
// nil when the key was left out.
func (r unsetRule) takesDefault(cfg *Config, field reflect.Value, node *yaml.Node) bool {
	zero := field.IsZero() || field.Kind() == reflect.Slice && field.Len() == 0
	switch r {
	case zeroIsUnset:
		return zero
	case negativeIsUnset:
		return field.Int() <= 0
	case auditFileOn:
		return zero && cfg.Alerts.AuditLog.File.Enabled
	case auditSyslogOn:
		return zero && cfg.Alerts.AuditLog.Syslog.Enabled
	case projectAdvisoryFeed:
		return zero && cfg.usesProjectAdvisoryFeed()
	case nullIsUnset:
		return node == nil || yamlNodeIsNull(node)
	case aliasOfNullIsZero:
		return node == nil || node.Tag == "!!null"
	case nullIsZero:
		return node == nil
	}
	panic(fmt.Sprintf("config: unknown unset rule %d", r))
}

func (cfg *Config) usesProjectAdvisoryFeed() bool {
	return cfg.Advisories.URL == "" || strings.TrimSpace(cfg.Advisories.URL) == DefaultAdvisoryURL
}

// builtInDefaults returns the table. Every call builds new lists, so configs
// never share a backing array.
func builtInDefaults() []keyDefault {
	defaults := []keyDefault{
		{"state_path", "/var/lib/csm/state", zeroIsUnset},
		{"mode", ModeEnforce, zeroIsUnset},
		{"backdoor_ports", []int{4444, 5555, 55553, 55555, 31337}, nullIsUnset},

		// A config written before the key existed must not read as "disable
		// protection".
		{"integrity.immutable", true, nullIsZero},

		// A config that omits the key must not start alerting on every webmail
		// login.
		{"suppressions.suppress_webmail_alerts", true, nullIsZero},

		{"alerts.max_per_hour", 30, zeroIsUnset},
		{"alerts.audit_log.file.path", "/var/log/csm/audit.jsonl", auditFileOn},
		{"alerts.audit_log.syslog.network", "udp", auditSyslogOn},
		{"alerts.audit_log.syslog.facility", "local0", auditSyslogOn},
		{"alerts.block_digest.interval", "1h", zeroIsUnset},
		{"alerts.block_digest.send_on", "any", zeroIsUnset},
		// 0 means "always show the summary section".
		{"alerts.block_digest.min_block", 1, aliasOfNullIsZero},

		{"signatures.rules_dir", "/opt/csm/rules", zeroIsUnset},
		{"signatures.yara_forge.tier", "core", zeroIsUnset},
		{"signatures.yara_forge.update_interval", "168h", zeroIsUnset},

		{"webui.session_lifetime", DefaultBrowserSessionLifetime, zeroIsUnset},
		{"webui.session_idle_timeout", DefaultBrowserSessionIdleTimeout, zeroIsUnset},
		{"webui.listen", "0.0.0.0:9443", zeroIsUnset},

		// http_flood_threshold has no entry: 0 means disabled, and that is the
		// shipped behavior.
		{"thresholds.mail_queue_warn", 500, zeroIsUnset},
		{"thresholds.mail_queue_crit", 2000, zeroIsUnset},
		{"thresholds.deep_scan_interval_min", 60, zeroIsUnset},
		{"thresholds.exposed_file_scan_depth", DefaultExposedFileScanDepth, zeroIsUnset},
		{"thresholds.plugin_check_interval_min", 1440, zeroIsUnset},
		{"thresholds.brute_force_window", 5000, zeroIsUnset},
		{"thresholds.php_config_walk_max_dirs", 50000, negativeIsUnset},
		{"thresholds.php_config_walk_max_entries", 500000, negativeIsUnset},
		{"thresholds.domlog_max_files", 1000, zeroIsUnset},
		{"thresholds.account_scan_max_files", 10000, zeroIsUnset},
		{"thresholds.crontab_base64_blob_max_bytes", 16384, zeroIsUnset},
		{"thresholds.domlog_tail_lines", 500, zeroIsUnset},
		{"thresholds.domlog_max_age_min", 30, zeroIsUnset},
		{"thresholds.mail_log_tail_lines", 500, zeroIsUnset},
		{"thresholds.syslog_messages_tail_lines", 200, zeroIsUnset},
		{"thresholds.ftp_fail_window_min", 30, zeroIsUnset},
		{"thresholds.cred_stuffing_distinct_accounts", 5, zeroIsUnset},
		{"thresholds.pam_bruteforce_threshold", 5, zeroIsUnset},
		{"thresholds.pam_bruteforce_window_min", 10, zeroIsUnset},
		{"thresholds.modsec_escalation_hits", 3, zeroIsUnset},
		{"thresholds.modsec_escalation_window_min", 10, zeroIsUnset},
		{"thresholds.modsec_low_confidence_escalation_hits", 30, zeroIsUnset},
		{"thresholds.http_flood_window_min", 5, negativeIsUnset},
		{"thresholds.http_ua_spoof_threshold", 30, negativeIsUnset},
		{"thresholds.http_scanner_error_pct", DefaultHTTPScannerErrorPct, zeroIsUnset},
		{"thresholds.http_scanner_min_distinct_paths", DefaultHTTPScannerMinDistinctPaths, zeroIsUnset},
		{"thresholds.http_scanner_status_codes", DefaultHTTPScannerStatusCodes(), zeroIsUnset},
		{"thresholds.smtp_bruteforce_threshold", 5, zeroIsUnset},
		{"thresholds.smtp_bruteforce_window_min", 10, zeroIsUnset},
		{"thresholds.smtp_bruteforce_suppress_min", 60, zeroIsUnset},
		{"thresholds.smtp_bruteforce_subnet_threshold", 8, zeroIsUnset},
		{"thresholds.smtp_account_spray_threshold", 12, zeroIsUnset},
		{"thresholds.smtp_bruteforce_max_tracked", 20000, zeroIsUnset},
		// 0 disables the slow-brute signal.
		{"thresholds.smtp_bruteforce_slow_threshold", 40, nullIsUnset},
		{"thresholds.smtp_bruteforce_slow_window_min", 360, zeroIsUnset},
		{"thresholds.smtp_probe_threshold", 100, nullIsZero},
		{"thresholds.smtp_probe_window_min", 5, zeroIsUnset},
		{"thresholds.smtp_probe_suppress_min", 60, zeroIsUnset},
		{"thresholds.smtp_probe_max_tracked", 20000, zeroIsUnset},
		{"thresholds.mail_bruteforce_threshold", 5, zeroIsUnset},
		{"thresholds.mail_bruteforce_window_min", 10, zeroIsUnset},
		{"thresholds.mail_bruteforce_suppress_min", 60, zeroIsUnset},
		{"thresholds.mail_bruteforce_subnet_threshold", 8, zeroIsUnset},
		{"thresholds.mail_account_spray_threshold", 12, zeroIsUnset},
		{"thresholds.mail_bruteforce_max_tracked", 20000, zeroIsUnset},
		// 0 disables the slow-brute signal.
		{"thresholds.mail_bruteforce_slow_threshold", 40, nullIsUnset},
		{"thresholds.mail_bruteforce_slow_window_min", 360, zeroIsUnset},
		{"thresholds.mail_brute_account_key", "builtin:dovecot-user", zeroIsUnset},
		{"thresholds.mail_spray_mode", "observe", zeroIsUnset},
		{"thresholds.mail_spray_window_min", 7 * 24 * 60, zeroIsUnset},
		// 0 disables either rule.
		{"thresholds.mail_spray_breadth_mailboxes", 2, nullIsUnset},
		{"thresholds.mail_spray_missing_networks", 3, nullIsUnset},
		{"thresholds.mail_spray_block_expiry", DefaultMailSprayBlockExpiry, zeroIsUnset},
		{"thresholds.full_scan_max_file_mb", 16, zeroIsUnset},
		{"thresholds.scan_job_retention", 20, zeroIsUnset},
		// false turns either feature off.
		{"thresholds.rolling_coverage", true, nullIsZero},
		{"thresholds.dropper_detection", true, nullIsZero},
		{"thresholds.dropper_unlink_ttl_sec", DefaultDropperUnlinkTTLSec, zeroIsUnset},
		// 0 disables either check.
		{"thresholds.http_asn_crawl_min_ips", DefaultHTTPASNCrawlMinIPs, nullIsZero},
		{"thresholds.xmlrpc_threshold", DefaultXMLRPCThreshold, nullIsZero},
		{"thresholds.http_asn_crawl_min_expensive", DefaultHTTPASNCrawlMinExpensive, zeroIsUnset},
		{"thresholds.http_asn_crawl_min_share_pct", DefaultHTTPASNCrawlMinSharePct, zeroIsUnset},
		{"thresholds.http_asn_crawl_high_amp_pct", DefaultHTTPASNCrawlHighAmpPct, zeroIsUnset},
		{"thresholds.http_asn_crawl_high_volume_mult", DefaultHTTPASNCrawlHighVolMult, zeroIsUnset},
		{"thresholds.http_asn_crawl_max_prefix", DefaultHTTPASNCrawlMaxPrefix, zeroIsUnset},
		{"thresholds.http_asn_crawl_16_pref_pct", DefaultHTTPASNCrawl16PrefPct, zeroIsUnset},
		{"thresholds.http_asn_crawl_max_tracked_ips", DefaultHTTPASNCrawlMaxTrackedIPs, zeroIsUnset},
		{"thresholds.http_asn_crawl_window_min", DefaultHTTPASNCrawlWindowMin, zeroIsUnset},
		// [] drops the safety seed.
		{"thresholds.http_asn_crawl_reverse_proxy_asns", append([]uint(nil), httpASNCrawlReverseProxySeed...), nullIsZero},

		{"challenge.listen_addr", "127.0.0.1", zeroIsUnset},
		{"challenge.listen_port", 8439, zeroIsUnset},
		{"challenge.difficulty", 2, zeroIsUnset},

		{"geoip.editions", []string{"GeoLite2-City", "GeoLite2-ASN"}, zeroIsUnset},
		{"geoip.update_interval", "24h", zeroIsUnset},

		{"email_av.clamd_socket", DefaultClamdSocket, zeroIsUnset},
		{"email_av.scan_timeout", "30s", zeroIsUnset},
		{"email_av.max_attachment_size", int64(25 << 20), zeroIsUnset},
		{"email_av.max_archive_depth", 1, zeroIsUnset},
		{"email_av.max_archive_files", 50, zeroIsUnset},
		{"email_av.max_extraction_size", int64(100 << 20), zeroIsUnset},
		{"email_av.scan_concurrency", 4, zeroIsUnset},
		{"email_av.worker_memory_limit", int64(DefaultWorkerMemoryLimit), zeroIsUnset},

		{"email_protection.password_check_interval_min", 1440, zeroIsUnset},
		{"email_protection.rate_warn_threshold", 50, zeroIsUnset},
		{"email_protection.rate_crit_threshold", 100, zeroIsUnset},
		{"email_protection.rate_window_min", 10, zeroIsUnset},

		// false turns off dry run or one hold signal.
		{"email_protection.forward_guard.dry_run", true, nullIsZero},
		{"email_protection.forward_guard.hold_signals.bounce_backscatter", true, nullIsZero},
		{"email_protection.forward_guard.hold_signals.spam_flagged", true, nullIsZero},
		{"email_protection.forward_guard.hold_signals.malware", true, nullIsZero},
		{"email_protection.forward_guard.hold_signals.bad_sender_ip", true, nullIsZero},
		{"email_protection.forward_guard.hold_signals.auth_fail", true, nullIsZero},
		{"email_protection.forward_guard.quarantine_retention_days", 14, nullIsZero},

		// A written zero or empty value is kept so validation can refuse it.
		{"email_protection.antispam.dry_run", true, nullIsUnset},
		{"email_protection.antispam.rspamd_socket", antispam.DefaultSocket, nullIsUnset},
		{"email_protection.antispam.reject_score", antispam.DefaultRejectScore, nullIsUnset},
		{"email_protection.antispam.tag_score", antispam.DefaultTagScore, nullIsUnset},
		{"email_protection.antispam.learning.reporter", antispam.ReporterDomain, nullIsUnset},

		// account_volume_per_hour has no entry: 0 means "derive it from the
		// panel's hourly mail limit".
		{"email_protection.php_relay.rate_window_min", 5, zeroIsUnset},
		{"email_protection.php_relay.header_score_volume_min", 5, zeroIsUnset},
		{"email_protection.php_relay.absolute_volume_per_hour", 30, zeroIsUnset},
		{"email_protection.php_relay.fanout_distinct_scripts", 3, zeroIsUnset},
		{"email_protection.php_relay.fanout_distinct_recipients", 5, nullIsZero},
		{"email_protection.php_relay.fanout_window_min", 5, zeroIsUnset},
		{"email_protection.php_relay.ip_recipient_spread", 5, nullIsUnset},
		{"email_protection.php_relay.ip_recipient_window_hours", 24, zeroIsUnset},
		{"email_protection.php_relay.ip_recipient_mode", "observe", zeroIsUnset},
		{"email_protection.php_relay.policies_dir", "/opt/csm/policies/php_relay", zeroIsUnset},

		{"auto_response.http_scanner_action", "challenge", zeroIsUnset},
		{"auto_response.http_asn_crawl_tempban", DefaultHTTPASNCrawlTempban, zeroIsUnset},
		{"auto_response.php_relay.max_actions_per_minute", 60, zeroIsUnset},
		{"auto_response.max_file_actions_per_hour", DefaultMaxFileActionsPerHour, zeroIsUnset},
		{"auto_response.max_file_actions_per_account_per_hour", DefaultMaxFileActionsPerAccountPerHour, zeroIsUnset},
		{"auto_response.max_file_action_failures_per_hour", DefaultMaxFileActionFailuresPerHour, zeroIsUnset},
		{"auto_response.max_blocks_per_hour", DefaultMaxBlocksPerHour, zeroIsUnset},
		// The block path keeps fallbacks for Config values assembled in code.
		// A loaded config resolves an omitted key here so status surfaces show
		// the effective setting, and validation can refuse a written zero.
		{"auto_response.block_expiry", DefaultBlockExpiry, nullIsUnset},
		{"auto_response.netblock_threshold", DefaultNetBlockThreshold, nullIsUnset},
		{"auto_response.netblock_window", DefaultNetBlockWindow, nullIsUnset},
		{"auto_response.permblock_count", DefaultPermBlockCount, nullIsUnset},
		{"auto_response.permblock_interval", DefaultPermBlockInterval, nullIsUnset},
		{"auto_response.mail_auth_recovery.down_grace", "10m", zeroIsUnset},
		{"auto_response.mail_auth_recovery.max_restarts_per_hour", 3, zeroIsUnset},
		{"auto_response.mail_auth_recovery.restart_command", "/usr/local/cpanel/scripts/restartsrv_dovecot", zeroIsUnset},
		// Tight, because the callback runs on the block hot path.
		{"auto_response.verdict_callback.timeout_sec", 2, zeroIsUnset},

		{"performance.load_high_multiplier", 1.0, zeroIsUnset},
		{"performance.load_critical_multiplier", 2.0, zeroIsUnset},
		{"performance.php_process_warn_per_user", 20, zeroIsUnset},
		{"performance.php_process_critical_total_multiplier", 5, zeroIsUnset},
		{"performance.error_log_warn_size_mb", 50, zeroIsUnset},
		{"performance.error_log_critical_size_mb", 1024, zeroIsUnset},
		{"performance.mysql_join_buffer_max_mb", 64, zeroIsUnset},
		{"performance.mysql_wait_timeout_max", 3600, zeroIsUnset},
		{"performance.mysql_max_connections_per_user", 10, zeroIsUnset},
		{"performance.redis_bgsave_min_interval", 900, zeroIsUnset},
		{"performance.redis_large_dataset_gb", 4, zeroIsUnset},
		{"performance.wp_memory_limit_max_mb", 512, zeroIsUnset},
		{"performance.wp_transient_warn_mb", 1, zeroIsUnset},
		{"performance.wp_transient_critical_mb", 10, zeroIsUnset},
		{"performance.wp_cron_fix.interval_minutes", 15, zeroIsUnset},

		{"cloudflare.refresh_hours", 6, negativeIsUnset},

		// Retention defaults apply with the feature off too, so turning it on
		// without further tuning gives the documented behaviour.
		{"retention.findings_days", 90, zeroIsUnset},
		{"retention.history_days", 30, zeroIsUnset},
		{"retention.reputation_days", 180, zeroIsUnset},
		{"retention.sweep_interval", "24h", zeroIsUnset},
		{"retention.compact_min_size_mb", 128, aliasOfNullIsZero},
		{"retention.compact_fill_ratio", 0.5, zeroIsUnset},

		{"backup.schedule", "24h", zeroIsUnset},
		{"backup.destination_dir", "/var/lib/csm/backups", zeroIsUnset},
		{"backup.filename", "csm-{date}.csmbak", zeroIsUnset},
		// A written 0 is kept so Validate refuses it rather than pruning
		// archives the operator meant to keep.
		{"backup.retention_days", 14, nullIsUnset},

		{"mail_logs.source", "auto", zeroIsUnset},
		// Debian and Ubuntu run Postfix in the postfix@- instance unit.
		// Journal matches are exact, so other instances must be listed.
		{"mail_logs.units", []string{"postfix", "postfix@-", "dovecot"}, zeroIsUnset},
		{"stalwart.log_dir", "/var/log/stalwart", zeroIsUnset},
		{"stalwart.log_prefix", "stalwart.log", zeroIsUnset},
		{"stalwart.api_url", "http://127.0.0.1:8080", zeroIsUnset},
		{"stalwart.api_key_file", "/etc/csm/stalwart-api.key", zeroIsUnset},

		{"advisories.url", DefaultAdvisoryURL, zeroIsUnset},
		{"advisories.signing_key", DefaultAdvisorySigningKey, projectAdvisoryFeed},
		{"advisories.max_age", "168h", zeroIsUnset},

		{"updates.interval", "24h", zeroIsUnset},
		{"updates.package_name", "csm", zeroIsUnset},

		{"reputation.bot_ranges.update_interval", "24h", zeroIsUnset},
		{"reputation.rspamd.url", "http://127.0.0.1:11334", zeroIsUnset},
		{"reputation.upstream.cache_ttl_min", 15, zeroIsUnset},
		{"reputation.upstream.timeout_sec", 5, zeroIsUnset},

		// "auto" picks BPF where the kernel has it and falls back to polling.
		// The ports are the standard submission and relay ones; operators can
		// add others such as 2525.
		{"detection.direct_smtp_egress.backend", "auto", zeroIsUnset},
		{"detection.direct_smtp_egress.ports", []int{25, 465, 587}, zeroIsUnset},
		{"detection.placement_backend", "auto", zeroIsUnset},
	}

	// The firewall package owns its values. Taking all of them means a partial
	// firewall block, such as "enabled: true" alone, never loses a default and
	// ends in a DROP policy with empty accept lists.
	fw := reflect.ValueOf(firewall.DefaultConfig()).Elem()
	for i := range fw.NumField() {
		if !fw.Field(i).IsZero() {
			key := "firewall." + yamlFieldName(fw.Type().Field(i))
			defaults = append(defaults, keyDefault{key, fw.Field(i).Interface(), nullIsUnset})
		}
	}
	return defaults
}

// fillDefaults gives every unset key its built-in default.
func fillDefaults(cfg *Config, written writtenKeys) {
	if cfg.Firewall == nil {
		cfg.Firewall = &firewall.FirewallConfig{}
	}
	for _, d := range builtInDefaults() {
		var node *yaml.Node
		if d.unset.readsNode() {
			node = written.node(d.key)
		}
		if field := configField(cfg, d.key); d.unset.takesDefault(cfg, field, node) {
			field.Set(reflect.ValueOf(d.value))
		}
	}
}

// configField returns the field for a dotted YAML key. The keys are constants,
// so an unknown one is a programming error.
func configField(cfg *Config, key string) reflect.Value {
	v := reflect.ValueOf(cfg).Elem()
next:
	for name := range strings.SplitSeq(key, ".") {
		v = reflect.Indirect(v)
		for i := range v.NumField() {
			if yamlFieldName(v.Type().Field(i)) == name {
				v = v.Field(i)
				continue next
			}
		}
		panic(fmt.Sprintf("config: default for unknown key %s", key))
	}
	return v
}

// writtenKeys holds what the operator wrote: for each section path ("" is the
// top level), its keys and their YAML nodes.
type writtenKeys map[string]map[string]yaml.Node

// Keep the sections in one decode. yaml.v3 counts alias expansion across a
// decode, so opening each section separately changes which documents load.
// Only sections that need the original nodes belong here. The table owns
// the decision about whether each written value takes its default.
func readWrittenKeys(data []byte) (writtenKeys, error) {
	var raw struct {
		Thresholds      map[string]yaml.Node `yaml:"thresholds"`
		EmailProtection struct {
			ForwardGuard map[string]yaml.Node `yaml:"forward_guard"`
			PHPRelay     map[string]yaml.Node `yaml:"php_relay"`
			Antispam     map[string]yaml.Node `yaml:"antispam"`
		} `yaml:"email_protection"`
		Alerts struct {
			BlockDigest map[string]yaml.Node `yaml:"block_digest"`
		} `yaml:"alerts"`
		Retention     map[string]yaml.Node `yaml:"retention"`
		Backup        map[string]yaml.Node `yaml:"backup"`
		Integrity     map[string]yaml.Node `yaml:"integrity"`
		Suppressions  map[string]yaml.Node `yaml:"suppressions"`
		AutoResponse  map[string]yaml.Node `yaml:"auto_response"`
		Firewall      map[string]yaml.Node `yaml:"firewall"`
		BackdoorPorts yaml.Node            `yaml:"backdoor_ports"`
		WebServer     map[string]yaml.Node `yaml:"web_server"`
		Challenge     map[string]yaml.Node `yaml:"challenge"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	written := writtenKeys{
		"thresholds":                     raw.Thresholds,
		"email_protection.forward_guard": raw.EmailProtection.ForwardGuard,
		"email_protection.php_relay":     raw.EmailProtection.PHPRelay,
		"email_protection.antispam":      raw.EmailProtection.Antispam,
		"alerts.block_digest":            raw.Alerts.BlockDigest,
		"retention":                      raw.Retention,
		"backup":                         raw.Backup,
		"integrity":                      raw.Integrity,
		"suppressions":                   raw.Suppressions,
		"auto_response":                  raw.AutoResponse,
		"firewall":                       raw.Firewall,
		"web_server":                     raw.WebServer,
		"challenge":                      raw.Challenge,
	}
	if raw.BackdoorPorts.Kind != 0 {
		written[""] = map[string]yaml.Node{"backdoor_ports": raw.BackdoorPorts}
	}
	if err := written.readEmailProtection(); err != nil {
		return nil, err
	}
	return written, nil
}

// node returns what was written for key, nil when it was left out.
func (w writtenKeys) node(key string) *yaml.Node {
	section, name := splitKey(key)
	if node, ok := w[section][name]; ok {
		return &node
	}
	return nil
}

// value is node without the nulls: nil when the key was left out or null.
func (w writtenKeys) value(key string) *yaml.Node {
	if node := w.node(key); node != nil && !yamlNodeIsNull(node) {
		return node
	}
	return nil
}

func splitKey(key string) (section, name string) {
	i := strings.LastIndexByte(key, '.')
	return key[:max(i, 0)], key[i+1:]
}
