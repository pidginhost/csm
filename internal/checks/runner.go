package checks

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/metrics"
	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

// autoResponseActions counts every auto-response action fired, by
// action class. Registered lazily on first observation.
var (
	autoResponseActions     *metrics.CounterVec
	autoResponseActionsOnce sync.Once
)

func observeAutoResponse(action string, n int) {
	if n <= 0 {
		return
	}
	autoResponseActionsOnce.Do(func() {
		autoResponseActions = metrics.NewCounterVec(
			"csm_auto_response_actions_total",
			"Auto-response actions fired, by action. Labels: action (kill|quarantine|block). Incremented once per finding the auto-response subsystem produced in each tier run; a batch of four IPs blocked in one cycle contributes 4 to action=block.",
			[]string{"action"},
		)
		metrics.MustRegister("csm_auto_response_actions_total", autoResponseActions)
	})
	autoResponseActions.With(action).Add(float64(n))
}

func observeFileResponseActions(action string, findings []alert.Finding) {
	n := 0
	for _, finding := range findings {
		if finding.Check == "auto_response" {
			n++
		}
	}
	observeAutoResponse(action, n)
}

// checkDuration is the per-check latency histogram for /metrics.
// Labelled by check name and tier so scrapers can spot a single check
// regressing without scanning logs. Buckets span the observed range
// from ~millisecond process-list passes up to the heavy-check timeout
// ceiling.
var (
	checkDuration     *metrics.HistogramVec
	checkDurationOnce sync.Once
)

var checkDurationBuckets = []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 180, 300, 600, 900}

func observeCheckDuration(name, tier string, d time.Duration) {
	checkDurationOnce.Do(func() {
		checkDuration = metrics.NewHistogramVec(
			"csm_check_duration_seconds",
			"Wall-clock time for each security check to complete. Label `name` is a check runner name; label `tier` is critical|deep|all. Use p95 across name to spot a single check regressing, and sum across name to track per-cycle pressure.",
			[]string{"name", "tier"},
			checkDurationBuckets,
		)
		metrics.MustRegister("csm_check_duration_seconds", checkDuration)
	})
	checkDuration.With(name, tier).Observe(d.Seconds())
}

// CheckFunc is the signature for all check functions.
// The context is cancelled when the check times out so goroutines can exit.
type CheckFunc func(ctx context.Context, cfg *config.Config, store *state.Store) []alert.Finding

// splitDisabledChecks partitions checks by cfg.DisabledChecks. Finding names
// are the public vocabulary used by the settings UI and docs; runner names
// remain accepted for existing operator configs.
func splitDisabledChecks(cfg *config.Config, checks []namedCheck) (enabled, disabled []namedCheck) {
	if cfg == nil || len(cfg.DisabledChecks) == 0 {
		return checks, nil
	}
	disabledSet := make(map[string]struct{}, len(cfg.DisabledChecks))
	knownRunners := make(map[string]struct{}, len(checks))
	for _, nc := range checks {
		knownRunners[nc.name] = struct{}{}
	}
	for _, name := range cfg.DisabledChecks {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, ok := knownRunners[name]; ok {
			disabledSet[name] = struct{}{}
			continue
		}
		for _, runner := range runnerNamesForFinding(name) {
			if _, ok := knownRunners[runner]; ok {
				disabledSet[runner] = struct{}{}
			}
		}
	}
	ownerOff := disabledLogicalOwners(cfg)
	for name := range disabledSet {
		for _, owner := range physicalCheckLogicalOwners[name] {
			if _, off := ownerOff[owner]; !off {
				// An enabled hosted owner keeps the wrapper runnable; the
				// check itself skips its disabled consumer.
				delete(disabledSet, name)
				break
			}
		}
	}
	if len(disabledSet) == 0 {
		return checks, nil
	}
	enabled = make([]namedCheck, 0, len(checks))
	disabledChecks := make([]namedCheck, 0, len(disabledSet))
	for _, nc := range checks {
		if _, skip := disabledSet[nc.name]; skip {
			disabledChecks = append(disabledChecks, nc)
			continue
		}
		enabled = append(enabled, nc)
	}
	return enabled, disabledChecks
}

func runnerNamesForFinding(finding string) []string {
	return findingNameToRunnerNames[finding]
}

// DisabledCheckNames returns the sorted public finding-name vocabulary accepted
// by top-level disabled_checks for scheduled check execution. Runner IDs are
// also accepted by splitDisabledChecks for existing configs, but are not
// exposed in the UI.
func DisabledCheckNames() []string {
	seen := make(map[string]struct{}, len(findingNameToRunnerNames))
	for finding := range findingNameToRunnerNames {
		seen[finding] = struct{}{}
	}
	for _, aliases := range logicalOwnerDisableAliases {
		for _, alias := range aliases {
			seen[alias] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for finding := range seen {
		info, ok := checkpolicy.LookupCheck(finding)
		if !ok || info.Internal {
			continue
		}
		out = append(out, finding)
	}
	sort.Strings(out)
	return out
}

// DisabledCheckConfigNames returns every value top-level disabled_checks
// accepts: every emitted finding name (including internal ones), compatibility
// runner ID and retired purge name. Retired values are accepted without
// disabling a live runner.
// It is broader than DisabledCheckNames (the UI vocabulary) so POST-side
// validation never rejects a value an existing operator config relies on.
func DisabledCheckConfigNames() []string {
	seen := make(map[string]struct{}, len(findingNameToRunnerNames)+len(runnerFindingNames))
	for finding := range findingNameToRunnerNames {
		seen[finding] = struct{}{}
	}
	for runner, findings := range runnerFindingNames {
		seen[runner] = struct{}{}
		for _, finding := range findings {
			seen[finding] = struct{}{}
		}
	}
	// Logical-owner IDs and their public finding aliases are valid disable
	// values; the coverage diagnostic stays rejected because it appears in no
	// accepted vocabulary.
	for _, aliases := range logicalOwnerDisableAliases {
		for _, alias := range aliases {
			seen[alias] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

var findingNameToRunnerNames = buildFindingNameToRunnerNames()

func buildFindingNameToRunnerNames() map[string][]string {
	out := map[string][]string{}
	for runner, findings := range runnerFindingNames {
		for _, finding := range findings {
			// This is purge ownership only. The retired score check's
			// disable value must not disable external reputation or health.
			if runner == "ip_reputation" && finding == "local_threat_score" {
				continue
			}
			out[finding] = append(out[finding], runner)
		}
	}
	// Document-root programs are one part of the process check, not a
	// consumer to switch off alone: their name disables the whole check.
	for _, name := range append([]string{logicalOwnerDocrootProcesses}, logicalOwnerFindingNames[logicalOwnerDocrootProcesses]...) {
		out[name] = []string{"suspicious_processes"}
	}
	return out
}

var runnerFindingNames = map[string][]string{
	"admin_overlap":         {"admin_cross_account_overlap"},
	"credential_reuse":      {"credential_reuse"},
	"supply_chain":          {"supply_chain_vuln", dependencyAdvisoriesCheck},
	"af_alg_enforcement":    {"af_alg_enforcement_corrected"},
	"af_alg_socket_use":     {"af_alg_socket_use"},
	"api_auth_failures":     {"api_auth_failure"},
	"api_tokens":            {"api_tokens"},
	"cpanel_filemanager":    {"cpanel_file_upload"},
	"cpanel_logins":         {"cpanel_login", "cpanel_multi_ip_login", "cpanel_password_purge"},
	"crontabs":              {"crond_change", "crontab_change", "suspicious_crontab"},
	"database_dumps":        {"database_dump"},
	"db_content":            {"db_content_scan_incomplete", "db_doorway_sitemap_routes", "db_hidden_link_injection", "db_hostname_keyed_option", "db_options_injection", "db_options_new_external_script", "db_options_plugin_notice_injection", "db_phantom_post_author", "db_post_injection", "db_post_volume_burst", "db_spam_taxonomy", "db_stored_cloak_logic", "db_stored_code_execution", "db_rogue_admin", "db_siteurl_foreign_host", "db_siteurl_hijack", "db_siteurl_invalid", "db_spam_injection", "db_suspicious_admin_email"},
	"db_content_drupal":     {"drupal_admin_injection", "drupal_content_injection", "drupal_settings_injection"},
	"db_content_joomla":     {"joomla_admin_injection", "joomla_content_injection", "joomla_extensions_injection"},
	"db_content_magento":    {"magento_admin_injection", "magento_content_injection", "magento_settings_injection"},
	"db_content_opencart":   {"opencart_admin_injection", "opencart_content_injection", "opencart_settings_injection"},
	"db_content_prestashop": {"prestashop_admin_injection", "prestashop_content_injection", "prestashop_settings_injection"},
	"db_objects":            {"db_magic_token_user", "db_malicious_event", "db_malicious_function", "db_malicious_procedure", "db_malicious_trigger", "db_unexpected_event", "db_unexpected_function", "db_unexpected_procedure", "db_unexpected_trigger"},
	"dns_connections":       {"dns_connection"},
	"dns_zones":             {"dns_zone_change"},
	"email_content":         {"email_phishing_content"},
	"email_forwarder_audit": {"email_pipe_forwarder", "email_suspicious_forwarder"},
	"email_mail_filters":    {"email_filter_blackhole", "email_filter_exfil", "email_filter_forwarder", "email_filter_pipe", "email_mail_filters"},
	"email_weak_password":   {"email_weak_password", "email_password_audit_incomplete"},
	"exfiltration_paste":    {"exfiltration_paste_site"},
	"fake_kernel_threads":   {"fake_kernel_thread"},
	"hardening_audit":       {"hardening_regression"},
	"java_runtime_exposure": {"java_runtime_exposure"},
	// new_php_in_languages and new_php_in_upgrade were emitted until a20c6f76;
	// they stay here so a completed scan clears rows written by older versions.
	"file_index":         {"new_executable_in_config", "new_php_in_languages", "new_php_in_sensitive_dir", "new_php_in_sensitive_dir_clean", "new_php_in_upgrade", "new_php_in_uploads", "new_php_in_uploads_clean", "new_suspicious_php", "new_webshell_file", "obfuscated_php", "suspicious_php_content"},
	"filesystem":         {"backdoor_binary", "suid_binary", "suspicious_file"},
	"firewall":           {"firewall", "firewall_ports", "firewall_ipv6_unmanaged"},
	"ftp_logins":         {"ftp_bruteforce", "ftp_login", "ftp_login_after_bruteforce"},
	"group_writable_php": {"group_writable_php"},
	"health":             {"csm_health"},
	"htaccess":           append([]string{"htaccess_handler_abuse", "htaccess_injection", "php_shield_override"}, htaccessDetectorNames()...),
	"exposed_files":      {"web_exposed_repo_metadata", "web_exposed_config_leak", "web_exposed_db_dump", "web_exposed_backup_archive", "web_exposed_source_backup", "web_exposed_phpinfo", "web_exposed_sample_sql"},
	// local_threat_score came from the retired attack database score scan;
	// it stays here so a completed critical scan clears rows older versions
	// stored.
	"ip_reputation":        {"ip_reputation", "local_threat_score"},
	"kernel_modules":       {"kernel_module"},
	"mail_per_account":     {"mail_per_account"},
	"mail_queue":           {"mail_queue", "mail_queue_unavailable"},
	"modsec_audit":         {"waf_attack_blocked"},
	"mysql_users":          {"mysql_superuser"},
	"nulled_plugins":       {"nulled_plugin"},
	"open_basedir":         {"open_basedir"},
	osUpdatesCheck:         {osUpdatesCheck, "os_security_updates_unknown"},
	kernelRebootCheck:      {kernelRebootCheck},
	"outbound_connections": {"backdoor_port", "backdoor_port_outbound", "c2_connection"},
	"outdated_plugins":     {"outdated_plugins"},
	"vulnerable_plugins":   {"vulnerable_plugins", pluginAdvisoriesCheck},
	"vulnerable_timthumb":  {"vulnerable_timthumb"},
	"perf_error_logs":      {"perf_error_logs"},
	"perf_load":            {"perf_load"},
	"perf_memory":          {"perf_memory"},
	"perf_mysql_config":    {"perf_mysql_config"},
	"perf_php_handler":     {"perf_php_handler"},
	"perf_php_processes":   {"perf_php_processes"},
	"perf_redis_config":    {"perf_redis_config"},
	"perf_wp_config":       {"perf_wp_config"},
	"perf_wp_cron":         {"perf_wp_cron"},
	"perf_wp_loopback":     {"perf_wp_loopback"},
	"perf_wp_myisam":       {"perf_wp_myisam"},
	"perf_wp_transients":   {"perf_wp_transients"},
	"phishing":             {"phishing_credential_log", "phishing_directory", "phishing_iframe", "phishing_kit_archive", "phishing_kit_archive_unscannable", "phishing_page", "phishing_php", "phishing_redirector"},
	"yara_deep":            {"yara_match_scheduled", "yara_scan_incomplete"},
	"php_config_changes":   {"php_config_change", "php_config_scan_incomplete", "php_shield_override"},
	"php_content":          {"obfuscated_php", "suspicious_php_content"},
	"php_processes":        {"php_suspicious_execution"},
	"rpm_integrity":        {"dpkg_integrity", "rpm_integrity"},
	"shell_startup":        {"shell_startup_backdoor"},
	"shadow_changes":       {"bulk_password_change", "root_password_change", "shadow_change"},
	"ssh_keys":             {"ssh_keys"},
	"ssh_logins":           {"ssh_login_unknown_ip"},
	"sshd_config":          {"sshd_config_change"},
	"ssl_certs":            {"ssl_cert_issued"},
	"site_dropped":         {siteDroppedCheck},
	"suspicious_processes": {"suspicious_process"},
	"detached_processes":   {DetachedWebProcessCheck},
	"symlink_attacks":      {"symlink_attack"},
	"uid0_accounts":        {"uid0_account"},
	"user_outbound":        {"user_outbound_connection", "direct_smtp_egress", "bad_asn_outbound"},
	"waf_status":           {"modsec_disabled_vhost", "waf_bypass", "waf_detection_only", "waf_rules", "waf_rules_stale", "waf_status"},
	"webmail_logins":       {"webmail_bruteforce"},
	"webshells":            {"webshell", "world_writable_php"},
	"whm_access":           {"whm_account_action", "whm_password_change"},
	"wp_bruteforce":        {"wp_login_bruteforce", "wp_user_enumeration", "wp_comment_flood", "xmlrpc_abuse", "http_request_flood", "http_scanner_profile", "http_claimed_bot_unverified", "http_ua_spoof", "http_distributed_flood", "http_asn_crawl", "webshell_caller", "webshell_path_public"},
	"wp_core":              {"wp_core_integrity"},
	"wp_plugin_inventory":  {"wp_plugin_inventory_unverified"},
}

const (
	logicalOwnerJSTaintDeep         = "js_taint_deep"
	logicalOwnerPHPTaintDeep        = "php_taint_deep"
	logicalOwnerReputationQuota     = "reputation_quota_health"
	logicalOwnerReputationFeedStale = "reputation_feed_health"
	logicalOwnerSharedSendersStale  = "shared_senders_health"
	logicalOwnerWPCoreVerification  = "wp_core_verification"
	logicalOwnerDocrootProcesses    = "docroot_processes"
)

// logicalOwnerFindingNames maps a logical finding owner hosted inside another
// physical check to the finding names it owns. A logical owner is not a
// runnable check, so it must never be a runnerFindingNames key; the hosting
// check reports each owner's completion independently by calling
// markCheckIncomplete with the owner's exact name.
var logicalOwnerFindingNames = map[string][]string{
	logicalOwnerJSTaintDeep:         {"js_keylogger_dataflow", "js_taint_scan_incomplete"},
	logicalOwnerPHPTaintDeep:        {"php_remote_taint", "php_taint_scan_incomplete"},
	logicalOwnerReputationQuota:     {"reputation_quota_exhausted"},
	logicalOwnerReputationFeedStale: {"threat_feed_stale"},
	logicalOwnerSharedSendersStale:  {"shared_senders_stale"},
	logicalOwnerWPCoreVerification:  {"wp_core_unverified"},
	logicalOwnerDocrootProcesses:    {"docroot_binary_exec"},
}

// logicalOwnerDisableAliases maps a logical owner to the disabled_checks
// values that disable it. A physical host alias is included only when
// disabling that host is also meant to disable the hosted consumer.
var logicalOwnerDisableAliases = map[string][]string{
	logicalOwnerJSTaintDeep:         {logicalOwnerJSTaintDeep, "js_keylogger_dataflow"},
	logicalOwnerPHPTaintDeep:        {logicalOwnerPHPTaintDeep, "php_remote_taint"},
	logicalOwnerReputationQuota:     {logicalOwnerReputationQuota, "reputation_quota_exhausted", "ip_reputation"},
	logicalOwnerReputationFeedStale: {logicalOwnerReputationFeedStale, "threat_feed_stale", "ip_reputation"},
	logicalOwnerSharedSendersStale:  {logicalOwnerSharedSendersStale, "shared_senders_stale", "ip_reputation"},
	logicalOwnerWPCoreVerification:  {logicalOwnerWPCoreVerification, "wp_core_unverified", "wp_core"},
	logicalOwnerDocrootProcesses:    {logicalOwnerDocrootProcesses, "docroot_binary_exec", "suspicious_processes"},
}

// physicalCheckLogicalOwners maps a runnable check to the logical owners it
// hosts. splitDisabledChecks keeps the physical wrapper runnable while any
// hosted owner is enabled, and the runner purges each owner by its own
// completion mark rather than the wrapper's.
var physicalCheckLogicalOwners = map[string][]string{
	"yara_deep":     {logicalOwnerJSTaintDeep, logicalOwnerPHPTaintDeep},
	"ip_reputation": {logicalOwnerReputationQuota, logicalOwnerReputationFeedStale, logicalOwnerSharedSendersStale},
	"wp_core":       {logicalOwnerWPCoreVerification},
	// Document-root programs depend on web-root discovery; the other process
	// findings do not, so a discovery gap must not hold them back.
	"suspicious_processes": {logicalOwnerDocrootProcesses},
}

// disabledLogicalOwners returns the logical owners disabled by cfg.
func disabledLogicalOwners(cfg *config.Config) map[string]struct{} {
	out := map[string]struct{}{}
	if cfg == nil || len(cfg.DisabledChecks) == 0 {
		return out
	}
	disabled := make(map[string]struct{}, len(cfg.DisabledChecks))
	for _, name := range cfg.DisabledChecks {
		if name = strings.TrimSpace(name); name != "" {
			disabled[name] = struct{}{}
			// A public finding alias also disables owners that explicitly
			// inherit disablement from its physical check.
			for _, runner := range runnerNamesForFinding(name) {
				disabled[runner] = struct{}{}
			}
		}
	}
	for owner, aliases := range logicalOwnerDisableAliases {
		for _, alias := range aliases {
			if _, ok := disabled[alias]; ok {
				out[owner] = struct{}{}
				break
			}
		}
	}
	return out
}

// jsTaintDeepConsumerDisabled reports whether the scheduled JS taint consumer
// hosted by yara_deep is disabled.
func jsTaintDeepConsumerDisabled(cfg *config.Config) bool {
	_, off := disabledLogicalOwners(cfg)[logicalOwnerJSTaintDeep]
	return off
}

// phpTaintDeepConsumerDisabled reports whether the PHP taint consumer is
// disabled; the physical wrapper may still run for the other consumers.
func phpTaintDeepConsumerDisabled(cfg *config.Config) bool {
	_, off := disabledLogicalOwners(cfg)[logicalOwnerPHPTaintDeep]
	return off
}

// yaraDeepConsumerDisabled reports whether the YARA consumer itself is
// disabled; the physical wrapper may still run for the JS consumer.
func yaraDeepConsumerDisabled(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	for _, name := range cfg.DisabledChecks {
		name = strings.TrimSpace(name)
		if name == "yara_deep" {
			return true
		}
		for _, alias := range runnerFindingNames["yara_deep"] {
			if name == alias {
				return true
			}
		}
	}
	return false
}

// namedCheck pairs a check function with its name for timeout reporting.
type namedCheck struct {
	name string
	fn   CheckFunc
}

// ForceAll forces all checks to run regardless of throttle.
var ForceAll bool

// Tier identifies which set of checks to run.
type Tier string

const (
	TierCritical Tier = "critical" // Fast checks - processes, auth, network (~5 seconds)
	TierDeep     Tier = "deep"     // Filesystem scans - webshells, htaccess, WP core (~90 seconds)
	TierAll      Tier = "all"      // Both tiers
)

const checkTimeout = 5 * time.Minute

// heavyCheckTimeout applies to host-wide work over account web roots or their
// databases. On busy shared servers these legitimately run longer than the
// default 5-minute budget, so they get a wider window to avoid noisy
// check_timeout warnings while leaving fast checks aggressive.
const heavyCheckTimeout = 15 * time.Minute

// checkTimeoutDrainGrace bounds how long the runner waits for a check to hand
// back the findings it gathered before its deadline. A check that honors ctx
// returns within one file of the cancellation, and the slice is already paid
// for; a check wedged in a parser gets abandoned rather than holding the scan.
// A var so tests can shrink it without stalling on a deliberately stuck check.
var checkTimeoutDrainGrace = 5 * time.Second

// heavyChecks names the deep-tier checks that traverse every account's web
// roots or databases, and the hardening audit, which can wait on a root worker
// between two audits. Keep this list short and explicit; only checks that
// observably blow past 5 minutes on production hosts belong here.
var heavyChecks = map[string]bool{
	"filesystem":         true,
	"webshells":          true,
	"htaccess":           true,
	"exposed_files":      true,
	"php_content":        true,
	"file_index":         true,
	"phishing":           true,
	"yara_deep":          true,
	"php_config_changes": true,
	"db_content":         true,
	"site_webshells":     true,
	"site_php_content":   true,
	"site_phishing":      true,
	"site_yara":          true,
	hardeningAuditCheck:  true,
}

// timeoutFor returns the per-check execution budget. Heavy host-wide scans
// get heavyCheckTimeout, everything else gets checkTimeout.
// Indirected through timeoutForFunc so tests can shrink budgets
// without mutating the const.
func timeoutFor(name string) time.Duration {
	return timeoutForFunc(name)
}

var timeoutForFunc = func(name string) time.Duration {
	if heavyChecks[name] {
		return heavyCheckTimeout
	}
	return checkTimeout
}

func criticalChecks() []namedCheck {
	return []namedCheck{
		{"fake_kernel_threads", CheckFakeKernelThreads},
		{"suspicious_processes", CheckSuspiciousProcesses},
		{"detached_processes", CheckDetachedWebProcesses},
		{"php_processes", CheckPHPProcesses},
		{"shadow_changes", CheckShadowChanges},
		{"uid0_accounts", CheckUID0Accounts},
		{"ssh_keys", CheckSSHKeys},
		{"sshd_config", CheckSSHDConfig},
		{"ssh_logins", CheckSSHLogins},
		{"api_tokens", CheckAPITokens},
		{"crontabs", CheckCrontabs},
		{"shell_startup", CheckShellStartupFiles},
		{"outbound_connections", CheckOutboundConnections},
		{"user_outbound", CheckOutboundUserConnections},
		{"dns_connections", CheckDNSConnections},
		{"whm_access", CheckWHMAccess},
		{"cpanel_logins", CheckCpanelLogins},
		{"cpanel_filemanager", CheckCpanelFileManager},
		{"firewall", CheckFirewall},
		{"mail_queue", CheckMailQueue},
		{"mail_per_account", CheckMailPerAccount},
		{"kernel_modules", CheckKernelModules},
		{"af_alg_socket_use", CheckAFAlgSocketUsage},
		{"af_alg_enforcement", CheckAFAlgEnforcement},
		{"mysql_users", CheckMySQLUsers},
		{"database_dumps", CheckDatabaseDumps},
		{"exfiltration_paste", CheckOutboundPasteSites},
		{"wp_bruteforce", CheckWPBruteForce},
		{"ftp_logins", CheckFTPLogins},
		{"webmail_logins", CheckWebmailLogins},
		{"api_auth_failures", CheckAPIAuthFailures},
		{"ip_reputation", CheckIPReputation},
		{"modsec_audit", CheckModSecAuditLog},
		{"health", CheckHealth},
		{"perf_load", CheckLoadAverage},
		{"perf_php_processes", CheckPHPProcessLoad},
		{"perf_memory", CheckSwapAndOOM},
	}
}

// deepChecks also runs in full while the realtime file monitor is attached.
// Close after write is the only fanotify event. A file renamed into place is
// reported only by the placement backend where one runs; a setuid bit set by
// chmod and a write outside the mark raise no event, and probe-based checks
// have no file event at all.
func deepChecks() []namedCheck {
	return []namedCheck{
		{"filesystem", CheckFilesystem},
		{"webshells", CheckWebshells},
		{"htaccess", CheckHtaccess},
		{"exposed_files", CheckExposedFiles},
		{"wp_core", CheckWPCore},
		{"file_index", CheckFileIndex},
		{"php_content", CheckPHPContent},
		{"yara_deep", CheckYARADeep},
		{"phishing", CheckPhishing},
		{"nulled_plugins", CheckNulledPlugins},
		{"rpm_integrity", CheckRPMIntegrity},
		{osUpdatesCheck, CheckOSUpdates},
		{kernelRebootCheck, CheckKernelReboot},
		{"group_writable_php", CheckGroupWritablePHP},
		{"open_basedir", CheckOpenBasedir},
		{"symlink_attacks", CheckSymlinkAttacks},
		{"php_config_changes", CheckPHPConfigChanges},
		{"dns_zones", CheckDNSZoneChanges},
		{"ssl_certs", CheckSSLCertIssuance},
		{"waf_status", CheckWAFStatus},
		{"site_dropped", CheckSiteDropped},
		{"db_content", CheckDatabaseContent},
		{"db_content_drupal", CheckDrupalContent},
		{"db_content_joomla", CheckJoomlaContent},
		{"db_content_magento", CheckMagentoContent},
		{"db_content_opencart", CheckOpenCartContent},
		{"db_content_prestashop", CheckPrestaShopContent},
		{"db_objects", CheckDatabaseObjects},
		{"admin_overlap", CheckAdminEmailOverlap},
		{"credential_reuse", CheckCredentialReuse},
		{"email_content", CheckOutboundEmailContent},
		{"outdated_plugins", CheckOutdatedPlugins},
		{"wp_plugin_inventory", CheckWPPluginVerification},
		{"vulnerable_plugins", CheckVulnerablePlugins},
		{"vulnerable_timthumb", CheckVulnerableTimThumb},
		{"java_runtime_exposure", CheckJavaRuntimeExposure},
		{hardeningAuditCheck, CheckHardeningAudit},
		{"supply_chain", CheckSupplyChain},
		{"email_weak_password", CheckEmailPasswords},
		{"email_forwarder_audit", CheckForwarders},
		{"email_mail_filters", CheckMailFilters},
		{"perf_php_handler", CheckPHPHandler},
		{"perf_mysql_config", CheckMySQLConfig},
		{"perf_redis_config", CheckRedisConfig},
		{"perf_error_logs", CheckErrorLogBloat},
		{"perf_wp_config", CheckWPConfig},
		{"perf_wp_transients", CheckWPTransientBloat},
		{"perf_wp_cron", CheckWPCron},
		{"perf_wp_loopback", CheckWPLoopbackRequests},
		{"perf_wp_myisam", CheckWPMyISAM},
	}
}

// checkThrottleMin maps a check name to its minimum interval in minutes
// between executions. The runner reserves this before invoking the check
// function and stamps the slot only after the whole scan completes, so a
// timed-out or interrupted check keeps its slot and retries next cycle.
// Throttled checks that get skipped in a given cycle are NOT added to the
// per-scan purge list, so their previously-emitted findings stay in the
// latest set instead of being wiped every cycle. Without this gating in the
// runner, a deep scan that ran while the throttle window was still open
// would purge stale findings and merge nothing, hiding real issues until
// the next non-throttled cycle (or daemon restart).
var checkThrottleMin = map[string]int{
	// Every candidate is confirmed with a live request to the customer's
	// vhost, and the findings are posture that does not change between
	// cycles, so this runs a few times a day rather than on each deep cycle.
	"exposed_files": 360,
	// Settings drift slowly, and each run probes services and package tools.
	hardeningAuditCheck: 1440,
	// Queries over the whole package index. Advisories
	// arrive a few times a week and distributions refresh metadata daily.
	osUpdatesCheck:       360,
	"perf_php_handler":   60,
	"perf_mysql_config":  60,
	"perf_redis_config":  60,
	"perf_error_logs":    60,
	"perf_wp_config":     60,
	"perf_wp_transients": 60,
	"perf_wp_cron":       60,
	"perf_wp_loopback":   60,
	"perf_wp_myisam":     60,
}

// LatestPurgeCheckNamesForTier returns every emitted finding name owned by a
// tier. The daemon uses this to replace a tier's current scan output without
// retaining stale findings from prior runs.
func LatestPurgeCheckNamesForTier(tier Tier) []string {
	return withLogicalOwnerPurgeNames(checksForTier(tier))
}

// withLogicalOwnerPurgeNames extends the physical ownership expansion with the
// finding names of every logical owner hosted by a check in the set. Only the
// tier-level "everything this tier owns" views use it; the runner's per-cycle
// purge tracks each logical owner's completion individually instead.
func withLogicalOwnerPurgeNames(toScan []namedCheck) []string {
	names := latestPurgeCheckNamesForChecks(toScan)
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		seen[name] = struct{}{}
	}
	for _, nc := range toScan {
		for _, owner := range physicalCheckLogicalOwners[nc.name] {
			for _, name := range logicalOwnerFindingNames[owner] {
				if _, ok := seen[name]; !ok {
					seen[name] = struct{}{}
					names = append(names, name)
				}
			}
		}
	}
	sort.Strings(names)
	return names
}

// perRunFindingNames lists finding names that describe a single run's scan
// coverage rather than discovered state. They are purged whenever their
// owning check ran and returned, even when that run marked itself
// incomplete: a rolling scan on a large host never completes in one run, so
// gating these on completion would let every run's status finding accumulate
// forever. Discovered-state names (yara_match_scheduled) stay
// completion-gated so mid-cycle windows never wipe earlier windows' finds.
// An empty entry lets a stateful logical owner preserve its last finding
// without inventing a per-run status finding.
var perRunFindingNames = map[string][]string{
	"mail_queue":                    {"mail_queue_unavailable"},
	"email_weak_password":           {"email_password_audit_incomplete"},
	"yara_deep":                     {"yara_scan_incomplete"},
	"db_content":                    {"db_content_scan_incomplete"},
	logicalOwnerJSTaintDeep:         {"js_taint_scan_incomplete"},
	logicalOwnerPHPTaintDeep:        {"php_taint_scan_incomplete"},
	logicalOwnerReputationQuota:     {},
	logicalOwnerReputationFeedStale: {},
	logicalOwnerSharedSendersStale:  {},
	logicalOwnerWPCoreVerification:  {},
	logicalOwnerDocrootProcesses:    {},
	"php_config_changes":            {"php_config_scan_incomplete"},
}

var latestVolatileCheckNames = []string{
	"account_scan_truncated",
	"auto_block",
	"auto_response",
	"auto_response_paused",
	"challenge_route",
	"check_panic",
	"check_timeout",
	"mail_bruteforce_suspected", // a pending spray declined when the address gained standing
}

// Keep merge completion and health publication in the same order. The
// store lock alone cannot prevent an older caller publishing after a newer
// merge once both have returned from the store.
var latestScanMergeMu sync.Mutex

// Apply source policy only to the summary. Keep every original finding
// for incident handling, IP responses and later review.
func scanCorrelationExclusions(st *state.Store, rows, observed []alert.Finding, rules []state.SuppressionRule) []bool {
	excluded := st.ScanAcknowledgements(rows, observed)
	if len(rules) > 0 {
		for i, f := range rows {
			excluded[i] = excluded[i] || st.IsSuppressed(f, rules)
		}
	}
	return excluded
}

// StoreLatestScanFindings replaces the latest findings owned by a scan, then
// rebuilds derived correlation findings from the merged current set. One-shot
// auto-response actions stay in history and alerts, not the active findings
// view.
func StoreLatestScanFindings(st *state.Store, purgeChecks []string, findings []alert.Finding) {
	StoreLatestScanFindingsWithGaps(st, purgeChecks, findings, nil)
}

// StoreLatestScanFindingsWithGaps preserves the latest state for files a
// completed scan could not examine while replacing its covered state. gapPaths
// contains the lexical and resolved aliases captured when each gap occurred;
// the state store applies that frozen set under the same lock as the purge.
func StoreLatestScanFindingsWithGaps(st *state.Store, purgeChecks []string, findings []alert.Finding, gapPaths map[string]map[string]bool) {
	StoreLatestScanFindingsWithCoverage(st, purgeChecks, findings, &state.ScanCoverage{PreservePaths: gapPaths})
}

// StoreLatestScanFindingsWithCoverage retires only completed checks or scopes
// and preserves current findings for file gaps in the same atomic operation.
func StoreLatestScanFindingsWithCoverage(st *state.Store, purgeChecks []string, findings []alert.Finding, coverage *state.ScanCoverage) {
	if st == nil {
		return
	}
	if len(purgeChecks) == 0 && len(findings) == 0 && (coverage == nil || len(coverage.CompletedScopes) == 0) {
		return
	}
	// Cold detection runs commands; correlation under latestMu must only
	// read cached platform roots.
	platform.Detect()
	latestScanMergeMu.Lock()
	rules := st.LoadSuppressions()
	var healthChecks []string
	for _, check := range purgeChecks {
		switch check {
		case "php_taint_scan_incomplete", "js_taint_scan_incomplete", "yara_scan_incomplete",
			"email_password_audit_incomplete", "os_security_updates_unknown":
			healthChecks = append(healthChecks, check)
		case "db_content_scan_incomplete":
			// Only the host summary is a per-run condition. A partial run
			// cannot resolve the existing per-install multisite limit.
			summary := alert.Finding{Check: check, DedupKey: dbContentHostCoverageDedupKey}
			present := false
			for _, f := range findings {
				if f.Key() == summary.Key() {
					present = true
					break
				}
			}
			if !present {
				st.RearmDismissedFindings([]string{summary.Key()})
			}
		}
	}
	st.RearmAbsentDedupFindings(healthChecks, findings)
	now := time.Now()
	retired, kept := st.PurgeAndMergeFindingsDerivedWithCoverage(
		latestPurgeWithVolatile(purgeChecks),
		latestPersistentFindings(findings),
		coverage,
		checkpolicy.DerivedCorrelationChecks(),
		func(merged []alert.Finding) []alert.Finding {
			res := defaultCorrelator.correlate(merged, now, scanCorrelationExclusions(st, merged, findings, rules))
			for i := range res.Derived {
				if res.Derived[i].Timestamp.IsZero() {
					res.Derived[i].Timestamp = now
				}
			}
			return res.Derived
		},
	)
	st.ForgetCleared(clearedFindings(retired))
	st.MarkKept(kept)
	// Adding derived findings can evict source rows at the active-set cap.
	// Count the final set, not the intermediate input to derivation.
	unattributed := defaultCorrelator.Correlate(st.LatestFindings(), now).Unattributed
	reporter := defaultUnattributedReporter
	warnings := reporter.record(unattributed, true)
	latestScanMergeMu.Unlock()
	reporter.warnCounts(warnings)
}

// clearedFindings keeps the retired rows whose return should alert again.
// Scan coverage gaps flap between runs: one run that completes does not
// prove the next will, so they clear only after 24h unseen.
func clearedFindings(retired []alert.Finding) []alert.Finding {
	var cleared []alert.Finding
	for _, f := range retired {
		if checkpolicy.CorrelationReasonOf(f.Check) != checkpolicy.ReasonSelfHealth {
			cleared = append(cleared, f)
		}
	}
	return cleared
}

func latestPurgeWithVolatile(purgeChecks []string) []string {
	out := make([]string, 0, len(purgeChecks)+len(latestVolatileCheckNames))
	out = append(out, purgeChecks...)
	out = append(out, latestVolatileCheckNames...)
	return out
}

func latestPersistentFindings(findings []alert.Finding) []alert.Finding {
	out := make([]alert.Finding, 0, len(findings))
	for _, f := range findings {
		if isLatestVolatileFinding(f.Check) || isLatestDerivedFinding(f.Check) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func isLatestVolatileFinding(check string) bool {
	for _, name := range latestVolatileCheckNames {
		if check == name {
			return true
		}
	}
	return false
}

func isLatestDerivedFinding(check string) bool {
	return checkpolicy.IsDerivedCorrelationCheck(check)
}

func checksForTier(tier Tier) []namedCheck {
	switch tier {
	case TierCritical:
		return criticalChecks()
	case TierDeep:
		return deepChecks()
	case TierAll:
		return append(criticalChecks(), deepChecks()...)
	default:
		return nil
	}
}

func latestPurgeCheckNamesForChecks(toScan []namedCheck) []string {
	ran := make(map[string]struct{}, len(toScan))
	for _, nc := range toScan {
		ran[nc.name] = struct{}{}
	}
	seen := make(map[string]struct{})
	for _, nc := range toScan {
		seen[nc.name] = struct{}{}
		for _, name := range runnerFindingNames[nc.name] {
			// A finding name owned by several checks (php_content and
			// file_index both emit obfuscated_php) is purged only once all
			// its owners ran this cycle; otherwise one check completing
			// wipes the other's live findings.
			if !allFindingOwnersRan(name, ran) {
				continue
			}
			seen[name] = struct{}{}
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// allFindingOwnersRan reports whether every check that emits finding name
// is in ran.
func allFindingOwnersRan(name string, ran map[string]struct{}) bool {
	for check, names := range runnerFindingNames {
		if _, ok := ran[check]; ok {
			continue
		}
		for _, n := range names {
			if n == name {
				return false
			}
		}
	}
	return true
}

// RunTier runs only the specified tier of checks. The second return value
// is the per-scan purge name list (emitted finding aliases owned by the
// checks that actually executed this cycle); pass it to
// StoreLatestScanFindings so throttled-out checks keep their prior
// findings.
//
// Passes the requested dry-run state into runParallel via a scoped
// parameter rather than the previous package-level toggle, so concurrent
// periodic scanners no longer race with a manual `csm check` invocation.
func RunTier(cfg *config.Config, store *state.Store, tier Tier) ([]alert.Finding, []string) {
	return RunTierWithContext(context.Background(), cfg, store, tier)
}

// RunTierWithContext is RunTier with a caller-owned parent context. Daemon
// periodic scans pass their shutdown context here so an interrupted scan does
// not stall process exit.
func RunTierWithContext(ctx context.Context, cfg *config.Config, store *state.Store, tier Tier) ([]alert.Finding, []string) {
	return runParallelWithContext(ctx, cfg, store, checksForTier(tier), string(tier), false)
}

// RunTierDryRunWithContext is RunTierWithContext with auto-response actions
// skipped. Control-socket scans use it to collect coverage gaps without
// enabling auto-response actions.
func RunTierDryRunWithContext(ctx context.Context, cfg *config.Config, store *state.Store, tier Tier) ([]alert.Finding, []string) {
	return runParallelWithContext(ctx, cfg, store, checksForTier(tier), string(tier), true)
}

// RunAll runs critical checks always. Deep checks run if throttle allows or
// ForceAll is set. The second return value is the per-scan purge name list
// scoped to the checks that actually executed this cycle.
func RunAll(cfg *config.Config, store *state.Store) ([]alert.Finding, []string) {
	return runAll(cfg, store, false)
}

// RunAllDryRun is the dry-run variant of RunAll for `csm baseline`.
func RunAllDryRun(cfg *config.Config, store *state.Store) ([]alert.Finding, []string) {
	return runAll(cfg, store, true)
}

func runAll(cfg *config.Config, store *state.Store, dryRun bool) ([]alert.Finding, []string) {
	toRun := criticalChecks()
	if store.Baselining() || ForceAll || store.ShouldRunThrottled("deep_scan", cfg.Thresholds.DeepScanIntervalMin) {
		toRun = append(toRun, deepChecks()...)
	}
	if store.Baselining() {
		// The fallback poller runs outside both scheduled tiers.
		toRun = append(toRun, namedCheck{"sensitive_file_modified", CheckSensitiveFiles})
	}
	return runParallelWithContext(context.Background(), cfg, store, toRun, string(TierAll), dryRun)
}

// runParallel executes the supplied checks concurrently. It returns the
// emitted findings plus the per-scan purge name list. Throttled checks whose
// window has not elapsed stay out of the purge list so the previous cycle's
// findings persist; the same applies to checks that hit their per-check
// timeout. A timed-out web scan can still replace completed accounts
// through the coverage snapshot.
// Disabled checks do not run, but their names stay in the purge list so
// disabling a check clears any findings it previously owned.
func runParallel(cfg *config.Config, store *state.Store, checks []namedCheck, tier string, dryRun bool) ([]alert.Finding, []string) {
	return runParallelWithContext(context.Background(), cfg, store, checks, tier, dryRun)
}

// scansInFlight counts check runs in progress in this process: tier scans
// from any caller, account scans and scan jobs.
var scansInFlight atomic.Int64

type scanDryRunKey struct{}

type scanSuppressionErrorKey struct{}

type scanSuppressionError struct {
	dir string
	err error
}

// A check can outlive its deadline, and a cancelled scan publishes nothing.
// Leave the hourly notice to the runner once it knows it can deliver a batch.
func scanSuppressionPause(ctx context.Context, dir string, err error) *alert.Finding {
	if first, ok := ctx.Value(scanSuppressionErrorKey{}).(*atomic.Pointer[scanSuppressionError]); ok {
		first.CompareAndSwap(nil, &scanSuppressionError{dir, err})
		return nil
	}
	return suppressionsPause(dir, err)
}

// previewScan reports that a scan only shows its findings to the operator who
// asked. A change it reports must not become the reference, or no scan ever
// alerts on it. A baseline also runs dry, but accepts what it finds.
func previewScan(ctx context.Context, st *state.Store) bool {
	if ctx == nil {
		return false
	}
	dry, _ := ctx.Value(scanDryRunKey{}).(bool)
	return dry && !st.Baselining()
}

// ScanInProgress reports whether any check run is in progress.
func ScanInProgress() bool {
	return scansInFlight.Load() > 0
}

func runParallelWithContext(parent context.Context, cfg *config.Config, store *state.Store, checks []namedCheck, tier string, dryRun bool) ([]alert.Finding, []string) {
	scansInFlight.Add(1)
	defer scansInFlight.Add(-1)
	if parent == nil {
		parent = context.Background()
	}
	coverageGaps := coverageGapsFrom(parent)
	// Clear a reused handle before work starts. An interrupted run must never
	// expose the preceding run's path set as its own.
	coverageGaps.replace(state.ScanCoverage{})
	enabledChecks, disabledChecks := splitDisabledChecks(cfg, checks)

	// Logical owners hosted by checks in this set: a disabled owner purges
	// its names every cycle like a disabled check, while an enabled owner is
	// purged only on its own completion mark, independent of its host's.
	ownerOff := disabledLogicalOwners(cfg)
	hostedOwners := make(map[string][]string)
	disabledOwnerSet := make(map[string]struct{})
	for _, nc := range checks {
		for _, owner := range physicalCheckLogicalOwners[nc.name] {
			if _, off := ownerOff[owner]; off {
				disabledOwnerSet[owner] = struct{}{}
			} else {
				hostedOwners[nc.name] = append(hostedOwners[nc.name], owner)
			}
		}
	}
	for owner := range disabledOwnerSet {
		if stateKey, ok := reputationHealthStateKeys[owner]; ok && !store.Baselining() {
			clearReputationHealthState(store, stateKey)
		}
	}

	// Hide the caller's sink from nested runners and late check goroutines. The
	// private path collector below is copied out only after this runner's workers
	// returned or handed off a snapshot at their deadline.
	scanCtx := context.WithValue(parent, coverageGapsContextKey{}, (*CoverageGaps)(nil))
	scanCtx = context.WithValue(scanCtx, scanDryRunKey{}, dryRun)
	var suppressionFailure atomic.Pointer[scanSuppressionError]
	scanCtx = context.WithValue(scanCtx, scanSuppressionErrorKey{}, &suppressionFailure)
	ftpObservation := &ftpScanObservation{}
	if !dryRun {
		scanCtx = context.WithValue(scanCtx, ftpScanObservationKey{}, ftpObservation)
	}
	scanCtx, truncations := withAccountScanTruncationCollector(scanCtx)
	scanCtx, coveragePaths := withCoveragePathCollector(scanCtx)
	scanCtx, incompleteChecks := withIncompleteCheckCollector(scanCtx)
	// One WordPress discovery per cycle, shared by every check that needs it.
	scanCtx = withWPInstallCache(scanCtx)
	// One site discovery per run, made by the first check that needs it.
	for _, check := range enabledChecks {
		if check.name == siteDroppedCheck {
			scanCtx = withKnownSites(scanCtx, store)
			break
		}
	}
	scanCtx = WithSiteRoots(scanCtx, cfg)
	var mu sync.Mutex
	var findings []alert.Finding
	var wg sync.WaitGroup

	// completedChecks collects the checks whose function returned within
	// budget (guarded by mu; workers run concurrently). Only completed
	// checks join the purge list. A timed-out check cannot replace
	// findings from earlier cycles for work it never reached.
	completedChecks := make([]namedCheck, 0, len(enabledChecks))
	completedOwners := make([]string, 0)
	completedThrottled := make([]string, 0)
	var webCursors []func()
	var retryThrottles []string
	recoveredPanicKeys := make([]string, 0)
	// scanClaims holds what the watchers left to checks whose findings this
	// scan returns, unless it is interrupted.
	scanClaims := make([]*checkClaims, 0, len(enabledChecks))
	var failedClaims []*checkClaims
	// incompleteRan collects checks that returned within budget but marked
	// themselves incomplete; their per-run status finding names still purge.
	incompleteRan := make([]string, 0)
	// failedRuns collects the checks and hosted owners that could not finish,
	// without those that stopped where they were meant to.
	failedRuns := make([]string, 0)
	coverageGapPaths := make(map[string]map[string]bool)
	completedScopeNames := make(map[string]map[string]bool)
	unreadSiteNames := make(map[string]map[string]bool)
	unreadUnits := make(map[string]map[string]string)
	unreadSites := make(map[string]map[string]bool)
	addCoverageGapPaths := func(owner string) {
		paths := coveragePaths.gapPaths(owner)
		if len(paths) == 0 {
			return
		}
		findingNames := []string{owner}
		findingNames = append(findingNames, runnerFindingNames[owner]...)
		findingNames = append(findingNames, logicalOwnerFindingNames[owner]...)
		for _, findingName := range findingNames {
			if coverageGapPaths[findingName] == nil {
				coverageGapPaths[findingName] = make(map[string]bool, len(paths))
			}
			for path := range paths {
				coverageGapPaths[findingName][path] = true
			}
		}
	}

	skippedSiteNames := make(map[string]map[string]bool)
	discoveredSiteNames := make(map[string]map[string]bool)
	// Called with mu held. A timed-out web scan can vouch for the
	// accounts already read but cannot reset counts for unread sites.
	recordCoverage := func(owner string, scopes map[string]bool, timedOut bool) {
		if len(scopes) > 0 {
			names := append([]string{owner}, runnerFindingNames[owner]...)
			for _, name := range names {
				completedScopeNames[name] = scopes
			}
		}
		discovered := coveragePaths.discoveredSites(owner)
		limits := coveragePaths.skippedSites(owner)
		// A user-table failure holds that site's token finding. The
		// catalog may still be complete there and limited below it.
		withSkipped := func(check string) (sites, skipped map[string]bool) {
			sites = coveragePaths.unreadSites(check)
			if len(limits) == 0 {
				return sites, nil
			}
			if sites == nil {
				sites = make(map[string]bool, len(limits))
			}
			skipped = make(map[string]bool, len(limits))
			for dir := range limits {
				if !sites[dir] {
					sites[dir], skipped[dir] = true, true
				}
			}
			return sites, skipped
		}
		sites, skipped := withSkipped(owner)
		if !timedOut && coverageGaps == nil && len(sites) > 0 {
			// The caller sees only the purge list, which cannot
			// spare the findings of single sites.
			markCheckIncomplete(scanCtx, owner)
		}
		if !timedOut {
			unreadSites[owner] = coveragePaths.reportedSites(owner)
		}
		units := coveragePaths.unreadUnits(owner)
		// Only one finding in each group depends on the extra site check.
		var subset, siteCheck string
		switch owner {
		case "db_objects":
			subset, siteCheck = dbCatalogCoverage, "db_magic_token_user"
		case "db_content":
			subset, siteCheck = dbReadCoverage, "db_siteurl_foreign_host"
		}
		var readScopes, readSites, readSkipped map[string]bool
		var readUnits map[string]string
		if subset != "" {
			readScopes = coveragePaths.completedScopes(subset)
			if readScopes != nil {
				readSites, readSkipped = withSkipped(subset)
				readUnits = coveragePaths.unreadUnits(subset)
			}
		}
		for _, name := range append([]string{owner}, runnerFindingNames[owner]...) {
			gaps, limited, unread := sites, skipped, units
			if readScopes != nil && name != siteCheck {
				completedScopeNames[name] = readScopes
				gaps, limited, unread = readSites, readSkipped, readUnits
			}
			if len(limited) != 0 {
				skippedSiteNames[name] = limited
				discoveredSiteNames[name] = discovered
			}
			unreadSiteNames[name] = gaps
			if name == "phishing_directory" {
				if folders := coveragePaths.unreadSites(name); len(folders) > 0 {
					maps.Copy(folders, gaps)
					unreadSiteNames[name] = folders
				}
			}
			if len(unread) > 0 {
				unreadUnits[name] = unread
			}
		}
	}

	// Concurrency comes from the host-wide budget, so a periodic tier and an
	// operator-triggered account scan cannot each run their own full set of
	// checks on the same cores.
	budget := scanBudgetFrom(scanCtx)
	dispatches := checkDispatches.begin(len(enabledChecks), budget)
	checkDispatches.observe(scanCtx, dispatches)

	for i, nc := range enabledChecks {
		wg.Add(1)
		c := nc
		task := dispatches[i]
		// Check functions run against user filesystem content (unparsed PHP,
		// crafted archives, foreign encodings), so contain both a panic in the
		// runner and one inside the check execution. The inner recovery reports
		// check_panic immediately with a stack trace.
		obs.SafeGo("check-runner", task.wrap(func() {
			defer wg.Done()
			if !task.admit(scanCtx) {
				task.withdraw(scanCtx)
				return
			}

			if scanCtx.Err() != nil {
				task.withdraw(scanCtx)
				return
			}

			throttleReserved := false
			throttleSlot := c.name
			if min, ok := checkThrottleMin[c.name]; ok && store != nil {
				// Reserve atomically right before execution. The success
				// stamp still happens only after the scan completes, so
				// timeouts and interrupted scans can retry without allowing
				// concurrent scans to start the same expensive check in the
				// meantime.
				if store.Baselining() || ForceAll {
					// A baseline accepts only what its scan reports.
					min = 0
				}
				var reserved bool
				if previewScan(scanCtx, store) {
					throttleSlot = "manual:" + c.name
					reserved = store.ReserveManualThrottle(c.name, throttleSlot, min)
				} else {
					reserved = store.ReserveThrottle(c.name, min)
				}
				if !reserved {
					return
				}
				throttleReserved = true
			}

			// Run with cancellable context so timed-out checks stop
			budget := timeoutFor(c.name)
			ctx, cancel := context.WithTimeout(withCheckDispatch(scanCtx, task), budget)
			ctx, claims := withCheckClaims(ctx)
			checkStore := store.BaselineCheck()
			ctx, web := withWebScanProgress(ctx, c.name, checkStore)
			start := time.Now()
			execution := executeCheckAsync(ctx, "check-exec", func() []alert.Finding {
				return c.fn(ctx, cfg, checkStore)
			})
			defer execution.finishCaller()

			// A check can finish as the timer fires. Settle both paths
			// alike whether select receives the result or the deadline.
			timedOut := func(results []alert.Finding, returned bool) {
				cancel()
				observeCheckDuration(c.name, tier, time.Since(start))
				if scanCtx.Err() != nil || store.Baselining() {
					if throttleReserved {
						store.ReleaseThrottle(throttleSlot)
					}
					parkWithheld(store, claims)
					return
				}
				save, scopes, prefix := web.snapshot(c.name, store, true, returned)
				mu.Lock()
				defer mu.Unlock()
				if save != nil && !dryRun {
					webCursors = append(webCursors, save)
					if throttleReserved {
						retryThrottles = append(retryThrottles, throttleSlot)
					}
				} else if throttleReserved {
					store.ReleaseThrottle(throttleSlot)
				}
				if len(scopes) != 0 {
					recordCoverage(c.name, scopes, true)
				}
				if returned {
					scanClaims = append(scanClaims, claims)
				} else {
					results = prefix
					failedClaims = append(failedClaims, claims)
				}
				findings = append(findings, results...)
				findings = append(findings, alert.Finding{
					Severity:  alert.Warning,
					Check:     "check_timeout",
					Message:   fmt.Sprintf("Check '%s' timed out after %s", c.name, budget),
					Timestamp: time.Now(),
				})
				failedRuns = append(failedRuns, c.name)
			}

			select {
			case outcome := <-execution.done:
				execution.received()
				if outcome.panicErr != "" {
					cancel()
					if throttleReserved {
						store.ReleaseThrottle(throttleSlot)
					}
					observeCheckDuration(c.name, tier, time.Since(start))
					if store.Baselining() {
						return
					}
					mu.Lock()
					failedClaims = append(failedClaims, claims)
					failedRuns = append(failedRuns, c.name)
					// The stack trace carries goroutine ids and addresses that
					// differ on every run; a check that panics each cycle is
					// one ongoing condition.
					findings = append(findings, alert.Finding{
						Severity:  alert.High,
						Check:     "check_panic",
						Message:   fmt.Sprintf("Check '%s' stopped after an internal panic", c.name),
						Details:   outcome.panicErr,
						DedupKey:  "check:" + c.name,
						Timestamp: time.Now(),
					})
					mu.Unlock()
					return
				}
				results := outcome.findings
				if ctx.Err() != nil {
					execution.withdraw(ctx.Err())
					timedOut(results, true)
					return
				}
				cancel()
				observeCheckDuration(c.name, tier, time.Since(start))
				// An internal interval skip did not run an audit. Like a runner
				// throttle skip, it cannot replace per-run coverage summaries
				// or acknowledge recovery from an earlier failure.
				if incompleteChecks.wasSkipped(c.name) || store.Baselining() && (incompleteChecks.contains(c.name) || len(coveragePaths.reportedSites(c.name)) > 0) {
					if throttleReserved {
						store.ReleaseThrottle(throttleSlot)
					}
					return
				}
				if store.Baselining() {
					store.AcceptCheck(checkStore)
				}
				mu.Lock()
				recoveredPanicKeys = append(recoveredPanicKeys, (alert.Finding{Check: "check_panic", DedupKey: "check:" + c.name}).Key())
				recordCoverage(c.name, coveragePaths.completedScopes(c.name), false)
				save, _, _ := web.snapshot(c.name, store, false, true)
				if save != nil && !dryRun {
					webCursors = append(webCursors, save)
				}
				if !incompleteChecks.contains(c.name) {
					completedChecks = append(completedChecks, c)
					addCoverageGapPaths(c.name)
				} else {
					incompleteRan = append(incompleteRan, c.name)
					if incompleteChecks.hasFailed(c.name) {
						failedRuns = append(failedRuns, c.name)
					}
				}
				// A hosted logical owner completes or stays partial on its own
				// mark, honored only because the physical check returned in
				// budget without a panic; a YARA-side failure must never purge
				// JS findings the run did not re-emit, and vice versa.
				for _, owner := range hostedOwners[c.name] {
					if scopes := coveragePaths.completedScopes(owner); len(scopes) > 0 {
						for _, name := range append([]string{owner}, logicalOwnerFindingNames[owner]...) {
							completedScopeNames[name] = scopes
						}
					}
					if !incompleteChecks.contains(owner) {
						completedOwners = append(completedOwners, owner)
						addCoverageGapPaths(owner)
					} else {
						incompleteRan = append(incompleteRan, owner)
						if incompleteChecks.hasFailed(owner) {
							failedRuns = append(failedRuns, owner)
						}
					}
				}
				if len(results) > 0 {
					findings = append(findings, results...)
				}
				scanClaims = append(scanClaims, claims)
				if throttleReserved && incompleteChecks.contains(c.name) {
					if save != nil && !dryRun {
						retryThrottles = append(retryThrottles, throttleSlot)
					} else {
						store.ReleaseThrottle(throttleSlot)
					}
				} else if throttleReserved {
					completedThrottled = append(completedThrottled, throttleSlot)
				}
				mu.Unlock()
			case <-ctx.Done():
				execution.withdraw(ctx.Err())
				// The deadline and the check's own return race: a heavy scan
				// that honors ctx hands back its partial findings just after
				// the deadline fires, and select picks whichever is ready
				// first. Wait a bounded moment for them instead of discarding
				// detections the scan already paid for.
				var drained []alert.Finding
				returned := false
				grace := time.NewTimer(checkTimeoutDrainGrace)
				select {
				case outcome := <-execution.done:
					// A panic carries no findings, and the deadline is what the
					// operator needs to see either way.
					if outcome.panicErr == "" {
						drained = outcome.findings
						returned = true
					} else {
						web = nil
					}
				case <-grace.C:
				case <-scanCtx.Done():
					// Shutdown has no partial findings to publish and must
					// not wait for checks that ignore cancellation.
				}
				grace.Stop()
				timedOut(drained, returned)
			}
		}))
	}

	wg.Wait()
	// Before correlation and responses, which act on every finding left.
	findings = dropStockFindings(scanCtx, findings, 0)

	// Decide once for both findings and positions. Shutdown during a
	// cursor write must not discard the findings it advances past.
	if scanCtx.Err() != nil {
		for _, name := range append(completedThrottled, retryThrottles...) {
			store.ReleaseThrottle(name)
		}
		parkWithheld(store, append(scanClaims, failedClaims...)...)
		// The scan did not complete, so keep the caller from replacing the
		// last completed scan state with partial findings or an empty purge.
		return nil, nil
	}
	for _, save := range webCursors {
		save()
	}
	for _, name := range retryThrottles {
		store.ReleaseThrottle(name)
	}

	// A check can fail before another check interrupts the whole scan.
	// Keep its withheld findings available for replay until this point.
	for _, claims := range failedClaims {
		findings = append(findings, claims.settle(false)...)
	}
	for _, claims := range scanClaims {
		claims.settle(true)
	}

	findings = append(findings, ftpObservation.complete(scanCtx, cfg, store)...)

	for _, name := range completedThrottled {
		store.MarkThrottledRan(name)
	}
	if store != nil {
		store.RearmFindings(recoveredPanicKeys)
	}

	purgeChecks := make([]namedCheck, 0, len(disabledChecks)+len(completedChecks))
	purgeChecks = append(purgeChecks, disabledChecks...)
	purgeChecks = append(purgeChecks, completedChecks...)

	now := time.Now()
	findings = append(findings, truncations.findings(now)...)
	for i := range findings {
		if findings[i].Timestamp.IsZero() {
			findings[i].Timestamp = now
		}
	}

	// Cross-account correlation reads cached platform roots, so detection
	// runs first; malware findings name a disabled ModSecurity scope.
	if len(findings) > 0 {
		annotateModsecDisabledMalware(platform.Detect(), findings)
		AttributeFileChanges(findings)
	}
	var rules []state.SuppressionRule
	if store != nil && len(findings) > 0 {
		rules = store.LoadSuppressions()
	}
	correlated := correlateBatchFindings(findings, scanCorrelationExclusions(store, findings, findings, rules))
	for i := range correlated.Derived {
		if correlated.Derived[i].Timestamp.IsZero() {
			correlated.Derived[i].Timestamp = now
		}
	}
	findings = append(findings, correlated.Derived...)
	ReportUnattributedCorrelation(correlated.Unattributed)
	bindFindingSites(scanCtx, findings, sync.OnceValue(bindingFixRoots))

	// Auto-response: skip when the caller requested a dry run
	// (check/baseline commands).
	if !dryRun {
		if failure := suppressionFailure.Load(); failure != nil {
			if paused := suppressionsPause(failure.dir, failure.err); paused != nil {
				findings = append(findings, *paused)
			}
		}
		// Challenge routing and hard-blocking are resolved together, in order,
		// so an eligible IP lands on the challenge list before the block stage
		// checks membership. The block actions are appended in their own slot
		// below (after the kill/quarantine/htaccess actions) to keep the
		// emitted ordering stable; no intervening stage acts on action findings.
		challengeActions, blockActions := ChallengeThenBlock(cfg, findings)
		for i := range challengeActions {
			if challengeActions[i].Timestamp.IsZero() {
				challengeActions[i].Timestamp = now
			}
		}
		findings = append(findings, challengeActions...)

		responseCfg := ResponseConfig(cfg, store)
		killActions := AutoKillProcesses(parent, responseCfg, findings)
		for i := range killActions {
			if killActions[i].Timestamp.IsZero() {
				killActions[i].Timestamp = now
			}
		}
		observeFileResponseActions("kill", killActions)
		findings = append(findings, killActions...)

		quarantineActions := AutoQuarantineFiles(responseCfg, findings)
		for i := range quarantineActions {
			if quarantineActions[i].Timestamp.IsZero() {
				quarantineActions[i].Timestamp = now
			}
		}
		observeFileResponseActions("quarantine", quarantineActions)
		findings = append(findings, quarantineActions...)

		loaderActions := AutoCleanShellLoaders(responseCfg, findings)
		for i := range loaderActions {
			if loaderActions[i].Timestamp.IsZero() {
				loaderActions[i].Timestamp = now
			}
		}
		observeFileResponseActions("loader_clean", loaderActions)
		findings = append(findings, loaderActions...)

		htaccessActions := AutoCleanHtaccess(responseCfg, findings)
		for i := range htaccessActions {
			if htaccessActions[i].Timestamp.IsZero() {
				htaccessActions[i].Timestamp = now
			}
		}
		observeFileResponseActions("htaccess_clean", htaccessActions)
		findings = append(findings, htaccessActions...)

		vpatchActions := AutoVirtualPatchExposedFiles(responseCfg, findings)
		for i := range vpatchActions {
			if vpatchActions[i].Timestamp.IsZero() {
				vpatchActions[i].Timestamp = now
			}
		}
		observeFileResponseActions("virtual_patch_exposed", vpatchActions)
		findings = append(findings, vpatchActions...)

		for i := range blockActions {
			if blockActions[i].Timestamp.IsZero() {
				blockActions[i].Timestamp = now
			}
		}
		observeAutoResponse("block", len(blockActions))
		findings = append(findings, blockActions...)
	}

	purgeNames := latestPurgeCheckNamesForChecks(purgeChecks)
	for _, owner := range completedOwners {
		purgeNames = append(purgeNames, logicalOwnerFindingNames[owner]...)
	}
	for owner := range disabledOwnerSet {
		purgeNames = append(purgeNames, logicalOwnerFindingNames[owner]...)
	}
	// Selected checks that never completed (including timeouts, panics and
	// throttle skips) did not examine their prior findings. Reuse the known
	// completion sets to protect that state without authorizing any purge.
	uncompletedOwners := make(map[string]bool)
	for _, check := range enabledChecks {
		uncompletedOwners[check.name] = true
		for _, owner := range hostedOwners[check.name] {
			uncompletedOwners[owner] = true
		}
	}
	for _, check := range completedChecks {
		delete(uncompletedOwners, check.name)
	}
	for _, owner := range completedOwners {
		delete(uncompletedOwners, owner)
	}
	incompleteFindingNames := make(map[string]bool)
	for owner := range uncompletedOwners {
		names := append([]string{owner}, runnerFindingNames[owner]...)
		names = append(names, logicalOwnerFindingNames[owner]...)
		for _, name := range names {
			incompleteFindingNames[name] = true
		}
	}
	// Only checks that returned replace their per-run coverage summaries.
	for _, owner := range incompleteRan {
		for _, name := range perRunFindingNames[owner] {
			delete(incompleteFindingNames, name)
		}
	}
	if store.Baselining() {
		for _, name := range withLogicalOwnerPurgeNames(disabledChecks) {
			incompleteFindingNames[name] = true
		}
		// A disabled consumer can share a worker with enabled checks.
		// Its ordinary cleanup must not reset an unexamined reminder.
		for owner := range disabledOwnerSet {
			for _, name := range logicalOwnerFindingNames[owner] {
				incompleteFindingNames[name] = true
			}
			if key, ok := reputationHealthStateKeys[owner]; ok {
				store.KeepReference(key)
			}
		}
		store.PreserveChecks(incompleteFindingNames)
	}
	if !dryRun && !store.Baselining() {
		cleared := slices.Clone(completedOwners)
		for _, c := range completedChecks {
			cleared = append(cleared, c.name)
		}
		for _, c := range disabledChecks {
			cleared = append(cleared, c.name)
		}
		for owner := range disabledOwnerSet {
			cleared = append(cleared, owner)
		}
		for _, name := range incompleteRan {
			if !slices.Contains(failedRuns, name) {
				cleared = append(cleared, name)
			}
		}
		incompleteRuns.record(failedRuns, cleared)
		for _, c := range disabledChecks {
			unreadSites[c.name] = nil
		}
		for name, sites := range unreadSites {
			unreadSiteRuns.record(name, sites)
		}
	}
	coverageGaps.replace(state.ScanCoverage{
		PreservePaths: coverageGapPaths, CompletedScopes: completedScopeNames, IncompleteChecks: incompleteFindingNames,
		UnreadSites: unreadSiteNames, SkippedSites: skippedSiteNames, DiscoveredSites: discoveredSiteNames, UnreadUnits: unreadUnits,
	})
	return findings, mergePerRunPurgeNames(purgeNames, incompleteRan)
}

// mergePerRunPurgeNames preserves the purge list's sorted, duplicate-free
// contract. incompleteRan is populated by concurrent workers, so appending it
// directly made the returned order depend on goroutine completion order.
func mergePerRunPurgeNames(purgeNames, incompleteRan []string) []string {
	seen := make(map[string]struct{}, len(purgeNames)+len(incompleteRan))
	for _, name := range purgeNames {
		seen[name] = struct{}{}
	}
	for _, owner := range incompleteRan {
		for _, name := range perRunFindingNames[owner] {
			seen[name] = struct{}{}
		}
	}

	merged := make([]string, 0, len(seen))
	for name := range seen {
		merged = append(merged, name)
	}
	sort.Strings(merged)
	return merged
}
