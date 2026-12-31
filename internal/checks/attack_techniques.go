package checks

import (
	"slices"

	"github.com/pidginhost/csm/internal/checkpolicy"
)

// Reasons a check carries no technique. A guess would mislead whoever filters
// on the identifier, so a check maps only when the technique describes what it
// detects.
const (
	noTechniqueAmbiguous   = "ambiguous"
	noTechniqueAuditEvent  = "audit-event"
	noTechniqueRuleDecides = "rule-decides"
	noTechniqueDerived     = "derived"
	noTechniqueHostState   = "host-state"
	noTechniqueRetired     = "retired"
)

var noTechniqueSentences = map[string]string{
	noTechniqueAmbiguous:   "several techniques, or none, can explain what the check sees",
	noTechniqueAuditEvent:  "a recorded event that is routine on its own",
	noTechniqueRuleDecides: "the matched rule decides what was found, and the rules cover many techniques",
	noTechniqueDerived:     "summarizes other findings, which carry their own identifiers",
	noTechniqueHostState:   "configuration, coverage or load of the host, not an attack on it",
	noTechniqueRetired:     "no longer raised",
}

// Correlation reasons that already say the check describes no attack. A check
// with one of these needs no entry in attackTechniqueTable.
var noAttackReasons = map[string]bool{
	checkpolicy.ReasonPosture:     true,
	checkpolicy.ReasonSelfHealth:  true,
	checkpolicy.ReasonResponse:    true,
	checkpolicy.ReasonPerformance: true,
}

// attackMapping holds either techniques or the reason there are none. A check
// that raises more than one shape of finding lists a technique for each.
type attackMapping struct {
	techniques []string
	reason     string
}

func technique(ids ...string) attackMapping   { return attackMapping{techniques: ids} }
func noTechnique(reason string) attackMapping { return attackMapping{reason: reason} }

// AttackTechniques returns the MITRE ATT&CK technique identifiers of a check,
// or nil.
func AttackTechniques(check string) []string {
	return slices.Clone(attackTechniqueTable[check].techniques)
}

// attackTechniqueTable follows MITRE ATT&CK Enterprise 20.2. An identifier that
// is new to the table also needs an entry in the test's list of verified ones.
var attackTechniqueTable = map[string]attackMapping{
	// --- Authentication & Login ------------------------------------------
	"admin_panel_bruteforce":         technique("T1110"),
	"api_auth_failure":               technique("T1110"),
	"api_auth_failure_realtime":      noTechnique(noTechniqueAuditEvent),
	"api_tokens":                     noTechnique(noTechniqueAuditEvent),
	"bulk_password_change":           noTechnique(noTechniqueAmbiguous),
	"cpanel_file_upload":             noTechnique(noTechniqueAuditEvent),
	"cpanel_file_upload_realtime":    noTechnique(noTechniqueAuditEvent),
	"cpanel_login":                   noTechnique(noTechniqueAuditEvent),
	"cpanel_login_realtime":          noTechnique(noTechniqueAuditEvent),
	"cpanel_multi_ip_login":          technique("T1078"),
	"cpanel_password_purge":          noTechnique(noTechniqueAuditEvent),
	"cpanel_password_purge_realtime": noTechnique(noTechniqueAuditEvent),
	"ftp_auth_failure_realtime":      noTechnique(noTechniqueAuditEvent),
	"ftp_bruteforce":                 technique("T1110"),
	"ftp_login":                      noTechnique(noTechniqueAuditEvent),
	"ftp_login_after_bruteforce":     technique("T1078", "T1110"),
	// The log shows the breadth of accounts, not whether the passwords were
	// leaked or common.
	"credential_stuffing":          technique("T1110"),
	"pam_bruteforce":               technique("T1110"),
	"pam_login":                    noTechnique(noTechniqueAuditEvent),
	"pam_auth_failures":            technique("T1110"),
	"password_hijack_confirmed":    technique("T1078", "T1098"),
	"root_password_change":         noTechnique(noTechniqueAuditEvent),
	"shadow_change":                noTechnique(noTechniqueAuditEvent),
	"ssh_keys":                     technique("T1098.004"),
	"ssh_login_unknown_ip":         noTechnique(noTechniqueAuditEvent),
	"sshd_config_change":           noTechnique(noTechniqueHostState),
	"uid0_account":                 noTechnique(noTechniqueAmbiguous),
	"webmail_bruteforce":           technique("T1110"),
	"webmail_login_realtime":       noTechnique(noTechniqueAuditEvent),
	"webui_mfa_failed":             noTechnique(noTechniqueAuditEvent),
	"webui_mfa_lockout":            technique("T1110"),
	"whm_account_action":           noTechnique(noTechniqueAuditEvent),
	"whm_login_realtime":           noTechnique(noTechniqueAuditEvent),
	"whm_password_change":          noTechnique(noTechniqueAuditEvent),
	"whm_password_change_noninfra": technique("T1098"),
	"whm_unauth_scripts_realtime":  technique("T1190"),

	// --- Brute Force -----------------------------------------------------
	"http_request_flood":          technique("T1499.002"),
	"http_scanner_profile":        technique("T1595.003"),
	"http_claimed_bot_unverified": noTechnique(noTechniqueAmbiguous),
	"http_ua_spoof":               technique("T1036.012"),
	"http_distributed_flood":      noTechnique(noTechniqueDerived),
	"http_asn_crawl":              technique("T1499.003"),
	"mail_account_compromised":    technique("T1078", "T1110"),
	"mail_account_spray":          technique("T1110"),
	"mail_bruteforce":             technique("T1110"),
	"mail_bruteforce_suspected":   noTechnique(noTechniqueAmbiguous),
	"mail_subnet_spray":           technique("T1110"),
	"smtp_account_spray":          technique("T1110"),
	"smtp_bruteforce":             technique("T1110"),
	"smtp_probe_abuse":            technique("T1595"),
	"smtp_subnet_spray":           technique("T1110"),
	// Stalwart also reports generic abuse bans without a specific technique.
	"stalwart_ban":                noTechnique(noTechniqueAmbiguous),
	"stalwart_webmail_bruteforce": technique("T1110"),
	"wp_login_bruteforce":         technique("T1110"),
	"wp_comment_flood":            noTechnique(noTechniqueAmbiguous),
	"wp_user_enumeration":         technique("T1589"),
	"xmlrpc_abuse":                noTechnique(noTechniqueAmbiguous),

	// --- Malware & Webshells ---------------------------------------------
	"backdoor_binary":                  noTechnique(noTechniqueAmbiguous),
	"cgi_backdoor_realtime":            technique("T1505.003"),
	"cgi_suspicious_location_realtime": noTechnique(noTechniqueAmbiguous),
	"cross_account_malware":            noTechnique(noTechniqueDerived),
	"docroot_binary_exec":              noTechnique(noTechniqueAmbiguous),
	"executable_in_config_realtime":    noTechnique(noTechniqueAmbiguous),
	"executable_in_tmp_realtime":       noTechnique(noTechniqueAmbiguous),
	"fake_kernel_thread":               technique("T1036"),
	JavaSpawnedShellCheck:              noTechnique(noTechniqueAmbiguous),
	"js_keylogger_dataflow":            technique("T1056.001"),
	"php_remote_taint":                 technique("T1105"),
	"malware_companion_files":          noTechnique(noTechniqueAmbiguous),
	"new_executable_in_config":         noTechnique(noTechniqueAmbiguous),
	"new_php_in_sensitive_dir":         noTechnique(noTechniqueAmbiguous),
	"new_php_in_sensitive_dir_clean":   noTechnique(noTechniqueAuditEvent),
	"new_php_in_uploads":               noTechnique(noTechniqueAmbiguous),
	"new_php_in_uploads_clean":         noTechnique(noTechniqueAuditEvent),
	"new_php_in_languages":             noTechnique(noTechniqueAmbiguous),
	"new_php_in_upgrade":               noTechnique(noTechniqueAmbiguous),
	"new_suspicious_php":               noTechnique(noTechniqueAmbiguous),
	"new_webshell_file":                technique("T1505.003"),
	"obfuscated_php":                   technique("T1027"),
	"obfuscated_php_realtime":          technique("T1027"),
	"php_dropper_realtime":             technique("T1105"),
	"php_in_image_realtime":            technique("T1036.008"),
	"php_in_sensitive_dir_realtime":    noTechnique(noTechniqueAmbiguous),
	"php_in_uploads_realtime":          noTechnique(noTechniqueAmbiguous),
	"removed_file_restored_realtime":   noTechnique(noTechniqueAmbiguous),
	"self_deleting_dropper_realtime":   technique("T1070.004"),
	"php_shield_block":                 noTechnique(noTechniqueAmbiguous),
	"php_shield_eval":                  noTechnique(noTechniqueAmbiguous),
	"php_shield_webshell":              technique("T1505.003"),
	"php_suspicious_execution":         technique("T1059"),
	"signature_match_realtime":         noTechnique(noTechniqueRuleDecides),
	"suid_binary":                      technique("T1548.001"),
	"suspicious_file":                  technique("T1564.001"),
	"suspicious_php_content":           noTechnique(noTechniqueAmbiguous),
	"suspicious_process":               noTechnique(noTechniqueAmbiguous),
	DetachedWebProcessCheck:            noTechnique(noTechniqueAmbiguous),
	DetachedWebProcessRespawnCheck:     technique("T1059.004"),
	"webshell":                         technique("T1505.003"),
	// The requested path can come from any malware finding or removed file.
	"webshell_caller":           noTechnique(noTechniqueAmbiguous),
	"webshell_content_realtime": technique("T1505.003"),
	"webshell_path_public":      noTechnique(noTechniqueAmbiguous),
	"webshell_realtime":         technique("T1505.003"),
	"yara_match_realtime":       noTechnique(noTechniqueRuleDecides),
	"yara_match_scheduled":      noTechnique(noTechniqueRuleDecides),

	// --- Web & Application -----------------------------------------------
	"htaccess_auto_prepend":         technique("T1505"),
	"php_shield_override":           technique("T1685"),
	"htaccess_cgi_handler_abuse":    technique("T1505"),
	"htaccess_errordocument_hijack": noTechnique(noTechniqueAmbiguous),
	"htaccess_filesmatch_shield":    noTechnique(noTechniqueAmbiguous),
	"htaccess_handler_abuse":        technique("T1505"),
	"htaccess_header_injection":     noTechnique(noTechniqueAmbiguous),
	"htaccess_injection":            noTechnique(noTechniqueAmbiguous),
	"htaccess_injection_realtime":   noTechnique(noTechniqueAmbiguous),
	"htaccess_php_in_uploads":       technique("T1505"),
	"htaccess_rewrite_off_shield":   noTechnique(noTechniqueAmbiguous),
	"htaccess_security_disabled":    technique("T1685"),
	"htaccess_spam_redirect":        noTechnique(noTechniqueAmbiguous),
	"htaccess_user_agent_cloak":     technique("T1608.006"),
	"symlink_attack":                noTechnique(noTechniqueAmbiguous),
	"wp_core_integrity":             noTechnique(noTechniqueAmbiguous),
	"http_client_forged":            noTechnique(noTechniqueAmbiguous),

	// --- Database Content ------------------------------------------------
	// Account owners dump their own databases every day.
	"database_dump": noTechnique(noTechniqueAuditEvent),
	// MySQL schedules events, invokes triggers on row changes and calls stored routines by name.
	"db_malicious_event":          technique("T1053"),
	"db_malicious_function":       technique("T1505"),
	"db_malicious_procedure":      technique("T1505.001"),
	"db_malicious_trigger":        technique("T1546"),
	"admin_cross_account_overlap": noTechnique(noTechniqueAmbiguous),
	"db_magic_token_user":         technique("T1098"),
	// A stored script or URL need not target visitors. A newly seen admin
	// may be an existing user with new rights.
	"db_options_injection":               noTechnique(noTechniqueAmbiguous),
	"db_options_new_external_script":     noTechnique(noTechniqueAmbiguous),
	"db_options_plugin_notice_injection": noTechnique(noTechniqueAmbiguous),
	"db_post_injection":                  noTechnique(noTechniqueAmbiguous),
	"db_unexpected_event":                noTechnique(noTechniqueAuditEvent),
	"db_unexpected_function":             noTechnique(noTechniqueAuditEvent),
	"db_unexpected_procedure":            noTechnique(noTechniqueAuditEvent),
	"db_unexpected_trigger":              noTechnique(noTechniqueAuditEvent),
	"drupal_admin_injection":             noTechnique(noTechniqueAmbiguous),
	"drupal_content_injection":           noTechnique(noTechniqueAmbiguous),
	"drupal_settings_injection":          noTechnique(noTechniqueAmbiguous),
	"joomla_admin_injection":             noTechnique(noTechniqueAmbiguous),
	"joomla_content_injection":           noTechnique(noTechniqueAmbiguous),
	"joomla_extensions_injection":        noTechnique(noTechniqueAmbiguous),
	"magento_admin_injection":            noTechnique(noTechniqueAmbiguous),
	"magento_content_injection":          noTechnique(noTechniqueAmbiguous),
	"magento_settings_injection":         noTechnique(noTechniqueAmbiguous),
	"opencart_admin_injection":           noTechnique(noTechniqueAmbiguous),
	"opencart_content_injection":         noTechnique(noTechniqueAmbiguous),
	"opencart_settings_injection":        noTechnique(noTechniqueAmbiguous),
	"prestashop_admin_injection":         noTechnique(noTechniqueAmbiguous),
	"prestashop_content_injection":       noTechnique(noTechniqueAmbiguous),
	"prestashop_settings_injection":      noTechnique(noTechniqueAmbiguous),
	"db_phantom_post_author":             noTechnique(noTechniqueAmbiguous),
	"db_post_volume_burst":               noTechnique(noTechniqueAmbiguous),
	"db_hidden_link_injection":           technique("T1608.006"),
	"db_hostname_keyed_option":           technique("T1027"),
	"db_doorway_sitemap_routes":          technique("T1608.006"),
	"db_spam_taxonomy":                   technique("T1608.006"),
	"db_stored_code_execution":           noTechnique(noTechniqueRuleDecides),
	"db_stored_cloak_logic":              technique("T1608.006"),
	"db_rogue_admin":                     technique("T1136"),
	"db_siteurl_hijack":                  noTechnique(noTechniqueAmbiguous),
	"db_siteurl_foreign_host":            noTechnique(noTechniqueAmbiguous),
	"db_spam_injection":                  technique("T1608.006"),
	"db_suspicious_admin_email":          noTechnique(noTechniqueAmbiguous),

	// --- Email & Phishing ------------------------------------------------
	// A phishing kit keeps the credentials it collected on the host until its
	// operator fetches them.
	"credential_log_realtime":       technique("T1074.001"),
	"email_auth_failure_realtime":   noTechnique(noTechniqueAuditEvent),
	"email_cloud_relay_abuse":       technique("T1078"),
	"email_av_parse_worker_source":  noTechnique(noTechniqueAmbiguous),
	"email_bulk_recipients":         noTechnique(noTechniqueAmbiguous),
	"email_compromised_account":     noTechnique(noTechniqueAmbiguous),
	"email_credential_leak":         noTechnique(noTechniqueAmbiguous),
	"email_forged_sender":           technique("T1684.002"),
	"email_filter_blackhole":        technique("T1564.008"),
	"email_filter_exfil":            technique("T1114.003"),
	"email_filter_forwarder":        technique("T1114.003"),
	"email_filter_pipe":             technique("T1546"),
	"email_malware":                 noTechnique(noTechniqueRuleDecides),
	"email_phishing_content":        technique("T1566"),
	"email_php_form_relay":          technique("T1496"),
	"email_php_form_relay_observed": technique("T1496"),
	"email_php_form_relay_script":   technique("T1496"),
	"email_php_relay_abuse":         technique("T1496"),
	"email_mailbox_compromise":      technique("T1078"),
	"email_defer_fail_governor":     noTechnique(noTechniqueAuditEvent),
	"email_outbound_reputation":     noTechnique(noTechniqueAmbiguous),
	"email_pipe_forwarder":          technique("T1546"),
	"email_rate_critical":           noTechnique(noTechniqueAmbiguous),
	"email_rate_warning":            noTechnique(noTechniqueAmbiguous),
	"email_spam_outbreak":           technique("T1496"),
	// A forwarder can copy or discard mail. File size warnings share this check.
	"email_suspicious_forwarder":       noTechnique(noTechniqueAmbiguous),
	"email_suspicious_geo":             technique("T1078"),
	"email_unlocated_network":          noTechnique(noTechniqueAuditEvent),
	"exim_frozen_realtime":             noTechnique(noTechniqueHostState),
	"mail_per_account":                 noTechnique(noTechniqueAmbiguous),
	"mail_queue":                       noTechnique(noTechniqueHostState),
	"mail_spam_source":                 noTechnique(noTechniqueAmbiguous),
	"phishing_credential_log":          technique("T1074.001"),
	"phishing_directory":               noTechnique(noTechniqueAmbiguous),
	"phishing_iframe":                  technique("T1608.005"),
	"phishing_kit_archive":             noTechnique(noTechniqueAmbiguous),
	"phishing_kit_archive_unscannable": noTechnique(noTechniqueHostState),
	"phishing_kit_realtime":            noTechnique(noTechniqueAmbiguous),
	"phishing_page":                    technique("T1608.005"),
	"phishing_php":                     technique("T1608.005"),
	"phishing_realtime":                technique("T1608.005"),
	"phishing_redirector":              technique("T1608.005"),

	// --- Network & Firewall ----------------------------------------------
	// A port or address alone does not identify a protocol or a data transfer.
	"backdoor_port":            noTechnique(noTechniqueAmbiguous),
	"backdoor_port_outbound":   noTechnique(noTechniqueAmbiguous),
	"c2_connection":            noTechnique(noTechniqueAmbiguous),
	"direct_smtp_egress":       noTechnique(noTechniqueAmbiguous),
	"dns_connection":           noTechnique(noTechniqueAmbiguous),
	"dns_zone_change":          noTechnique(noTechniqueAuditEvent),
	"exfiltration_paste_site":  noTechnique(noTechniqueAmbiguous),
	"firewall":                 noTechnique(noTechniqueAmbiguous),
	"firewall_ports":           noTechnique(noTechniqueHostState),
	"firewall_ipv6_unmanaged":  noTechnique(noTechniqueHostState),
	"bad_asn_outbound":         noTechnique(noTechniqueAmbiguous),
	"ip_reputation":            noTechnique(noTechniqueAmbiguous),
	"ssl_cert_issued":          noTechnique(noTechniqueAuditEvent),
	"user_outbound_connection": noTechnique(noTechniqueAuditEvent),

	// --- System Integrity ------------------------------------------------
	// A syscall or an unexplained privilege change does not establish exploitation.
	"af_alg_socket_use": noTechnique(noTechniqueAmbiguous),
	"kernel_mitigation": noTechnique(noTechniqueAmbiguous),
	"unexplained_root":  noTechnique(noTechniqueAmbiguous),
	"crond_change":      technique("T1053.003"),
	"crontab_change":    technique("T1053.003"),
	// Both package checks report added privilege bits as well as binary changes.
	"dpkg_integrity":          technique("T1548.001", "T1554"),
	"kernel_module":           noTechnique(noTechniqueAmbiguous),
	"mysql_superuser":         noTechnique(noTechniqueAmbiguous),
	"rpm_integrity":           technique("T1548.001", "T1554"),
	"sensitive_file_modified": noTechnique(noTechniqueAmbiguous),
	"shell_startup_backdoor":  technique("T1546.004"),
	"suspicious_crontab":      technique("T1053.003"),

	// --- WAF & ModSecurity -----------------------------------------------
	"modsec_block_escalation":     noTechnique(noTechniqueRuleDecides),
	"modsec_block_realtime":       noTechnique(noTechniqueRuleDecides),
	"modsec_csm_block_escalation": noTechnique(noTechniqueRuleDecides),
	"modsec_low_confidence_burst": noTechnique(noTechniqueAmbiguous),
	"modsec_warning_realtime":     noTechnique(noTechniqueRuleDecides),
	"waf_attack_blocked":          noTechnique(noTechniqueRuleDecides),

	// --- Correlation & Health --------------------------------------------
	"coordinated_attack": noTechnique(noTechniqueDerived),
	"integrity":          technique("T1685"),
	"local_threat_score": noTechnique(noTechniqueRetired),
	"test_alert":         noTechnique(noTechniqueHostState),
}
