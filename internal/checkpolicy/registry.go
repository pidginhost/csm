package checkpolicy

import (
	"slices"
	"sort"

	"github.com/pidginhost/csm/internal/admission"
)

// CheckInfo describes a single named check emitted as an alert.Finding.Check.
// Category groups related checks for display in the settings UI. Internal is
// true for checks that exist for plumbing (self-tests, plumbing findings) and
// should not appear in user-facing dropdowns like alerts.email.disabled_checks.
type CheckInfo struct {
	Name     string
	Category string
	Internal bool
	// Correlation says how cross-account correlation treats this check.
	// Every entry must set it; the zero value fails TestEveryCheckIsClassified.
	Correlation CorrelationClass
	// CorrelationReason names the policy that excludes an Ignored check. One
	// of the reason constants in correlation_policy.go.
	CorrelationReason string
	// CorrelationGap documents a known missing producer identity path for an
	// eligible check. It never changes eligibility.
	CorrelationGap string
	// Response is the check's automatic IP response policy. The zero value
	// neither blocks nor challenges; see response_policy.go.
	Response ResponsePolicy
	// Summary marks a check whose findings report an applied automatic
	// response or an observation that never acts, so they go to the daily
	// summary instead of an immediate alert. See IsSummaryNotice.
	Summary bool
}

// Category labels are the groupings shown in the multi-select UI. Keep the
// order below in sync with checkCategoryOrder so categories render in a sane
// order rather than alphabetically (Auth first, Internal last).
const (
	CategoryAuth        = "Authentication & Login"
	CategoryBruteForce  = "Brute Force"
	CategoryMalware     = "Malware & Webshells"
	CategoryWeb         = "Web & Application"
	CategoryDatabase    = "Database Content"
	CategoryEmail       = "Email & Phishing"
	CategoryPerformance = "Performance"
	CategoryNetwork     = "Network & Firewall"
	CategorySystem      = "System Integrity"
	CategoryWAF         = "WAF & ModSecurity"
	CategoryCorrelation = "Correlation & Health"
	CategoryInternal    = "Internal"
)

var checkCategoryOrder = []string{
	CategoryAuth,
	CategoryBruteForce,
	CategoryMalware,
	CategoryWeb,
	CategoryDatabase,
	CategoryEmail,
	CategoryPerformance,
	CategoryNetwork,
	CategorySystem,
	CategoryWAF,
	CategoryCorrelation,
	CategoryInternal,
}

// checkRegistry is the authoritative list of every Check string the daemon
// may emit. Adding a new alert.Finding Check name anywhere in internal/checks,
// internal/daemon, or internal/webui without also adding it here will fail
// TestCheckRegistryCoversProductionCode.
// The attribution kinds an evidence row accepts.
var (
	attributedByPeer        = admission.Attributions(admission.AttributionPeer)
	attributedByHTTP        = admission.Attributions(admission.AttributionHTTPPeer, admission.AttributionTrustedHTTPChain)
	attributedByDestination = admission.Attributions(admission.AttributionSocketDestination)
	attributedByDerived     = admission.Attributions(admission.AttributionDerived)
)

var checkRegistry = []CheckInfo{
	// --- Authentication & Login ------------------------------------------
	// The log cannot tell a password guess from a logged-in administrator's
	// work, so a browser gets to answer first; a timeout still blocks.
	{Name: "admin_panel_bruteforce", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, ChallengeFirst: true, Evidence: admission.FamilyHTTP, Basis: admission.BasisLocal, Attribution: attributedByHTTP}},
	{Name: "api_auth_failure", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockWithCpanelLogins, Evidence: admission.FamilyPanel, Basis: admission.BasisLocal, Attribution: attributedByPeer}},
	// API clients have no browser to answer the challenge.
	{Name: "api_auth_failure_realtime", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockWithCpanelLogins, NeverChallenge: true, Evidence: admission.FamilyPanel, Basis: admission.BasisLocal, Attribution: attributedByPeer}},
	{Name: "api_tokens", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "bulk_password_change", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonAccountAggregate},
	{Name: "cpanel_file_upload", Category: CategoryAuth, Correlation: CorrelationSecurityEvent},
	{Name: "cpanel_file_upload_realtime", Category: CategoryAuth, Correlation: CorrelationSecurityEvent},
	{Name: "cpanel_login", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "cpanel_login_realtime", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	// No response: these logins succeeded and one of the addresses is the
	// owner's, whose new address looks the same as an attacker's.
	{Name: "cpanel_multi_ip_login", Category: CategoryAuth, Correlation: CorrelationSecurityEvent},
	{Name: "cpanel_password_purge", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "cpanel_password_purge_realtime", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	// FTP authentication cannot be gated by an HTTP challenge.
	{Name: "ftp_auth_failure_realtime", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockWithCpanelLogins, NeverChallenge: true, Evidence: admission.FamilyFTP, Basis: admission.BasisLocal, Attribution: attributedByPeer}},
	{Name: "ftp_bruteforce", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, Evidence: admission.FamilyFTP, Basis: admission.BasisLocal, Attribution: attributedByPeer}},
	{Name: "ftp_login", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "ftp_login_after_bruteforce", Category: CategoryAuth, Correlation: CorrelationSecurityEvent},
	// PAM breadth and brute-force signals come from non-browser clients.
	{Name: "credential_stuffing", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, NeverChallenge: true, Evidence: admission.FamilySSH, Basis: admission.BasisLocal, Attribution: attributedByPeer}},
	{Name: "pam_bruteforce", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, NeverChallenge: true, Evidence: admission.FamilySSH, Basis: admission.BasisLocal, Attribution: attributedByPeer}},
	{Name: "pam_login", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "pam_auth_failures", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "password_hijack_confirmed", Category: CategoryAuth, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "root_password_change", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "shadow_change", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "ssh_keys", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope},
	{Name: "ssh_login_unknown_ip", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational, Response: ResponsePolicy{Block: BlockAlways, Evidence: admission.FamilySSH, Basis: admission.BasisLocal, Attribution: attributedByPeer}},
	{Name: "sshd_config_change", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope},
	{Name: "uid0_account", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope, Response: ResponsePolicy{NeverChallenge: true}},
	// Pre-auth attacks on a public webmail login page can meet the gate on
	// their next request, unlike successful post-auth webmail audit events.
	{Name: "webmail_bruteforce", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockWithCpanelLogins, ChallengeFirst: true, Evidence: admission.FamilyPanel, Basis: admission.BasisLocal, Attribution: attributedByPeer}},
	{Name: "webmail_login_realtime", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "webui_mfa_failed", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope},
	{Name: "webui_mfa_lockout", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope},
	{Name: "whm_account_action", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "whm_login_realtime", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "whm_password_change", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "whm_password_change_noninfra", Category: CategoryAuth, Correlation: CorrelationSecurityEvent},
	{Name: "whm_unauth_scripts_realtime", Category: CategoryAuth, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide},

	// --- Brute Force -----------------------------------------------------
	{Name: "http_request_flood", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, Evidence: admission.FamilyHTTP, Basis: admission.BasisLocal, Attribution: attributedByHTTP}},
	// URL enumeration is browser-visible; http_scanner_action can still opt
	// this check out of the challenge in favor of a direct block.
	{Name: "http_scanner_profile", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, ChallengeFirst: true, Evidence: admission.FamilyHTTP, Basis: admission.BasisLocal, Attribution: attributedByHTTP}},
	// A claimed crawler may still pass reverse-DNS verification next cycle.
	// Challenge it without timeout escalation while that verdict is pending;
	// with challenge routing disabled, the existing block policy still applies.
	{Name: "http_claimed_bot_unverified", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, ChallengeFirst: true, Evidence: admission.FamilyHTTP, Basis: admission.BasisLocal, Attribution: attributedByHTTP}},
	{Name: "http_ua_spoof", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, Evidence: admission.FamilyHTTP, Basis: admission.BasisLocal, Attribution: attributedByHTTP}},
	{Name: "http_distributed_flood", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide},
	{Name: "http_asn_crawl", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Evidence: admission.FamilyHTTP, Basis: admission.BasisLocal, Attribution: attributedByHTTP, Subnet: admission.EntryASNCrawl}},
	// Mail protocols cannot answer an HTTP challenge. Compromise severity
	// decides blocking.
	{Name: "mail_account_compromised", Category: CategoryBruteForce, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{Block: BlockAlways, CriticalOnly: true, NeverChallenge: true, Evidence: admission.FamilyMail, Basis: admission.BasisCompromise, Attribution: attributedByPeer}},
	{Name: "mail_account_spray", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide},
	{Name: "mail_bruteforce", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, NeverChallenge: true, Evidence: admission.FamilyMail, Basis: admission.BasisLocal, Attribution: attributedByPeer}},
	{Name: "mail_bruteforce_suspected", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Summary: true},
	// A subnet summary does not authorize a single-IP block; the subnet-spray
	// path blocks the subnet itself.
	{Name: "mail_subnet_spray", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{NeverChallenge: true, Evidence: admission.FamilyMail, Basis: admission.BasisLocal, Attribution: attributedByPeer, Subnet: admission.EntryMailSubnet}},
	{Name: "smtp_account_spray", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide},
	// SMTP authentication, connection probes and subnet sprays have no browser
	// at the other end, so a challenge cannot stop their traffic.
	{Name: "smtp_bruteforce", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, NeverChallenge: true, Evidence: admission.FamilyMail, Basis: admission.BasisLocal, Attribution: attributedByPeer}},
	{Name: "smtp_probe_abuse", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, NeverChallenge: true, Evidence: admission.FamilyMail, Basis: admission.BasisLocal, Attribution: attributedByPeer}},
	{Name: "smtp_subnet_spray", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{NeverChallenge: true, Evidence: admission.FamilyMail, Basis: admission.BasisLocal, Attribution: attributedByPeer, Subnet: admission.EntryMailSubnet}},
	// Stalwart's verdict on a peer it served on a mail listener of this host.
	// A ban of a known customer's address is High and is not blocked.
	{Name: "stalwart_ban", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, CriticalOnly: true, NeverChallenge: true, Evidence: admission.FamilyMail, Basis: admission.BasisLocal, Attribution: attributedByPeer}},
	// Stalwart's HTTP listener can log a forwarded address: alert only.
	{Name: "stalwart_webmail_bruteforce", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide},
	// These WordPress probes reach public HTTP endpoints before authentication;
	// the next request from the same source can be sent to the browser gate.
	{Name: "wp_login_bruteforce", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, ChallengeFirst: true, Evidence: admission.FamilyHTTP, Basis: admission.BasisLocal, Attribution: attributedByHTTP}},
	{Name: "wp_comment_flood", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, ChallengeFirst: true, Evidence: admission.FamilyHTTP, Basis: admission.BasisLocal, Attribution: attributedByHTTP}},
	{Name: "wp_user_enumeration", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{ChallengeFirst: true, Evidence: admission.FamilyHTTP, Basis: admission.BasisLocal, Attribution: attributedByHTTP}},
	{Name: "xmlrpc_abuse", Category: CategoryBruteForce, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, ChallengeFirst: true, Evidence: admission.FamilyHTTP, Basis: admission.BasisLocal, Attribution: attributedByHTTP}},

	// --- Malware & Webshells --------------------------------------------
	{Name: "backdoor_binary", Category: CategoryMalware, Correlation: CorrelationMalwareArtifact, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "cgi_backdoor_realtime", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "cgi_suspicious_location_realtime", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "cross_account_malware", Category: CategoryMalware, Correlation: CorrelationDerived, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "docroot_binary_exec", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "executable_in_config_realtime", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "executable_in_tmp_realtime", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "fake_kernel_thread", Category: CategoryMalware, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "group_writable_php", Category: CategoryMalware, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	// Never Critical and never carries an address, so it adds no response
	// and does not count toward coordinated attacks.
	{Name: "java_spawned_shell", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "js_keylogger_dataflow", Category: CategoryMalware, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "js_taint_scan_incomplete", Category: CategoryMalware, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "php_remote_taint", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "php_taint_scan_incomplete", Category: CategoryMalware, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	// Reports files planted with a detection. The detection itself counts
	// toward correlation; this report is never Critical, so it adds nothing.
	{Name: "malware_companion_files", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "malware_companion_scan_incomplete", Category: CategoryMalware, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "placed_dir_incomplete_realtime", Category: CategoryMalware, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "placement_unresolved_realtime", Category: CategoryMalware, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "new_executable_in_config", Category: CategoryMalware, Correlation: CorrelationMalwareArtifact},
	{Name: "new_php_in_sensitive_dir", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "new_php_in_sensitive_dir_clean", Category: CategoryMalware, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "new_php_in_uploads", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "new_php_in_uploads_clean", Category: CategoryMalware, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	// Retired: emitted by the file index until a20c6f76 and never registered
	// afterwards. Kept registered so the file_index runner can purge findings
	// written by older versions; nothing emits them today.
	{Name: "new_php_in_languages", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "new_php_in_upgrade", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "new_suspicious_php", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "new_webshell_file", Category: CategoryMalware, Correlation: CorrelationMalwareArtifact},
	{Name: "nulled_plugin", Category: CategoryMalware, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "obfuscated_php", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "obfuscated_php_realtime", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "php_dropper_realtime", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "php_in_image_realtime", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "php_in_sensitive_dir_realtime", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "php_in_uploads_realtime", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "removed_file_restored_realtime", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "self_deleting_dropper_realtime", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "self_deleting_dropper_overflow", Category: CategoryMalware, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "php_shield_block", Category: CategoryMalware, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "php_shield_eval", Category: CategoryMalware, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "php_shield_webshell", Category: CategoryMalware, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "php_suspicious_execution", Category: CategoryMalware, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "signature_match_realtime", Category: CategoryMalware, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "suid_binary", Category: CategoryMalware, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "suspicious_file", Category: CategoryMalware, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "suspicious_php_content", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "suspicious_process", Category: CategoryMalware, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "detached_web_process", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "detached_web_process_respawn", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "webshell", Category: CategoryMalware, Correlation: CorrelationMalwareArtifact, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "webshell_caller", Category: CategoryMalware, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide},
	{Name: "webshell_content_realtime", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "webshell_path_public", Category: CategoryMalware, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "webshell_realtime", Category: CategoryMalware, Correlation: CorrelationSecurityEvent},
	{Name: "world_writable_php", Category: CategoryMalware, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "yara_match_realtime", Category: CategoryMalware, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "yara_match_scheduled", Category: CategoryMalware, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "yara_scan_incomplete", Category: CategoryMalware, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "yara_realtime_scan_error", Category: CategoryMalware, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "yara_backend_unavailable", Category: CategoryMalware, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "yara_worker_crashed", Category: CategoryMalware, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},

	// --- Web & Application ----------------------------------------------
	{Name: "htaccess_auto_prepend", Category: CategoryWeb, Correlation: CorrelationSecurityEvent},
	{Name: "php_shield_override", Category: CategoryWeb, Correlation: CorrelationSecurityEvent},
	{Name: "htaccess_cgi_handler_abuse", Category: CategoryWeb, Correlation: CorrelationSecurityEvent},
	{Name: "htaccess_errordocument_hijack", Category: CategoryWeb, Correlation: CorrelationSecurityEvent},
	{Name: "htaccess_filesmatch_shield", Category: CategoryWeb, Correlation: CorrelationSecurityEvent},
	{Name: "htaccess_handler_abuse", Category: CategoryWeb, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "htaccess_header_injection", Category: CategoryWeb, Correlation: CorrelationSecurityEvent},
	{Name: "htaccess_injection", Category: CategoryWeb, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "htaccess_injection_realtime", Category: CategoryWeb, Correlation: CorrelationSecurityEvent},
	{Name: "htaccess_php_in_uploads", Category: CategoryWeb, Correlation: CorrelationSecurityEvent},
	{Name: "htaccess_rewrite_off_shield", Category: CategoryWeb, Correlation: CorrelationSecurityEvent},
	{Name: "htaccess_security_disabled", Category: CategoryWeb, Correlation: CorrelationSecurityEvent},
	{Name: "web_exposed_backup_archive", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "web_exposed_config_leak", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "web_exposed_repo_metadata", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "web_exposed_db_dump", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "web_exposed_phpinfo", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "web_exposed_sample_sql", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "web_exposed_source_backup", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "htaccess_spam_redirect", Category: CategoryWeb, Correlation: CorrelationSecurityEvent},
	{Name: "htaccess_user_agent_cloak", Category: CategoryWeb, Correlation: CorrelationSecurityEvent},
	{Name: "open_basedir", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "outdated_plugins", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "vulnerable_plugins", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "plugin_advisories", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "dependency_advisories", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "vulnerable_timthumb", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "php_config_change", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "php_config_scan_incomplete", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "php_config_realtime", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "site_dropped", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "symlink_attack", Category: CategoryWeb, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "wp_core_integrity", Category: CategoryWeb, Correlation: CorrelationSecurityEvent},
	{Name: "wp_core_unverified", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "wp_plugin_inventory_unverified", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},

	// --- Database Content -----------------------------------------------
	{Name: "database_dump", Category: CategoryDatabase, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "db_malicious_event", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "db_malicious_function", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "db_malicious_procedure", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "admin_cross_account_overlap", Category: CategoryDatabase, Correlation: CorrelationIgnored, CorrelationReason: ReasonAccountAggregate},
	{Name: "credential_reuse", Category: CategoryDatabase, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "supply_chain_vuln", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "db_magic_token_user", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "db_malicious_trigger", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "db_options_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "db_options_new_external_script", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "db_options_plugin_notice_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "db_post_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "db_content_scan_incomplete", Category: CategoryDatabase, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "db_unexpected_event", Category: CategoryDatabase, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "db_unexpected_function", Category: CategoryDatabase, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "db_unexpected_procedure", Category: CategoryDatabase, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "db_unexpected_trigger", Category: CategoryDatabase, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "drupal_admin_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "drupal_content_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "drupal_settings_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "joomla_admin_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "joomla_content_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "joomla_extensions_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "magento_admin_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "magento_content_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "magento_settings_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "opencart_admin_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "opencart_content_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "opencart_settings_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "prestashop_admin_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "prestashop_content_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "prestashop_settings_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "db_phantom_post_author", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "db_post_volume_burst", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "db_hidden_link_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "db_hostname_keyed_option", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "db_doorway_sitemap_routes", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "db_spam_taxonomy", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "db_stored_code_execution", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "db_stored_cloak_logic", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "db_rogue_admin", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "db_siteurl_hijack", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "db_siteurl_foreign_host", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},
	{Name: "db_siteurl_invalid", Category: CategoryDatabase, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "db_spam_injection", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "db_suspicious_admin_email", Category: CategoryDatabase, Correlation: CorrelationSecurityEvent},

	// --- Email & Phishing -----------------------------------------------
	{Name: "credential_log_realtime", Category: CategoryEmail, Correlation: CorrelationSecurityEvent},
	{Name: "antispam_apply_failed", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "antispam_feed", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "antispam_ip_map", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "antispam_controller_open", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "antispam_file_replaced", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "antispam_learning", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "antispam_precondition", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "antispam_rspamd_down", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "antispam_rspamd_recovered", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "antispam_scan_error", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "stalwart_address_list", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "stalwart_spam_filter_off", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_auth_failure_realtime", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide},
	{Name: "email_cloud_relay_abuse", Category: CategoryEmail, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{Block: BlockAlways, Evidence: admission.FamilyMail, Basis: admission.BasisLocal, Attribution: attributedByPeer}},
	{Name: "email_av_degraded", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_av_encrypted_archive", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_av_scanner_panic", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_av_source_backlog", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "realtime_scanner_panic", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_av_hold_bypass", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_av_isolation_unavailable", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_av_late_verdict", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_av_parse_error", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_av_parse_worker_failed", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_av_parse_worker_rejected", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_av_parse_worker_source", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide},
	{Name: "email_av_queue_overflow", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_av_quarantine_error", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_av_scan_error", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_av_timeout", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	// One sign among several; email_mailbox_compromise reports them together.
	{Name: "email_bulk_recipients", Category: CategoryEmail, Correlation: CorrelationSecurityEvent, Summary: true},
	{Name: "email_compromised_account", Category: CategoryEmail, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{Block: BlockAlways, Evidence: admission.FamilyMail, Basis: admission.BasisLocal, Attribution: attributedByPeer}},
	{Name: "email_credential_leak", Category: CategoryEmail, Correlation: CorrelationSecurityEvent},
	{Name: "email_dkim_failure", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	// One sign among several; email_mailbox_compromise reports them together.
	{Name: "email_forged_sender", Category: CategoryEmail, Correlation: CorrelationSecurityEvent, Summary: true},
	{Name: "email_filter_blackhole", Category: CategoryEmail, Correlation: CorrelationSecurityEvent},
	{Name: "email_filter_exfil", Category: CategoryEmail, Correlation: CorrelationSecurityEvent},
	{Name: "email_filter_forwarder", Category: CategoryEmail, Correlation: CorrelationSecurityEvent},
	{Name: "email_filter_pipe", Category: CategoryEmail, Correlation: CorrelationSecurityEvent},
	{Name: "email_mail_filters", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_malware", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide},
	{Name: "email_phishing_content", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide},
	// A client that submitted web forms; a browser can answer the challenge.
	{Name: "email_php_form_relay", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, ChallengeFirst: true, Evidence: admission.FamilyHTTP, Basis: admission.BasisLocal, Attribution: attributedByHTTP}},
	// Observe mode reports the same client and never aims a response.
	{Name: "email_php_form_relay_observed", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Summary: true},
	// Names the abused script, not a client. Its message carries the
	// client-controlled request path, so it must never aim a response.
	{Name: "email_php_form_relay_script", Category: CategoryEmail, Correlation: CorrelationSecurityEvent},
	{Name: "email_php_form_relay_table_full", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_php_relay_abuse", Category: CategoryEmail, Correlation: CorrelationSecurityEvent},
	{Name: "email_php_relay_account_volume_capped", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_php_relay_action_dry_run", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonResponse, Summary: true},
	{Name: "email_php_relay_action_failed", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonResponse},
	{Name: "email_mailbox_compromise", Category: CategoryEmail, Correlation: CorrelationSecurityEvent},
	{Name: "email_mailbox_response", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonResponse},
	{Name: "email_mailbox_suspension_paused", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonResponse},
	{Name: "email_php_relay_action_skipped", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonResponse},
	{Name: "email_php_relay_cpanel_limit_unreadable", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_php_relay_disabled", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_php_relay_inotify_overflow", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_php_relay_inotify_overflow_recovered", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_php_relay_msgindex_persist_failed", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_php_relay_no_exim", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_php_relay_overflow_scan_truncated", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_php_relay_path2b_disabled", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_php_relay_policies_reload", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_php_relay_rate_limit_hit", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonResponse, Summary: true},
	{Name: "email_php_relay_sweep_failed", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_php_relay_watcher_failed", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "email_defer_fail_governor", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	// One sign among several; email_mailbox_compromise reports them together.
	{Name: "email_outbound_reputation", Category: CategoryEmail, Correlation: CorrelationSecurityEvent, Summary: true},
	{Name: "email_pipe_forwarder", Category: CategoryEmail, Correlation: CorrelationSecurityEvent},
	{Name: "email_rate_critical", Category: CategoryEmail, Correlation: CorrelationSecurityEvent},
	{Name: "email_rate_warning", Category: CategoryEmail, Correlation: CorrelationSecurityEvent},
	{Name: "email_spam_outbreak", Category: CategoryEmail, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "email_spf_rejection", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "email_suspicious_forwarder", Category: CategoryEmail, Correlation: CorrelationSecurityEvent},
	// One sign among several; email_mailbox_compromise reports them together.
	{Name: "email_suspicious_geo", Category: CategoryEmail, Correlation: CorrelationSecurityEvent, Summary: true},
	{Name: "email_unlocated_network", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational, Summary: true},
	{Name: "email_weak_password", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "email_password_audit_incomplete", Category: CategoryEmail, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "exim_frozen_realtime", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope},
	{Name: "mail_per_account", Category: CategoryEmail, Correlation: CorrelationSecurityEvent, CorrelationGap: GapEnvelopeSender},
	{Name: "mail_queue", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope},
	{Name: "mail_queue_unavailable", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "mail_spam_source", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide},
	{Name: "phishing_credential_log", Category: CategoryEmail, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "phishing_directory", Category: CategoryEmail, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "phishing_iframe", Category: CategoryEmail, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "phishing_kit_archive", Category: CategoryEmail, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "phishing_kit_archive_unscannable", Category: CategoryEmail, Correlation: CorrelationSecurityEvent},
	{Name: "phishing_kit_realtime", Category: CategoryEmail, Correlation: CorrelationSecurityEvent},
	{Name: "phishing_page", Category: CategoryEmail, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "phishing_php", Category: CategoryEmail, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "phishing_realtime", Category: CategoryEmail, Correlation: CorrelationSecurityEvent},
	{Name: "phishing_redirector", Category: CategoryEmail, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "shared_senders_stale", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "spam_evidence_evicted", Category: CategoryEmail, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},

	// --- Performance -----------------------------------------------------
	{Name: "perf_error_logs", Category: CategoryPerformance, Correlation: CorrelationIgnored, CorrelationReason: ReasonPerformance},
	{Name: "perf_load", Category: CategoryPerformance, Correlation: CorrelationIgnored, CorrelationReason: ReasonPerformance},
	{Name: "perf_memory", Category: CategoryPerformance, Correlation: CorrelationIgnored, CorrelationReason: ReasonPerformance},
	{Name: "perf_mysql_config", Category: CategoryPerformance, Correlation: CorrelationIgnored, CorrelationReason: ReasonPerformance},
	{Name: "perf_php_handler", Category: CategoryPerformance, Correlation: CorrelationIgnored, CorrelationReason: ReasonPerformance},
	{Name: "perf_php_processes", Category: CategoryPerformance, Correlation: CorrelationIgnored, CorrelationReason: ReasonPerformance},
	{Name: "perf_redis_config", Category: CategoryPerformance, Correlation: CorrelationIgnored, CorrelationReason: ReasonPerformance},
	{Name: "perf_wp_config", Category: CategoryPerformance, Correlation: CorrelationIgnored, CorrelationReason: ReasonPerformance},
	{Name: "perf_wp_cron", Category: CategoryPerformance, Correlation: CorrelationIgnored, CorrelationReason: ReasonPerformance},
	{Name: "perf_wp_loopback", Category: CategoryPerformance, Correlation: CorrelationIgnored, CorrelationReason: ReasonPerformance},
	{Name: "perf_wp_myisam", Category: CategoryPerformance, Correlation: CorrelationIgnored, CorrelationReason: ReasonPerformance},
	{Name: "perf_wp_transients", Category: CategoryPerformance, Correlation: CorrelationIgnored, CorrelationReason: ReasonPerformance},

	// --- Network & Firewall ---------------------------------------------
	{Name: "backdoor_port", Category: CategoryNetwork, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "backdoor_port_outbound", Category: CategoryNetwork, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "c2_connection", Category: CategoryNetwork, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{Block: BlockAlways, NeverChallenge: true, Evidence: admission.FamilyNetwork, Basis: admission.BasisCompromise, Attribution: attributedByDestination}},
	{Name: "direct_smtp_egress", Category: CategoryNetwork, Correlation: CorrelationSecurityEvent},
	{Name: "dns_connection", Category: CategoryNetwork, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope},
	{Name: "dns_zone_change", Category: CategoryNetwork, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "exfiltration_paste_site", Category: CategoryNetwork, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "firewall", Category: CategoryNetwork, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope},
	{Name: "firewall_ports", Category: CategoryNetwork, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope},
	{Name: "firewall_ipv6_unmanaged", Category: CategoryNetwork, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope},
	{Name: "firewall_state_unreadable", Category: CategoryNetwork, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "bad_asn_outbound", Category: CategoryNetwork, Correlation: CorrelationSecurityEvent},
	{Name: "infra_ips_unresolvable", Category: CategoryNetwork, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	// Reputation on the HTTP path gives a browser one verifier before blocking.
	// Critical sightings come from browserless vectors and bypass the gate.
	{Name: "ip_reputation", Category: CategoryNetwork, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, ChallengeFirst: true, Evidence: admission.FamilyReputation, Basis: admission.BasisIntel, Attribution: attributedByDerived}},
	{Name: "reputation_quota_exhausted", Category: CategoryNetwork, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "threat_feed_stale", Category: CategoryNetwork, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "ssl_cert_issued", Category: CategoryNetwork, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "user_outbound_connection", Category: CategoryNetwork, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},

	// --- System Integrity ------------------------------------------------
	{Name: "af_alg_enforcement_corrected", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "af_alg_socket_use", Category: CategorySystem, Correlation: CorrelationSecurityEvent},
	{Name: "kernel_mitigation", Category: CategorySystem, Correlation: CorrelationSecurityEvent},
	{Name: "unexplained_root", Category: CategorySystem, Correlation: CorrelationSecurityEvent},
	{Name: "account_scan_error", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "account_scan_truncated", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "site_discovery_gap", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "bpf_unavailable", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "bpf_ringbuf_error", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "check_panic", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "full_scan_file_too_large", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "crond_change", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope},
	{Name: "crontab_change", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
	{Name: "dpkg_integrity", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope},
	{Name: "kernel_module", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "mysql_superuser", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope},
	{Name: "rpm_integrity", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "sensitive_file_modified", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope},
	{Name: "signature_update_rollback", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "signature_update_rescan_queued", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "shell_startup_backdoor", Category: CategorySystem, Correlation: CorrelationSecurityEvent},
	{Name: "suspicious_crontab", Category: CategorySystem, Correlation: CorrelationSecurityEvent, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "hardening_regression", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "os_security_updates", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "os_security_updates_unknown", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "kernel_reboot_pending", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "java_runtime_exposure", Category: CategorySystem, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},

	// --- WAF & ModSecurity ----------------------------------------------
	{Name: "modsec_block_escalation", Category: CategoryWAF, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, Evidence: admission.FamilyHTTP, Basis: admission.BasisLocal, Attribution: attributedByHTTP}},
	{Name: "modsec_block_realtime", Category: CategoryWAF, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide},
	{Name: "modsec_classifier_gap", Category: CategoryWAF, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "modsec_csm_block_escalation", Category: CategoryWAF, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, NeverChallenge: true, Evidence: admission.FamilyHTTP, Basis: admission.BasisLocal, Attribution: attributedByHTTP}},
	{Name: "http_client_forged", Category: CategoryWeb, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide},
	{Name: "modsec_low_confidence_burst", Category: CategoryWAF, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide},
	{Name: "modsec_warning_realtime", Category: CategoryWAF, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide},
	// The WAF already denied repeated attacks; keep containment direct.
	{Name: "waf_attack_blocked", Category: CategoryWAF, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide, Response: ResponsePolicy{Block: BlockAlways, NeverChallenge: true, Evidence: admission.FamilyHTTP, Basis: admission.BasisLocal, Attribution: attributedByHTTP}},
	{Name: "modsec_disabled_vhost", Category: CategoryWAF, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	// Retired in favour of modsec_disabled_vhost. Kept registered so the
	// waf_status runner can still purge findings written by older versions.
	{Name: "waf_bypass", Category: CategoryWAF, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "waf_detection_only", Category: CategoryWAF, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "waf_rules", Category: CategoryWAF, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "waf_rules_stale", Category: CategoryWAF, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},
	{Name: "waf_status", Category: CategoryWAF, Correlation: CorrelationIgnored, CorrelationReason: ReasonPosture},

	// --- Correlation & Health -------------------------------------------
	{Name: "account_scan", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "alert_email_failed", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "auto_block", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonResponse, Summary: true},
	{Name: "auto_block_withheld_customer", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonResponse},
	{Name: "auto_response", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonResponse},
	{Name: "auto_response_paused", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonResponse},
	{Name: "challenge_route", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonResponse, Summary: true},
	{Name: "check_timeout", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "config_reload_error", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "config_reload_restart_required", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "backup_export_failed", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "yara_forge_rollback", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "coordinated_attack", Category: CategoryCorrelation, Correlation: CorrelationDerived, Response: ResponsePolicy{NeverChallenge: true}},
	{Name: "csm_health", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "fanotify_kernel_overflow", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "fanotify_overflow", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "integrity", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonHostScope},
	// Retired: no build emits it and it asks for no response; it stays so
	// a completed scan clears the findings older versions stored.
	{Name: "local_threat_score", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonAttackerSide},
	{Name: "mail_auth_backend_degraded", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "mail_log_source_unavailable", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "stalwart_log_degraded", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "protection_queue_degraded", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	// Admission notices report the response engine's own gaps; the
	// finding they concern keeps its own correlation.
	{Name: "auto_response_withheld", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "response_capacity_exhausted", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "protection_queue_recovered", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},
	{Name: "trusted_proxy_unusable", Category: CategoryCorrelation, Correlation: CorrelationIgnored, CorrelationReason: ReasonSelfHealth},

	// --- Internal (not shown in user-facing dropdowns) -------------------
	{Name: "test_alert", Category: CategoryInternal, Internal: true, Correlation: CorrelationIgnored, CorrelationReason: ReasonInformational},
}

// All returns a copy of the registry in its declared order.
func All() []CheckInfo { return slices.Clone(checkRegistry) }

// AllCheckNames returns every registered Check name, sorted alphabetically.
// Includes internal names; callers that render user-facing UI should use
// PublicCheckInfos instead.
func AllCheckNames() []string {
	out := make([]string, 0, len(checkRegistry))
	for _, c := range checkRegistry {
		out = append(out, c.Name)
	}
	sort.Strings(out)
	return out
}

// PublicCheckInfos returns all non-Internal checks grouped by category in
// the canonical category order (see checkCategoryOrder). Within a category
// names are sorted alphabetically. This is the list the settings UI shows
// for alerts.email.disabled_checks.
func PublicCheckInfos() []CheckInfo {
	byCategory := make(map[string][]CheckInfo, len(checkCategoryOrder))
	for _, c := range checkRegistry {
		if c.Internal {
			continue
		}
		byCategory[c.Category] = append(byCategory[c.Category], c)
	}
	var out []CheckInfo
	for _, cat := range checkCategoryOrder {
		items := byCategory[cat]
		sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
		out = append(out, items...)
	}
	return out
}

// LookupCheck returns the registry entry for name, if any.
func LookupCheck(name string) (CheckInfo, bool) {
	for _, c := range checkRegistry {
		if c.Name == name {
			return c, true
		}
	}
	return CheckInfo{}, false
}
