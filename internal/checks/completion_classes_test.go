package checks

import (
	"maps"
	"slices"
	"testing"
)

// completionClass is the decision every scheduled check needs: what happens to
// its earlier findings when it could not look.
type completionClass int

const (
	// reportsItself marks itself incomplete. TestDeadHostMakesChecksIncomplete
	// holds it to that.
	reportsItself completionClass = iota + 1
	// cannotFail has no input whose loss could clear a finding that still
	// holds. The comment on the entry says why.
	cannotFail
	// notConverted takes a failed read for a clean host. Convert the check and
	// move it. Nothing may be added.
	notConverted
)

var checkCompletionClass = map[string]completionClass{
	"admin_overlap":         reportsItself,
	"af_alg_enforcement":    cannotFail, // its finding reports what that one run corrected, not a state that lasts
	"af_alg_socket_use":     reportsItself,
	"api_auth_failures":     notConverted,
	"api_tokens":            reportsItself,
	"cpanel_filemanager":    reportsItself,
	"cpanel_logins":         reportsItself,
	"credential_reuse":      reportsItself,
	"crontabs":              reportsItself,
	"database_dumps":        reportsItself,
	"db_content":            reportsItself,
	"db_content_drupal":     reportsItself,
	"db_content_joomla":     reportsItself,
	"db_content_magento":    reportsItself,
	"db_content_opencart":   reportsItself,
	"db_content_prestashop": reportsItself,
	"db_objects":            reportsItself,
	"detached_processes":    reportsItself,
	"dns_connections":       notConverted,
	"dns_zones":             notConverted,
	"email_content":         reportsItself,
	"email_forwarder_audit": reportsItself,
	"email_mail_filters":    reportsItself,
	"email_weak_password":   reportsItself,
	"exfiltration_paste":    reportsItself,
	"exposed_files":         reportsItself,
	"fake_kernel_threads":   reportsItself,
	"file_index":            reportsItself,
	"filesystem":            reportsItself,
	"firewall":              reportsItself,
	"ftp_logins":            reportsItself,
	"group_writable_php":    notConverted,
	"hardening_audit":       cannotFail, // its history keeps a lost setting that a later audit could not read
	"health":                notConverted,
	"htaccess":              reportsItself,
	"ip_reputation":         reportsItself,
	"java_runtime_exposure": reportsItself,
	"kernel_modules":        notConverted,
	"kernel_reboot_pending": reportsItself,
	"mail_per_account":      notConverted,
	"mail_queue":            reportsItself,
	"modsec_audit":          notConverted,
	"mysql_users":           notConverted,
	"nulled_plugins":        notConverted,
	"open_basedir":          notConverted,
	"os_security_updates":   reportsItself,
	"outbound_connections":  reportsItself,
	"outdated_plugins":      reportsItself,
	"perf_error_logs":       reportsItself,
	"perf_load":             reportsItself,
	"perf_memory":           reportsItself,
	"perf_mysql_config":     reportsItself,
	"perf_php_handler":      reportsItself,
	"perf_php_processes":    reportsItself,
	"perf_redis_config":     reportsItself,
	"perf_wp_config":        notConverted, // reports itself only on hosts without a panel
	"perf_wp_cron":          reportsItself,
	"perf_wp_loopback":      reportsItself,
	"perf_wp_myisam":        reportsItself,
	"perf_wp_transients":    notConverted, // reports itself only on hosts without a panel
	"php_config_changes":    reportsItself,
	"php_content":           reportsItself,
	"php_processes":         reportsItself,
	"phishing":              reportsItself,
	"rpm_integrity":         reportsItself,
	"shadow_changes":        reportsItself,
	"shell_startup":         reportsItself,
	"site_dropped":          reportsItself,
	"ssh_keys":              reportsItself,
	"ssh_logins":            reportsItself,
	"sshd_config":           reportsItself,
	"ssl_certs":             notConverted,
	"supply_chain":          reportsItself,
	"suspicious_processes":  reportsItself,
	"symlink_attacks":       reportsItself,
	"uid0_accounts":         reportsItself,
	"user_outbound":         notConverted,
	"vulnerable_plugins":    reportsItself,
	"vulnerable_timthumb":   notConverted,
	"waf_status":            reportsItself,
	"webmail_logins":        notConverted,
	"webshells":             reportsItself,
	"whm_access":            reportsItself,
	"wp_bruteforce":         reportsItself,
	"wp_core":               reportsItself,
	"wp_plugin_inventory":   reportsItself,
	"yara_deep":             reportsItself,
}

// A new scheduled check needs a decision about what it does when it cannot
// look. A failed read that passes for a clean host clears real findings.
func TestEveryScheduledCheckHasACompletionClass(t *testing.T) {
	registered := map[string]bool{}
	for _, c := range checksForTier(TierAll) {
		registered[c.name] = true
		if checkCompletionClass[c.name] == 0 {
			t.Errorf("scheduled check %q has no completion class: decide what it does when it cannot look", c.name)
		}
	}
	for name := range checkCompletionClass {
		if !registered[name] {
			t.Errorf("%q has a completion class but is not a scheduled check", name)
		}
	}
}

// notConvertedChecks only gets shorter. A check that is converted leaves this
// list too, and a new check never enters it.
var notConvertedChecks = []string{
	"api_auth_failures", "dns_connections", "dns_zones", "group_writable_php", "health", "kernel_modules",
	"mail_per_account", "modsec_audit", "mysql_users", "nulled_plugins", "open_basedir", "perf_wp_config",
	"perf_wp_transients", "ssl_certs", "user_outbound", "vulnerable_timthumb", "webmail_logins",
}

func TestUnconvertedChecksOnlyShrink(t *testing.T) {
	const most = 17
	if len(notConvertedChecks) > most {
		t.Errorf("%d checks do not report their completion, at most %d may: convert the new one", len(notConvertedChecks), most)
	}
	for _, name := range slices.Sorted(maps.Keys(checkCompletionClass)) {
		if listed := slices.Contains(notConvertedChecks, name); listed != (checkCompletionClass[name] == notConverted) {
			t.Errorf("%s: listed as not converted = %v, class says %v", name, listed, !listed)
		}
	}
}
