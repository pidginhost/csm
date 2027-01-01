package checks

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/sourcewalk"
)

// attributionEvidence maps every newly eligible check (eligible minus the
// legacy baseline) to the test that proves its producer supplies an account
// identity, or to the registry gap it carries. Adding an eligible check
// without a decision here fails.
var attributionEvidence = map[string]string{
	// Database content, WordPress adapter.
	"db_doorway_sitemap_routes":          "TestWordPressDBProducersStampOwner",
	"db_hidden_link_injection":           "TestWordPressDBProducersStampOwner",
	"db_hostname_keyed_option":           "TestWordPressDBProducersStampOwner",
	"db_options_injection":               "TestWordPressDBProducersStampOwner",
	"db_options_new_external_script":     "TestWordPressDBProducersStampOwner",
	"db_options_plugin_notice_injection": "TestWordPressDBProducersStampOwner",
	"db_phantom_post_author":             "TestWordPressDBProducersStampOwner",
	"db_post_injection":                  "TestWordPressDBProducersStampOwner",
	"db_post_volume_burst":               "TestWordPressDBProducersStampOwner",
	"db_rogue_admin":                     "TestWordPressDBProducersStampOwner",
	"db_siteurl_foreign_host":            "TestWordPressDBProducersStampOwner",
	"db_siteurl_hijack":                  "TestWordPressDBProducersStampOwner",
	"db_spam_injection":                  "TestWordPressDBProducersStampOwner",
	"db_spam_taxonomy":                   "TestWordPressDBProducersStampOwner",
	"db_stored_cloak_logic":              "TestWordPressDBProducersStampOwner",
	"db_stored_code_execution":           "TestWordPressDBProducersStampOwner",
	"db_suspicious_admin_email":          "TestWordPressDBProducersStampOwner",
	// Database objects.
	"db_magic_token_user":    "TestDBObjectProducersStampOwner",
	"db_malicious_event":     "TestDBObjectProducersStampOwner",
	"db_malicious_function":  "TestDBObjectProducersStampOwner",
	"db_malicious_procedure": "TestDBObjectProducersStampOwner",
	"db_malicious_trigger":   "TestDBObjectProducersStampOwner",
	// Other CMS adapters.
	"joomla_admin_injection":        "TestCMSAdapterProducersStampOwner",
	"joomla_content_injection":      "TestCMSAdapterProducersStampOwner",
	"joomla_extensions_injection":   "TestCMSAdapterProducersStampOwner",
	"drupal_admin_injection":        "TestCMSAdapterProducersStampOwner",
	"drupal_content_injection":      "TestCMSAdapterProducersStampOwner",
	"drupal_settings_injection":     "TestCMSAdapterProducersStampOwner",
	"opencart_admin_injection":      "TestCMSAdapterProducersStampOwner",
	"opencart_content_injection":    "TestCMSAdapterProducersStampOwner",
	"opencart_settings_injection":   "TestCMSAdapterProducersStampOwner",
	"prestashop_admin_injection":    "TestCMSAdapterProducersStampOwner",
	"prestashop_content_injection":  "TestCMSAdapterProducersStampOwner",
	"prestashop_settings_injection": "TestCMSAdapterProducersStampOwner",
	"magento_admin_injection":       "TestCMSAdapterProducersStampOwner",
	"magento_content_injection":     "TestCMSAdapterProducersStampOwner",
	"magento_settings_injection":    "TestCMSAdapterProducersStampOwner",
	// Crontab.
	"suspicious_crontab": "TestSuspiciousCrontabStampsSpoolOwner",
	// Shell startup files.
	"shell_startup_backdoor": "TestShellStartupFindingsAttributeByPath",
	// Mail producers.
	"email_pipe_forwarder":       "TestForwarderFindingsStampOwner",
	"email_suspicious_forwarder": "TestForwarderFindingsStampOwner",
	"email_filter_blackhole":     "TestMailFilterFindingsAttributeByPath",
	"email_filter_exfil":         "TestMailFilterFindingsAttributeByPath",
	"email_filter_forwarder":     "TestMailFilterFindingsAttributeByPath",
	"email_filter_pipe":          "TestMailFilterFindingsAttributeByPath",
	"email_compromised_account":  "TestWatcherMailFindingsStampOwner",
	"email_credential_leak":      "TestWatcherMailFindingsStampOwner",
	"email_spam_outbreak":        "TestWatcherMailFindingsStampOwner",
	"email_rate_critical":        "TestWatcherMailFindingsStampOwner",
	"email_rate_warning":         "TestWatcherMailFindingsStampOwner",
	"mail_account_compromised":   "TestMailBruteCompromiseStampsOwner",
	"email_php_relay_abuse":      "TestPHPRelayAbuseStampsOwner",
	"email_cloud_relay_abuse":    "TestCloudRelayFindingCarriesTenant",
	"email_suspicious_geo":       "TestDovecotGeoFindingCarriesTenant",
	"email_mailbox_compromise":   "TestMailboxCompromiseFindingCarriesTenant",
	"email_bulk_recipients":      "TestBulkMessageIsEvidence",
	"email_forged_sender":        "TestForgedSenderIsEvidence",
	"email_outbound_reputation":  "TestReputationDeferralsAreEvidence",

	"email_php_form_relay_script": "TestPHPFormRelayScriptStampsOwner",

	// Path-bearing scheduled file families.
	"phishing_credential_log": "TestPhishingFindingsAttributeByPath",
	"phishing_directory":      "TestPhishingFindingsAttributeByPath",
	"phishing_iframe":         "TestPhishingFindingsAttributeByPath",
	"phishing_kit_archive":    "TestPhishingFindingsAttributeByPath",
	"phishing_page":           "TestPhishingFindingsAttributeByPath",
	"phishing_php":            "TestPhishingFindingsAttributeByPath",
	"phishing_redirector":     "TestPhishingFindingsAttributeByPath",

	"phishing_kit_archive_unscannable": "TestScanForPhishingWarnsOnSkippedZip",

	"htaccess_auto_prepend":         "TestHtaccessFindingsAttributeByPath",
	"php_shield_override":           "TestShieldOverrideFindingsAttributeByPath",
	"htaccess_cgi_handler_abuse":    "TestHtaccessFindingsAttributeByPath",
	"htaccess_errordocument_hijack": "TestHtaccessFindingsAttributeByPath",
	"htaccess_filesmatch_shield":    "TestHtaccessFindingsAttributeByPath",
	"htaccess_handler_abuse":        "TestHtaccessFindingsAttributeByPath",
	"htaccess_header_injection":     "TestHtaccessFindingsAttributeByPath",
	"htaccess_injection":            "TestHtaccessFindingsAttributeByPath",
	"htaccess_php_in_uploads":       "TestHtaccessFindingsAttributeByPath",
	"htaccess_rewrite_off_shield":   "TestHtaccessFindingsAttributeByPath",
	"htaccess_security_disabled":    "TestHtaccessFindingsAttributeByPath",
	"htaccess_spam_redirect":        "TestHtaccessFindingsAttributeByPath",
	"htaccess_user_agent_cloak":     "TestHtaccessFindingsAttributeByPath",
	"new_php_in_sensitive_dir":      "TestFileIndexFindingsAttributeByPath",
	"new_suspicious_php":            "TestFileIndexFindingsAttributeByPath",
	"suid_binary":                   "TestFilesystemFindingsAttributeByPath",
	"suspicious_php_content":        "TestContentFindingsAttributeByPath",
	"php_remote_taint":              "TestContentFindingsAttributeByPath",
	"js_keylogger_dataflow":         "TestContentFindingsAttributeByPath",
	"yara_match_scheduled":          "TestYARAScheduledFindingAttributesByPath",
	"malware_companion_files":       "TestCompanionFindingAttributesByPath",
	"docroot_binary_exec":           "TestDocrootExecFindingAttributesByPath",
	"wp_core_integrity":             "TestWPCoreIntegrityAttributesByPath",
	"symlink_attack":                "TestSymlinkAttackStampsOwner",
	// Realtime producers (Linux).
	"cgi_backdoor_realtime":            "TestFanotifyFindingsAttributeByPath",
	"cgi_suspicious_location_realtime": "TestFanotifyFindingsAttributeByPath",
	"credential_log_realtime":          "TestFanotifyFindingsAttributeByPath",
	"executable_in_tmp_realtime":       "TestFanotifyFindingsAttributeByPath",
	"htaccess_injection_realtime":      "TestFanotifyFindingsAttributeByPath",
	"phishing_kit_realtime":            "TestFanotifyFindingsAttributeByPath",
	"phishing_realtime":                "TestFanotifyFindingsAttributeByPath",
	"php_dropper_realtime":             "TestFanotifyFindingsAttributeByPath",
	"php_in_image_realtime":            "TestFanotifyFindingsAttributeByPath",
	"signature_match_realtime":         "TestFanotifyFindingsAttributeByPath",
	"yara_match_realtime":              "TestYARARealtimeFindingAttributesByPath",
	"self_deleting_dropper_realtime":   "TestDropperEngineFindingAttributesByPath",
	"removed_file_restored_realtime":   "TestRemovedFileRestoredFindingAttributesByPath",
	"php_shield_block":                 "TestPHPShieldFindingsStampOwner",
	"php_shield_eval":                  "TestPHPShieldFindingsStampOwner",
	"php_shield_webshell":              "TestPHPShieldFindingsStampOwner",
	// Process and login producers.
	"exfiltration_paste_site":      "TestExfiltrationFindingStampsOwner",
	"detached_web_process":         "TestDetachedWebProcessFindingStampsOwner",
	"detached_web_process_respawn": "TestDetachedShellRespawnStampsOwner",
	"java_spawned_shell":           "TestJavaSpawnedShellFindingStampsOwner",
	"af_alg_socket_use":            "TestAFALGFindingStampsOwner",
	"kernel_mitigation":            "TestKernelMitigationFindingStampsOwner",
	"unexplained_root":             "TestUnexplainedRootFindingStampsOwner",
	"cpanel_file_upload":           "TestCPanelLoginFindingsStampOwner",
	"cpanel_multi_ip_login":        "TestCPanelLoginFindingsStampOwner",
	"ftp_login_after_bruteforce":   "TestFTPLoginAfterBruteforceStampsOwner",
	"password_hijack_confirmed":    "TestPasswordHijackFindingsCarryTenant",
	"whm_password_change_noninfra": "TestPasswordHijackFindingsCarryTenant",
	"direct_smtp_egress":           "TestDirectSMTPEgressCarriesTenant",
	// Socket UIDs provide ownership even when process enrichment misses.
	// Mixed or unverified sender aggregates retain a documented gap;
	// TestMailVolumeRequiresOneOwnerForEntireAggregate proves that boundary.
	"backdoor_port":          "TestOutboundSocketFindingsStampOwner",
	"backdoor_port_outbound": "TestOutboundSocketFindingsStampOwner",
	"bad_asn_outbound":       "TestBadASNScanFindingsStampOwner",
	"mail_per_account":       "gap:" + checkpolicy.GapEnvelopeSender,
}

// legacyEligibleBaseline is the 22-key securityEventChecks table at the
// baseline commit minus php_dropper (never emitted by any version) and the
// two host-scope names. It is test data; it must never be generated from
// the registry.
var legacyEligibleBaseline = []string{
	"fake_kernel_thread", "suspicious_process", "php_suspicious_execution",
	"backdoor_binary", "webshell", "new_webshell_file", "new_executable_in_config",
	"new_php_in_uploads", "new_php_in_languages", "new_php_in_upgrade",
	"obfuscated_php", "webshell_realtime", "php_in_uploads_realtime",
	"php_in_sensitive_dir_realtime", "executable_in_config_realtime",
	"obfuscated_php_realtime", "webshell_content_realtime", "c2_connection",
	"cpanel_file_upload_realtime",
}

func TestLegacyBaselineStaysEligible(t *testing.T) {
	for _, name := range legacyEligibleBaseline {
		if _, ok := checkpolicy.LookupCheck(name); !ok {
			t.Errorf("%s is not registered", name)
		}
		if !checkpolicy.SecurityEventEligible(name) {
			t.Errorf("%s was eligible before this change and is no longer", name)
		}
	}
	for _, name := range []string{"shadow_change", "root_password_change"} {
		info, ok := checkpolicy.LookupCheck(name)
		if !ok || info.Correlation != checkpolicy.CorrelationIgnored || info.CorrelationReason != checkpolicy.ReasonHostScope {
			t.Errorf("%s must be Ignored with reasonHostScope, got %+v", name, info)
		}
		if checkpolicy.SecurityEventEligible(name) {
			t.Errorf("%s must not be eligible", name)
		}
	}
	if _, ok := checkpolicy.LookupCheck("php_dropper"); ok {
		t.Error("php_dropper was never emitted and must not be registered")
	}
}

func newlyEligibleChecks() map[string]checkpolicy.CheckInfo {
	baseline := map[string]bool{}
	for _, n := range legacyEligibleBaseline {
		baseline[n] = true
	}
	out := map[string]checkpolicy.CheckInfo{}
	for _, c := range checkpolicy.All() {
		if checkpolicy.SecurityEventEligible(c.Name) && !baseline[c.Name] {
			out[c.Name] = c
		}
	}
	return out
}

func compareAttributionInventory(evidence map[string]string, newly map[string]checkpolicy.CheckInfo) []string {
	var problems []string
	for name, c := range newly {
		ev, ok := evidence[name]
		switch {
		case !ok:
			problems = append(problems, name+": newly eligible without an attribution decision")
		case strings.HasPrefix(ev, "gap:"):
			if c.CorrelationGap != strings.TrimPrefix(ev, "gap:") {
				problems = append(problems, name+": inventory gap "+ev+" disagrees with registry gap "+c.CorrelationGap)
			}
		case c.CorrelationGap != "":
			problems = append(problems, name+": registry declares gap "+c.CorrelationGap+" but inventory names a producer test")
		case !strings.HasPrefix(ev, "Test"):
			problems = append(problems, name+": evidence "+ev+" is neither a test name nor a gap")
		}
	}
	for name := range evidence {
		if _, ok := newly[name]; !ok {
			problems = append(problems, name+": listed but not newly eligible")
		}
	}
	sort.Strings(problems)
	return problems
}

func TestAttributionInventoryCoversNewlyEligible(t *testing.T) {
	newly := newlyEligibleChecks()
	if len(newly) == 0 {
		t.Fatal("no newly eligible checks; the registry classification is missing")
	}
	if problems := compareAttributionInventory(attributionEvidence, newly); len(problems) != 0 {
		t.Fatalf("attribution inventory drift:\n  %s", strings.Join(problems, "\n  "))
	}
	// Negative controls on copies: removal, addition and a misassigned gap
	// each produce a diagnostic naming the check.
	removed := map[string]string{}
	for k, v := range attributionEvidence {
		removed[k] = v
	}
	delete(removed, "db_rogue_admin")
	if p := compareAttributionInventory(removed, newly); len(p) != 1 || !strings.HasPrefix(p[0], "db_rogue_admin:") {
		t.Fatalf("removal not diagnosed: %v", p)
	}
	added := map[string]string{}
	for k, v := range attributionEvidence {
		added[k] = v
	}
	added["ip_reputation"] = "TestNothing"
	if p := compareAttributionInventory(added, newly); len(p) != 1 || !strings.HasPrefix(p[0], "ip_reputation:") {
		t.Fatalf("extra entry not diagnosed: %v", p)
	}
	wrongGap := map[string]string{}
	for k, v := range attributionEvidence {
		wrongGap[k] = v
	}
	wrongGap["backdoor_port"] = "gap:" + checkpolicy.GapEnvelopeSender
	wrongGap["suspicious_crontab"] = "gap:" + checkpolicy.GapEnvelopeSender
	if p := compareAttributionInventory(wrongGap, newly); len(p) != 2 {
		t.Fatalf("misassigned gaps not diagnosed: %v", p)
	}
}

// Trimmed build paths omit the source location. Go starts tests in the
// package directory, so retain it before a test changes working directory.
var initialTestWorkingDirectory, initialTestWorkingDirectoryErr = os.Getwd()

// repoRootFromSource locates the repository from this file's own location,
// or the initial package directory when built with -trimpath.
func repoRootFromSource(t *testing.T) string {
	t.Helper()
	_, here, _, ok := runtime.Caller(0)
	dir := initialTestWorkingDirectory
	if ok && filepath.IsAbs(here) {
		dir = filepath.Dir(here)
	} else if initialTestWorkingDirectoryErr != nil {
		t.Fatalf("initial working directory: %v", initialTestWorkingDirectoryErr)
	}
	for ; ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		if filepath.Dir(dir) == dir {
			t.Fatalf("go.mod not found above %s", here)
		}
	}
}

// testDeclarations parses every _test.go file under internal/ and returns
// each Test function name with its file and build constraint. Parsing, not
// a regex, so a name inside a comment or string does not count.
func testDeclarations(t *testing.T) map[string]struct{ file, constraint string } {
	t.Helper()
	root := filepath.Join(repoRootFromSource(t), "internal")
	out := map[string]struct{ file, constraint string }{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, sourcewalk.IgnoreVanished(root, func(path string, info fs.DirEntry, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, perr := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if perr != nil {
			return perr
		}
		constraint := ""
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				if strings.HasPrefix(c.Text, "//go:build ") {
					constraint = strings.TrimPrefix(c.Text, "//go:build ")
				}
			}
			if cg.End() >= f.Package {
				break
			}
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Test") {
				continue
			}
			rel, _ := filepath.Rel(root, path)
			out[fn.Name.Name] = struct{ file, constraint string }{rel, constraint}
		}
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Every named producer test must be a real declaration. YARA-backed tests
// must live behind the yara build constraint under their own names so they
// are never silently compiled out under a shared name.
func TestAttributionEvidenceTestsExist(t *testing.T) {
	parallelWithoutCoverage(t)
	declared := testDeclarations(t)
	for name, ev := range attributionEvidence {
		if strings.HasPrefix(ev, "gap:") {
			continue
		}
		decl, ok := declared[ev]
		if !ok {
			t.Errorf("%s: producer test %s is not declared under internal/", name, ev)
			continue
		}
		if strings.Contains(ev, "YARA") && !strings.Contains(decl.constraint, "yara") {
			t.Errorf("%s: %s must be behind the yara build constraint (found %q in %s)", name, ev, decl.constraint, decl.file)
		}
	}
}
