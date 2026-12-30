package checks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func writeHtaccess(t *testing.T, dir, sub, content string) string {
	t.Helper()
	full := filepath.Join(dir, sub, ".htaccess")
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(full, []byte(content), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return full
}

func countByCheck(findings []alert.Finding, name string) int {
	n := 0
	for _, f := range findings {
		if f.Check == name {
			n++
		}
	}
	return n
}

// --- Detector unit tests --------------------------------------------------

func TestDetectorPHPInUploadsFiresInUploadsDir(t *testing.T) {
	dir := t.TempDir()
	path := writeHtaccess(t, dir, "uploads", "AddHandler application/x-httpd-php .jpg\n")
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_php_in_uploads") != 1 {
		t.Errorf("php_in_uploads matches = %d, want 1", countByCheck(findings, "htaccess_php_in_uploads"))
	}
}

func TestDetectorPHPInUploadsHonorsContinuation(t *testing.T) {
	dir := t.TempDir()
	body := "keep\nAddHandler application/x-httpd-php \\\n.jpg\nend\n"
	path := writeHtaccess(t, dir, "uploads", body)
	findings, ranges := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_php_in_uploads") != 1 {
		t.Fatalf("php_in_uploads matches = %d, want 1", countByCheck(findings, "htaccess_php_in_uploads"))
	}
	cleaned := applyRangeRemoval([]byte(body), ranges)
	if strings.Contains(string(cleaned), ".jpg") || strings.Contains(string(cleaned), "AddHandler") {
		t.Fatalf("continuation range left an orphan line:\n%s", cleaned)
	}
	if string(cleaned) != "keep\nend\n" {
		t.Fatalf("cleaned content = %q, want keep/end only", cleaned)
	}
}

func TestDetectorPHPInUploadsSkipsDocumentRoot(t *testing.T) {
	dir := t.TempDir()
	path := writeHtaccess(t, dir, "public_html", "AddHandler application/x-httpd-php .jpg\n")
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_php_in_uploads") != 0 {
		t.Errorf("php_in_uploads fired in public_html (should only fire under uploads/cache/etc.)")
	}
}

func TestDetectorAutoPrependFlagsTmpTarget(t *testing.T) {
	dir := t.TempDir()
	path := writeHtaccess(t, dir, "site", "php_value auto_prepend_file /tmp/.cache.php\n")
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_auto_prepend") != 1 {
		t.Errorf("auto_prepend matches = %d, want 1", countByCheck(findings, "htaccess_auto_prepend"))
	}
}

func TestDetectorAutoPrependFlagsImageExtensionTarget(t *testing.T) {
	dir := t.TempDir()
	path := writeHtaccess(t, dir, "site", "php_value auto_prepend_file /var/www/html/header.png\n")
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_auto_prepend") != 1 {
		t.Errorf("auto_prepend (image ext) matches = %d, want 1", countByCheck(findings, "htaccess_auto_prepend"))
	}
}

func TestDetectorAutoPrependFlagsAdminVariant(t *testing.T) {
	dir := t.TempDir()
	path := writeHtaccess(t, dir, "site", "php_admin_value auto_prepend_file /tmp/.cache.php\n")
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_auto_prepend") != 1 {
		t.Errorf("php_admin_value auto_prepend matches = %d, want 1", countByCheck(findings, "htaccess_auto_prepend"))
	}
}

func TestDetectorAutoPrependFlagsQuotedAdminVariantTarget(t *testing.T) {
	dir := t.TempDir()
	path := writeHtaccess(t, dir, "site", "php_admin_value auto_prepend_file \"/tmp/.cache.php\"\n")
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_auto_prepend") != 1 {
		t.Errorf("quoted php_admin_value auto_prepend matches = %d, want 1", countByCheck(findings, "htaccess_auto_prepend"))
	}
}

func TestDetectorAutoPrependIgnoresLegitimatePath(t *testing.T) {
	dir := t.TempDir()
	path := writeHtaccess(t, dir, "site", "php_value auto_prepend_file /etc/csm-prelude.php\n")
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_auto_prepend") != 0 {
		t.Error("auto_prepend matched a legitimate-looking path")
	}
}

func TestDetectorUserAgentCloakFlagsGooglebot(t *testing.T) {
	dir := t.TempDir()
	body := "RewriteCond %{HTTP_USER_AGENT} (Googlebot|Bingbot) [NC]\n" +
		"RewriteRule ^(.*)$ http://spam.example.xyz/$1 [L,R=302]\n"
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_user_agent_cloak") != 1 {
		t.Errorf("ua_cloak matches = %d, want 1", countByCheck(findings, "htaccess_user_agent_cloak"))
	}
}

func TestDetectorUserAgentCloakIgnoresArbitraryUA(t *testing.T) {
	dir := t.TempDir()
	body := "RewriteCond %{HTTP_USER_AGENT} ^MyOwnApp [NC]\n"
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_user_agent_cloak") != 0 {
		t.Error("ua_cloak matched a non-crawler UA")
	}
}

func TestDetectorSpamRedirectFlagsSpamTLD(t *testing.T) {
	dir := t.TempDir()
	body := "RewriteRule ^(.*)$ https://attacker.tk/$1 [L,R=302]\n"
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_spam_redirect") != 1 {
		t.Errorf("spam_redirect matches = %d, want 1", countByCheck(findings, "htaccess_spam_redirect"))
	}
}

func TestDetectorSpamRedirectIgnoresLegitTLD(t *testing.T) {
	dir := t.TempDir()
	body := "RewriteRule ^(.*)$ https://example.com/$1 [L,R=302]\n"
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_spam_redirect") != 0 {
		t.Error("spam_redirect matched a legitimate .com target")
	}
}

func TestDetectorFilesMatchShieldFiresOnAllowAll(t *testing.T) {
	dir := t.TempDir()
	body := "<FilesMatch \"\\.php$\">\n  Require all granted\n  Allow from all\n</FilesMatch>\n"
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_filesmatch_shield") != 1 {
		t.Errorf("filesmatch_shield matches = %d, want 1", countByCheck(findings, "htaccess_filesmatch_shield"))
	}
}

func TestDetectorFilesMatchShieldIgnoresDenyBlock(t *testing.T) {
	dir := t.TempDir()
	body := "<FilesMatch \"\\.php$\">\n  Require all denied\n</FilesMatch>\n"
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_filesmatch_shield") != 0 {
		t.Error("filesmatch_shield matched a deny block (which is a security measure, not malicious)")
	}
}

func TestDetectorHeaderInjectionFlagsTrackingHeader(t *testing.T) {
	dir := t.TempDir()
	body := "Header set X-Track-ID \"abc123\"\n"
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_header_injection") != 1 {
		t.Errorf("header_injection matches = %d, want 1", countByCheck(findings, "htaccess_header_injection"))
	}
}

func TestDetectorHeaderInjectionIgnoresSecurityHeaders(t *testing.T) {
	dir := t.TempDir()
	body := "Header set Content-Security-Policy \"default-src 'self'\"\n" +
		"Header set Strict-Transport-Security \"max-age=31536000\"\n" +
		"Header set X-Frame-Options \"SAMEORIGIN\"\n"
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_header_injection") != 0 {
		t.Errorf("header_injection matched legitimate security headers")
	}
}

func TestDetectorErrorDocumentHijackFlagsExternalURL(t *testing.T) {
	dir := t.TempDir()
	body := "ErrorDocument 404 https://phish.example.tk/landing.html\n"
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_errordocument_hijack") != 1 {
		t.Errorf("errordocument_hijack matches = %d, want 1", countByCheck(findings, "htaccess_errordocument_hijack"))
	}
}

func TestDetectorErrorDocumentHijackIgnoresLocalPath(t *testing.T) {
	dir := t.TempDir()
	body := "ErrorDocument 404 /errors/404.html\n"
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_errordocument_hijack") != 0 {
		t.Error("errordocument_hijack matched a local-path target")
	}
}

// --- Range manipulation ---------------------------------------------------

func TestMergeRangesSortsAndCollapsesAdjacent(t *testing.T) {
	in := []htaccessByteRange{
		{Start: 30, End: 50},
		{Start: 5, End: 20},
		{Start: 18, End: 25},
		{Start: 60, End: 70},
	}
	got := mergeRanges(in)
	want := []htaccessByteRange{
		{Start: 5, End: 25},
		{Start: 30, End: 50},
		{Start: 60, End: 70},
	}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d (got %+v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("range %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestApplyRangeRemovalCollapsesNewlines(t *testing.T) {
	content := []byte("keep1\nremove\nkeep2\n")
	got := applyRangeRemoval(content, []htaccessByteRange{{Start: 6, End: 12}})
	want := "keep1\nkeep2\n"
	if string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// --- Cleaning round trip --------------------------------------------------

func TestCleanHtaccessFileRemovesAndBacksUp(t *testing.T) {
	prevRoots := fixHtaccessAllowedRoots
	prevBackup := htaccessBackupDirRoot
	defer func() {
		fixHtaccessAllowedRoots = prevRoots
		htaccessBackupDirRoot = prevBackup
	}()
	dir := t.TempDir()
	// macOS /var/folders is a symlink to /private/var/folders; the
	// remediation guard resolves to the real path before checking
	// allowed roots, so the test seam needs to mirror that.
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	dir = resolved
	fixHtaccessAllowedRoots = []string{dir}
	htaccessBackupDirRoot = filepath.Join(t.TempDir(), "pre_clean")

	body := "# legit comment\n" +
		"Header set Content-Security-Policy \"default-src 'self'\"\n" +
		"ErrorDocument 404 https://phish.example.tk/oops.html\n" +
		"RewriteRule ^(.*)$ https://attacker.xyz/$1 [L,R=302]\n" +
		"# end\n"
	path := writeHtaccess(t, dir, "site", body)

	res := SiteTarget{}.CleanHtaccessFile(path)
	if !res.Success {
		t.Fatalf("Clean: %v", res.Error)
	}

	cleaned, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read cleaned: %v", err)
	}
	if strings.Contains(string(cleaned), "phish.example.tk") {
		t.Error("phishing ErrorDocument still present after clean")
	}
	if strings.Contains(string(cleaned), "attacker.xyz") {
		t.Error("spam RewriteRule still present after clean")
	}
	if !strings.Contains(string(cleaned), "Content-Security-Policy") {
		t.Error("legitimate header was removed")
	}
	if !strings.Contains(string(cleaned), "# legit comment") {
		t.Error("comment was removed")
	}

	entries, err := os.ReadDir(htaccessBackupDirRoot)
	if err != nil {
		t.Fatalf("backup dir: %v", err)
	}
	hasMeta := false
	hasBackup := false
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".meta") {
			hasMeta = true
		} else {
			hasBackup = true
		}
	}
	if !hasBackup || !hasMeta {
		t.Errorf("backup dir missing files (backup=%v meta=%v)", hasBackup, hasMeta)
	}
}

func TestCleanHtaccessFileNoOpWhenNothingToClean(t *testing.T) {
	prevRoots := fixHtaccessAllowedRoots
	defer func() { fixHtaccessAllowedRoots = prevRoots }()
	dir := t.TempDir()
	// macOS /var/folders is a symlink to /private/var/folders; the
	// remediation guard resolves to the real path before checking
	// allowed roots, so the test seam needs to mirror that.
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	dir = resolved
	fixHtaccessAllowedRoots = []string{dir}

	body := "# clean file\nHeader set X-Frame-Options \"SAMEORIGIN\"\nErrorDocument 404 /errors/404.html\n"
	path := writeHtaccess(t, dir, "site", body)

	res := SiteTarget{}.CleanHtaccessFile(path)
	if res.Success {
		t.Errorf("CleanHtaccessFile reported success on a clean file: %+v", res)
	}
}

func TestAutoCleanHtaccessRunsOnlyWhenFlagSet(t *testing.T) {
	prevRoots := fixHtaccessAllowedRoots
	prevBackup := htaccessBackupDirRoot
	defer func() {
		fixHtaccessAllowedRoots = prevRoots
		htaccessBackupDirRoot = prevBackup
	}()
	dir := t.TempDir()
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	dir = resolved
	fixHtaccessAllowedRoots = []string{dir}
	htaccessBackupDirRoot = filepath.Join(t.TempDir(), "pre_clean")

	body := "ErrorDocument 404 https://attacker.tk/oops.html\n"
	path := writeHtaccess(t, dir, "site", body)

	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.CleanHtaccess = false

	findings := []alert.Finding{{
		Severity: alert.High,
		Check:    "htaccess_errordocument_hijack",
		FilePath: path,
	}}
	if got := AutoCleanHtaccess(cfg, findings); len(got) != 0 {
		t.Errorf("AutoCleanHtaccess ran with CleanHtaccess=false: %+v", got)
	}

	cfg.AutoResponse.CleanHtaccess = true
	cfg.AutoResponse.DryRun = new(false)
	got := AutoCleanHtaccess(cfg, findings)
	if len(got) != 1 {
		t.Fatalf("AutoCleanHtaccess actions = %d, want 1", len(got))
	}
	if got[0].Check != "auto_response" {
		t.Errorf("action Check = %q, want auto_response", got[0].Check)
	}

	// File should have been mutated.
	cleaned, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read cleaned: %v", err)
	}
	if strings.Contains(string(cleaned), "attacker.tk") {
		t.Error("malicious ErrorDocument still present after AutoCleanHtaccess")
	}
}

func TestAutoCleanHtaccessRespectsAutoResponseDisabled(t *testing.T) {
	cfg := &config.Config{}
	cfg.AutoResponse.Enabled = false
	cfg.AutoResponse.CleanHtaccess = true
	cfg.AutoResponse.DryRun = new(false)
	got := AutoCleanHtaccess(cfg, []alert.Finding{{
		Check:    "htaccess_spam_redirect",
		FilePath: "/some/path/.htaccess",
	}})
	if len(got) != 0 {
		t.Errorf("AutoCleanHtaccess ran with AutoResponse.Enabled=false: %+v", got)
	}
}

// Regression: the htaccess cleaner used to write a key=value
// .meta sidecar that no consumer in the pipeline parsed,
// rendering pre_clean entries invisible in the existing
// /api/v1/quarantine listing. Switching to the JSON
// QuarantineMeta shape lets the existing webui handlers pick
// them up. This test asserts the format on disk.
func TestCleanHtaccessFileMetaIsValidQuarantineJSON(t *testing.T) {
	prevRoots := fixHtaccessAllowedRoots
	prevBackup := htaccessBackupDirRoot
	defer func() {
		fixHtaccessAllowedRoots = prevRoots
		htaccessBackupDirRoot = prevBackup
	}()
	dir := t.TempDir()
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	dir = resolved
	fixHtaccessAllowedRoots = []string{dir}
	htaccessBackupDirRoot = filepath.Join(t.TempDir(), "pre_clean")

	body := "ErrorDocument 404 https://attacker.tk/oops.html\n"
	path := writeHtaccess(t, dir, "site", body)

	res := SiteTarget{}.CleanHtaccessFile(path)
	if !res.Success {
		t.Fatalf("Clean: %v", res.Error)
	}

	entries, err := os.ReadDir(htaccessBackupDirRoot)
	if err != nil {
		t.Fatalf("backup dir: %v", err)
	}
	var metaPath string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".meta") {
			metaPath = filepath.Join(htaccessBackupDirRoot, e.Name())
			break
		}
	}
	if metaPath == "" {
		t.Fatal(".meta file not produced")
	}
	raw, err := os.ReadFile(metaPath) // #nosec G304 -- t.TempDir() path
	if err != nil {
		t.Fatalf("read meta: %v", err)
	}
	var meta QuarantineMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatalf("meta is not valid JSON QuarantineMeta: %v\nbody=%s", err, raw)
	}
	if meta.OriginalPath == "" {
		t.Errorf("OriginalPath empty in %+v", meta)
	}
	if meta.QuarantineAt.IsZero() {
		t.Errorf("QuarantineAt zero in %+v", meta)
	}
	if !strings.Contains(meta.Reason, "htaccess") {
		t.Errorf("Reason should mention htaccess, got %q", meta.Reason)
	}
}

// 2026-04-28 production FPs: htaccess_filesmatch_shield fired on stock
// plugin .htaccess files that grant execution to a specific PHP file
// (or a small allowlist of named files). Stock plugins ship these to
// allow their own dispatcher under hosts where directory-level Require
// all denied is the default.
//
// The malicious shape is a bare \.php$ wildcard dropped into a
// directory where PHP should not run. The legitimate shape names a
// specific filename or short allowlist.

func TestDetectorFilesMatchShield_WebPExpressSpecificFilename(t *testing.T) {
	dir := t.TempDir()
	body := `<FilesMatch "wpc\.php$">
  <IfModule !mod_authz_core.c>
    Order deny,allow
    Allow from all
  </IfModule>
  <IfModule mod_authz_core.c>
    Require all granted
  </IfModule>
</FilesMatch>
`
	path := writeHtaccess(t, dir, "wp-content/plugins/webp-express/web-service", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_filesmatch_shield") != 0 {
		t.Errorf("filesmatch_shield FP: matched WebP Express specific-filename allowlist")
	}
}

func TestDetectorFilesMatchShield_WebPExpressNamedAllowlist(t *testing.T) {
	dir := t.TempDir()
	body := `<FilesMatch "(webp-on-demand\.php|webp-realizer\.php|ping\.php|ping\.txt)$">
  <IfModule mod_authz_core.c>
    Require all granted
  </IfModule>
</FilesMatch>
`
	path := writeHtaccess(t, dir, "wp-content/plugins/webp-express/wod", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_filesmatch_shield") != 0 {
		t.Errorf("filesmatch_shield FP: matched WebP Express named-file allowlist")
	}
}

func TestDetectorFilesMatchShield_PrestaShopFacetedSearchPrefix(t *testing.T) {
	dir := t.TempDir()
	body := `<FilesMatch "ps_facetedsearch-.+\.php$">
    <IfModule !mod_authz_core.c>
        Order Allow,Deny
        Allow from all
    </IfModule>
    <IfModule mod_authz_core.c>
        Require all granted
    </IfModule>
</FilesMatch>
`
	path := writeHtaccess(t, dir, "modules/ps_facetedsearch", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_filesmatch_shield") != 0 {
		t.Errorf("filesmatch_shield FP: matched PrestaShop ps_facetedsearch prefix-pattern allowlist")
	}
}

func TestDetectorFilesMatchShield_KCFinderWildcardWithSiblingPHP(t *testing.T) {
	// KCFinder ships a bare \.php$ wildcard in its own plugin directory
	// that contains many legitimate PHP dispatchers (browse.php,
	// upload.php, index.php, js_localize.php, etc.). The bare wildcard
	// matches the malicious shape exactly, so the discriminator is
	// "the directory contains multiple sibling PHP files that this
	// FilesMatch grants access to" - i.e., the shield protects an
	// existing legitimate PHP layout, not a freshly-dropped dropper.
	dir := t.TempDir()
	pluginDir := "admin/plugins/CKEditorPlugin/kcfinder"
	full := filepath.Join(dir, pluginDir)
	if err := os.MkdirAll(full, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"browse.php", "upload.php", "index.php", "js_localize.php"} {
		if err := os.WriteFile(filepath.Join(full, name), []byte("<?php // legit\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	body := `<FilesMatch "\.php$">
    <IfModule !mod_authz_core.c>
        Order allow,deny
        Allow from all
        Satisfy All
    </IfModule>
    <IfModule mod_authz_core.c>
        Require all granted
    </IfModule>
</FilesMatch>
`
	path := writeHtaccess(t, dir, pluginDir, body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_filesmatch_shield") != 0 {
		t.Errorf("filesmatch_shield FP: matched KCFinder bare-wildcard shield in a directory with %d sibling PHP files", 4)
	}
}

func TestDetectorFilesMatchShield_WildcardInEmptyUploadsDir(t *testing.T) {
	// The malicious shape: bare \.php$ wildcard dropped into a directory
	// without any legitimate PHP dispatchers. An attacker who can write
	// the .htaccess but only one (or zero) PHP files alongside it. The
	// shield must keep firing on this shape.
	dir := t.TempDir()
	body := `<FilesMatch "\.php$">
    Order allow,deny
    Allow from all
</FilesMatch>
`
	path := writeHtaccess(t, dir, "wp-content/uploads/2026/04", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_filesmatch_shield") != 1 {
		t.Errorf("filesmatch_shield regression: bare-wildcard shield in empty uploads dir was not detected (count=%d)", countByCheck(findings, "htaccess_filesmatch_shield"))
	}
}

func TestDetectorFilesMatchShield_WildcardInDirWithSingleAttackerDropper(t *testing.T) {
	// Edge case: attacker drops .htaccess + one webshell.php. The
	// wildcard shield + a single sibling PHP must keep firing. The
	// discriminator threshold is "multiple sibling PHP files"; a single
	// file alongside a fresh shield is the canonical drop pattern.
	dir := t.TempDir()
	full := filepath.Join(dir, "wp-content/uploads/2026")
	if err := os.MkdirAll(full, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(full, "x.php"), []byte("<?php"), 0644); err != nil {
		t.Fatal(err)
	}
	body := `<FilesMatch "\.php$">
    Require all granted
</FilesMatch>
`
	path := writeHtaccess(t, dir, "wp-content/uploads/2026", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_filesmatch_shield") != 1 {
		t.Errorf("filesmatch_shield regression: wildcard shield + single dropper was not detected (count=%d)", countByCheck(findings, "htaccess_filesmatch_shield"))
	}
}

// 2026-04-28 production FPs: htaccess_user_agent_cloak fired on three
// distinct legitimate shapes. The detector emitted High alerts on
// every one of them for ~30 production sites, burying real signal
// under cache-plugin and bot-blocklist noise.
//
// Discriminators added:
//   1. Negated UA cond ("RewriteCond %{HTTP_USER_AGENT} !..."): the
//      rule applies WHEN the UA is NOT one of these names - i.e.,
//      excluding crawlers from a cache-serving rule. The cloaking
//      shape is the inverse (apply when UA IS this).
//   2. Long alternation (4+ entries): operator-installed bot
//      blocklists ship a long OR-list of audit/scraper UAs, paired
//      with a [F]-forbid or sinkhole rewrite. Cloakers use one or
//      two crawler names.
//   3. Paired RewriteRule: when the next RewriteRule after the cond
//      block has [F] / [F,L] / [G] flags or a "-" substitution, the
//      cond is part of a defensive block, not a cloak.

func TestDetectorUserAgentCloak_NegatedCacheExclusion(t *testing.T) {
	// WP Fastest Cache pattern: negative match excludes social
	// crawlers from the cached-content rewrite so they always get
	// fresh OG meta tags.
	dir := t.TempDir()
	body := `RewriteCond %{HTTP_USER_AGENT} !(facebookexternalhit|WP_FASTEST_CACHE_CSS_VALIDATOR|Twitterbot|LinkedInBot|WhatsApp|Mediatoolkitbot)
RewriteRule ^(.*) "/wp-content/cache/all/$1/index.html" [L]
`
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_user_agent_cloak") != 0 {
		t.Errorf("ua_cloak FP: matched negative-UA cache exclusion (count=%d)", countByCheck(findings, "htaccess_user_agent_cloak"))
	}
}

func TestDetectorUserAgentCloak_NegatedShortList(t *testing.T) {
	dir := t.TempDir()
	body := `RewriteCond %{HTTP_USER_AGENT} !(Mediatoolkitbot|facebookexternalhit|SpeedyCacheCCSS)
RewriteRule ^(.*) "/wp-content/cache/all/$1/index.html" [L]
`
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_user_agent_cloak") != 0 {
		t.Errorf("ua_cloak FP: matched 3-item negative-UA list")
	}
}

func TestDetectorUserAgentCloak_NegatedAnchoredRegex(t *testing.T) {
	dir := t.TempDir()
	body := `RewriteCond %{HTTP_USER_AGENT} !^(facebookexternalhit|WhatsApp).* [NC]
RewriteRule ^(.*) "/cache/$1.html" [L]
`
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_user_agent_cloak") != 0 {
		t.Errorf("ua_cloak FP: matched negative-UA anchored regex")
	}
}

func TestDetectorUserAgentCloak_LongBotBlocklist(t *testing.T) {
	// Operator-installed defensive blocklist: 20+ scraper / audit
	// tool UAs OR'd together, paired with a sinkhole rewrite.
	dir := t.TempDir()
	body := `RewriteEngine on
RewriteCond %{HTTP_USER_AGENT} (?:virusbot|spambot|evilbot|acunetix|BLEXBot|domaincrawler\.com|LinkpadBot|MJ12bot/v|majestic12\.co\.uk|AhrefsBot|TwengaBot|SemrushBot|nikto|winhttp|Xenu\s+Link\s+Sleuth|Baiduspider|HTTrack|clshttp|harvest|extract|grab|miner|python-requests) [NC]
RewriteRule ^(.*)$ http://no.access/
`
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_user_agent_cloak") != 0 {
		t.Errorf("ua_cloak FP: matched 20+ entry defensive blocklist (count=%d)", countByCheck(findings, "htaccess_user_agent_cloak"))
	}
}

func TestDetectorUserAgentCloak_PairedForbidRule(t *testing.T) {
	// Single crawler UA paired with [F] forbid: a defensive block
	// targeting a specific abusive crawler. The malicious shape
	// rewrites somewhere; the defensive shape forbids.
	dir := t.TempDir()
	body := `RewriteCond %{HTTP_USER_AGENT} AhrefsBot [NC]
RewriteRule ^(.*)$ - [F,L]
`
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_user_agent_cloak") != 0 {
		t.Errorf("ua_cloak FP: matched UA cond paired with [F,L] forbid rule")
	}
}

func TestDetectorUserAgentCloak_PairedNoOpDash(t *testing.T) {
	// Single crawler UA paired with "-" substitution: a no-op (used
	// to set environment variables or pass through to the next
	// directive without rewriting).
	dir := t.TempDir()
	body := `RewriteCond %{HTTP_USER_AGENT} Googlebot [NC]
RewriteRule .* - [E=cache_skip:1]
`
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_user_agent_cloak") != 0 {
		t.Errorf("ua_cloak FP: matched UA cond paired with no-op '-' substitution")
	}
}

func TestDetectorUserAgentCloak_RealCloakRedirect(t *testing.T) {
	// The malicious shape: positive crawler match paired with a
	// rewrite to a different file (serving SEO-clean content to
	// search bots while humans get spam). Must keep firing.
	dir := t.TempDir()
	body := `RewriteCond %{HTTP_USER_AGENT} (Googlebot|Bingbot) [NC]
RewriteRule ^(.*)$ http://spam.example.xyz/$1 [L,R=302]
`
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_user_agent_cloak") != 1 {
		t.Errorf("ua_cloak regression: spam-redirect cloak missed (count=%d)", countByCheck(findings, "htaccess_user_agent_cloak"))
	}
}

func TestDetectorUserAgentCloak_RealCloakSeoFile(t *testing.T) {
	// Cloak that serves a clean dispatcher file to crawlers.
	dir := t.TempDir()
	body := `RewriteCond %{HTTP_USER_AGENT} googlebot [NC]
RewriteRule ^(.*)$ /seo-clean.php?orig=$1 [L]
`
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_user_agent_cloak") != 1 {
		t.Errorf("ua_cloak regression: clean-dispatcher cloak missed (count=%d)", countByCheck(findings, "htaccess_user_agent_cloak"))
	}
}

// 2026-04-29 production FP: htaccess_user_agent_cloak fired on the
// canonical Apache "Bad Bots" snippet, where each scraper UA sits on
// its own RewriteCond line OR'd into one terminal RewriteRule that
// 301s every matched UA to the site's own homepage. Per-cond
// alternation is always 1, so the in-regex blocklist gate could
// not see it. The chain length is the signal.
func TestDetectorUserAgentCloak_MultiLineBotBlocklist(t *testing.T) {
	dir := t.TempDir()
	body := `RewriteEngine on
RewriteCond %{HTTP_USER_AGENT} AltaVista [OR]
RewriteCond %{HTTP_USER_AGENT} Googlebot [OR]
RewriteCond %{HTTP_USER_AGENT} msnbot [OR]
RewriteCond %{HTTP_USER_AGENT} Slurp [OR]
RewriteCond %{HTTP_USER_AGENT} ^BlackWidow [OR]
RewriteCond %{HTTP_USER_AGENT} ^ChinaClaw [OR]
RewriteCond %{HTTP_USER_AGENT} HTTrack [NC,OR]
RewriteCond %{HTTP_USER_AGENT} ^Wget [OR]
RewriteCond %{HTTP_USER_AGENT} ^Zeus
RewriteRule ^.*$ "http\:\/\/example\.com" [R=301,L]
`
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_user_agent_cloak") != 0 {
		t.Errorf("ua_cloak FP: matched multi-line bot blocklist (count=%d)", countByCheck(findings, "htaccess_user_agent_cloak"))
	}
}

// Regression guard for the chain gate: a short two-cond chain that
// rewrites crawlers to a different file is the malicious shape. The
// chain length must be below the blocklist threshold so each
// crawler-matching cond keeps producing a finding.
func TestDetectorUserAgentCloak_TwoCondChainStillFires(t *testing.T) {
	dir := t.TempDir()
	body := `RewriteCond %{HTTP_USER_AGENT} Googlebot [OR]
RewriteCond %{HTTP_USER_AGENT} Bingbot
RewriteRule ^(.*)$ /seo-clean.php?orig=$1 [L]
`
	path := writeHtaccess(t, dir, "site", body)
	findings, _ := AuditHtaccessFile(path)
	if countByCheck(findings, "htaccess_user_agent_cloak") != 2 {
		t.Errorf("ua_cloak regression: 2-cond chain cloak missed (count=%d, want 2)", countByCheck(findings, "htaccess_user_agent_cloak"))
	}
}

// Production FP: htaccess_errordocument_hijack fired on a
// same-brand redirect ("ErrorDocument 404 https://acmegroup.example" from
// /home/acme/public_html/.htaccess). Custom 404 redirects to the
// site's own homepage are extremely common and not malicious; the
// detector previously flagged any external-URL ErrorDocument target
// regardless of host.
//
// The malicious shape: redirect to a different domain (typically on
// a spam TLD or an unrelated common TLD), often paired with a
// hardcoded phishing page path.
//
// Discriminator: extract the URL host's "registrable label" (the part
// before the public TLD), compare against the .htaccess path
// components. If the label appears in the path (account name or
// domain dir), treat as same-brand and skip. Spam TLD targets always
// fire regardless of name match.

func TestDetectorErrorDocumentHijack_SameBrandSubstring(t *testing.T) {
	dir := t.TempDir()
	body := "ErrorDocument 404 https://acmegroup.example\n"
	full := filepath.Join(dir, "home", "acme", "public_html", ".htaccess")
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	findings, _ := AuditHtaccessFile(full)
	if countByCheck(findings, "htaccess_errordocument_hijack") != 0 {
		t.Errorf("errordocument_hijack FP: matched same-brand redirect (account 'acme' substring of 'acmegroup.example')")
	}
}

func TestDetectorErrorDocumentHijack_SameBrandWithSubdomain(t *testing.T) {
	dir := t.TempDir()
	body := "ErrorDocument 404 https://www.example-shop.com/404\n"
	full := filepath.Join(dir, "home", "shop", "example-shop.com", ".htaccess")
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	findings, _ := AuditHtaccessFile(full)
	if countByCheck(findings, "htaccess_errordocument_hijack") != 0 {
		t.Errorf("errordocument_hijack FP: matched same-brand redirect (domain dir 'example-shop.com' contains URL host)")
	}
}

func TestDetectorErrorDocumentHijack_DifferentBrandNonSpamTLD(t *testing.T) {
	// A redirect to an unrelated .com domain - could be legit (host
	// outsourcing 404s to a marketing site) or malicious (phishing
	// hijack). We err on the side of detection: fire the alert,
	// operator can suppress per-path if it is intentional.
	dir := t.TempDir()
	body := "ErrorDocument 404 https://attacker.com/landing\n"
	full := filepath.Join(dir, "home", "victim", "public_html", ".htaccess")
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	findings, _ := AuditHtaccessFile(full)
	if countByCheck(findings, "htaccess_errordocument_hijack") != 1 {
		t.Errorf("errordocument_hijack regression: cross-brand redirect missed (count=%d)", countByCheck(findings, "htaccess_errordocument_hijack"))
	}
}

func TestDetectorErrorDocumentHijack_SpamTLDAlwaysFires(t *testing.T) {
	// Spam TLDs always fire even if the brand somehow matches: the
	// TLD itself is the signal of compromise.
	dir := t.TempDir()
	body := "ErrorDocument 404 https://acmegroup.tk/landing\n"
	full := filepath.Join(dir, "home", "acme", "public_html", ".htaccess")
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	findings, _ := AuditHtaccessFile(full)
	if countByCheck(findings, "htaccess_errordocument_hijack") != 1 {
		t.Errorf("errordocument_hijack regression: spam-TLD target missed even with same-brand label")
	}
}

func TestDetectorErrorDocumentHijack_IPAddressTarget(t *testing.T) {
	// Numeric IP target is suspicious by definition - legit ErrorDocument
	// redirects use a hostname.
	dir := t.TempDir()
	body := "ErrorDocument 404 http://192.0.2.42/dropper\n"
	full := filepath.Join(dir, "home", "victim", "public_html", ".htaccess")
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	findings, _ := AuditHtaccessFile(full)
	if countByCheck(findings, "htaccess_errordocument_hijack") != 1 {
		t.Errorf("errordocument_hijack regression: IP-address target missed")
	}
}

// Apache joins a line that ends in a backslash with the next one, and a
// RewriteCond applies to the next RewriteRule wherever that stands. A match
// must see the joined line, and its removal must take all of it plus the
// conditions of a removed rule. Anything left over answers every request with
// an error or changes which visitors the next rule applies to.
func TestHtaccessCleanRemovesWholeDirectives(t *testing.T) {
	const wordpress = "RewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule . /index.php [L]\n"
	for _, tc := range []struct{ name, check, body, want string }{
		{"spam rule conditions", "htaccess_spam_redirect",
			"RewriteEngine On\nRewriteCond %{HTTP_REFERER} (google|bing) [NC]\nRewriteRule ^(.*)$ https://pharma.xyz/$1 [R=302,L]\n" + wordpress,
			"RewriteEngine On\n" + wordpress},
		{"spam rule conditions around other directives", "htaccess_spam_redirect",
			"RewriteCond %{HTTP_REFERER} google\nHeader set X-Keep a\n<IfModule mod_rewrite.c>\nRewriteCond %{HTTPS} on\nRewriteRule ^ https://pharma.xyz/ [L]\n</IfModule>\n" + wordpress,
			"Header set X-Keep a\n<IfModule mod_rewrite.c>\n</IfModule>\n" + wordpress},
		{"conditions outside a files section", "htaccess_spam_redirect",
			"RewriteCond %{HTTPS} off\n<Files a.html>\nRewriteCond %{HTTP_REFERER} google\nRewriteRule ^ https://pharma.xyz/ [L]\n</Files>\nRewriteRule ^ /secure [L]\n",
			"RewriteCond %{HTTPS} off\n<Files a.html>\n</Files>\nRewriteRule ^ /secure [L]\n"},
		{"conditions of a kept rule", "htaccess_spam_redirect",
			wordpress + "RewriteRule ^ https://pharma.xyz/ [L]\n", wordpress},
		{"spam target on the next line", "htaccess_spam_redirect",
			"Options -Indexes\nRewriteRule ^(.*)$ \\\nhttps://pharma.xyz/$1 [R=302,L]\nOptions +FollowSymLinks\n",
			"Options -Indexes\nOptions +FollowSymLinks\n"},
		{"spam flags on the next line, CRLF", "htaccess_spam_redirect",
			"Options -Indexes\r\nRewriteRule ^(.*)$ https://pharma.xyz/$1 \\\r\n  [R=302,L]\r\nOptions +FollowSymLinks\r\n",
			"Options -Indexes\r\nOptions +FollowSymLinks\r\n"},
		{"split inside a word", "htaccess_spam_redirect",
			"Rewrite\\\nRule ^ https://pharma.x\\\nyz/ [L]\n" + wordpress, wordpress},
		{"error document", "htaccess_errordocument_hijack",
			"ErrorDocument 404 \\\nhttps://evil.example/x\n" + wordpress, wordpress},
		{"header value on the next line", "htaccess_header_injection",
			"Header set X-Track-Id \\\n  \"1\"\n" + wordpress, wordpress},
		{"header name on the next line", "htaccess_header_injection",
			"Header \\\nset X-Track-Id 1\n" + wordpress, wordpress},
		{"cloak condition variable on the next line", "htaccess_user_agent_cloak",
			"RewriteCond \\\n%{HTTP_USER_AGENT} googlebot [NC]\nRewriteRule ^ https://evil.example/ [L]\n" + wordpress, wordpress},
		{"cloak condition pattern on the next line", "htaccess_user_agent_cloak",
			"RewriteCond %{HTTP_REFERER} \\\n.\nRewriteCond %{HTTP_USER_AGENT} \\\ngooglebot \\\n[NC]\nRewriteRule ^ https://evil.example/ [L]\n" + wordpress, wordpress},
		{"cloak rule on two lines", "htaccess_user_agent_cloak",
			"RewriteCond %{HTTP_USER_AGENT} googlebot [NC]\nRewriteRule ^(.*)$ \\\nhttps://evil.example/ \\\n[L,R=302]\n" + wordpress, wordpress},
		{"files section", "htaccess_filesmatch_shield",
			"<FilesMatch \\\n\"\\.php$\">\nRequire all \\\ngranted\n</FilesMatch>\n" + wordpress, wordpress},
		{"nested files section", "htaccess_filesmatch_shield",
			"<FilesMatch \"\\.php$\">\n<FilesMatch \"^a\">\nRequire all granted\n</FilesMatch>\n</FilesMatch>\n" + wordpress, wordpress},
		{"text swallowed by the closing tag", "htaccess_filesmatch_shield",
			"<FilesMatch \"\\.php$\">\nRequire all granted\n</FilesMatch> \\\nnot a \\\ndirective\n" + wordpress, wordpress},
		{"condition swallowed by a kept tag", "htaccess_spam_redirect",
			"<Files a.html>\n</Files> \\\nRewriteCond %{HTTPS} on\nRewriteRule ^ https://pharma.xyz/ [L]\n" + wordpress,
			"<Files a.html>\n</Files> \\\nRewriteCond %{HTTPS} on\n" + wordpress},
		{"prelude", "htaccess_auto_prepend",
			"php_value \\\nauto_prepend_\\\nfile /tmp/x.php\n" + wordpress, wordpress},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const path = "/home/alice/public_html/.htaccess"
			findings, _ := auditHtaccessPatterns(path, []byte(tc.body))
			if countByCheck(findings, tc.check) != 1 || len(findings) != 1 {
				t.Errorf("findings = %+v, want one %s", findings, tc.check)
			}
			cleaned, _, err := cleanHtaccessContent(path, []byte(tc.body), nil)
			if err != nil || string(cleaned) != tc.want {
				t.Errorf("cleaned = %q, %v\nwant %q", cleaned, err, tc.want)
			}
		})
	}
}

// Text that Apache reads as part of a comment, or as part of a kept tag, is no
// directive. Removing it would pull the next line into the comment or tag.
func TestHtaccessCleanLeavesSwallowedText(t *testing.T) {
	const path = "/home/alice/public_html/.htaccess"
	for _, body := range []string{
		"# old rule \\\nRewriteRule ^ https://pharma.xyz/ [L]\nOptions -Indexes\n",
		"# old header \\\nHeader set X-Track-Id 1\nOptions -Indexes\n",
		"<Files a.html> \\\nHeader set X-Track-Id 1\n</Files>\n",
	} {
		if cleaned, _, err := cleanHtaccessContent(path, []byte(body), nil); err == nil {
			t.Errorf("%q was cleaned to %q", body, cleaned)
		}
	}
}

// Apache drops one carriage return before it looks for the backslash that
// continues a line. With two of them the line ends there, and the next one is a
// directive of its own.
func TestHtaccessDoubleCarriageReturnEndsTheLine(t *testing.T) {
	const path = "/home/alice/public_html/.htaccess"
	const comment = "# note \\\r\r\n"
	for check, directive := range map[string]string{
		"htaccess_auto_prepend":         "php_value auto_prepend_file /tmp/x.php\n",
		"htaccess_user_agent_cloak":     "RewriteCond %{HTTP_USER_AGENT} googlebot\n" + comment + "RewriteRule ^ https://evil.example/ [L]\n",
		"htaccess_spam_redirect":        "RewriteRule ^ https://pharma.xyz/ [L]\n",
		"htaccess_filesmatch_shield":    "<FilesMatch \"\\.php$\">\n" + comment + "Require all granted\n" + comment + "</FilesMatch>\n",
		"htaccess_header_injection":     "Header set X-Track-Id 1\n",
		"htaccess_errordocument_hijack": "ErrorDocument 404 https://evil.example/x\n",
		"htaccess_cgi_handler_abuse":    "AddHandler cgi-script .jpg\n",
		"htaccess_security_disabled":    "SecRuleEngine Off\n",
		"htaccess_handler_abuse":        "AddHandler x-custom .haxor\n",
		"htaccess_injection":            "AddHandler application/x-httpd-php .jpg\n",
	} {
		body := []byte(comment + directive)
		findings, ranges := AuditHtaccessContent(path, body)
		if countByCheck(findings, check) != 1 {
			t.Errorf("%q: findings = %+v, want one %s", body, findings, check)
		}
		if cleaned := string(applyRangeRemoval(body, ranges)); !strings.HasPrefix(cleaned, comment) || strings.Contains(cleaned, directive) {
			t.Errorf("%q: cleaned = %q, want the comment without the directive", body, cleaned)
		}
	}
	upload := []byte(comment + "AddHandler application/x-httpd-php .jpg\n")
	if got := detectPHPInUploads(upload, "/home/alice/public_html/uploads/.htaccess"); len(got) != 1 {
		t.Errorf("uploads: matches = %+v, want one", got)
	}
	if !parsePHPHandlerDirectives(upload).executes("x.jpg") {
		t.Error("the content scan does not see the handler mapping")
	}
}

// Apache accepts quotes around a directive name and around any argument, and a
// quoted argument needs no space after it. %{HTTP:User-Agent} reads the same
// header as %{HTTP_USER_AGENT}.
func TestHtaccessQuotedSpellingsAreRead(t *testing.T) {
	const path = "/home/alice/public_html/.htaccess"
	const rule = "\nRewriteRule ^ https://evil.example/ [L]\n"
	for _, tc := range []struct{ check, body string }{
		{"htaccess_auto_prepend", "php_value \"auto_prepend_file\" \"/home/alice/.x\"\n"},
		{"htaccess_auto_prepend", "php_value 'auto_append_file'/home/alice/.x\n"},
		{"htaccess_auto_prepend", "\"php_value\" auto_prepend_file \"/home/alice/.x\n"},
		{"htaccess_user_agent_cloak", "RewriteCond \"%{HTTP_USER_AGENT}\" googlebot" + rule},
		{"htaccess_user_agent_cloak", "RewriteCond '%{HTTP_USER_AGENT}'\"googlebot\" [NC]" + rule},
		{"htaccess_user_agent_cloak", "RewriteCond %{HTTP:User-Agent} googlebot" + rule},
		{"htaccess_user_agent_cloak", "RewriteCond \"%{http:user-agent}\" googlebot" + rule},
		{"htaccess_user_agent_cloak", "RewriteCond x%{HTTP_USER_AGENT} googlebot" + rule},
		{"htaccess_user_agent_cloak", "'RewriteCond' %{HTTP_USER_AGENT} googlebot\n\"RewriteRule\" ^ https://evil.example/ [L]\n"},
		{"htaccess_spam_redirect", "\"RewriteRule\" ^ https://pharma.xyz/ [L]\n"},
		{"htaccess_security_disabled", "\"SecRuleEngine\" Off\n"},
	} {
		findings, _ := auditHtaccessPatterns(path, []byte(tc.body))
		if countByCheck(findings, tc.check) != 1 {
			t.Errorf("%q: findings = %+v, want one %s", tc.body, findings, tc.check)
		}
		if cleaned, _, err := cleanHtaccessContent(path, []byte(tc.body), nil); err != nil || len(cleaned) != 0 {
			t.Errorf("%q: cleaned = %q, %v, want nothing left", tc.body, cleaned, err)
		}
	}
	for _, body := range []string{
		"RewriteCond \"%{HTTP_USER_AGENT}\" \"!(googlebot|bingbot)\"\nRewriteRule \"^\" \"/cache/x.html\" [L]\n",
		"RewriteCond \"%{HTTP_USER_AGENT}\" \"googlebot\"\nRewriteRule \"^private/\" \"-\" [F]\n",
		"RewriteCond \"%{HTTP_USER_AGENT}\" \"googlebot\"\nRewriteRule \"^\" \"-\" [E=bot:1]\n",
		"RewriteCond \"%{HTTP:User-Agent}\" \"(ahrefs|semrush|mj12|bingbot)\"\nRewriteRule ^ https://sinkhole.example/ [L]\n",
		"RewriteCond %{HTTP:X-Bot} googlebot\nRewriteRule ^ /bots [L]\n",
		"php_value \"auto_prepend_file\" \"/home/alice/public_html/wordfence-waf.php\"\n",
		"php_value \"auto_prepend_file\" \"none\"\n",
	} {
		if findings, _ := AuditHtaccessContent(path, []byte(body)); len(findings) != 0 {
			t.Errorf("%q: findings = %+v, want none", body, findings)
		}
	}
	if !parsePHPHandlerDirectives([]byte("\"AddHandler\" application/x-httpd-php .jpg\n")).executes("x.jpg") {
		t.Error("a quoted AddHandler hides the mapping")
	}
	// The prelude of Really Simple Security outside the site stays retained.
	findings, ranges := AuditHtaccessContent(path, []byte("php_value \"auto_prepend_file\" /home/alice/other/wp-content/advanced-headers.php\n"))
	if len(findings) != 1 || len(ranges) != 0 {
		t.Errorf("retained prelude: findings = %+v ranges = %v", findings, ranges)
	}
}

// The generic scanner is the one the scheduled check runs with its own list.
func TestHtaccessLegacyReadsQuotedPreludeName(t *testing.T) {
	findings, _ := auditHtaccessLegacyContent("/home/alice/public_html/.htaccess",
		[]byte("php_value \"auto_prepend_file\" \"/home/alice/.x\"\n"), htaccessSuspiciousPatterns, htaccessSafePatterns)
	if countByCheck(findings, "htaccess_injection") != 1 {
		t.Errorf("findings = %+v, want one htaccess_injection", findings)
	}
}

// mod_rewrite keeps a space after a backslash inside an argument, accepts other
// white space between arguments and reads an unclosed quote to the line end.
func TestSpamRedirectReadsRewriteArguments(t *testing.T) {
	const path = "/home/alice/public_html/.htaccess"
	for _, tc := range []struct {
		rule string
		want int
	}{
		{`RewriteRule ^(index|a\ b) https://pharma.xyz/ [R,L]`, 1},
		{`RewriteRule ^a\ b\ c$ "https://pharma.xyz/" [R,L]`, 1},
		{`RewriteRule "^(index|a b)"https://pharma.xyz/ [R,L]`, 1},
		{"RewriteRule\v^index\vhttps://pharma.xyz/ [R,L]", 1},
		{`RewriteRule ^index "https://pharma.xyz/ [R,L]`, 1},
		{`RewriteRule ^a\ https://pharma.xyz/ /index.php [L]`, 0},
		{`RewriteRule ^(index|a\ b) https://www.example.com/ [R,L]`, 0},
		{`RewriteRule ^go$ /out.php?to=https://pharma.xyz/ [L]`, 0},
	} {
		findings, _ := AuditHtaccessContent(path, []byte(tc.rule+"\n"))
		if len(findings) != tc.want || countByCheck(findings, "htaccess_spam_redirect") != tc.want {
			t.Errorf("%q: findings = %+v, want %d", tc.rule, findings, tc.want)
		}
	}
}

func TestRedirectDirectivesToSpamDomains(t *testing.T) {
	const path = "/home/alice/public_html/.htaccess"
	for _, tc := range []struct {
		line string
		want int
	}{
		{`Redirect / https://pharma.xyz/`, 1},
		{`Redirect 301 / https://pharma.xyz/`, 1},
		{`redirect permanent "/" "https://pharma.xyz/"`, 1},
		{`Redirect 302 "/"https://pharma.xyz/`, 1},
		{`Redirect 302 / "https://pharma.xyz/`, 1},
		{"Redirect\v302\v/\vHTTPS://pharma.xyz/", 1},
		{"Redirect 302 / \\\nhttps://pharma.xyz/", 1},
		{`Redirect 302 https://pharma.xyz/`, 1},
		{`RedirectPermanent / https://pharma.xyz/`, 1},
		{`RedirectTemp / https://pharma.xyz/`, 1},
		{`RedirectMatch 302 ^/(.*)$ https://pharma.xyz/$1`, 1},
		{`RedirectMatch 302 ^/(\w+) https://$1.pharma.xyz/`, 1},
		{`RedirectMatch 302 "^/index|a https://www.example.com/" https://pharma.xyz/`, 1},
		{`Redirect 301 / https://www.example.com@pharma.xyz/`, 1},
		{`Redirect 301 /old https://www.example.com/new`, 0},
		{`Redirect 301 / https://newbrand.example/`, 0},
		{`Redirect 301 /a.xyz https://www.example.com/a.xyz`, 0},
		{`RedirectMatch 301 ^/out$ https://www.example.com/?to=https://pharma.xyz/`, 0},
		{`RedirectMatch 301 \.xyz$ /gone.html`, 0},
		{`Redirect gone /pharma.xyz`, 0},
		{`# Redirect 301 / https://pharma.xyz/`, 0},
	} {
		body := []byte("Options -Indexes\n" + tc.line + "\nOptions +FollowSymLinks\n")
		findings, ranges := AuditHtaccessContent(path, body)
		if len(findings) != tc.want || countByCheck(findings, "htaccess_spam_redirect") != tc.want {
			t.Errorf("%q: findings = %+v, want %d", tc.line, findings, tc.want)
		}
		want := string(body)
		if tc.want == 1 {
			want = "Options -Indexes\nOptions +FollowSymLinks\n"
		}
		if cleaned := string(applyRangeRemoval(body, ranges)); cleaned != want {
			t.Errorf("%q: cleaned = %q, want %q", tc.line, cleaned, want)
		}
	}
}

type ownedDirInfo struct {
	ownedInfo
	mode os.FileMode
}

func (i ownedDirInfo) Mode() os.FileMode { return i.mode }

// A site on one of the abused domain endings redirects its own old pages with
// the same directives. Only the server's domain map and folders root made say
// which domains are its own: every name inside the site is the tenant's choice.
func TestRedirectToOwnDomainIsNotReported(t *testing.T) {
	const vhosts = "example.com: alice==root==main==example.com==/home/alice/public_html\n" +
		"brand.xyz: alice==root==addon==example.com==/home/alice/brand\n" +
		"other.xyz: bob==root==main==other.xyz==/home/bob/public_html\n"
	withMockOS(t, &mockOS{
		readFile: func(name string) ([]byte, error) {
			if name == userdataDomainsPath {
				return []byte(vhosts), nil
			}
			return nil, os.ErrNotExist
		},
		stat: func(name string) (os.FileInfo, error) {
			info := ownedDirInfo{mode: os.ModeDir | 0o755}
			switch name {
			case "/home", "/var/www":
			case "/srv/shared":
				info.mode = os.ModeDir | os.ModeSticky | 0o777
			default:
				info.stat.Uid = 4242
			}
			return info, nil
		},
	})
	for _, tc := range []struct {
		path, target string
		want         int
	}{
		{"/home/alice/brand/.htaccess", "https://brand.xyz/new", 0},
		{"/home/alice/brand/shop/.htaccess", "https://www.brand.xyz/new", 0},
		{"/home/alice/public_html/.htaccess", "https://brand.xyz/", 0},
		{"/home/alice/public_html/.htaccess", "https://shop.brand.xyz/", 0},
		{"/home/alice/public_html/.htaccess", "https://other.xyz/", 1},
		{"/home/alice/public_html/.htaccess", "https://notbrand.xyz/", 1},
		{"/home/alice/public_html/.htaccess", "https://brand.xyz.evil.top/", 1},
		{"/home/alice/public_html/pharma.xyz/.htaccess", "https://pharma.xyz/", 1},
		{"/var/www/site.xyz/public/.htaccess", "https://www.site.xyz/new", 0},
		{"/var/www/www.site.xyz/.htaccess", "https://site.xyz/new", 0},
		{"/srv/shared/pharma.xyz/.htaccess", "https://pharma.xyz/", 1},
		{"/home/xyz/public_html/.htaccess", "https://pharma.xyz/", 1},
	} {
		findings, _ := AuditHtaccessContent(tc.path, []byte("Redirect 301 /old "+tc.target+"\n"))
		if len(findings) != tc.want {
			t.Errorf("%s to %s: findings = %+v, want %d", tc.path, tc.target, findings, tc.want)
		}
	}
}

func TestTrackingHeaderActions(t *testing.T) {
	const path = "/home/alice/public_html/.htaccess"
	for _, tc := range []struct {
		line string
		want int
	}{
		{`Header set X-Track-Id 1`, 1},
		{`Header add X-Affiliate-Id 1`, 1},
		{`Header append X-Track-Id 1`, 1},
		{`Header merge X-Promo-Code 1`, 1},
		{`Header setifempty X-Click-ID 1`, 1},
		{`Header always set X-Track-Id 1`, 1},
		{`header ALWAYS Append X-Track-Id: 1 env=!x`, 1},
		{`Header onsuccess merge X-Track-Id 1`, 1},
		{`Header "always" "set" "X-Track-Id" "1"`, 1},
		{`Header "set""X-Track-Id""1"`, 1},
		{`Header always unset X-Track-Id`, 0},
		{`Header unset X-Track-Id`, 0},
		{`Header always set Strict-Transport-Security "max-age=31536000"`, 0},
		{`Header append Vary User-Agent`, 0},
		{`Header always set Link "X-Track-Id"`, 0},
		{`Header always`, 0},
		{`Header`, 0},
		{`# Header always set X-Track-Id 1`, 0},
	} {
		findings, _ := AuditHtaccessContent(path, []byte(tc.line+"\n"))
		if len(findings) != tc.want || countByCheck(findings, "htaccess_header_injection") != tc.want {
			t.Errorf("%q: findings = %+v, want %d", tc.line, findings, tc.want)
		}
	}
}

// A panel account name rarely resembles the site's domain.
func TestErrorDocumentToOwnDomainIsNotReported(t *testing.T) {
	withMockOS(t, &mockOS{readFile: func(name string) ([]byte, error) {
		if name == userdataDomainsPath {
			return []byte("florist.example: web1023==root==main==florist.example==/home/web1023/public_html\n" +
				"florist.top: web1023==root==addon==florist.example==/home/web1023/florist.top\n" +
				"other.example: web1024==root==main==other.example==/home/web1024/public_html\n"), nil
		}
		return nil, os.ErrNotExist
	}})
	for target, want := range map[string]int{
		"https://florist.example/not-found/":            0,
		"https://WWW.florist.example/not-found/":        0,
		"https://florist.example%{REQUEST_URI}":         0,
		"https://other.example/":                        1,
		"https://florist.example.evil.example/":         1,
		"https://notflorist.example/":                   1,
		"https://florist.example@evil.example/":         1,
		"https://florist.example%{ENV:x}.evil.example/": 1,
		// Spam domains and addresses are reported whoever owns them.
		"https://florist.top/":  1,
		"https://203.0.113.10/": 1,
	} {
		findings, ranges := AuditHtaccessContent("/home/web1023/public_html/.htaccess", []byte("ErrorDocument 404 "+target+"\n"))
		if len(findings) != want {
			t.Errorf("%s: %d findings, want %d (removal %v)", target, len(findings), want, ranges)
		}
	}
}
