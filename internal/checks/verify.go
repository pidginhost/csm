package checks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/jstaint"
	"github.com/pidginhost/csm/internal/phptaint"
	"github.com/pidginhost/csm/internal/signatures"
	"github.com/pidginhost/csm/internal/yara"
)

// VerifyResult reports whether a finding's underlying condition still holds.
//
// Checked is false when the finding's check type has no cheap, reliable
// single-target re-check (the caller should tell the operator to dismiss after
// manual review or run a full account scan). When Checked is true, Resolved
// reports whether the condition is gone and the finding can be cleared.
type VerifyResult struct {
	Checked  bool `json:"checked"`
	Resolved bool `json:"resolved"`
	// Demote marks a finding whose flagged content is gone but whose
	// remediation cannot be proven, because the file changed since detection.
	// It is never cleared -- an attacker must not retire a finding by editing
	// the file -- but it stops ranking beside live threats.
	Demote bool   `json:"demote"`
	Detail string `json:"detail"`
}

// VerifyInput carries everything a finding verifier may need. ContentSHA256 and
// DetectLogic are populated only for content findings emitted with a fingerprint.
// Context is optional; long-running verifiers use Background when it is nil.
// Site is set only for a re-check an operator started; without it a file in a
// discovered site is not checked.
type VerifyInput struct {
	Check, Message, Details, Path string
	ContentSHA256, DetectLogic    string
	Context                       context.Context
	Site                          SiteTarget
	exposureVhosts                *exposureVhostIndex
}

// presenceVerifiableChecks are findings whose remediation removes or
// quarantines a single flagged file, so the honest, cheap re-check is "is the
// flagged path still there?". Content-family checks are handled by
// reverifyContentFinding only when this package can re-run the same classifier
// that produced them. Realtime PHP heuristic findings stay presence-based,
// except that verifyRealtimePHPContent also accepts an official file.
var presenceVerifiableChecks = []string{
	"webshell", "webshell_realtime",
	"webshell_content_realtime", "obfuscated_php_realtime",
	"php_dropper_realtime",
	"new_webshell_file", "new_suspicious_php",
	"new_php_in_sensitive_dir", "new_php_in_uploads",
	"php_in_sensitive_dir_realtime", "php_in_uploads_realtime",
	"suspicious_file",
	"nulled_plugin", "symlink_attack",
	"vulnerable_timthumb",
	"backdoor_binary", "new_executable_in_config",
	"executable_in_config_realtime", "executable_in_tmp_realtime",
	"cgi_backdoor_realtime", "cgi_suspicious_location_realtime",
	"phishing_page", "phishing_directory", "phishing_php",
	"phishing_kit_archive", "phishing_kit_realtime", "phishing_iframe",
	"phishing_redirector", "phishing_credential_log", "phishing_realtime",
	"credential_log_realtime",
}

// htaccessGenericChecks come from the generic scanner. They re-audit with it
// and every per-pattern detector, since their manual fix removes both sets.
var htaccessGenericChecks = []string{"htaccess_injection", "htaccess_injection_realtime"}

// htaccessPatternChecks re-audit with the set automatic cleaning removes.
var htaccessPatternChecks = append([]string{"htaccess_handler_abuse"}, htaccessDetectorNames()...)

// htaccessVerifiableChecks re-audit the .htaccess and resolve when no malicious
// directive remains (or the file is gone).
var htaccessVerifiableChecks = append(append([]string(nil), htaccessGenericChecks...), htaccessPatternChecks...)

// findingVerifiers maps a finding's Check to a read-only re-check. A check not
// present here has no automated re-check -- either an event finding (a brute
// force, a past login: history cannot be re-evaluated by reading current state)
// or a condition we cannot yet cheaply and safely confirm. CanVerify reports
// membership so the Web UI shows the "Re-check" action only where it can act.
var findingVerifiers = buildFindingVerifiers()

var (
	contentSignatureScanner = signatures.Global
	contentYARAScanner      = yara.Active
)

func buildFindingVerifiers() map[string]func(VerifyInput) VerifyResult {
	m := map[string]func(VerifyInput) VerifyResult{}
	register := func(fn func(VerifyInput) VerifyResult, names ...string) {
		for _, n := range names {
			m[n] = fn
		}
	}

	register(func(in VerifyInput) VerifyResult { return in.Site.verifyWriteBit(in.Path, 0002, "world-writable") },
		"world_writable_php")
	register(func(in VerifyInput) VerifyResult { return in.Site.verifyWriteBit(in.Path, 0020, "group-writable") },
		"group_writable_php")
	register(func(in VerifyInput) VerifyResult {
		return in.Site.verifyPathAbsent(in.Path, effectiveFixRoots(fixQuarantineAllowedRoots, quarantineExtraRoots...))
	},
		presenceVerifiableChecks...)
	for check := range realtimePHPChecks {
		register(verifyRealtimePHPContent, check)
	}
	register(reverifyContentFinding, contentReverifiableChecks...)
	register(func(in VerifyInput) VerifyResult { return in.Site.verifyHtaccessClean(in.Path, AuditHtaccessContent) },
		htaccessGenericChecks...)
	register(func(in VerifyInput) VerifyResult { return in.Site.verifyHtaccessClean(in.Path, auditHtaccessPatterns) },
		htaccessPatternChecks...)
	register(func(in VerifyInput) VerifyResult { return verifyEximSpoolAbsent(in.Message) },
		"email_phishing_content")
	register(func(in VerifyInput) VerifyResult { return verifyCrontabClear(in.Path) },
		"suspicious_crontab")
	register(verifyExposedFile, exposedVerifiableChecks...)
	register(func(in VerifyInput) VerifyResult { return verifyOutdatedPlugins(in.Details) },
		"outdated_plugins")
	register(func(in VerifyInput) VerifyResult { return verifyWPCoreIntegrity(in.Details) },
		"wp_core_integrity")
	register(func(in VerifyInput) VerifyResult { return verifyUID0Account(in.Message) },
		"uid0_account")
	register(func(in VerifyInput) VerifyResult { return in.Site.verifySuidCleared(in.Path) },
		"suid_binary")
	register(func(in VerifyInput) VerifyResult { return rpmTools.recheck(in.Message) },
		"rpm_integrity")
	register(func(in VerifyInput) VerifyResult { return debianTools.recheck(in.Message) },
		"dpkg_integrity")
	register(func(in VerifyInput) VerifyResult { return verifyDBOptionsInjection(in.Message, in.Details) },
		"db_options_injection")
	register(func(in VerifyInput) VerifyResult { return verifyDBSiteurlHijack(in.Message, in.Details) },
		"db_siteurl_hijack", "db_siteurl_invalid")
	register(func(in VerifyInput) VerifyResult { return verifyDBPostInjection(in.Message, in.Details) },
		"db_post_injection")
	register(func(in VerifyInput) VerifyResult { return verifyDBSpamInjection(in.Message, in.Details) },
		"db_spam_injection")
	register(func(in VerifyInput) VerifyResult { return verifyDrupalSettingsInjection(in.Message, in.Details) },
		"drupal_settings_injection")
	register(func(in VerifyInput) VerifyResult { return verifyDrupalContentInjection(in.Message, in.Details) },
		"drupal_content_injection")
	register(func(in VerifyInput) VerifyResult { return verifyJoomlaExtensionsInjection(in.Message, in.Details) },
		"joomla_extensions_injection")
	register(func(in VerifyInput) VerifyResult { return verifyJoomlaContentInjection(in.Message, in.Details) },
		"joomla_content_injection")
	register(func(in VerifyInput) VerifyResult { return verifyMagentoSettingsInjection(in.Message, in.Details) },
		"magento_settings_injection")
	register(func(in VerifyInput) VerifyResult { return verifyMagentoContentInjection(in.Message, in.Details) },
		"magento_content_injection")
	register(func(in VerifyInput) VerifyResult { return verifyOpenCartSettingsInjection(in.Message, in.Details) },
		"opencart_settings_injection")
	register(func(in VerifyInput) VerifyResult { return verifyOpenCartContentInjection(in.Message, in.Details) },
		"opencart_content_injection")
	register(func(in VerifyInput) VerifyResult { return verifyPrestaShopSettingsInjection(in.Message, in.Details) },
		"prestashop_settings_injection")
	register(func(in VerifyInput) VerifyResult { return verifyPrestaShopContentInjection(in.Message, in.Details) },
		"prestashop_content_injection")
	register(func(in VerifyInput) VerifyResult { return verifyDBObject(in.Details, false) },
		"db_unexpected_trigger", "db_unexpected_event",
		"db_unexpected_procedure", "db_unexpected_function")
	register(func(in VerifyInput) VerifyResult { return verifyDBObject(in.Details, true) },
		"db_malicious_trigger", "db_malicious_event",
		"db_malicious_procedure", "db_malicious_function")
	register(func(in VerifyInput) VerifyResult { return verifyDBMagicTokenUser(in.Message, in.Details) },
		"db_magic_token_user")
	register(func(in VerifyInput) VerifyResult { return verifyDBRogueAdmin(in.Message, in.Details) },
		"db_rogue_admin")
	register(func(in VerifyInput) VerifyResult { return verifyDBSuspiciousAdminEmail(in.Message, in.Details) },
		"db_suspicious_admin_email")
	register(func(in VerifyInput) VerifyResult { return verifyDrupalAdminInjection(in.Message, in.Details) },
		"drupal_admin_injection")
	register(func(in VerifyInput) VerifyResult { return verifyJoomlaAdminInjection(in.Message, in.Details) },
		"joomla_admin_injection")
	register(func(in VerifyInput) VerifyResult { return verifyMagentoAdminInjection(in.Message, in.Details) },
		"magento_admin_injection")
	register(func(in VerifyInput) VerifyResult { return verifyOpenCartAdminInjection(in.Message, in.Details) },
		"opencart_admin_injection")
	register(func(in VerifyInput) VerifyResult { return verifyPrestaShopAdminInjection(in.Message, in.Details) },
		"prestashop_admin_injection")
	return m
}

// VerifyFinding re-evaluates a finding by check type + message/details/path.
// Preserved signature for CLI/legacy callers; carries no content fingerprint.
func VerifyFinding(checkType, message, details string, filePath ...string) VerifyResult {
	return VerifyFindingInput(VerifyInput{
		Check: checkType, Message: message, Details: details,
		Path: selectFindingPath(message, filePath...),
	})
}

// VerifyFindingInput re-evaluates a finding from a full VerifyInput. Callers
// that verify content findings must provide the stored detection fingerprint.
func VerifyFindingInput(in VerifyInput) VerifyResult {
	if in.Path == "" {
		in.Path = selectFindingPath(in.Message)
	}
	if (IsContentReverifiable(in.Check) || realtimePHPChecks[in.Check]) && in.Path != "" && filepath.Clean(in.Path) != in.Path {
		return VerifyResult{Detail: "ambiguous file path, cannot verify content"}
	}
	if fn, ok := findingVerifiers[in.Check]; ok {
		return fn(in)
	}
	return VerifyResult{Checked: false, Detail: fmt.Sprintf("no automated re-check available for '%s'", in.Check)}
}

// reverifyContentFinding re-runs the content classifier that originally
// produced the finding. It resolves only when the file is gone OR the file's
// bytes are byte-for-byte identical to detection time AND the current
// classifier no longer flags them -- a superseded-heuristic false positive --
// OR they are the official wordpress.org file. Any other file modified since
// detection is never auto-cleared to prevent partial cleans or evasion edits
// from being mistaken for a fix.
func reverifyContentFinding(in VerifyInput) VerifyResult {
	if in.Path == "" {
		return VerifyResult{Checked: false, Detail: "could not extract file path from finding"}
	}
	clean, info, exists, pin, err := in.Site.lookup(in.Path, effectiveFixRoots(fixQuarantineAllowedRoots, quarantineExtraRoots...))
	if err != nil {
		return VerifyResult{Checked: false, Detail: err.Error()}
	}
	defer pin.close()
	if !exists {
		return VerifyResult{Checked: true, Resolved: true, Detail: fmt.Sprintf("file no longer present (removed or quarantined): %s", clean)}
	}
	if !info.Mode().IsRegular() {
		return VerifyResult{Checked: false, Detail: "path is not a regular file; not auto-verifiable"}
	}
	matched, label, currentHash, err := contentStillMatches(in.Context, in.Check, clean, in.DetectLogic, info)
	if err != nil {
		return VerifyResult{Checked: false, Detail: err.Error()}
	}
	if !matched && in.ContentSHA256 != "" && currentHash == in.ContentSHA256 {
		// A worker may have spent several scans on a snapshot whose path
		// now names different bytes.
		switch in.Check {
		case "php_remote_taint", "signature_match_realtime", "yara_match_realtime":
			now, err := osFS.Lstat(clean)
			if err != nil || !SameFileVersion(info, now) || pin.stillAt(clean, info) != nil {
				return VerifyResult{Detail: "file changed during verification"}
			}
		}
		return VerifyResult{Checked: true, Resolved: true, Detail: fmt.Sprintf(
			"identical content (sha256 unchanged) is no longer flagged by current detection logic (%s) -- superseded-heuristic false positive",
			ContentDetectionVersion())}
	}
	stock, note, isStock := stockRecheck(clean, currentHash, info, pin)
	switch {
	case isStock:
		return stock
	case matched:
		return VerifyResult{Checked: true, Resolved: false, Detail: fmt.Sprintf("still flagged by current detection logic: %s%s", label, note)}
	case in.ContentSHA256 != "":
		return demotionForChangedContent(in.Check, clean, info, currentHash,
			"file modified since detection (sha256 mismatch); not auto-cleared")
	default:
		return demotionForChangedContent(in.Check, clean, info, currentHash,
			"current detection logic no longer flags this file, but no detection-time fingerprint exists to rule out modification")
	}
}

// demotionEntropyCeiling rejects a replacement that reads as packed or encoded.
// The inert-source gate below is stricter, but checking entropy first keeps a
// large encoded comment blob ineligible too.
const demotionEntropyCeiling = 5.0

// changedContentDemotionEligible reports whether a changed-content finding may
// be considered for demotion. Every check whose condition this package can
// re-run qualifies: what makes a demotion safe is the inert-replacement gate,
// which reads the bytes, not the name of the detector that flagged them.
func changedContentDemotionEligible(check string) bool {
	return IsContentReverifiable(check)
}

// demotionForChangedContent decides whether a finding whose file changed since
// detection, and which current detection no longer flags, may drop out of the
// live queue. It never clears the finding.
func demotionForChangedContent(check, path string, info os.FileInfo, classifiedHash, reason string) VerifyResult {
	if !changedContentDemotionEligible(check) {
		return VerifyResult{Checked: true, Resolved: false,
			Detail: reason + "; changed content is not eligible for automatic demotion -- review manually"}
	}
	// The classifier and the demotion gates must inspect the same bytes. A
	// bounded second snapshot avoids unbounded allocation, preserves inode and
	// metadata identity, and its digest closes the gap between the two reads.
	snap, err := readContentSnapshotForReverifyBounded(path, info, contentFingerprintMaxBytes)
	if err != nil {
		return VerifyResult{Checked: true, Resolved: false,
			Detail: reason + "; replacement exceeds the demotion read limit or changed during verification -- review manually"}
	}
	if classifiedHash == "" || snap.sha256 != classifiedHash {
		return VerifyResult{Checked: true, Resolved: false,
			Detail: reason + "; replacement changed during verification -- review manually"}
	}
	content := string(snap.data)
	if hasObfuscatedExecutionSignal(content) {
		return VerifyResult{Checked: true, Resolved: false,
			Detail: reason + "; replacement content still carries an obfuscated-execution signal -- review manually"}
	}
	if shannonEntropy(content) >= demotionEntropyCeiling {
		return VerifyResult{Checked: true, Resolved: false,
			Detail: reason + "; replacement content reads as packed or encoded -- review manually"}
	}
	if !isInertPHPReplacement(content) {
		return VerifyResult{Checked: true, Resolved: false,
			Detail: reason + "; replacement still contains active PHP or web content -- review manually"}
	}
	return VerifyResult{Checked: true, Resolved: false, Demote: true,
		Detail: reason + "; replacement is an inert PHP stub -- confirm remediation"}
}

// isInertPHPReplacement deliberately proves a very small safe shape instead of
// trying to blacklist every way PHP can execute. Current detection not matching
// is already a precondition here; another deny-list would make any omitted
// include, callback, side-effect function, or inline script a severity-demotion
// bypass. Only an empty file or a comment-only, non-closing PHP stub is inert.
// Rejecting closing tags also rejects inline HTML or JavaScript that would stay
// live after PHP execution stops.
func isInertPHPReplacement(content string) bool {
	// Preserve the byte after the opener even when it is trailing whitespace:
	// trimming it could turn a non-tag into the valid "<?php" at EOF.
	trimmed := strings.TrimLeftFunc(content, unicode.IsSpace)
	if trimmed == "" {
		return true
	}
	if len(trimmed) < len("<?php") || !strings.EqualFold(trimmed[:len("<?php")], "<?php") {
		return false
	}
	if len(trimmed) > len("<?php") && !isPHPOpenTagSpace(trimmed[len("<?php")]) {
		return false
	}
	if strings.Contains(trimmed, "?>") {
		return false
	}
	code := stripPHPCommentsFromCode(phpCodeOnly(trimmed))
	return strings.TrimSpace(code) == ""
}

// The realtime rule scan reads only the start of a larger file: this much of a
// PHP file or script, and this much of a web page.
const (
	RealtimeCodeHeadBytes = 32768
	RealtimePageHeadBytes = 16384
)

// Re-check both the whole snapshot and the exact prefix the rule saw.
// An exclusion outside that prefix cannot clear the original match.
func detectedParts(check, path, detectLogic string, data []byte) [][]byte {
	parts := [][]byte{data}
	if check == "yara_match_scheduled" {
		return parts
	}
	if _, rest, ok := strings.Cut(detectLogic, detectedHeadMarker); ok {
		size, _, _ := strings.Cut(rest, ";")
		if head, err := strconv.Atoi(size); err == nil && head > 0 {
			if head < len(data) {
				parts = append(parts, data[:head])
			}
			return parts
		}
	}
	// Older findings lack a length. Keep every plausible window.
	ext := detectedExt(detectLogic, path)
	heads := []int{RealtimeCodeHeadBytes}
	name, ext := strings.ToLower(filepath.Base(path)), strings.ToLower(ext)
	switch {
	case name == ".htaccess", name == ".user.ini", name == "php.ini":
		return parts // read whole
	case ext == ".html", ext == ".htm":
		// Realtime reads the larger part when a handler maps the page to PHP.
		heads = append(heads, RealtimePageHeadBytes)
	}
	for _, head := range heads {
		if len(data) > head {
			parts = append(parts, data[:head])
		}
	}
	return parts
}

// contentStillMatches re-runs the appropriate classifier for the check type.
// For files small enough to fingerprint, the returned hash and classifier result
// come from the same opened content snapshot.
func contentStillMatches(ctx context.Context, check, path, detectLogic string, info os.FileInfo) (bool, string, string, error) {
	ext := detectedExt(detectLogic, path)
	switch check {
	case "signature_match_realtime":
		s := contentSignatureScanner()
		if s == nil || s.RuleCount() == 0 {
			return false, "", "", fmt.Errorf("signature scanner unavailable")
		}
		// Bounded like the deep scan: the sweep runs unattended over every
		// stored content finding, and a flagged file an attacker has since
		// grown must leave the finding unresolved, not be read whole.
		snap, err := readContentSnapshotForReverifyBounded(path, info, FullScanMaxFileBytes(config.Active()))
		if err != nil {
			return false, "", "", fmt.Errorf("cannot read file: %w", err)
		}
		for _, part := range detectedParts(check, path, detectLogic, snap.data) {
			if hits := s.ScanContentWithSize(part, ext, int64(len(snap.data)), filepath.Ext(path)); len(hits) > 0 {
				return true, fmt.Sprintf("%d signature match(es)", len(hits)), snap.sha256, nil
			}
		}
		return false, "", snap.sha256, nil
	case "yara_match_realtime", "yara_match_scheduled":
		y := contentYARAScanner()
		if y == nil || y.RuleCount() == 0 {
			return false, "", "", fmt.Errorf("YARA scanner unavailable")
		}
		snap, err := readContentSnapshotForReverifyBounded(path, info, FullScanMaxFileBytes(config.Active()))
		if err != nil {
			return false, "", "", fmt.Errorf("cannot read file: %w", err)
		}
		// YARA findings carry the scanned digest even above the size cap
		// used by path-based fingerprinting. Compare the same complete bytes.
		if snap.sha256 == "" {
			snap.sha256 = fmt.Sprintf("%x", sha256.Sum256(snap.data))
		}
		for _, part := range detectedParts(check, path, detectLogic, snap.data) {
			hits, err := yara.ScanSnapshotChecked(y, path, ext, part, int64(len(snap.data)))
			if err != nil {
				// Fail closed: a scan that could not complete (worker down, a
				// transport error) must not auto-clear a still-infected finding as
				// a superseded false positive.
				return false, "", "", fmt.Errorf("YARA scan error: %v", err)
			}
			if len(hits) > 0 {
				return true, fmt.Sprintf("%d YARA rule match(es)", len(hits)), snap.sha256, nil
			}
		}
		return false, "", snap.sha256, nil
	case "js_keylogger_dataflow":
		if info.Size() > jstaint.MaxSourceBytes {
			return false, "", "", fmt.Errorf("JS taint analysis did not complete: %s", jstaint.StatusOversize)
		}
		snap, err := readContentSnapshotForReverifyBounded(path, info, jstaint.MaxSourceBytes)
		if err != nil {
			if errors.Is(err, errContentSnapshotTooLarge) {
				return false, "", "", fmt.Errorf("JS taint analysis did not complete: %s", jstaint.StatusOversize)
			}
			return false, "", "", fmt.Errorf("cannot read file: %v", err)
		}
		rctx, cancel := context.WithTimeout(context.Background(), jsTaintReverifyTimeout)
		defer cancel()
		report := runJSTaintAnalysis(rctx, snap.data)
		switch report.Status {
		case jstaint.StatusAnalyzed, jstaint.StatusNotCandidate:
			if len(report.Results) > 0 {
				return true, fmt.Sprintf("%d keystroke exfiltration flow(s)", report.TotalResults), snap.sha256, nil
			}
			return false, "", snap.sha256, nil
		default:
			// Fail closed: a coverage-gap status (oversize, parse error,
			// resource limit, cancellation, panic) must not auto-clear a
			// still-infected finding as a superseded false positive.
			return false, "", "", fmt.Errorf("JS taint analysis did not complete: %s", report.Status)
		}
	case "php_remote_taint":
		if info.Size() > phptaint.MaxSourceBytes {
			return false, "", "", fmt.Errorf("PHP taint analysis did not complete: %s", phptaint.StatusOversize)
		}
		snap, err := readContentSnapshotForReverifyBounded(path, info, phptaint.MaxSourceBytes)
		if err != nil {
			if errors.Is(err, errContentSnapshotTooLarge) {
				return false, "", "", fmt.Errorf("PHP taint analysis did not complete: %s", phptaint.StatusOversize)
			}
			return false, "", "", fmt.Errorf("cannot read file: %v", err)
		}
		if ctx == nil {
			ctx = context.Background()
		}
		rctx, cancel := context.WithTimeout(ctx, phpTaintDeepPerFileTimeout)
		defer cancel()
		report := runPHPTaintAnalysis(rctx, snap.data)
		d := decidePHPTaint(report, func() phpTaintJudgment {
			cfg := config.Active()
			scan := captureYARA(contentYARAScanner, yaraDeepConsumerDisabled(cfg), FullScanMaxFileBytes(cfg))
			scan.path, scan.data = path, snap.data
			return scan.judge(rctx)
		})
		switch {
		case d.gap:
			// The isolated worker is mandatory here too. Any incomplete status
			// leaves the finding unresolved instead of falling through to the
			// unrelated PHP heuristic classifier and clearing it.
			return false, "", "", fmt.Errorf("PHP taint analysis did not complete: %s", report.Status)
		case d.unjudged != "":
			return false, "", "", fmt.Errorf("PHP taint analysis found an unresolved source and YARA could not check the file: %s", d.unjudged)
		case len(d.rules) > 0:
			return true, fmt.Sprintf("%d code execution flow(s) from an unresolved source, YARA rules: %s", report.TotalResults, strings.Join(d.rules, ", ")), snap.sha256, nil
		case d.reported:
			return true, fmt.Sprintf("%d remote-source code execution flow(s)", report.TotalResults), snap.sha256, nil
		default:
			return false, "", snap.sha256, nil
		}
	default: // PHP heuristic content family
		res, currentHash, err := analyzePHPContentForReverify(path, info)
		if err != nil {
			return false, "", "", fmt.Errorf("cannot read file: %v", err)
		}
		if res.severity >= 0 {
			return true, strings.Join(res.indicators, ", "), currentHash, nil
		}
		return false, "", currentHash, nil
	}
}

func analyzePHPContentForReverify(path string, expected os.FileInfo) (phpAnalysisResult, string, error) {
	if expected != nil && expected.Size() <= contentFingerprintMaxBytes {
		snap, err := readContentSnapshotForReverify(path, expected)
		if err != nil {
			return phpAnalysisResult{}, "", err
		}
		res := analyzePHPContentReaderAt(path, bytes.NewReader(snap.data), int64(len(snap.data)))
		if !res.readOK {
			return phpAnalysisResult{}, "", fmt.Errorf("content read failed")
		}
		return res, snap.sha256, nil
	}

	f, info, err := openReadOnlyPreservingIdentity(path, expected)
	if err != nil {
		return phpAnalysisResult{}, "", err
	}
	defer func() { _ = f.Close() }()

	res := analyzePHPContentReaderAt(path, f, info.Size())
	if !res.readOK {
		return phpAnalysisResult{}, "", fmt.Errorf("content read failed")
	}
	return res, "", nil
}

type reverifyContentSnapshot struct {
	data   []byte
	sha256 string
}

var errContentSnapshotTooLarge = errors.New("content snapshot exceeds read limit")

func readContentSnapshotForReverify(path string, expected os.FileInfo) (reverifyContentSnapshot, error) {
	return readContentSnapshotForReverifyBounded(path, expected, 0)
}

func readContentSnapshotForReverifyBounded(path string, expected os.FileInfo, maxBytes int64) (reverifyContentSnapshot, error) {
	f, info, err := openReadOnlyPreservingIdentity(path, expected)
	if err != nil {
		return reverifyContentSnapshot{}, err
	}
	defer func() { _ = f.Close() }()

	if maxBytes <= 0 && !fileOwnerTrusted(info) {
		maxBytes = accountFileMaxBytes
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return reverifyContentSnapshot{}, errContentSnapshotTooLarge
	}
	var reader io.Reader = f
	if maxBytes > 0 {
		reader = io.LimitReader(f, maxBytes+1)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return reverifyContentSnapshot{}, err
	}
	after, err := f.Stat()
	if err != nil {
		return reverifyContentSnapshot{}, err
	}
	if !sameFileIdentity(after, info) || !sameCleanContentShape(after, info) {
		return reverifyContentSnapshot{}, fmt.Errorf("file changed during verification")
	}
	if int64(len(data)) != info.Size() {
		return reverifyContentSnapshot{}, fmt.Errorf("file changed during verification")
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return reverifyContentSnapshot{}, errContentSnapshotTooLarge
	}

	var digest string
	if info.Size() <= contentFingerprintMaxBytes {
		sum := sha256.Sum256(data)
		digest = fmt.Sprintf("%x", sum)
	}
	return reverifyContentSnapshot{data: data, sha256: digest}, nil
}

func openReadOnlyPreservingIdentity(path string, expected os.FileInfo) (*os.File, os.FileInfo, error) {
	// #nosec G304 -- path was validated by readOnlyFixPath against remediation
	// roots; O_NOFOLLOW plus sameFileIdentity fails closed on inode swap.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !sameFileIdentity(info, expected) || !sameCleanContentShape(info, expected) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("file changed during verification")
	}
	return f, info, nil
}

// CanVerify reports whether VerifyFinding has an automated re-check for the
// given check type. The Web UI gates the per-finding "Re-check" action on this
// so it never shows a button that could only report "not auto-verifiable".
func CanVerify(checkType string) bool {
	_, ok := findingVerifiers[checkType]
	return ok
}

func (s SiteTarget) verifyWriteBit(path string, bit os.FileMode, label string) VerifyResult {
	if path == "" {
		return VerifyResult{Checked: false, Detail: "could not extract file path from finding"}
	}
	clean, info, exists, pin, err := s.lookup(path, effectiveFixRoots(fixPermissionsAllowedRoots))
	if err != nil {
		return VerifyResult{Checked: false, Detail: err.Error()}
	}
	defer pin.close()
	if !exists {
		return VerifyResult{Checked: true, Resolved: true, Detail: fmt.Sprintf("file no longer exists: %s", clean)}
	}
	if !info.Mode().IsRegular() {
		return VerifyResult{Checked: false, Detail: "path is not a regular file; not auto-verifiable"}
	}
	if info.Mode().Perm()&bit == 0 {
		return VerifyResult{Checked: true, Resolved: true, Detail: fmt.Sprintf("file is no longer %s (mode %o)", label, info.Mode().Perm())}
	}
	return VerifyResult{Checked: true, Resolved: false, Detail: fmt.Sprintf("file is still %s (mode %o)", label, info.Mode().Perm())}
}

func (s SiteTarget) verifyPathAbsent(path string, roots []string) VerifyResult {
	if path == "" {
		return VerifyResult{Checked: false, Detail: "could not extract file path from finding"}
	}
	clean, exists, err := readOnlyPathPresence(path, roots)
	if s.maySelect(path, roots, err) {
		var pin *sitePin
		clean, _, exists, pin, err = s.lookup(path, roots)
		defer pin.close()
	}
	if err != nil {
		return VerifyResult{Checked: false, Detail: err.Error()}
	}
	if !exists {
		return VerifyResult{Checked: true, Resolved: true, Detail: fmt.Sprintf("file no longer present (removed or quarantined): %s", clean)}
	}
	return VerifyResult{Checked: true, Resolved: false, Detail: fmt.Sprintf("file is still present: %s", clean)}
}

func (s SiteTarget) verifyHtaccessClean(path string, audit func(string, []byte) ([]alert.Finding, []htaccessByteRange)) VerifyResult {
	if path == "" {
		return VerifyResult{Checked: false, Detail: "could not extract file path from finding"}
	}
	clean, info, exists, pin, err := s.lookup(path, effectiveFixRoots(fixHtaccessAllowedRoots))
	if err != nil {
		return VerifyResult{Checked: false, Detail: err.Error()}
	}
	defer pin.close()
	if filepath.Base(clean) != ".htaccess" {
		return VerifyResult{Checked: false, Detail: "not a .htaccess file; not auto-verifiable"}
	}
	if !exists {
		return VerifyResult{Checked: true, Resolved: true, Detail: fmt.Sprintf(".htaccess no longer exists: %s", clean)}
	}
	if !info.Mode().IsRegular() {
		return VerifyResult{Checked: false, Detail: ".htaccess path is not a regular file; not auto-verifiable"}
	}
	snap, err := readContentSnapshotForReverifyBounded(clean, info, htaccessMaxFileBytes)
	if errors.Is(err, errContentSnapshotTooLarge) {
		return VerifyResult{Checked: false, Detail: ".htaccess too large to verify automatically"}
	}
	if err != nil {
		return VerifyResult{Checked: false, Detail: fmt.Sprintf("cannot read .htaccess: %v", err)}
	}
	findings, _ := audit(clean, snap.data)
	if len(findings) == 0 {
		return VerifyResult{Checked: true, Resolved: true, Detail: "no malicious directives remain in .htaccess"}
	}
	return VerifyResult{Checked: true, Resolved: false, Detail: fmt.Sprintf("%d malicious directive(s) still present in .htaccess", len(findings))}
}

func verifyEximSpoolAbsent(message string) VerifyResult {
	msgID := extractEximMsgID(message)
	if msgID == "" {
		return VerifyResult{Checked: false, Detail: "could not extract Exim message ID from finding"}
	}
	if !eximMsgIDRegex.MatchString(msgID) {
		return VerifyResult{Checked: false, Detail: fmt.Sprintf("invalid Exim message ID format: %s", msgID)}
	}
	for _, dir := range eximSpoolMessageDirs(msgID) {
		if _, err := osFS.Lstat(filepath.Join(dir, msgID+"-H")); err == nil {
			return VerifyResult{Checked: true, Resolved: false, Detail: fmt.Sprintf("spool message %s is still queued", msgID)}
		} else if !os.IsNotExist(err) {
			return VerifyResult{Checked: false, Detail: fmt.Sprintf("cannot stat spool message %s: %v", msgID, err)}
		}
	}
	return VerifyResult{Checked: true, Resolved: true, Detail: fmt.Sprintf("spool message %s no longer present (delivered or removed)", msgID)}
}

func verifyCrontabClear(path string) VerifyResult {
	if path == "" {
		return VerifyResult{Checked: false, Detail: "could not extract crontab path from finding"}
	}
	clean, info, exists, err := readOnlyFixPath(path, fixCrontabAllowedRoots)
	if err != nil {
		return VerifyResult{Checked: false, Detail: err.Error()}
	}
	if !exists {
		return VerifyResult{Checked: true, Resolved: true, Detail: fmt.Sprintf("crontab no longer exists: %s", clean)}
	}
	if !info.Mode().IsRegular() {
		return VerifyResult{Checked: false, Detail: "crontab path is not a regular file; not auto-verifiable"}
	}
	if info.Size() == 0 {
		return VerifyResult{Checked: true, Resolved: true, Detail: fmt.Sprintf("crontab is empty: %s", clean)}
	}
	// A non-empty crontab may still be legitimate; re-scanning its content is
	// out of scope for a single-finding re-check, so report it as still
	// present rather than guessing.
	return VerifyResult{Checked: true, Resolved: false, Detail: fmt.Sprintf("crontab is still present and non-empty: %s", clean)}
}

func readOnlyFixPath(path string, allowedRoots []string) (string, os.FileInfo, bool, error) {
	clean, err := sanitizeFixPath(path, allowedRoots)
	if err != nil {
		return "", nil, false, err
	}
	root := matchingAllowedRoot(clean, allowedRoots)
	if root == "" {
		return "", nil, false, fmt.Errorf("file path is outside the allowed remediation roots: %s", clean)
	}

	current := root
	info, err := osFS.Lstat(current)
	if err != nil {
		if os.IsNotExist(err) {
			return clean, nil, false, nil
		}
		return "", nil, false, fmt.Errorf("cannot stat: %v", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", nil, false, fmt.Errorf("symlinked paths are not eligible for automated verification: %s", current)
	}
	if current == clean {
		return clean, info, true, nil
	}

	rel, err := filepath.Rel(current, clean)
	if err != nil {
		return "", nil, false, fmt.Errorf("cannot resolve path under allowed root: %v", err)
	}
	parts := strings.Split(rel, string(filepath.Separator))
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if !info.IsDir() {
			return "", nil, false, fmt.Errorf("path ancestor is not a directory; not auto-verifiable: %s", current)
		}
		current = filepath.Join(current, part)
		info, err = osFS.Lstat(current)
		if err != nil {
			if os.IsNotExist(err) {
				return clean, nil, false, nil
			}
			return "", nil, false, fmt.Errorf("cannot stat: %v", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", nil, false, fmt.Errorf("symlinked paths are not eligible for automated verification: %s", current)
		}
		if i < len(parts)-1 && !info.IsDir() {
			return "", nil, false, fmt.Errorf("path ancestor is not a directory; not auto-verifiable: %s", current)
		}
	}
	return clean, info, true, nil
}

func readOnlyPathPresence(path string, allowedRoots []string) (string, bool, error) {
	clean, err := sanitizeFixPath(path, allowedRoots)
	if err != nil {
		return "", false, err
	}
	root := matchingAllowedRoot(clean, allowedRoots)
	if root == "" {
		return "", false, fmt.Errorf("file path is outside the allowed remediation roots: %s", clean)
	}

	current := root
	info, err := osFS.Lstat(current)
	if err != nil {
		if os.IsNotExist(err) {
			return clean, false, nil
		}
		return "", false, fmt.Errorf("cannot stat: %v", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", false, fmt.Errorf("symlinked paths are not eligible for automated verification: %s", current)
	}
	if current == clean {
		return clean, true, nil
	}

	rel, err := filepath.Rel(current, clean)
	if err != nil {
		return "", false, fmt.Errorf("cannot resolve path under allowed root: %v", err)
	}
	parts := strings.Split(rel, string(filepath.Separator))
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if !info.IsDir() {
			return "", false, fmt.Errorf("path ancestor is not a directory; not auto-verifiable: %s", current)
		}
		current = filepath.Join(current, part)
		info, err = osFS.Lstat(current)
		if err != nil {
			if os.IsNotExist(err) {
				return clean, false, nil
			}
			return "", false, fmt.Errorf("cannot stat: %v", err)
		}
		if i < len(parts)-1 {
			if info.Mode()&os.ModeSymlink != 0 {
				return "", false, fmt.Errorf("symlinked paths are not eligible for automated verification: %s", current)
			}
			if !info.IsDir() {
				return "", false, fmt.Errorf("path ancestor is not a directory; not auto-verifiable: %s", current)
			}
		}
	}
	return clean, true, nil
}

func matchingAllowedRoot(path string, allowedRoots []string) string {
	var best string
	for _, root := range allowedRoots {
		cleanRoot := filepath.Clean(strings.TrimSpace(root))
		if isPathWithinOrEqual(path, cleanRoot) && len(cleanRoot) > len(best) {
			best = cleanRoot
		}
	}
	return best
}
