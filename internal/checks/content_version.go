package checks

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/signatures"
	"github.com/pidginhost/csm/internal/yara"
)

// ContentLogicVersion identifies the current shape of the PHP content-analysis
// heuristic set (analyzePHPContent and its helpers). BUMP IT in the same commit
// as any change to those heuristics, so findings produced by the previous logic
// are re-verified and cleared by the daemon sweep.
const ContentLogicVersion = 10

// ContentScannerVersion identifies scanner behavior that is not represented by
// the loaded YAML signature version or YARA rule count. Bump it when shared
// content classification changes so the daemon re-checks stale findings.
const ContentScannerVersion = 9

// JSTaintLogicVersion identifies the current semantics of the JavaScript
// keystroke taint analyzer (internal/jstaint). BUMP IT in the same commit as
// any change to its sources, propagation, sinks, resource limits, parser
// version, or content pre-filter so findings produced by the previous logic
// are re-verified under the new one.
const JSTaintLogicVersion = 20

// PHPTaintLogicVersion identifies the current semantics of the PHP remote-
// source taint analyzer (internal/phptaint). BUMP IT in the same commit as any
// change to its parser, pre-filter, propagation, sinks, resource limits, or
// evidence semantics so existing findings are re-verified by the isolated
// worker under the new logic.
const PHPTaintLogicVersion = 29

// These classifiers can run again on the current bytes. A present file
// clears only on a verified release match or an unchanged fingerprint
// that the classifier no longer flags.
var contentReverifiableChecks = []string{
	"suspicious_php_content",
	"obfuscated_php",
	"signature_match_realtime", "yara_match_realtime", "yara_match_scheduled",
	"js_keylogger_dataflow",
	"php_remote_taint",
}

var contentReverifiableSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(contentReverifiableChecks))
	for _, c := range contentReverifiableChecks {
		m[c] = struct{}{}
	}
	return m
}()

// IsContentReverifiable reports whether a check type is re-evaluated by
// re-running the content classifier (vs presence-only).
func IsContentReverifiable(check string) bool {
	_, ok := contentReverifiableSet[check]
	return ok
}

// ContentDetectionVersion returns a token identifying the full content-detection
// logic in effect: the heuristic and scanner versions, the loaded signature-set
// version, the loaded YARA rule count, and both taint analyzer versions. The
// re-verifier always re-runs the real classifier, so this token only gates the
// daemon sweep and enriches audit detail; its precision is not security-critical.
func ContentDetectionVersion() string {
	sigVer := 0
	if s := signatures.Global(); s != nil {
		sigVer = s.Version()
	}
	yaraRules := 0
	if y := yara.Active(); y != nil {
		yaraRules = y.RuleCount()
	}
	return contentDetectionVersionToken(
		ContentLogicVersion,
		ContentScannerVersion,
		sigVer,
		yaraRules,
		JSTaintLogicVersion,
		PHPTaintLogicVersion,
	)
}

const (
	detectedExtMarker  = ";ext="
	detectedHeadMarker = ";head="
)

// ContentDetectionVersionAs records the rule scan that produced a realtime
// finding. A handler can disappear before re-check, and the same page can
// meet two different read limits even under the same extension.
func ContentDetectionVersionAs(path, ext string, scannedBytes int) string {
	version := fmt.Sprintf("%s%s%d", ContentDetectionVersion(), detectedHeadMarker, scannedBytes)
	if !strings.EqualFold(ext, filepath.Ext(path)) {
		version += detectedExtMarker + ext
	}
	return version
}

// detectedExt returns the extension the scan behind detectLogic judged path by.
func detectedExt(detectLogic, path string) string {
	if _, ext, ok := strings.Cut(detectLogic, detectedExtMarker); ok {
		return ext
	}
	ext := filepath.Ext(path)
	// Page scans used .html for either spelling before the type was
	// recorded. A new mapped scan may deliberately use .htm.
	if strings.EqualFold(ext, ".htm") && !strings.Contains(detectLogic, detectedHeadMarker) {
		return ".html"
	}
	return ext
}

// reverifySweepLogicVersion identifies the sweep's own semantics, as opposed to
// the detection logic it re-runs: which outcomes it may apply and which paths
// its verifiers can reach. BUMP IT in the same commit as any such change, so an
// upgraded host sweeps at startup instead of carrying the old behaviour until
// its next deep-scan cycle.
const reverifySweepLogicVersion = 4

// FindingReverifyVersion identifies every verifier family the startup sweep
// runs unattended, plus the sweep's own semantics. Including the exposure
// verifier forces one sweep when that family is first deployed or its
// fail-closed semantics change.
func FindingReverifyVersion() string {
	return fmt.Sprintf("%s;exposed=%d;reverify=%d",
		ContentDetectionVersion(), exposedReverifyLogicVersion, reverifySweepLogicVersion)
}

// contentDetectionVersionToken renders the version components. Pure so a test
// can pass two different component values and prove the tokens differ.
func contentDetectionVersionToken(phpVer, scanVer, sigVer, yaraRules, jsTaintVer, phpTaintVer int) string {
	return fmt.Sprintf(
		"php=%d;scan=%d;sig=%d;yara=%d;jstaint=%d;phptaint=%d",
		phpVer, scanVer, sigVer, yaraRules, jsTaintVer, phpTaintVer,
	)
}

// contentFingerprintMaxBytes caps the file size hashed for a finding's
// fingerprint. Larger files get an empty fingerprint, so the re-verifier treats
// them as un-fingerprinted (never auto-cleared while present).
const contentFingerprintMaxBytes = 16 << 20 // 16 MiB

// CanFingerprintContent applies the same size limit to event and path reads.
func CanFingerprintContent(size int64) bool {
	return size >= 0 && size <= contentFingerprintMaxBytes
}

// FileContentSHA256 returns the hex SHA-256 of the whole file, or "" if the
// file cannot be read, is not a regular file, or exceeds the size cap.
func FileContentSHA256(path string) string {
	f, err := openTenantRegularFile(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	return openFileContentSHA256(f)
}

// openFileContentSHA256 is FileContentSHA256 for a file already open, so the
// fingerprint cannot come from another file that took its name.
func openFileContentSHA256(f *os.File) string {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !CanFingerprintContent(info.Size()) {
		return ""
	}
	h := sha256.New()
	// One byte past the cap shows a file that grew while it was read.
	n, err := io.Copy(h, io.NewSectionReader(f, 0, contentFingerprintMaxBytes+1))
	if err != nil || n > contentFingerprintMaxBytes {
		return ""
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// StampContentFingerprint records the detection-time content fingerprint on a
// content-reverifiable finding so the Re-check / sweep can later distinguish a
// superseded-heuristic false positive from a file edited after detection.
// A producer that analyzed an already-open snapshot may supply its exact hash;
// retain that fingerprint instead of reopening a path that may now name
// different content. No-op for non-content findings or findings without a path.
func StampContentFingerprint(f *alert.Finding) {
	if f == nil || f.FilePath == "" || !IsContentReverifiable(f.Check) {
		return
	}
	// A completed stamp can deliberately lack a digest for an oversized
	// or unreadable event. Its path may already name another file.
	if f.DetectLogic != "" {
		return
	}
	if f.ContentSHA256 == "" {
		f.ContentSHA256 = FileContentSHA256(f.FilePath)
	}
	f.DetectLogic = ContentDetectionVersion()
}
