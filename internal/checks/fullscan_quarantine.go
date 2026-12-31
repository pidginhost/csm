package checks

import (
	"fmt"
	"os"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
)

// eligibleFullScanChecks is the set of check types that map to a pure file
// quarantine (fixQuarantine) in ApplyFix, and the YARA match, which must also
// pass the bar of the automatic response. These are the only checks eligible
// for full-scan --quarantine remediation.
//
// Explicitly excluded:
//   - backdoor_binary, new_executable_in_config → fixKillAndQuarantine (process kill forbidden)
//   - htaccess_* → file edit, not a move
//   - email_phishing_content → Exim spool, not a regular file
//   - suspicious_crontab → crontab truncate, not a pure file move
//   - world_writable_php, group_writable_php → chmod, not a move
var eligibleFullScanChecks = map[string]bool{
	"webshell":               true,
	"new_webshell_file":      true,
	"obfuscated_php":         true,
	"suspicious_php_content": true,
	"new_php_in_languages":   true,
	"new_php_in_upgrade":     true,
	"phishing_page":          true,
	"phishing_directory":     true,
	"yara_match_scheduled":   true,
}

const changedSinceScan = "The file changed after detection. Check the file, then scan again"

// errChangedSinceScan marks a refusal because of the content of the file.
var errChangedSinceScan = fmt.Errorf("%s", changedSinceScan)

// QuarantineFindingFile quarantines the file a malware/webshell finding points
// at, for the full-scan --quarantine path. It deliberately covers ONLY the pure
// file-quarantine check set — it never kills processes, cleans databases, or
// touches the firewall. Returns eligible=false for any finding that is not a
// quarantinable malware/webshell FILE finding (caller marks those
// "left_for_review").
//
// The job runs unattended, so it gets the same bar the scheduled auto-response
// applies: only a Critical finding (two converging indicators) may act, only on
// a regular file that is not a symlink, never on a whole directory, and a
// WordPress core, plugin or theme file is cleaned in place rather than moved,
// because moving it takes the site down while only the injected code had to go.
//
// With s it can also clean a file in a found site, or move it out.
func (s SiteTarget) QuarantineFindingFile(f alert.Finding) (RemediationResult, bool) {
	if !eligibleFullScanChecks[f.Check] || f.FilePath == "" || f.Severity != alert.Critical {
		return RemediationResult{}, false
	}
	if yaraMatchChecks[f.Check] && !f.RuleMayQuarantine {
		return RemediationResult{}, false
	}
	info, err := osFS.Lstat(f.FilePath)
	if err != nil || !info.Mode().IsRegular() {
		return RemediationResult{}, false
	}
	if f.ScanQuarantineRefusal != "" {
		return RemediationResult{Refused: true, Error: f.ScanQuarantineRefusal}, true
	}
	if cleanedBeforeAdmission(f, f.FilePath, info) {
		return RemediationResult{}, false
	}
	roots := effectiveFixRoots(fixQuarantineAllowedRoots, quarantineExtraRoots...)
	s.scan = true
	pin, site, err := s.permit(f.FilePath, roots)
	if err != nil {
		return fixError(err), true
	}
	defer pin.close()
	// Both the clean and the move copy the file first.
	if pin.readOnly(f.FilePath) {
		return pin.readOnlyRefusal(), true
	}
	content, scanned, err := readJudgedContent(f.FilePath, info)
	if err != nil {
		return fixError(err), true
	}
	if cleanedSinceScan(f, f.FilePath, info, content) {
		return RemediationResult{}, false
	}
	if yaraMatchChecks[f.Check] {
		// Too large to compare with what the scan judged.
		if scanned == "" {
			return RemediationResult{}, false
		}
		if !yaraScannedContent(f, content, scanned) {
			return RemediationResult{Refused: true, Error: changedSinceScan}, true
		}
		if !realtimeMatchAt(f, f.FilePath, content, info) {
			return RemediationResult{}, false
		}
	}
	// The package lookup may take time. Verify the file after it returns.
	shouldClean := ShouldCleanInsteadOfQuarantine(f.FilePath)
	if yaraMatchChecks[f.Check] && !yaraCurrentTarget(f, info) {
		return RemediationResult{Refused: true, Error: changedSinceScan}, true
	}
	// Only a file outside the fix roots has a site here.
	if site != nil && f.ScanFileIdentity != "" {
		// Refresh the times for the recovery record. Compare the digest on
		// the descriptor used for the move or the bytes used for the clean.
		if pin != nil {
			info, err = pin.currentFile(f.FilePath, info)
			if err != nil {
				return fixError(err), true
			}
		}
		scanned = f.ScanFileIdentity
		if prefix := scanIdentityPrefix(info); prefix == "" || !strings.HasPrefix(f.ScanFileIdentity, prefix) {
			return RemediationResult{Refused: true, Error: changedSinceScan}, true
		}
	}
	outsideSite := pin == nil
	if outsideSite {
		pin, err = pinYARAResponse(nil, f, shouldClean)
		if err != nil {
			return fixError(err), true
		}
		defer pin.close()
	}
	var clean CleanResult
	if shouldClean {
		clean = cleanInfectedFileAt(f.FilePath, info, site, pin, scanned, nil)
		switch {
		case clean.WholeFile:
			// A clean would leave a stub. Quarantine the whole file below.
		case clean.Cleaned:
			return RemediationResult{
				Success:           true,
				Action:            fmt.Sprintf("cleaned %s in place", f.FilePath),
				Description:       fmt.Sprintf("Removed: %s (backup: %s)", strings.Join(clean.Removals, "; "), clean.BackupPath) + clean.warning,
				RemediationStatus: "cleaned",
			}, true
		case site != nil && clean.Refused && clean.BackupPath == "":
			return RemediationResult{Refused: true, Error: clean.Error}, true
		case clean.Refused || clean.Error == "":
			// Nothing the cleaner recognises: a core file with no removable
			// injection is an operator decision, not a move.
			return RemediationResult{}, false
		default:
			// Moving a WordPress core, plugin or theme file after the safer
			// clean failed defeats this branch's purpose and can take the site
			// down. Leave the file in place and report the failed remediation.
			return RemediationResult{Error: fmt.Sprintf("cleaning %s in place: %s", f.FilePath, clean.Error)}, true
		}
	}
	// Keep the manual boundary checks, but never substitute an alias or
	// a fresh identity for the file judged above.
	path := f.FilePath
	if outsideSite {
		resolved, _, resolveErr := resolveExistingFixPath(path, roots)
		if resolveErr != nil {
			return RemediationResult{Error: resolveErr.Error()}, true
		}
		if resolved != path {
			return RemediationResult{}, false
		}
	}
	if clean.WholeFile {
		return quarantineWholeFile(path, clean, pin), true
	}
	return quarantineVerifiedTarget(path, info, pin, scanned), true
}

// The cleaner's refusal describes bytes it read earlier, not whatever now
// occupies the pathname. Retain that evidence through the quarantine lease.
func quarantineWholeFile(path string, clean CleanResult, pin *sitePin) RemediationResult {
	qPath := newQuarantinePath(quarantineDir, path)
	meta := quarantineMetadata(path, clean.wholeFileInfo, "Whole-file malware")
	scanned := contentIdentity(clean.wholeFileInfo, hashBytes(clean.wholeFileContent))
	meta.Site = pin.binding()
	err := quarantineTargetWith(path, qPath, clean.wholeFileInfo, meta, func(path, qPath string, info os.FileInfo, data []byte) error {
		if pin != nil {
			return pin.moveScanned(path, qPath, info, data, clean.wholeFileContent, scanned)
		}
		return quarantineFileVersionedTOCTOUSafeFD(path, qPath, info, data, -1, clean.wholeFileContent, scanned)
	})
	warning := ""
	if err != nil {
		var completed bool
		warning, completed = completedQuarantineWarning(err)
		if !completed {
			return RemediationResult{Error: err.Error()}
		}
		if quarantineKeepsFindingOpen(err) {
			return RemediationResult{Action: fmt.Sprintf("quarantined %s", path), Error: err.Error()}
		}
	}
	description := fmt.Sprintf("Moved to quarantine: %s", qPath)
	if warning != "" {
		description += ". Warning: " + warning
	}
	return RemediationResult{Success: true, Action: fmt.Sprintf("quarantined %s", path), Description: description}
}
