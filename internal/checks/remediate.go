package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/safepath"
)

// quarantineMoveChecks are the findings whose manual fix, and whose
// full-scan quarantine, is a plain move of the named file into quarantine.
// The automatic responder's broader set lives in autoQuarantineChecks; the
// full-scan set must stay equal to this one (pinned by test).
var quarantineMoveChecks = map[string]bool{
	"webshell":               true,
	"new_webshell_file":      true,
	"obfuscated_php":         true,
	"suspicious_php_content": true,
	"new_php_in_languages":   true,
	"new_php_in_upgrade":     true,
	"phishing_page":          true,
	"phishing_directory":     true,
}

// eximMsgIDRegex validates Exim message ID format. Exim 4.96 and older use
// 6-6-2 ids; Exim 4.97 and newer use 6-11-4 ids.
var eximMsgIDRegex = regexp.MustCompile(`^[0-9A-Za-z]{6}-(?:[0-9A-Za-z]{6}-[0-9A-Za-z]{2}|[0-9A-Za-z]{11}-[0-9A-Za-z]{4})$`)

// Allowed roots for each fix action. Declared as vars (not consts) so tests
// can redirect remediation under t.TempDir() without writing to real /home,
// /tmp, or /var/spool. Production must not mutate these at runtime.
// A nil list means "the platform's account roots" (plus, for quarantine,
// the temp trees in quarantineExtraRoots); see effectiveFixRoots.
var (
	fixPermissionsAllowedRoots []string
	fixQuarantineAllowedRoots  []string
	fixHtaccessAllowedRoots    []string
	eximSpoolDirs              = []string{"/var/spool/exim/input", "/var/spool/exim4/input"}
)

// eximSpoolMessageDirs lists where Exim may keep a message's -H and -D
// files: with split_spool_directory (the cPanel default) the input/
// subdirectory named after the sixth character of the message ID, otherwise
// input/ itself.
func eximSpoolMessageDirs(msgID string) []string {
	var dirs []string
	for _, root := range eximSpoolDirs {
		if len(msgID) > 5 {
			dirs = append(dirs, filepath.Join(root, msgID[5:6]))
		}
		dirs = append(dirs, root)
	}
	return dirs
}

// chmodFunc performs the permission change for fixPermissions on the pinned
// descriptor. It is a var so tests can simulate failures (e.g. a read-only
// mount returning EROFS) without an actual read-only filesystem, and assert an
// already-compliant file is never chmodded.
var chmodFunc = (*os.File).Chmod

// RemediationResult describes the outcome of a fix action.
type RemediationResult struct {
	Success     bool   `json:"success"`
	Action      string `json:"action"`      // human-readable description of what was done
	Description string `json:"description"` // what fix was applied
	Error       string `json:"error,omitempty"`
	// Refused distinguishes an unchanged, ineligible target from an I/O failure.
	Refused bool `json:"-"`
	// A cancelled automatic response releases its reservation.
	suppressed bool
	// A concurrent edit can interrupt replacement after the file was touched.
	// Keep the recovery warning without charging a host failure.
	outside bool
	// RemediationStatus lets a caller that supports more than one successful
	// disposition distinguish an in-place clean from whole-file quarantine.
	// It is transport metadata, not part of the generic remediation API.
	RemediationStatus string `json:"-"`
	// Reverted marks a virtual patch that had to be written again because
	// something removed or damaged CSM's earlier block -- typically a backup
	// plugin rewriting the .htaccess it owns.
	Reverted bool `json:"reverted,omitempty"`
}

// FixDescription returns a human-readable description of what the fix will do
// for a given check type and file path. Returns empty string if no fix is available.
func FixDescription(checkType, message string, filePath ...string) string {
	path := selectFindingPath(message, filePath...)
	if isHtaccessHardenedFinding(checkType) {
		if path != "" {
			return fmt.Sprintf("Remove malicious directives from %s", path)
		}
		return ""
	}

	if quarantineMoveChecks[checkType] {
		if path != "" {
			return fmt.Sprintf("Quarantine %s to /opt/csm/quarantine/", path)
		}
		return ""
	}

	switch checkType {
	case "world_writable_php", "group_writable_php":
		if path != "" {
			return fmt.Sprintf("Set permissions to 644 on %s", path)
		}
	case "backdoor_binary", "new_executable_in_config":
		if path != "" {
			return fmt.Sprintf("Kill process and quarantine %s", path)
		}
	case "suspicious_crontab":
		if path != "" {
			return fmt.Sprintf("Quarantine and truncate crontab %s", path)
		}
		return "Quarantine and truncate crontab"
	case "htaccess_injection", "htaccess_injection_realtime", "htaccess_handler_abuse":
		if path != "" {
			return fmt.Sprintf("Remove malicious directives from %s", path)
		}
	case "shell_startup_backdoor":
		if path != "" {
			return fmt.Sprintf("Remove backdoor loader lines from %s", path)
		}
	case "email_phishing_content":
		msgID := extractEximMsgID(message)
		if msgID != "" {
			return fmt.Sprintf("Quarantine Exim spool message %s", msgID)
		}
	}
	return ""
}

// HasFix returns true if the check type has a known automated fix.
func HasFix(checkType string) bool {
	if isHtaccessHardenedFinding(checkType) || quarantineMoveChecks[checkType] {
		return true
	}
	fixableChecks := map[string]bool{
		"world_writable_php":          true,
		"group_writable_php":          true,
		"backdoor_binary":             true,
		"new_executable_in_config":    true,
		"htaccess_injection":          true,
		"htaccess_injection_realtime": true,
		"htaccess_handler_abuse":      true,
		"email_phishing_content":      true,
		"suspicious_crontab":          true,
		"shell_startup_backdoor":      true,
	}
	return fixableChecks[checkType]
}

// ApplyFix is the fix an operator started. A file outside the fix roots
// needs s to select its discovered site.
func (s SiteTarget) ApplyFix(ctx context.Context, checkType, message, details string, filePath ...string) RemediationResult {
	if err := ctx.Err(); err != nil {
		return RemediationResult{Error: err.Error()}
	}
	path := selectFindingPath(message, filePath...)
	if isHtaccessHardenedFinding(checkType) {
		// CleanHtaccessFile re-runs the full detector registry, so a single
		// action removes every malicious directive the audit found.
		return s.CleanHtaccessFile(path)
	}

	if quarantineMoveChecks[checkType] {
		return s.fixQuarantine(path)
	}

	switch checkType {
	case "world_writable_php", "group_writable_php":
		result, _ := s.fixPermissions(path, checkType)
		return result
	case "backdoor_binary", "new_executable_in_config":
		return s.fixKillAndQuarantine(ctx, path, details)
	case "htaccess_injection", "htaccess_injection_realtime":
		return s.fixHtaccess(path)
	case "email_phishing_content":
		return fixQuarantineSpoolMessage(message)
	case "suspicious_crontab":
		return fixSuspiciousCrontab(path)
	case "shell_startup_backdoor":
		return cleanShellLoaderFile(path)
	default:
		return RemediationResult{Error: fmt.Sprintf("no automated fix available for check type '%s'", checkType)}
	}
}

// fixError reports a fix that stopped with err, which may be a refusal.
func fixError(err error) RemediationResult {
	return RemediationResult{Refused: errors.Is(err, errFileResponseRefused), Error: err.Error()}
}

// fixPermissions sets file permissions to 0644. checkType selects which write
// bit is the dangerous one: world-writable (0002) for world_writable_php,
// group-writable (0020) for group_writable_php.
//
// If the file no longer carries that bit -- because an operator already fixed
// it by hand, or it changed since the scan -- the finding is treated as
// already resolved and no chmod is attempted. This is the path an operator
// hits when they manually correct perms and then click "Apply automated fix":
// rather than erroring, the finding clears.
//
// It also returns the mode it replaced, or 0 when it changed nothing.
func (s SiteTarget) fixPermissions(path, checkType string) (RemediationResult, os.FileMode) {
	return s.fixPermissionsIf(path, checkType, nil, nil)
}

// preview runs once the change is known to be needed and possible. It returns
// true to stop there.
func (s SiteTarget) fixPermissionsIf(path, checkType string, mayChange func(string) bool, preview func(path string, mode os.FileMode) bool) (RemediationResult, os.FileMode) {
	if path == "" {
		return RemediationResult{Error: "could not extract file path from finding"}, 0
	}

	path, info, pin, err := s.resolve(path, effectiveFixRoots(fixPermissionsAllowedRoots))
	if err != nil {
		return fixError(err), 0
	}
	defer pin.close()
	target, err := pin.open(path, info)
	if err != nil {
		return RemediationResult{
			Refused: errors.Is(fileResponseSourceError(err), errFileResponseRefused),
			Error:   fmt.Sprintf("cannot open %s: %v", path, err),
		}, 0
	}
	defer target.Close()

	if mayChange != nil && !mayChange(path) {
		return fixError(refuseFileResponse(errFileResponseSuppressed)), 0
	}
	oldMode := target.Info.Mode().Perm()
	dangerBit, label := os.FileMode(0002), "world-writable"
	if checkType == "group_writable_php" {
		dangerBit, label = 0020, "group-writable"
	}
	if oldMode&dangerBit == 0 {
		return RemediationResult{
			Success:     true,
			Action:      fmt.Sprintf("verified %s: no longer %s (mode %o)", path, label, oldMode),
			Description: fmt.Sprintf("File is already not %s; no change needed", label),
		}, 0
	}
	if pin != nil && pin.readOnly(path) {
		return siteReadOnly, 0
	}
	if err := target.checkInPlaceWrite(oldMode); err != nil {
		return RemediationResult{Refused: true, Error: fmt.Sprintf("%v. Nothing was changed", err)}, 0
	}
	if preview != nil && preview(path, oldMode) {
		return fixError(errResponsePreview), 0
	}

	// #nosec G302 -- Intentional: this is the remediation that sets the
	// canonical "safe web content" mode on a user file after we flagged
	// the file as having dangerous perms (e.g. 0777). 0644 is what the
	// webserver needs to serve static content as the file owner.
	if err := chmodFunc(target.File, 0644); err != nil {
		if errors.Is(err, syscall.EROFS) {
			return RemediationResult{Refused: true, Error: fmt.Sprintf(
				"cannot fix %s: the file is on a read-only mount (e.g. a backup snapshot or bind mount), not the live site. Dismiss or suppress this finding instead.",
				path)}, 0
		}
		return RemediationResult{Error: fmt.Sprintf("chmod failed: %v", err)}, 0
	}
	if err := target.checkInPlaceWrite(0o644); err != nil {
		return RemediationResult{Error: fmt.Sprintf("changed the checked file from %o to 644, but %v. Check the file at that path", oldMode, err)}, oldMode
	}

	return RemediationResult{
		Success:     true,
		Action:      fmt.Sprintf("chmod 644 %s", path),
		Description: fmt.Sprintf("Changed permissions from %o to 644", oldMode),
	}, oldMode
}

// fixQuarantine moves a file or directory to quarantine.
func (s SiteTarget) fixQuarantine(path string) RemediationResult {
	if path == "" {
		return RemediationResult{Error: "could not extract file path from finding"}
	}

	path, info, pin, err := s.resolve(path, effectiveFixRoots(fixQuarantineAllowedRoots, quarantineExtraRoots...))
	if err != nil {
		return fixError(err)
	}
	defer pin.close()
	if pin.readOnly(path) {
		return pin.readOnlyRefusal()
	}
	return quarantineChosenTarget(path, info, pin)
}

// quarantineChosenTarget moves what an operator chose, with the content it has
// now, at any size. The copy has every byte of a sparse file, so a file that
// cannot fit is not even read.
func quarantineChosenTarget(path string, info os.FileInfo, pin *sitePin) RemediationResult {
	if !info.Mode().IsRegular() {
		return quarantineVerifiedTarget(path, info, pin, "")
	}
	if free, err := quarantineFreeSpace(quarantineDir); err == nil && info.Size() > 0 && uint64(info.Size()) > free { // #nosec G115 -- the size is positive.
		return RemediationResult{Error: fmt.Sprintf("not enough free space to quarantine the file: it has %d MiB, and %s has %d MiB free. The file was not moved", info.Size()>>20, quarantineDir, free>>20)}
	}
	target, err := pin.open(path, info)
	if err != nil {
		return fixError(fileResponseSourceError(err))
	}
	scanned, err := readFileIdentity(target.File, info, nil)
	target.Close()
	if err != nil {
		return fixError(err)
	}
	return quarantineVerifiedTarget(path, info, pin, scanned)
}

// quarantineVerifiedTarget quarantines the exact object admitted by the
// caller's boundary check. Regular-file quarantine reopens the path and
// verifies this identity before copying or unlinking it. A file in a
// discovered site is taken from the directory pin holds.
func quarantineVerifiedTarget(path string, info os.FileInfo, pin *sitePin, scanned string) RemediationResult {
	qPath := newQuarantinePath(quarantineDir, path)
	var quarantineWarning string

	meta := quarantineMetadata(path, info, "Fixed via CSM Web UI")
	meta.Site = pin.binding()
	move := quarantineTargetFn
	if pin != nil {
		move = pin.move
	}
	err := quarantineTargetWith(path, qPath, info, meta, func(path, qPath string, info os.FileInfo, data []byte) error {
		return move(path, qPath, info, data, scanned)
	})
	if err != nil {
		var completed bool
		quarantineWarning, completed = completedQuarantineWarning(err)
		if !completed {
			result := fixError(err)
			// The automatic responses count this error as a refusal even when
			// a recovery copy stays. An operator must hear about the copy.
			if _, statErr := os.Lstat(qPath); !errors.Is(statErr, os.ErrNotExist) {
				result.Refused = false
			}
			return result
		}
		if quarantineKeepsFindingOpen(err) {
			return RemediationResult{Action: fmt.Sprintf("quarantined %s -> %s", path, qPath), Error: err.Error()}
		}
	}

	description := fmt.Sprintf("Moved to quarantine: %s", qPath)
	if quarantineWarning != "" {
		description += ". Warning: " + quarantineWarning
	}
	return RemediationResult{
		Success:     true,
		Action:      fmt.Sprintf("quarantined %s -> %s", path, qPath),
		Description: description,
	}
}

// fixKillAndQuarantine kills any process using the file, then quarantines it.
func (s SiteTarget) fixKillAndQuarantine(ctx context.Context, path, details string) RemediationResult {
	if path == "" {
		return RemediationResult{Error: "could not extract file path from finding"}
	}
	resolvedPath, target, pin, err := s.resolve(path, effectiveFixRoots(fixQuarantineAllowedRoots, quarantineExtraRoots...))
	if err != nil {
		return fixError(err)
	}
	defer pin.close()
	path = resolvedPath

	// Try to extract and kill PID from details
	pid := extractPID(details)
	killed := false
	var signalErr error
	if pidInt, ok := parseProcessPID(pid); ok {
		pid = strconv.Itoa(pidInt)
		signalErr = signalProcess(ctx, pidInt, syscall.SIGKILL, func() error {
			uid := getProcessUID(pid)
			if uid == "0" || uid == "" || !processUsesFileIdentity(pidInt, target) {
				return errProcessNotEligible
			}
			return nil
		})
		recordKillAction(nil, pid, path, signalErr)
		killed = signalErr == nil
		if errors.Is(signalErr, errProcessNotEligible) || errors.Is(signalErr, os.ErrProcessDone) {
			signalErr = nil
		}
	}
	if err := ctx.Err(); err != nil && !killed {
		return RemediationResult{Error: err.Error()}
	}

	var result RemediationResult
	if pin.readOnly(path) {
		refusal := pin.readOnlyRefusal()
		if !killed {
			if signalErr != nil {
				refusal.Error += " The process was not stopped: " + signalErr.Error()
			}
			return refusal
		}
		result.Error = "The process was stopped, but the file is still there. " + strings.TrimSuffix(refusal.Error, " Nothing was changed.")
	} else {
		// Quarantine the same object used for the process decision. If the path was
		// replaced after validation, the pinned-identity quarantine refuses it.
		// The file is read only now, so its size cannot delay the signal.
		result = quarantineChosenTarget(path, target, pin)
	}
	// A refusal promises that nothing happened.
	result.Refused = result.Refused && signalErr == nil && !killed
	if signalErr != nil {
		result.Success = false
		if result.Error != "" {
			result.Error += "; "
		}
		result.Error += "process was not stopped: " + signalErr.Error()
	}
	if killed {
		switch {
		case result.Success:
			result.Action = fmt.Sprintf("killed PID %s and %s", pid, result.Action)
			result.Description = "Process killed and file quarantined"
		case result.Action != "":
			// The file did move; only its original path is unclear.
			result.Action = fmt.Sprintf("killed PID %s and %s", pid, result.Action)
			result.Description = "Process killed and file quarantined. Check the original path"
		default:
			result.Action = fmt.Sprintf("killed PID %s; quarantine failed", pid)
			result.Description = "Process killed, but the file was not quarantined"
		}
	}
	return result
}

// fixHtaccess removes malicious directives from an .htaccess file while
// preserving comments and known-safe directives (e.g., Wordfence, LiteSpeed).
func (s SiteTarget) fixHtaccess(path string) (result RemediationResult) {
	audit := newCleanAction(path)
	defer func() { audit.finish(result.Error) }()
	if path == "" {
		return RemediationResult{Error: "could not extract file path"}
	}
	if filepath.Base(path) != ".htaccess" {
		return RemediationResult{Refused: true, Error: "automated .htaccess remediation only applies to .htaccess files"}
	}
	path, info, pin, err := s.resolve(path, effectiveFixRoots(fixHtaccessAllowedRoots))
	if err != nil {
		return fixError(err)
	}
	defer pin.close()
	// Same pinned-inode read and atomic replace as CleanHtaccessFile: the
	// directory belongs to the account, so nothing here may follow a path
	// the owner can redirect between the check and the write.
	target, err := pin.open(path, info)
	if err != nil {
		return RemediationResult{Refused: errors.Is(fileResponseSourceError(err), errFileResponseRefused), Error: fmt.Sprintf("cannot open: %v", err)}
	}
	defer target.Close()
	audit.rec.Result = actionlog.Failed
	data, ok, err := readHtaccessFileBounded(target.File)
	if err != nil {
		return RemediationResult{Error: fmt.Sprintf("cannot read: %v", err)}
	}
	if !ok {
		audit.rec.Result = actionlog.Refused
		return RemediationResult{Refused: true, Error: ".htaccess too large to clean automatically"}
	}

	audit.capture(target, data)
	audit.rec.Result = actionlog.Refused
	_, ranges := AuditHtaccessContent(path, data)
	removed := len(ranges)
	cleaned := applyRangeRemoval(data, ranges)

	if removed == 0 {
		return RemediationResult{Refused: true, Error: "no malicious directives found to remove"}
	}
	if pin.readOnly(path) {
		return pin.readOnlyRefusal()
	}

	backupPath := newQuarantinePath(htaccessBackupDirRoot, path)
	meta := quarantineMetadata(path, target.Info, "Pre-clean .htaccess backup")
	meta.Site = pin.binding()
	audit.rec.Result = actionlog.Failed
	audit.rec.Reason = meta.Reason
	if err := storeQuarantineBackup(backupPath, data, meta, 0600); err != nil {
		return RemediationResult{Error: fmt.Sprintf("cannot create durable backup: %v", err)}
	}
	if pin != nil {
		target.original = data
	}
	if err := audit.replace(target, cleaned, backupPath); err != nil {
		return RemediationResult{Error: fmt.Sprintf("write failed; backup retained at %s: %v", backupPath, err)}
	}
	return RemediationResult{
		Success:     true,
		Action:      fmt.Sprintf("removed %d malicious directive(s) from %s", removed, path),
		Description: fmt.Sprintf("Cleaned .htaccess: removed %d line(s) (backup: %s)", removed, backupPath),
	}
}

// extractFilePathFromMessage extracts a file path from a finding message.
// Handles patterns like "World-writable PHP file: /path/to/file"
// and "Webshell found: /path/to/file"
func extractFilePathFromMessage(message string) string {
	return findingPathInMessage(message, " ,\n)")
}

// findingPathInMessage returns the first absolute path in a finding message
// when it lies under an account or temp root. A root that only appears inside
// a longer path names a different file, so that gives "". The path ends at
// the first terminator byte; a name holding one is cut short, which is why
// callers prefer Finding.FilePath.
func findingPathInMessage(message, terminators string) string {
	start := -1
	for i := 0; i < len(message); i++ {
		if message[i] == '/' && (i == 0 || strings.IndexByte(" \t\n(=\"'", message[i-1]) >= 0) {
			start = i
			break
		}
	}
	if start < 0 {
		return ""
	}
	rest := message[start:]
	for _, prefix := range accountRootPrefixes("/var/tmp/", "/dev/shm/", "/tmp/") {
		if strings.HasPrefix(rest, prefix) {
			if end := strings.IndexAny(rest, terminators); end >= 0 {
				return rest[:end]
			}
			return rest
		}
	}
	return ""
}

func selectFindingPath(message string, filePath ...string) string {
	if len(filePath) > 0 {
		path := filePath[0]
		if strings.TrimSpace(path) != "" {
			return path
		}
	}
	return extractFilePathFromMessage(message)
}

func resolveExistingFixPath(path string, allowedRoots []string) (string, os.FileInfo, error) {
	cleanPath, err := sanitizeFixPath(path, allowedRoots)
	if err != nil {
		return "", nil, err
	}

	info, err := osFS.Lstat(cleanPath)
	if err != nil {
		return "", nil, fmt.Errorf("file not found: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", nil, refuseFileResponse(fmt.Errorf("symlinked paths are not eligible for automated remediation: %s", cleanPath))
	}

	resolved, err := filepath.EvalSymlinks(cleanPath)
	if err != nil {
		return "", nil, fmt.Errorf("cannot resolve path: %w", err)
	}
	resolved, err = sanitizeFixPath(resolved, allowedRoots)
	if err != nil {
		return "", nil, err
	}
	if accountRoot := RemediationAccountBoundary(cleanPath); accountRoot != "" && !isPathWithinOrEqual(resolved, accountRoot) {
		return "", nil, refuseFileResponse(fmt.Errorf("resolved path escapes account boundary: %s", resolved))
	}

	resolvedInfo, err := osFS.Lstat(resolved)
	if err != nil {
		return "", nil, fmt.Errorf("file not found: %w", err)
	}
	if resolvedInfo.Mode()&os.ModeSymlink != 0 {
		return "", nil, refuseFileResponse(fmt.Errorf("symlinked paths are not eligible for automated remediation: %s", resolved))
	}

	fixAfterPathResolved(resolved)
	return resolved, resolvedInfo, nil
}

// fixAfterPathResolved lets a test act as the account owner right after the
// path check, where a real swap would have to win a race.
var fixAfterPathResolved = func(string) {}

// openFixTarget pins the file resolveExistingFixPath admitted. Another inode
// at that name means the owner swapped it after the check.
func openFixTarget(path string, expected os.FileInfo) (*cleanTarget, error) {
	return openFixTargetFlags(path, expected, os.O_RDONLY)
}

func openFixTargetFlags(path string, expected os.FileInfo, flags int) (*cleanTarget, error) {
	target, err := openCleanTargetFlags(path, flags)
	return requireFixTarget(target, err, expected)
}

func requireFixTarget(target *cleanTarget, err error, expected os.FileInfo) (*cleanTarget, error) {
	if err != nil {
		return nil, err
	}
	if !sameFileIdentity(target.Info, expected) {
		target.Close()
		return nil, refuseFileResponse(errors.New("file changed during remediation"))
	}
	return target, nil
}

func refuseJailTarget(path string) error {
	if fileResponseInJail(path) {
		return refuseFileResponse(fmt.Errorf("file path is inside a jailed-shell mount: %s", path))
	}
	return nil
}

var errOutsideFixRoots = errors.New("file path is outside the allowed remediation roots")

func sanitizeFixPath(path string, allowedRoots []string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", refuseFileResponse(errors.New("file path is required"))
	}
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		return "", refuseFileResponse(errors.New("file path must be absolute"))
	}
	if err := refuseJailTarget(path); err != nil {
		return "", err
	}
	for _, root := range allowedRoots {
		if fixTargetDepthBelow(path, root) >= fixTargetMinDepth(root) {
			return path, nil
		}
	}
	return "", refuseFileResponse(fmt.Errorf("%w: %s", errOutsideFixRoots, path))
}

// fixTargetDepthBelow returns how many path components path lies below
// root, or 0 when path is root itself or not under it.
func fixTargetDepthBelow(path, root string) int {
	cleanRoot := filepath.Clean(root)
	if !strings.HasPrefix(path, cleanRoot+string(filepath.Separator)) {
		return 0
	}
	rel := strings.TrimPrefix(path, cleanRoot+string(filepath.Separator))
	return strings.Count(rel, string(filepath.Separator)) + 1
}

// fixTargetMinDepth is how far below a remediation root a target must lie.
// A root itself is never a target, and under /home neither is an account's
// home directory: quarantining or chmod-ing either takes a whole tree away.
func fixTargetMinDepth(root string) int {
	if potentialAccountRoot(accountHomeRoots(), filepath.Clean(root)) {
		return 2
	}
	return 1
}

func isPathWithinOrEqual(path, base string) bool {
	return safepath.Within(path, base)
}

func homeAccountRoot(path string) string {
	root, account, ok := accountRootOf(path)
	if !ok {
		return ""
	}
	return filepath.Join(root, account)
}

// extractEximMsgID extracts an Exim message ID from a finding message.
// Matches the pattern "(message: XXXXXX-XXXXXX-XX)" used by emailscan.go.
func extractEximMsgID(message string) string {
	prefix := "(message: "
	// Sender text can contain the same marker. The target is always the
	// final suffix of the finding, never an earlier occurrence.
	idx := strings.LastIndex(message, prefix)
	if idx < 0 {
		return ""
	}
	// Redaction may have consumed the real suffix of a stored finding.
	// Such a message cannot prove a target, even if an earlier marker remains.
	rest, ok := strings.CutSuffix(message[idx+len(prefix):], ")")
	if !ok {
		return ""
	}
	return strings.TrimSpace(rest)
}

// QuarantinedSpoolFile returns the Exim spool directory and file suffix (-H
// or -D) of a quarantined spool file. It accepts only what the spool Fix
// records: a valid message ID, one of that ID's spool directories, and the
// message's header or body file in it.
func QuarantinedSpoolFile(meta QuarantineMeta) (dir, suffix string, err error) {
	if !eximMsgIDRegex.MatchString(meta.MessageID) {
		return "", "", fmt.Errorf("quarantined spool file has an invalid Exim message ID")
	}
	dir = filepath.Clean(meta.SpoolDir)
	if !slices.Contains(eximSpoolMessageDirs(meta.MessageID), dir) {
		return "", "", fmt.Errorf("quarantined spool file is not from an Exim spool directory")
	}
	for _, s := range []string{"-D", "-H"} {
		if filepath.Clean(meta.OriginalPath) == filepath.Join(dir, meta.MessageID+s) {
			return dir, s, nil
		}
	}
	return "", "", fmt.Errorf("quarantined spool file is not the message's header or body")
}

// fixQuarantineSpoolMessage moves Exim spool files (-H header and -D body)
// for a message ID into quarantine.
func fixQuarantineSpoolMessage(message string) RemediationResult {
	msgID := extractEximMsgID(message)
	if msgID == "" {
		return RemediationResult{Error: "could not extract Exim message ID from finding"}
	}
	// Validate Exim message ID format to prevent path traversal
	if !eximMsgIDRegex.MatchString(msgID) {
		return RemediationResult{Error: fmt.Sprintf("invalid Exim message ID format: %s", msgID)}
	}

	var spoolDir string
	for _, dir := range eximSpoolMessageDirs(msgID) {
		if _, err := osFS.Stat(filepath.Join(dir, msgID+"-H")); err == nil {
			spoolDir = dir
			break
		}
	}
	if spoolDir == "" {
		return RemediationResult{Error: fmt.Sprintf("spool message %s not found (already delivered or removed)", msgID)}
	}

	base := newQuarantinePath(quarantineDir, "exim_"+msgID)
	moved := 0
	for _, suffix := range []string{"-H", "-D"} {
		src := filepath.Join(spoolDir, msgID+suffix)
		info, err := os.Lstat(src)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return RemediationResult{Error: fmt.Sprintf("cannot inspect spool file after quarantining %d files: %v", moved, err)}
		}
		meta := quarantineMetadata(src, info, "Phishing email quarantined via CSM Web UI")
		meta.MessageID, meta.SpoolDir = msgID, spoolDir
		dst := base + suffix
		if err := quarantineTarget(src, dst, info, meta); err != nil {
			return RemediationResult{Error: fmt.Sprintf("spool quarantine stopped after %d files; inspect recovery copies under %s: %v", moved, quarantineDir, err)}
		}
		moved++
	}
	if moved == 0 {
		return RemediationResult{Error: fmt.Sprintf("no spool files found for message %s", msgID)}
	}

	return RemediationResult{
		Success:     true,
		Action:      fmt.Sprintf("quarantined spool message %s (%d files)", msgID, moved),
		Description: fmt.Sprintf("Exim spool files moved to quarantine for message %s", msgID),
	}
}
