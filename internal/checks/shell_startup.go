package checks

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// shellStartupFiles are the per-account files a login or interactive shell
// runs. A line planted here executes as the account on every shell start.
var shellStartupFiles = []string{
	".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
	".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout",
}

var (
	// shellLoaderMarkerRE is the comment a known persistence installer puts
	// above its loader line, in startup files and crontabs alike.
	shellLoaderMarkerRE = regexp.MustCompile(`(?i)DO NOT REMOVE THIS LINE\. SEED PRNG`)
	shellLoaderDecodeRE = regexp.MustCompile(`\bbase64\s+(-d|-D|--decode)\b|\bopenssl\s+(enc\s+)?-(base64|a)\s+-d\b`)
	shellLoaderSinkRE   = regexp.MustCompile(`\|\s*(/\S*/)?(ba|z|da|k)?sh\b|\beval\b|\b(ba|z|da|k)?sh\s+-c\b|(\bsource|(^|[\s;&|])\.)\s+<\(`)
)

// shellLoaderHit is one logical line that loads a hidden command.
type shellLoaderHit struct {
	Line    int               // first physical line, 1-based
	Span    htaccessByteRange // the whole logical line, without its newline
	Decoded string            // the command a loader decodes; empty for the marker
}

// shellLoaderLines finds the persistence-loader lines in a shell startup
// file or crontab: the installer's marker comment, and any line that decodes
// an embedded base64 literal of readable text into a shell. Nothing else in
// the file is judged, so removing the hits leaves the owner's own lines.
func shellLoaderLines(content []byte) []shellLoaderHit {
	physical := splitHtaccessPhysicalByteLines(content)
	var hits []shellLoaderHit
	for i := 0; i < len(physical); i++ {
		first := i
		text := physical[i].text
		comment := strings.HasPrefix(strings.TrimSpace(text), "#")
		// The shell joins a line ending in an unescaped backslash with the
		// next one. A comment never continues, so it cannot hide a loader.
		for !comment && i+1 < len(physical) && endsInContinuation(physical[i].text) {
			text = text[:len(text)-1] + physical[i+1].text
			i++
		}
		hit := shellLoaderHit{Line: first + 1, Span: htaccessByteRange{Start: physical[first].start, End: physical[i].end}}
		switch {
		case shellLoaderMarkerRE.MatchString(text):
		case comment:
			continue
		default:
			if hit.Decoded = shellLoaderPayload(text); hit.Decoded == "" {
				continue
			}
		}
		hits = append(hits, hit)
	}
	return hits
}

func endsInContinuation(line string) bool {
	return (len(line)-len(strings.TrimRight(line, `\`)))%2 == 1
}

// shellLoaderPayload returns the text a line decodes into a shell, or "" when
// the line is not such a loader. Requiring readable decoded text keeps the
// match to commands and gives the finding its proof.
func shellLoaderPayload(line string) string {
	if !shellLoaderDecodeRE.MatchString(line) || !shellLoaderSinkRE.MatchString(line) {
		return ""
	}
	for _, blob := range crontabBase64BlobRE.FindAllString(line, crontabBase64BlobMaxCount) {
		decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(blob, "="))
		if err == nil && mostlyPrintable(decoded) {
			return string(decoded)
		}
	}
	return ""
}

func mostlyPrintable(data []byte) bool {
	printable := 0
	for _, c := range data {
		if (c >= 0x20 && c < 0x7f) || c == '\t' || c == '\n' || c == '\r' {
			printable++
		}
	}
	return len(data) > 0 && printable*10 >= len(data)*9
}

func shellLoaderRanges(hits []shellLoaderHit) []htaccessByteRange {
	ranges := make([]htaccessByteRange, 0, len(hits))
	for _, hit := range hits {
		ranges = append(ranges, hit.Span)
	}
	return ranges
}

func shellLoaderDetails(hits []shellLoaderHit) string {
	lines := make([]string, 0, len(hits))
	for _, hit := range hits {
		if hit.Decoded == "" {
			lines = append(lines, fmt.Sprintf("line %d: persistence installer marker", hit.Line))
			continue
		}
		decoded := hit.Decoded
		if len(decoded) > 300 {
			decoded = decoded[:300] + "..."
		}
		lines = append(lines, fmt.Sprintf("line %d: decodes and runs %q", hit.Line, decoded))
	}
	return strings.Join(lines, "\n")
}

// CheckShellStartupFiles reports account shell startup files that carry a
// persistence loader.
func CheckShellStartupFiles(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
	homes, err := GetScanHomeDirs(ctx)
	if err != nil {
		return nil
	}
	var findings []alert.Finding
	for _, entry := range homes {
		if ctx.Err() != nil {
			break
		}
		home := scanHomeDirPath(entry)
		for _, name := range shellStartupFiles {
			path := filepath.Join(home, name)
			// The account owns this directory: never follow a link it planted.
			file, err := openTenantRegularFile(path)
			if err != nil {
				continue
			}
			content, ok, err := readHtaccessFileBounded(file)
			_ = file.Close()
			if err != nil || !ok {
				continue
			}
			hits := shellLoaderLines(content)
			if len(hits) == 0 {
				continue
			}
			findings = append(findings, alert.Finding{
				Severity:  alert.Critical,
				Check:     "shell_startup_backdoor",
				Message:   fmt.Sprintf("Backdoor loader in shell startup file: %s", path),
				Details:   shellLoaderDetails(hits),
				FilePath:  path,
				Timestamp: time.Now(),
			})
		}
	}
	return findings
}

// shellLoaderCleanRoots names the roots a loader clean of path must stay
// under: the cron spool for a user crontab, the account homes for a startup
// file. Any other file is not this cleaner's to edit.
func shellLoaderCleanRoots(path string) ([]string, bool) {
	clean := filepath.Clean(path)
	for _, root := range fixCrontabAllowedRoots {
		if filepath.Dir(clean) == filepath.Clean(root) {
			return fixCrontabAllowedRoots, true
		}
	}
	if slices.Contains(shellStartupFiles, filepath.Base(clean)) {
		return effectiveFixRoots(fixHtaccessAllowedRoots), true
	}
	return nil, false
}

// cleanShellLoaderFile removes only the loader lines from a shell startup
// file or user crontab. The original bytes are kept in quarantine first, and
// the file is replaced only while it is still the one that was read.
func cleanShellLoaderFile(path string, expected os.FileInfo) (result RemediationResult) {
	audit := newCleanAction(path)
	defer func() { audit.finish(result.Error) }()
	roots, ok := shellLoaderCleanRoots(path)
	if !ok {
		return RemediationResult{Refused: true, Error: "loader removal only applies to shell startup files and user crontabs"}
	}
	resolved, info, err := resolveExistingFixPath(path, roots)
	if err != nil {
		return RemediationResult{Refused: errors.Is(fileResponseSourceError(err), errFileResponseRefused), Error: err.Error()}
	}
	// The account owner controls this file, so it is pinned by inode and
	// replaced through a random name under the pinned parent directory.
	target, err := openFixTarget(resolved, info)
	if err != nil {
		return RemediationResult{Refused: errors.Is(fileResponseSourceError(err), errFileResponseRefused), Error: fmt.Sprintf("cannot open: %v", err)}
	}
	defer target.Close()
	if expected != nil && (!sameFileIdentity(expected, target.Info) || !sameContentShape(expected, target.Info)) {
		return RemediationResult{Refused: true, Error: "file changed before automatic cleaning"}
	}

	audit.rec.Result = actionlog.Failed
	original, ok, err := readHtaccessFileBounded(target.File)
	if err != nil {
		return RemediationResult{Error: fmt.Sprintf("cannot read: %v", err)}
	}
	audit.rec.Result = actionlog.Refused
	if !ok {
		return RemediationResult{Refused: true, Error: "file too large to clean automatically"}
	}
	audit.capture(target, original)
	hits := shellLoaderLines(original)
	if len(hits) == 0 {
		return RemediationResult{Refused: true, Error: "no loader lines found to remove"}
	}
	cleaned := applyRangeRemoval(original, shellLoaderRanges(hits))

	backupPath := newQuarantinePath(htaccessBackupDirRoot, resolved)
	meta := quarantineMetadata(resolved, target.Info, fmt.Sprintf("loader clean: %d lines removed (%d -> %d bytes)", len(hits), len(original), len(cleaned)))
	audit.rec.Result = actionlog.Failed
	audit.rec.Reason = meta.Reason
	if err := storeQuarantineBackup(backupPath, original, meta, 0600); err != nil {
		return RemediationResult{Error: fmt.Sprintf("writing durable backup: %v", err)}
	}
	if err := audit.replace(target, cleaned, backupPath); err != nil {
		return RemediationResult{Refused: errors.Is(err, errFileResponseRefused), Error: fmt.Sprintf("atomic replace: %v", err)}
	}
	return RemediationResult{
		Success:     true,
		Action:      fmt.Sprintf("removed %d loader line(s) from %s", len(hits), resolved),
		Description: fmt.Sprintf("Removed %d loader line(s), %d bytes (backup: %s)", len(hits), len(original)-len(cleaned), backupPath),
	}
}

// AutoCleanShellLoaders removes loader lines from flagged shell startup
// files and user crontabs. It shares the file-response switch and budget with
// quarantine, and leaves a crontab flagged for any other reason untouched.
func AutoCleanShellLoaders(cfg *config.Config, findings []alert.Finding) []alert.Finding {
	if cfg == nil || !cfg.AutoResponse.Enabled || !cfg.AutoResponse.QuarantineFiles || cfg.ObserveMode() {
		return nil
	}
	var actions []alert.Finding
	seen := make(map[string]bool)
	for i, f := range findings {
		if f.AutoFileResponseEvaluated || (f.Check != "shell_startup_backdoor" && f.Check != "suspicious_crontab") || f.FilePath == "" {
			continue
		}
		path := filepath.Clean(f.FilePath)
		if seen[path] {
			continue
		}
		seen[path] = true
		if _, ok := shellLoaderCleanRoots(path); !ok {
			continue
		}
		info, err := osFS.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		// A stale finding or a crontab flagged for another pattern has no
		// loader line. It must not spend response capacity on a refusal.
		file, err := openTenantRegularFile(path)
		if err != nil {
			continue
		}
		content, ok, err := readHtaccessFileBounded(file)
		_ = file.Close()
		if err != nil || !ok || len(shellLoaderLines(content)) == 0 {
			continue
		}
		findings[i].AutoFileResponseEvaluated = true
		paused := runAutoFileResponse(cfg, path, info, func() error {
			result := cleanShellLoaderFile(path, info)
			switch {
			case result.Success:
				actions = append(actions, alert.Finding{
					Severity:  alert.Critical,
					Check:     "auto_response",
					Message:   fmt.Sprintf("AUTO-CLEAN: %s backdoor loader lines removed", path),
					Details:   result.Description,
					Timestamp: time.Now(),
				})
			case result.Error != "" && !result.Refused:
				actions = append(actions, alert.Finding{
					Severity:  alert.Warning,
					Check:     "auto_response",
					Message:   fmt.Sprintf("AUTO-CLEAN failed: %s", path),
					Details:   result.Error,
					Timestamp: time.Now(),
				})
				return errors.New(result.Error)
			}
			return nil
		})
		if paused != nil {
			actions = append(actions, *paused)
		}
	}
	return actions
}
