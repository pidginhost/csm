package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// shellStartupFiles are the names, below an account home, of the files a login
// or interactive shell runs.
var shellStartupFiles = func() []string {
	names := watchedPatterns(func(w watchedFile) bool { return w.kind == kindShellStartup })
	for i := range names {
		names[i] = strings.TrimPrefix(names[i], inAccountHome)
	}
	return names
}()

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
		if hit.Inspect {
			lines = append(lines, fmt.Sprintf("line %d: possible loader, inspect the surrounding shell syntax", hit.Line))
			continue
		}
		if hit.Decoded == "" {
			lines = append(lines, fmt.Sprintf("line %d: persistence installer marker", hit.Line))
			continue
		}
		decoded := alert.RedactCommandLine(hit.Decoded)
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
	const owner = "shell_startup"
	var findings []alert.Finding
	for _, entry := range scanHomeDirsWithCoverage(ctx, owner) {
		if ctx.Err() != nil {
			break
		}
		home := scanHomeDirPath(entry)
		dir, err := openTenantDirectory(home)
		if err != nil {
			markTenantReadError(ctx, owner, err)
			continue
		}
		for _, name := range shellStartupFiles {
			path := filepath.Join(home, name)
			file, err := dir.open(name)
			if err != nil {
				markTenantReadError(ctx, owner, err)
				if !os.IsNotExist(err) {
					recordCoverageGapPaths(ctx, owner, coveragePathAliases(path))
				}
				continue
			}
			content, ok, err := readHtaccessFileBounded(file)
			info, statErr := file.Stat()
			_ = file.Close()
			if err != nil || !ok || statErr != nil {
				markTenantReadError(ctx, owner, errors.Join(err, statErr))
				// Padding a file past the limit does not clear its finding.
				recordCoverageGapPaths(ctx, owner, coveragePathAliases(path))
				continue
			}
			hits := loaderLines(content, startupInspection)
			if len(hits) == 0 {
				continue
			}
			message := "Backdoor loader in shell startup file: " + path
			if !slices.ContainsFunc(hits, func(hit shellLoaderHit) bool { return !hit.Inspect }) {
				message = "Possible backdoor loader in shell startup file: " + path
			}
			findings = append(findings, alert.Finding{
				Severity:             alert.Critical,
				Check:                "shell_startup_backdoor",
				Message:              message,
				Details:              shellLoaderDetails(hits),
				FilePath:             path,
				Timestamp:            time.Now(),
				FileResponseIdentity: fileResponseIdentity(info),
				ContentSHA256:        hashBytes(content),
			})
		}
		_ = dir.Close()
	}
	return findings
}

// The detector supplies a direct child of an account home or a spool entry.
// Keep the two authorities distinct, including on the manual startup-file path.
func loaderTargetRoot(path string, cron bool) (root, account string, ok bool) {
	if !filepath.IsAbs(path) || path != filepath.Clean(path) {
		return "", "", false
	}
	dir, name := filepath.Dir(path), filepath.Base(path)
	if cron {
		account, ok = cronSpoolOwner(path)
		return dir, account, ok
	}
	root, account = filepath.Dir(dir), filepath.Base(dir)
	return root, account, slices.Contains(shellStartupFiles, name) && isHomeAccountName(account) &&
		slices.Contains(effectiveFixRoots(fixHtaccessAllowedRoots), root)
}

type loaderCleanup struct {
	pinnedReplacement
	lines int
}

func prepareLoaderCleanup(path, root string, cron bool, cfg *config.Config, finding alert.Finding) (*loaderCleanup, error) {
	target, err := openCleanTarget(path)
	if err != nil {
		return nil, fileResponseSourceError(err)
	}
	prepared := false
	defer func() {
		if !prepared {
			target.Close()
		}
	}()
	if finding.FileResponseIdentity != "" && finding.FileResponseIdentity != fileResponseIdentity(target.Info) {
		return nil, refuseFileResponse(errors.New("file changed since detection"))
	}
	original, ok, err := readHtaccessFileBounded(target.File)
	if err != nil {
		return nil, err
	}
	if !ok || !target.OwnerKnown || target.Info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return nil, refuseFileResponse(errors.New("file size or mode is unsuitable for loader removal"))
	}
	if finding.ContentSHA256 != "" && finding.ContentSHA256 != hashBytes(original) {
		return nil, refuseFileResponse(errors.New("content changed since detection"))
	}
	mode := startupRemoval
	if cron {
		mode = crontabRemoval
	}
	hits := loaderLines(original, mode)
	if len(hits) == 0 {
		return nil, refuseFileResponse(errors.New("no standalone loader lines to remove"))
	}
	cleaned := applyRangeRemoval(original, shellLoaderRanges(hits))
	if cron && !cronMatchesOnlyLoaders(original, cleaned, cfg) {
		return nil, refuseFileResponse(errors.New("crontab also matches another suspicious pattern"))
	}
	prepared = true
	return &loaderCleanup{pinnedReplacement: pinnedReplacement{target: target, root: root, original: original, cleaned: cleaned}, lines: len(hits)}, nil
}

// The cron detector may emit several findings for one file. Recheck all
// its reasons, including decoded content and text on the removed lines.
func cronMatchesOnlyLoaders(original, cleaned []byte, cfg *config.Config) bool {
	for _, reason := range MatchCrontabPatternsDeep(string(original), cfg) {
		switch reason {
		case "defunct-kernel", "SEED PRNG", "base64 -d|bash", "base64 -d | bash", "base64 --decode|bash", base64ShellPattern:
		default:
			return false
		}
	}
	return len(MatchCrontabPatternsDeep(string(cleaned), cfg)) == 0
}

func cleanShellLoaderFile(path string) (result RemediationResult) {
	audit := newCleanAction(path)
	defer func() { audit.finish(result.Error) }()
	root, _, ok := loaderTargetRoot(path, false)
	if !ok {
		return RemediationResult{Refused: true, Error: "not an account shell startup file"}
	}
	c, err := prepareLoaderCleanup(path, root, false, nil, alert.Finding{})
	if err != nil {
		return RemediationResult{Refused: errors.Is(err, errFileResponseRefused), Error: err.Error()}
	}
	defer c.target.Close()
	if fileResponseReadOnly(path) {
		return fileReadOnly
	}
	result = c.apply(audit)
	result.Refused = result.Refused && !c.target.entryKept
	return result
}

func (c *loaderCleanup) apply(audit *cleanAction) RemediationResult {
	t := c.target
	audit.capture(t, c.original)
	backupPath := newQuarantinePath(htaccessBackupDirRoot, t.Path)
	meta := quarantineMetadata(t.Path, t.Info, fmt.Sprintf("loader clean: %d lines removed", c.lines))
	audit.rec.Result = actionlog.Failed
	audit.rec.Reason = meta.Reason
	if err := storeQuarantineBackup(backupPath, c.original, meta, 0600); err != nil {
		return RemediationResult{Error: fmt.Sprintf("writing durable backup: %v", err)}
	}
	audit.rec.RecoveryPath = backupPath
	err := c.install()
	if errors.Is(err, errFileResponseRefused) && !t.installed {
		// An uncharged refusal must not accumulate unbounded copies in
		// quarantine. A failed discard is a storage failure, not a refusal.
		err = discardUntrustworthyQuarantineCopy(backupPath, errors.New(err.Error()))
		if errors.Is(err, errFileResponseRefused) {
			audit.rec.RecoveryPath = ""
		}
	}
	if err = audit.replacementOutcome(t, c.cleaned, err); err != nil {
		return RemediationResult{Refused: errors.Is(err, errFileResponseRefused), Error: err.Error()}
	}
	return RemediationResult{Success: true, Action: fmt.Sprintf("removed %d loader line(s) from %s", c.lines, t.Path),
		Description: fmt.Sprintf("Removed %d loader line(s), %d bytes (backup: %s)", c.lines, len(c.original)-len(c.cleaned), backupPath)}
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
		path := f.FilePath
		cron := f.Check == "suspicious_crontab"
		root, account, ok := loaderTargetRoot(path, cron)
		eligible := ok && f.Severity == alert.Critical
		if eligible && skipResponse(cfg, &findings[i], path, &actions) {
			continue
		}
		dry := ResponseDryRun(cfg)
		findings[i].AutoFileResponseEvaluated = !dry
		if !eligible || seen[path] {
			continue
		}
		if dry && !responsePreviews.mayJudge(cfg, "respond.clean_file", path, account, nil) {
			continue
		}
		seen[path] = !dry
		c, err := prepareLoaderCleanup(path, root, cron, cfg, f)
		if err != nil {
			continue
		}
		if dry {
			previewFileResponse(&findings[i], path, c.target.Info, fmt.Sprintf("%s: %d loader line(s)", f.Check, c.lines))
			c.target.Close()
			continue
		}
		// Loader cleanup can refund refusals because it knows when the
		// original is untouched and no backup remains.
		paused, err := runFileResponseAttempt(cfg, quarantineResponseBucket, path, c.target.Info, account, true, func() error {
			// A rule may have been saved while admission waited on disk.
			if skipResponse(cfg, &findings[i], path, &actions) || ResponseDryRun(cfg) {
				return errFileResponseSuppressed
			}
			audit := newCleanAction(path)
			result := c.apply(audit)
			audit.finish(result.Error)
			switch {
			case result.Success:
				actions = append(actions, alert.Finding{
					Severity:  alert.Critical,
					Check:     "auto_response",
					Message:   fmt.Sprintf("AUTO-CLEAN: %s backdoor loader lines removed", path),
					Details:   result.Description,
					Timestamp: time.Now(),
				})
			case result.Refused:
				return refuseFileResponse(errors.New(result.Error))
			case result.Error != "":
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
		c.target.Close()
		if errors.Is(err, errFileResponseSuppressed) {
			seen[path], findings[i].AutoFileResponseEvaluated = false, false
		}
		if paused != nil {
			actions = append(actions, *paused)
		}
	}
	return actions
}
