package checks

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/metrics"
	"github.com/pidginhost/csm/internal/state"
)

// crontabBase64Truncated counts base64 candidates that hit
// crontabBase64BlobMaxBytes. Sustained growth means an attacker is
// padding outer blobs to push the real payload past the decode window;
// raise the cap or split the scanner.
var (
	crontabBase64Truncated     *metrics.Counter
	crontabBase64TruncatedOnce sync.Once
)

func observeCrontabBase64Truncation() {
	crontabBase64TruncatedOnce.Do(func() {
		crontabBase64Truncated = metrics.NewCounter(
			"csm_checks_crontab_base64_truncated_total",
			"Crontab base64 candidates that exceeded the per-blob decode cap before decoded-content pattern matching ran. Sustained growth means the scanner inspected only the leading decoded window of large encoded cron content.",
		)
		metrics.MustRegister("csm_checks_crontab_base64_truncated_total", crontabBase64Truncated)
	})
	crontabBase64Truncated.Inc()
}

func CheckCrontabs(ctx context.Context, cfg *config.Config, store *state.Store) []alert.Finding {
	if ctx == nil {
		ctx = context.Background()
	}
	var findings []alert.Finding

	// Rank account crontabs by mtime desc so recently-touched users
	// process first when the check timeout cuts iteration short. Keep
	// root outside the account cap; it is a system baseline, not an
	// account-scoped path.
	if ctx.Err() != nil {
		return findings
	}
	crontabs, spoolListed := inventoryGlob(store.Baselining(), filepath.Join(cronSpoolDir(), "*"))
	if !spoolListed {
		markCheckIncomplete(ctx, "crontabs")
	}
	var rootCrontabs []string
	accountCrontabs := make([]string, 0, len(crontabs))
	for _, path := range crontabs {
		if filepath.Base(path) == "root" {
			rootCrontabs = append(rootCrontabs, path)
			continue
		}
		accountCrontabs = append(accountCrontabs, path)
	}
	if store.Baselining() && len(rootCrontabs) == 0 && spoolListed {
		store.SetRaw("_crontab_root_hash", "absent")
	}
	rankedRootCrontabs := rankPathsByMtimeDesc(ctx, rootCrontabs, 0)
	if ctx.Err() != nil {
		return findings
	}
	for _, path := range rankedRootCrontabs {
		if ctx.Err() != nil {
			return findings
		}
		changes, err := reportScheduledChange(ctx, cfg, store, path, judgeRootCrontab)
		findings = append(findings, changes...)
		markTenantReadError(ctx, "crontabs", err)
		if err != nil && len(changes) > 0 {
			recordCoverageGapPaths(ctx, "crontabs", coveragePathAliases(path))
		}
	}
	rankedCrontabs := rankPathsByMtimeDesc(ctx, accountCrontabs, accountScanMaxFiles(ctx, cfg))
	if ctx.Err() != nil {
		return findings
	}
	for _, path := range rankedCrontabs {
		if ctx.Err() != nil {
			return findings
		}
		user := filepath.Base(path)
		// The spool basename is a hosting owner only when an account home
		// of that name exists; service users keep the finding unattributed.
		owner := ""
		if accountHomeExists(user) {
			owner = user
		}
		data, err := osFS.ReadFile(path)
		if err != nil {
			if f, oversized := OversizedFileFinding("suspicious_crontab", path, err); oversized {
				recordCoverageGapPaths(ctx, "crontabs", coveragePathAliases(path))
				f.TenantID = owner
				findings = append(findings, f)
			}
			markTenantReadError(ctx, "crontabs", err)
			continue
		}
		if ctx.Err() != nil {
			return findings
		}
		content := string(data)
		patterns := MatchCrontabPatternsDeep(content, cfg)
		digest := ""
		if len(patterns) > 0 {
			digest = hashBytes(data)
		}
		for _, pattern := range patterns {
			findings = append(findings, alert.Finding{
				Severity:      alert.Critical,
				Check:         "suspicious_crontab",
				Message:       fmt.Sprintf("Suspicious pattern in crontab for user %s: %s", user, pattern),
				Details:       fmt.Sprintf("File: %s\nContent:\n%s", path, truncate(content, 500)),
				FilePath:      path,
				ContentSHA256: digest,
				TenantID:      owner,
			})
		}
	}

	// Check /etc/cron.d for new files. This is a system directory, so
	// account_scan_max_files must not hide older cron.d baselines.
	if ctx.Err() != nil {
		return findings
	}
	cronDFiles, cronDBaselineComplete := inventoryGlob(store.Baselining(), cronDGlob)
	if !cronDBaselineComplete {
		markCheckIncomplete(ctx, "crontabs")
	}
	rankedCronDFiles := rankPathsByMtimeDesc(ctx, cronDFiles, 0)
	if ctx.Err() != nil {
		return findings
	}
	for _, path := range rankedCronDFiles {
		if ctx.Err() != nil {
			return findings
		}
		changes, err := reportScheduledChange(ctx, cfg, store, path, judgeCronD)
		findings = append(findings, changes...)
		if err != nil {
			markTenantReadError(ctx, "crontabs", err)
			store.KeepReference(cronDKeyPrefix + cronDKeyName(path))
			store.KeepReference(cronDScheduleKeyPrefix + cronDKeyName(path))
			if len(changes) > 0 {
				recordCoverageGapPaths(ctx, "crontabs", coveragePathAliases(path))
			} else {
				cronDBaselineComplete = false
			}
		}
	}
	if cronDBaselineComplete && ctx.Err() == nil {
		store.SetRaw(cronDBaselineKey, "1")
	}

	return findings
}

// judgeSpoolRootCrontab judges a path the watchers found. They cover both
// spool layouts, but cron runs root's jobs only from the platform's own, and
// a file in the other one must not be compared with it.
func judgeSpoolRootCrontab(ctx context.Context, cfg *config.Config, store *state.Store, path string) (fileJudgement, error) {
	if filepath.Dir(path) != cronSpoolDir() {
		return fileJudgement{}, os.ErrNotExist
	}
	return judgeRootCrontab(ctx, cfg, store, path)
}

func judgeRootCrontab(ctx context.Context, _ *config.Config, store *state.Store, path string) (fileJudgement, error) {
	hash, err := hashFileContent(path)
	if err != nil {
		return unreadCronFile("crontab_change", path, err)
	}
	if ctx.Err() != nil {
		return fileJudgement{}, ctx.Err()
	}
	j := fileJudgement{digests: map[string]string{path: hash}, accept: func() { store.SetRaw("_crontab_root_hash", hash) }}
	if prev, exists := store.GetRaw("_crontab_root_hash"); exists && prev != hash {
		j.findings = []alert.Finding{{
			Severity: alert.High,
			Check:    "crontab_change",
			FilePath: path,
			Message:  "Root crontab modified",
			Details:  "Review with: crontab -l",
			DedupKey: cronFileIdentity(path, hash),
		}}
	}
	return j, nil
}

func judgeCronD(ctx context.Context, _ *config.Config, store *state.Store, path string) (fileJudgement, error) {
	data, err := osFS.ReadFile(path)
	if err != nil {
		return unreadCronFile("crond_change", path, err)
	}
	if ctx.Err() != nil {
		return fileJudgement{}, ctx.Err()
	}
	name := cronDKeyName(path)
	hash := hashBytes(data)
	prev, exists := store.GetRaw(cronDKeyPrefix + name)
	// Bind the fingerprint to its hash: a partial baseline update must
	// not make a changed command look like a time-of-day move.
	schedule := cronScheduleSnapshotFingerprint(path, data)
	prevSchedule, _ := store.GetRaw(cronDScheduleKeyPrefix + name)
	j := fileJudgement{digests: map[string]string{path: hash}, accept: func() {
		store.SetRaw(cronDKeyPrefix+name, hash)
		if schedule != "" {
			store.SetRaw(cronDScheduleKeyPrefix+name, hash+":"+schedule)
		} else {
			store.DeleteRaw(cronDScheduleKeyPrefix + name)
		}
	}}
	f := alert.Finding{
		Severity: alert.High,
		Check:    "crond_change",
		FilePath: path,
		DedupKey: cronFileIdentity(path, hash),
	}
	// Before the first complete pass every file is install backlog and
	// only gets baselined; afterwards a file with no stored hash appeared
	// since the last run and is reported, not silently absorbed.
	_, cronDBaselined := store.GetRaw(cronDBaselineKey)
	switch {
	case exists && prev != hash:
		f.Message = fmt.Sprintf("Cron.d file modified: %s", path)
	case !exists && cronDBaselined:
		f.Message = fmt.Sprintf("Cron.d file added: %s", path)
		f.Details = fmt.Sprintf("File: %s\nContent: %s", path, alert.RedactCommandLine(truncate(strings.TrimSpace(string(data)), cronDExcerptLen)))
	default:
		return j, nil
	}
	// The realtime write detector rescores a vendor-driven change instead of
	// paging. Scoring the scheduled diff on its own left an upgrade or a panel
	// maintenance run reporting High through whichever detector saw it first.
	scheduleOnly := exists && cronScheduleBaselineUnchanged(prev, prevSchedule, schedule)
	j.findings = []alert.Finding{rescoreSensitive(f, "cron", data, 0, scheduleOnly, time.Now())}
	return j, nil
}

// unreadCronFile reports a file padded past the read limit. Its last recorded
// state stays the reference.
func unreadCronFile(check, path string, err error) (fileJudgement, error) {
	if f, oversized := OversizedFileFinding(check, path, err); oversized {
		return fileJudgement{findings: []alert.Finding{f}}, err
	}
	return fileJudgement{}, err
}

// cronFileIdentity names one version of a cron file. A dismissal of one change
// must not hide the next.
func cronFileIdentity(path, hash string) string {
	return fmt.Sprintf("path=%q content=%s", path, hash)
}

const cronDKeyPrefix = "_crond:"

func cronDKeyName(path string) string {
	name := filepath.Base(path)
	// A basename cannot contain a slash. Keep a file named like the
	// inventory marker in a separate slot.
	if name == "_baseline_complete" {
		name = "/" + name
	}
	return name
}

// cronDBaselineKey marks that /etc/cron.d was fully enumerated once; from
// then on an unknown file is new rather than backlog.
const cronDBaselineKey = "_crond:_baseline_complete"

// cronDScheduleKeyPrefix keys each cron.d fingerprint bound to its content hash.
const cronDScheduleKeyPrefix = "_crond_schedule:"

// cronDExcerptLen bounds the content quoted for a new cron.d file.
const cronDExcerptLen = 300

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// crontabSuspiciousPatterns is the shared allowlist of case-insensitive
// substrings that mark a crontab line as likely malicious. Single source of
// truth for CheckCrontabs (system scan) and makeAccountCrontabCheck
// (per-account scan) so the two cannot drift apart.
var crontabSuspiciousPatterns = []string{
	"defunct-kernel",
	"SEED PRNG",
	"base64_decode",
	"base64 -d|bash",
	"base64 -d | bash",
	"base64 --decode|bash",
	"eval(",
	"/dev/tcp/",
	"gsocket",
	"gs-netcat",
	"reverse",
	"bash -i",
	"/bin/sh -i",
	"nc -e",
	"ncat -e",
	"python -c",
	"perl -e",
}

// base64ShellPattern and downloadShellPattern name what the pipes below run.
const (
	base64ShellPattern   = "base64 -d | sh"
	downloadShellPattern = "download | sh"
)

// pipedShell matches a pipe into a shell that runs its input. A shell given a
// script or a -c command reads the pipe as data.
// The second bar in a shell fallback (||) cannot start a pipeline.
const pipedShell = `(?:[^\n]*[^\n|])?\|&?[ \t]*` +
	`(?:(?:[^ \t|]*/)?(?:sudo|env|exec|nohup|nice|timeout|busybox)(?:[ \t]+(?:-u[ \t]+[^ \t|]+|-[^ \t|]+|[0-9.]+[smhd]?|\w+=[^ \t|]*))*[ \t]+)*` +
	`(?:[^ \t|]*/)?(?:ba|z|da|k|a)?sh(?:[ \t]+-(?:-[a-z-]+|[abd-rt-z]+)?)*` +
	`(?:[ \t]+-[abd-z]*s\b|[ \t]+/dev/stdin\b|[ \t]*(?:$|[;&|<>(){}"'` + "`" + `]|[ \t]#|[ \t][0-9][<>]))`

// Both run on one lowercase line.
var (
	base64ShellRE   = regexp.MustCompile(`\bbase64\b[^\n|]*[ \t]-(?:-d[a-z]*|[a-z]*d[a-z]*)\b` + pipedShell)
	downloadShellRE = regexp.MustCompile(`\b(?:curl|wget)\b` + pipedShell)
)

// matchCrontabPatterns returns patterns from crontabSuspiciousPatterns that
// appear as case-insensitive substrings of content, preserving list order,
// then the pipes into a shell that no listed spelling covers.
func matchCrontabPatterns(content string) []string {
	lower := strings.ToLower(content)
	var matched []string
	for _, pattern := range crontabSuspiciousPatterns {
		if strings.Contains(lower, strings.ToLower(pattern)) {
			matched = append(matched, pattern)
		}
	}
	base64Shell := slices.ContainsFunc(matched, func(m string) bool { return strings.HasPrefix(m, "base64 -") })
	downloadShell := false
	for line := range strings.Lines(lower) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || !strings.Contains(line, "|") {
			continue
		}
		if !base64Shell && base64ShellRE.MatchString(line) {
			base64Shell = true
			matched = append(matched, base64ShellPattern)
		}
		if !downloadShell && downloadShellRE.MatchString(line) {
			downloadShell = true
			matched = append(matched, downloadShellPattern)
		}
	}
	return matched
}

// crontabBase64BlobMaxBytesDefault is the built-in fallback cap for a
// single base64 candidate before decoding. 16384 encoded bytes
// (~12 KiB decoded) comfortably fits any realistic gsocket /
// `base64 -d|bash` payload while bounding work on adversarial input.
// Operator override: cfg.Thresholds.CrontabBase64BlobMaxBytes.
//
// Must stay a multiple of 4 -- standard base64 needs aligned input or
// DecodeString errors and the candidate is silently skipped. The
// validator rejects non-aligned operator values.
const crontabBase64BlobMaxBytesDefault = 16384

// effectiveCrontabBase64BlobMaxBytes returns the operator-configured cap
// or the built-in default when unset. The validator enforces multiple-of-4
// alignment so this returns a safe value without further checks.
func effectiveCrontabBase64BlobMaxBytes(cfg *config.Config) int {
	if cfg == nil || cfg.Thresholds.CrontabBase64BlobMaxBytes <= 0 {
		return crontabBase64BlobMaxBytesDefault
	}
	return cfg.Thresholds.CrontabBase64BlobMaxBytes
}

// crontabBase64BlobRE matches contiguous standard-alphabet base64 of
// length >= 40 (with optional padding). The 40-char floor avoids matching
// short config IDs and noise like Wordfence cookie names.
var crontabBase64BlobRE = regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`)

// MatchCrontabPatternsDeep is matchCrontabPatterns plus a single base64
// decode pass: it pulls out base64 candidates from content and re-runs
// pattern matching on the decoded bytes. Catches attackers who wrap the
// `base64 -d|bash` pipe chain in an outer base64 layer so the literal
// markers never appear in the cron file as written. Single decode depth;
// no recursion. cfg nil uses the built-in defaults; pass the live
// operator config to honour `thresholds.crontab_base64_blob_max_bytes`.
func MatchCrontabPatternsDeep(content string, cfg *config.Config) []string {
	maxBytes := effectiveCrontabBase64BlobMaxBytes(cfg)
	matched := matchCrontabPatterns(content)
	seen := make(map[string]bool, len(matched))
	for _, m := range matched {
		seen[m] = true
	}
	// Every candidate counts: a limit on their number lets decoys hide the
	// payload. They cannot overlap, so the work stays within the content size.
	for _, blob := range crontabBase64BlobRE.FindAllString(content, -1) {
		if len(blob) > maxBytes {
			observeCrontabBase64Truncation()
			blob = blob[:maxBytes]
		}
		// base64 -d prints what it decoded before it reports bad padding.
		blob = strings.TrimRight(blob, "=")
		if len(blob)%4 == 1 {
			blob = blob[:len(blob)-1]
		}
		decoded, err := base64.RawStdEncoding.DecodeString(blob)
		if err != nil {
			continue
		}
		for _, m := range matchCrontabPatterns(string(decoded)) {
			if !seen[m] {
				matched = append(matched, m)
				seen[m] = true
			}
		}
	}
	return matched
}
