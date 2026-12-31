package checks

import (
	"path/filepath"
	"strings"

	"github.com/pidginhost/csm/internal/actionlog"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// MigrateWPCronCrontabs upgrades CSM-managed wp-cron crontab lines installed
// by older releases (synchronized */N schedule, no overlap lock) to the
// current staggered format. The perf_wp_cron finding never re-fires once
// DISABLE_WP_CRON is set, so already-fixed accounts can only be reached by
// walking the spool directly. Gated on the same fix_wp_cron opt-in as the
// install path. Returns the number of crontabs rewritten and any pause notice.
func MigrateWPCronCrontabs(cfg *config.Config) (int, *alert.Finding) {
	if cfg == nil || !cfg.AutoResponse.Enabled || !cfg.AutoResponse.FixWPCron {
		return 0, nil
	}
	opts := WPCronFixOptions{
		IntervalMinutes: cfg.Performance.WPCronFix.IntervalMinutes,
		PHPBin:          cfg.Performance.WPCronFix.PHPBin,
	}

	upgraded := 0
	seen := map[string]bool{}
	for _, dir := range wpCronSpoolDirs {
		entries, err := osFS.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			owner := e.Name()
			if seen[owner] || !validCPUser.MatchString(owner) || owner == "root" {
				continue
			}
			data, err := osFS.ReadFile(filepath.Join(dir, owner))
			if err != nil {
				continue
			}
			docroots := wpCronManagedDocroots(string(data))
			if len(docroots) == 0 {
				continue
			}
			seen[owner] = true
			for _, docroot := range docroots {
				// A managed line belongs to the same site as the original
				// WP-Cron finding, even after that finding has cleared.
				f := alert.Finding{Check: "perf_wp_cron", FilePath: filepath.Join(docroot, "wp-config.php")}
				var rulesErr error
				opts.preview = ResponseDryRun(cfg)
				if opts.preview && !responsePreviews.mayJudge(cfg, "respond.fix_wp_cron", f.FilePath, owner, nil) {
					continue
				}
				opts.mayChange = func() bool {
					var suppressed bool
					suppressed, rulesErr = state.SuppressedAt(suppressionDir(cfg), f)
					return rulesErr == nil && !suppressed && (opts.preview || !ResponseDryRun(cfg))
				}
				installed, err := installUserWPCron(owner, docroot, opts)
				if rulesErr != nil {
					return upgraded, SuppressionsPause(cfg, rulesErr, []alert.Finding{f})
				}
				if err != nil || !installed {
					continue
				}
				if opts.preview {
					RecordPreview(actionlog.Record{Op: "respond.fix_wp_cron", Target: f.FilePath, Reason: f.Check + ": would have updated the system cron job of " + owner, FindingID: alert.FindingID(f)})
					continue
				}
				upgraded++
			}
		}
	}
	return upgraded, nil
}

// wpCronManagedDocroots extracts docroots from CSM marker lines. The marker
// is attacker-writable in principle (the spool file belongs to the account),
// so only clean absolute paths may flow into a crontab rewrite.
func wpCronManagedDocroots(crontab string) []string {
	var roots []string
	for _, line := range strings.Split(crontab, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, wpCronJobMarker) {
			continue
		}
		docroot := strings.TrimSpace(strings.TrimPrefix(trimmed, wpCronJobMarker))
		if !safeWPCronDocroot(docroot) {
			continue
		}
		roots = append(roots, docroot)
	}
	return roots
}
