package checks

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

type wpVerificationBatch struct {
	db          *store.DB
	kind, owner string
	at          time.Time
	paths       map[string]string
	gaps        []store.WPDiscoveryGap
	unread      dirSet
	skipped     dirSet
	aliases     map[string][]string
	mu          sync.Mutex
	results     map[string]store.WPVerificationResult
	checked     map[string]bool
}

func newWPVerificationBatch(ctx context.Context, db *store.DB, kind, owner string, found wpDiscovery) *wpVerificationBatch {
	at := time.Now()
	if cycle := wpInstallCacheFrom(ctx); cycle != nil {
		at = cycle.started
	}
	b := &wpVerificationBatch{
		db: db, kind: kind, owner: owner, at: at, paths: make(map[string]string),
		gaps: found.verificationGaps(), aliases: found.aliases, unread: make(dirSet), skipped: make(dirSet),
		results: make(map[string]store.WPVerificationResult), checked: make(map[string]bool),
	}
	for _, install := range found.installs {
		root := filepath.Dir(install.ConfigPath)
		b.paths[root] = wpConfigUser(root)
	}
	for _, gap := range b.gaps {
		if gap.SkippedFrom == "" {
			b.unread[gap.Directory()] = true
		} else {
			b.skipped[gap.Directory()] = true
		}
	}
	return b
}

func (b *wpVerificationBatch) record(path string, result store.WPVerificationResult) {
	b.mu.Lock()
	defer b.mu.Unlock()
	// A successful direct lookup can retire an alias even inside a
	// skipped subtree. Elsewhere ordinary discovery already retires it.
	if len(b.skipped) != 0 && result.Completed(b.kind) {
		for _, alias := range b.aliases[path] {
			if !b.checked[alias] && b.skipped.holds(alias) && !b.unread.holds(alias) {
				b.checked[alias] = true
				result.Aliases = append(result.Aliases, []byte(alias))
			}
		}
	}
	b.results[path] = result
}

func (b *wpVerificationBatch) holds(path string) bool {
	return b.unread.holds(path) || b.skipped.holds(path) && !b.checked[path]
}

// The cache and verification records must keep the same installations,
// including any previously observed spelling of an unread site.
func (d wpDiscovery) verificationGaps() []store.WPDiscoveryGap {
	gaps := make([]store.WPDiscoveryGap, 0, len(d.unread)+len(d.skipped))
	for _, root := range d.unread {
		gaps = append(gaps, store.WPDiscoveryGap{Path: root})
		for _, alias := range d.aliases[root] {
			gaps = append(gaps, store.WPDiscoveryGap{Path: alias})
		}
	}
	d.eachSkipped(func(skipped skippedDir) {
		gaps = append(gaps, store.WPDiscoveryGap{Path: skipped.dir, SkippedFrom: skipped.site})
	})
	return gaps
}

// finish runs after workers join, including on partial discovery or shutdown.
// Attempted sites advance; unattempted sites retain their previous evidence.
func (b *wpVerificationBatch) finish(ctx context.Context, complete bool) error {
	if b.kind == "core" {
		for alias := range b.checked {
			markDiscoveredSite(ctx, "wp_core", alias)
		}
	}
	if b.db == nil {
		return nil
	}
	err := b.db.UpdateWPVerification(b.kind, b.at, AccountFromContext(ctx), b.paths, b.results, complete && ctx.Err() == nil, b.gaps...)
	if err != nil {
		markCheckIncomplete(ctx, b.owner)
	}
	return err
}

func wpVerificationFindings(ctx context.Context, db *store.DB, kind, owner string, updateErr error) []alert.Finding {
	if db == nil {
		return nil
	}
	check, label := "wp_core_unverified", "core verification"
	if kind == "plugins" {
		check, label = "wp_plugin_inventory_unverified", "plugin inventory"
	}
	rows, err := db.WPVerification(kind)
	if err != nil || updateErr != nil {
		markCheckIncomplete(ctx, owner)
		return []alert.Finding{{Check: check, Severity: alert.Warning, Message: "WordPress " + label + " history unavailable", Details: "CSM could not read or save verification history. Check the state database; previous coverage findings are retained."}}
	}
	paths := make([]string, 0, len(rows))
	for path := range rows {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	scope := AccountFromContext(ctx)
	byReason := make(map[string][]string)
	for _, path := range paths {
		row := rows[path]
		if scope != "" && row.Account != scope {
			continue
		}
		if row.State != "unverified" || row.Failures < 2 {
			continue
		}
		byReason[row.Reason] = append(byReason[row.Reason], path)
	}
	reasons := make([]string, 0, len(byReason))
	for reason := range byReason {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	var findings []alert.Finding
	for _, reason := range reasons {
		group := byReason[reason]
		// Only a host scan represents the whole cause. Account scans retain
		// installation identities so a scoped result cannot replace or dedup
		// against a host summary (or another account's summary).
		if scope == "" && len(group) > wpVerificationCollapseCap {
			findings = append(findings, wpVerificationCollapsedFinding(check, label, reason, group, rows))
			continue
		}
		for _, path := range group {
			row := rows[path]
			findings = append(findings, alert.Finding{
				Check: check, Severity: alert.Warning,
				Message:  "WordPress " + label + " repeatedly failed: " + strconv.QuoteToASCII(path),
				Details:  fmt.Sprintf("Installation: %s\nLast attempt: %s\nReason: %s\nVerification could not complete in consecutive scan cycles. Check wp-cli and this installation locally; raw command output is not stored.", strconv.QuoteToASCII(path), row.AttemptAt.UTC().Format(time.RFC3339), reason),
				FilePath: path, TenantID: row.Account, DedupKey: path,
			})
		}
	}
	return findings
}

// wpVerificationCollapseCap is how many installations may share one cause
// before the finding stops naming them one alert at a time. A missing wp-cli
// or an unreachable checksum service fails every installation on the host in
// the same cycle, and one alert per installation would spend the whole
// alerts.max_per_hour budget on a single operational fault.
const wpVerificationCollapseCap = 10

// wpVerificationSampleLimit bounds how many installations a collapsed finding
// quotes. Enough to recognise the affected accounts without a wall of paths.
const wpVerificationSampleLimit = 10

// wpVerificationCollapsedFinding reports one cause that stopped verification
// across many installations. The cause is what the operator acts on, so the
// identity is the cause and not any single installation.
func wpVerificationCollapsedFinding(check, label, reason string, group []string, rows map[string]store.WPVerificationRecord) alert.Finding {
	var last time.Time
	accounts := make(map[string]struct{}, len(group))
	for _, path := range group {
		row := rows[path]
		accounts[row.Account] = struct{}{}
		if row.AttemptAt.After(last) {
			last = row.AttemptAt
		}
	}
	var details strings.Builder
	fmt.Fprintf(&details, "Reason: %s\n", reason)
	fmt.Fprintf(&details, "Installations affected: %d\n", len(group))
	fmt.Fprintf(&details, "Last attempt: %s\n", last.UTC().Format(time.RFC3339))
	for _, path := range firstN(group, wpVerificationSampleLimit) {
		fmt.Fprintf(&details, "- %s\n", strconv.QuoteToASCII(path))
	}
	if extra := len(group) - wpVerificationSampleLimit; extra > 0 {
		fmt.Fprintf(&details, "... and %d more\n", extra)
	}
	details.WriteString("Verification could not complete in consecutive scan cycles. One cause stopped every installation listed, so fix it once; raw command output is not stored.")
	finding := alert.Finding{
		Check: check, Severity: alert.Warning,
		Message:  fmt.Sprintf("WordPress %s repeatedly failed for %d installations", label, len(group)),
		Details:  details.String(),
		DedupKey: "reason:" + reason,
	}
	if len(accounts) == 1 {
		for account := range accounts {
			finding.TenantID = account
		}
	}
	return finding
}

// wpChecksumFailureSummary is wp-cli's closing line, lowercased, for an
// install it finished checking and found different from the release.
const wpChecksumFailureSummary = "error: wordpress installation doesn't verify against checksums."

// Integrity warnings can precede a later operational error. Only wp-cli's
// expected checksum-mismatch summary establishes a completed negative check.
func wpCoreVerificationCompleted(err error, out []byte) bool {
	if !commandRefused(err) {
		return false
	}
	completed := false
	for _, line := range strings.Split(strings.ToLower(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "fatal error") || strings.Contains(line, "parse error") {
			return false
		}
		if line == wpChecksumFailureSummary {
			completed = true
		} else if strings.HasPrefix(line, "error:") {
			return false
		}
	}
	return completed
}

type wpInventoryError struct {
	err    error
	result store.WPVerificationResult
}

func (e *wpInventoryError) Error() string { return e.result.Reason }
func (e *wpInventoryError) Unwrap() error { return e.err }

// wpVerificationFailure classifies output into fixed reasons. Never copy raw
// PHP output or an exec error into persisted evidence: either may carry secrets.
func wpVerificationFailure(err error, out []byte) store.WPVerificationResult {
	var inventory *wpInventoryError
	if errors.As(err, &inventory) {
		return inventory.result
	}
	result := store.WPVerificationResult{State: "unverified", Reason: "wp-cli could not complete the check"}
	var exit *exec.ExitError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		result.Reason = "wp-cli timed out"
	case errors.Is(err, context.Canceled):
		result.Reason = "wp-cli was interrupted"
	case errors.Is(err, exec.ErrNotFound):
		result.Reason = "wp-cli executable is unavailable"
	case errors.Is(err, errWPInventoryParse):
		result.Reason = "wp-cli returned invalid plugin inventory JSON"
	case errors.Is(err, errWPInventoryNoOutput):
		result.Reason = "wp-cli returned no plugin inventory output"
	case errors.As(err, &exit) && exit.ExitCode() < 0:
		result.Reason = "wp-cli was terminated by a signal"
	default:
		text := strings.ToLower(string(out))
		if len(out) == 0 && exit != nil {
			text = strings.ToLower(string(exit.Stderr))
		}
		switch {
		case commandRefused(err) && strings.Contains(text, "error: this does not seem to be a wordpress installation."):
			result.State, result.Reason = "not_wordpress", "wp-cli did not find a WordPress installation"
		case strings.Contains(text, "error: wp-cli requires php"):
			result.Reason = "wp-cli does not support the PHP version of the site"
		case strings.Contains(text, "missing the mysql extension"):
			result.Reason = "PHP has no MySQL extension for WordPress"
		case strings.Contains(text, "fatal error"), strings.Contains(text, "parse error"):
			result.Reason = "WordPress configuration or PHP initialization failed"
		case strings.Contains(text, "checksum"):
			result.Reason = "WordPress checksum data could not be obtained or verified"
		case strings.Contains(text, "database connection"):
			result.Reason = "WordPress could not connect to its database"
		case strings.Contains(text, "permission denied"):
			result.Reason = "wp-cli could not read installation files or execute a required command"
		case strings.Contains(text, "not found"):
			result.Reason = "wp-cli or a required installation file is unavailable"
		case len(text) == 0:
			result.Reason = "wp-cli returned no diagnostic output"
		}
	}
	return result
}

// CheckWPPluginVerification reports the shared inventory independently of its
// outdated/known-vulnerable consumers. The existing plugin refresh interval and
// disabled_checks controls remain authoritative.
func CheckWPPluginVerification(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
	if ctx == nil {
		ctx = context.Background()
	}
	if incompleteCollectorFrom(ctx) == nil {
		ctx, _ = withIncompleteCheckCollector(ctx)
	}
	disabled := make(map[string]bool)
	if cfg != nil {
		for _, name := range cfg.DisabledChecks {
			disabled[strings.TrimSpace(name)] = true
		}
	}
	if disabled["outdated_plugins"] && (disabled["vulnerable_plugins"] || (cfg != nil && !cfg.VulnerablePluginScanningEnabled())) {
		return nil
	}
	db := store.Global()
	if db == nil {
		return nil
	}
	ensurePluginCacheFresh(ctx, cfg, db)
	var updateErr error
	if checkMarkedIncomplete(ctx, "wp_plugin_inventory") {
		updateErr = errors.New("verification history update failed")
	}
	return wpVerificationFindings(ctx, db, "plugins", "wp_plugin_inventory", updateErr)
}
