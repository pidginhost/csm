package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

const wpChecksumWorkers = 5 // concurrent wp core verify-checksums

// Even a file with one long line must fit in the scheduled audit window.
const htaccessMaxLineBytes = 1 << 20 // 1 MiB

// CheckHtaccess scans for malicious .htaccess directives using pure Go ReadDir.
func CheckHtaccess(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
	var findings []alert.Finding

	// Scan each user's document roots
	homeDirs := scanHomeDirsWithCoverage(ctx, "htaccess")
	for _, homeEntry := range homeDirs {
		if ctx.Err() != nil {
			return findings
		}
		if !homeEntry.IsDir() {
			continue
		}
		homeDir := scanHomeDirPath(homeEntry)
		docRoot := filepath.Join(homeDir, "public_html")
		scanHtaccess(ctx, docRoot, htaccessScanMaxDepth, htaccessSuspiciousPatterns, htaccessSafePatterns, cfg, &findings)

		// Also check addon domains
		subDirs, err := osFS.ReadDir(homeDir)
		markTenantReadError(ctx, "htaccess", err)
		for _, sd := range subDirs {
			if sd.IsDir() && sd.Name() != "public_html" && sd.Name() != "mail" &&
				!strings.HasPrefix(sd.Name(), ".") && sd.Name() != "etc" &&
				sd.Name() != "logs" && sd.Name() != "ssl" && sd.Name() != "tmp" {
				scanHtaccess(ctx, filepath.Join(homeDir, sd.Name()), htaccessScanMaxDepth, htaccessSuspiciousPatterns, htaccessSafePatterns, cfg, &findings)
			}
		}
	}

	return findings
}

// htaccessScanMaxDepth is how deep below a document root the scheduled
// .htaccess scan walks. Five levels stopped short of every uploads tree
// (wp-content/uploads/YYYY/MM/<dir> is already five), which is where a
// dropper plants the handler-enabling .htaccess that makes its .jpg run.
// Matched to the rolling content scan's depth so both see the same tree.
const htaccessScanMaxDepth = rollingWalkMaxDepth

func scanHtaccess(ctx context.Context, dir string, maxDepth int, suspicious, safe []string, cfg *config.Config, findings *[]alert.Finding) {
	if ctx.Err() != nil {
		return
	}
	if maxDepth <= 0 {
		return
	}
	entries, err := osFS.ReadDir(dir)
	if err != nil {
		markTenantReadError(ctx, "htaccess", err)
		return
	}

	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		name := entry.Name()
		fullPath := filepath.Join(dir, name)

		if entry.IsDir() {
			scanHtaccess(ctx, fullPath, maxDepth-1, suspicious, safe, cfg, findings)
			continue
		}

		if name != ".htaccess" {
			continue
		}

		// Skip suppressed paths (bypassed for explicit full-scan / audit requests).
		suppressed := false
		if scanRespectsIgnores(ctx, cfg) {
			for _, ignore := range cfg.Suppressions.IgnorePaths {
				if matchGlob(fullPath, ignore) {
					suppressed = true
					break
				}
			}
		}
		if suppressed {
			continue
		}

		if !checkHtaccessFile(ctx, fullPath, suspicious, safe, findings) {
			continue
		}
		hardenedFindings, _, complete := auditHtaccessFile(fullPath, cfg != nil && cfg.PHPShield.Enabled)
		if !complete {
			// Only an oversized file returns a finding on an incomplete
			// registry read. It may have grown since the generic audit.
			if len(hardenedFindings) != 0 {
				preserveOversizedConfig(ctx, "htaccess", fullPath)
				*findings = append(*findings, hardenedFindings...)
			} else {
				markCheckIncomplete(ctx, "htaccess")
			}
			continue
		}
		for _, finding := range hardenedFindings {
			if finding.Check != "htaccess_injection" && finding.Check != "htaccess_handler_abuse" {
				*findings = append(*findings, finding)
			}
		}

	}
}

// phpExtension reports whether ext (leading dot, lowercase) is a stock
// PHP-executed extension that legitimately maps to a PHP handler.
func phpExtension(ext string) bool {
	return isExecutablePHPName("x" + ext)
}

// phpHandlerRemapsNonPHP reports whether a single lowercased .htaccess line is
// an AddHandler/AddType/SetHandler directive routing a non-PHP file extension
// to a PHP execution handler. cPanel MultiPHP legitimately maps PHP extensions
// to a PHP handler (e.g. application/x-httpd-ea-php74___lsphp .php .php7), so we
// flag only when at least one mapped extension is not PHP-family.
func phpHandlerRemapsNonPHP(lineLower string) bool {
	return phpHandlerRemapsNonPHPInContext(lineLower, nil)
}

func phpHandlerRemapsNonPHPInContext(lineLower string, contexts []phpHandlerOverlay) bool {
	fields := apacheDirectiveFields(lineLower)
	if len(fields) < 2 {
		return false
	}
	directive := fields[0]
	switch directive {
	case "addhandler", "addtype", "sethandler", "forcetype":
	default:
		return false
	}

	handler := fields[1]
	if !handlerIsPHP(handler) {
		return false
	}

	exts := normalizedExts(fields[2:])
	if len(exts) == 0 {
		return directiveHandlerContextTargetsNonPHP(directive, contexts)
	}
	for _, ext := range exts {
		if !phpExtension(ext) {
			return true
		}
	}
	return false
}

func directiveHandlerContextTargetsNonPHP(directive string, contexts []phpHandlerOverlay) bool {
	if directive != "sethandler" && directive != "forcetype" {
		return false
	}
	return handlerContextsTargetNonPHP(contexts)
}

func handlerContextsTargetNonPHP(contexts []phpHandlerOverlay) bool {
	for _, ctx := range contexts {
		if ctx.unrestricted {
			// A name-selecting container hands the PHP handler files that
			// no extension list describes.
			return true
		}
		for ext := range ctx.exts {
			if !phpExtension(ext) {
				return true
			}
		}
		for name := range ctx.names {
			if !isExecutablePHPName(name) {
				return true
			}
		}
	}
	return false
}

func checkHtaccessFile(ctx context.Context, path string, suspicious, safe []string, findings *[]alert.Finding) bool {
	f, err := openAccountConfig(path)
	if err != nil {
		markTenantReadError(ctx, "htaccess", err)
		if !errors.Is(err, os.ErrNotExist) {
			// A link put over a reported file does not show it was cleaned.
			recordCoverageGapPaths(ctx, "htaccess", []string{coverageLexicalPath(path)})
		}
		return false
	}
	defer func() { _ = f.Close() }()
	data, ok, err := readHtaccessFileBounded(f)
	if err != nil {
		markTenantReadError(ctx, "htaccess", err)
		*findings = append(*findings, alert.Finding{
			Severity: alert.High,
			Check:    "htaccess_injection",
			Message:  "Unparseable .htaccess: read error blocks full analysis",
			Details:  fmt.Sprintf("File: %s\nError: %v", path, err),
			FilePath: path,
		})
		return false
	}
	if !ok {
		preserveOversizedConfig(ctx, "htaccess", path)
		*findings = append(*findings, alert.Finding{
			Severity: alert.High,
			Check:    "htaccess_injection",
			Message:  fmt.Sprintf(".htaccess too large to audit: %s", path),
			Details:  fmt.Sprintf("File: %s\nExceeds the %d byte ceiling. Inspect it by hand.", path, htaccessMaxFileBytes),
			FilePath: path,
		})
		return false
	}

	legacy, _ := auditHtaccessLegacyContent(path, data, suspicious, safe)
	*findings = append(*findings, legacy...)
	return true
}

// CheckWPCore runs wp core verify-checksums for each WordPress installation
// using a bounded worker pool for concurrency.
// Installations that pass verification have their core files cached in
// GlobalCMSCache so the real-time scanner can skip signature matches
// on known-clean CMS files.
func CheckWPCore(ctx context.Context, cfg *config.Config, _ *state.Store) (findings []alert.Finding) {
	if ctx == nil {
		ctx = context.Background()
	}
	if incompleteCollectorFrom(ctx) == nil {
		ctx, _ = withIncompleteCheckCollector(ctx)
	}
	wpConfigs := wpCoreScanRoots(ctx)
	listed := !checkMarkedIncomplete(ctx, "wp_core")
	coverage := newWPVerificationBatch(ctx, store.Global(), "core", logicalOwnerWPCoreVerification, wpConfigs)
	defer func() {
		err := coverage.finish(ctx, listed)
		if _, disabled := disabledLogicalOwners(cfg)[logicalOwnerWPCoreVerification]; !disabled {
			findings = append(findings, wpVerificationFindings(ctx, coverage.db, "core", logicalOwnerWPCoreVerification, err)...)
		}
	}()
	if len(wpConfigs) == 0 {
		return nil
	}

	cache := GlobalCMSCache()

	var mu sync.Mutex
	var wg sync.WaitGroup
	var releases wpCoreReleaseChecksums
	// An install whose verification was lost keeps its findings. The others
	// are answered for, so one broken site cannot hold back their cleanup.
	done := make(map[string]bool, len(wpConfigs))
	unverified, reportedOnly := false, false

	batch := wpCoreBatches.begin(len(wpConfigs), wpChecksumWorkers)
	defer batch.abandon(ctx)
	jobs := make(chan int, len(wpConfigs))
	for i := 0; i < wpChecksumWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				wpConfig, work := wpConfigs[index], batch.tasks[index]
				work.admit()
				stop := false
				work.run(ctx, cmdTimeout, func() {
					if parentErr := ctx.Err(); parentErr != nil {
						work.withdraw(parentErr)
						stop = true
						return
					}
					wpPath := filepath.Dir(wpConfig)
					user := wpConfigUser(wpPath)

					out, err := runCmdCombinedContext(ctx, "wp", "core", "verify-checksums",
						"--path="+wpPath, "--allow-root")
					work.progress()
					if parentErr := ctx.Err(); parentErr != nil {
						work.withdraw(parentErr)
						stop = true
						return
					}

					result := store.WPVerificationResult{State: "verified"}
					if err != nil {
						result = wpVerificationFailure(err, out)
					}
					coverage.record(wpPath, result)
					completed := wpCoreVerificationCompleted(err, out)
					// Queue delivery and coverage differ. A refusal can be a
					// finished task without establishing the state of any file.
					mu.Lock()
					if err == nil || completed || result.State == "not_wordpress" {
						done[wpCoreScope(wpPath)] = true
					} else {
						done[state.UnreadWPCoreScope(wpPath)] = true
						// The verification report names a site wp-cli refused
						// and a missing wp-cli, so doctor need not repeat it.
						named := commandAbsent(err) || commandRefused(err)
						unverified = unverified || !named
						reportedOnly = reportedOnly || named
					}
					mu.Unlock()
					if err == nil {
						// Verification passed - cache all core files
						cacheWPCoreFiles(cache, wpPath)
						return
					}

					// Partial integrity output cannot complete a command killed by a signal.
					var commandExit *exec.ExitError
					if errors.As(err, &commandExit) && commandExit.ExitCode() < 0 {
						work.fail()
					}
					if out == nil {
						work.fail()
						return
					}

					outStr := string(out)
					lineEndingOnly := make(map[string]bool)
					onlyLineEndings := false
					if completed {
						lineEndingOnly, onlyLineEndings = releases.lineEndingOnly(wpPath, out)
					}
					var extraneous []string
					reported := false
					for _, line := range strings.Split(outStr, "\n") {
						reported = reported || wpChecksumModifiedFilePath(line) != "" || strings.Contains(line, "should not exist")
						if wpChecksumLineHasExtraneousCoreFile(line) {
							extraneous = append(extraneous, strings.TrimSpace(line))
							continue
						}
						// A shipped core file whose bytes changed is where backdoors
						// are appended; that is worse than an extra file, and the
						// path lets Re-check and the operator go straight to it.
						if rel := wpChecksumModifiedCoreFile(line); rel != "" && !lineEndingOnly[rel] {
							mu.Lock()
							findings = append(findings, alert.Finding{
								Severity:      wpCoreModifiedSeverity(wpCoreFilePathWithin(wpPath, rel), rel),
								Check:         "wp_core_integrity",
								Message:       fmt.Sprintf("WordPress core file modified for %s", user),
								Details:       fmt.Sprintf("Path: %s\nFile: %s\n%s", wpPath, rel, line),
								FilePath:      wpCoreFilePathWithin(wpPath, rel),
								CoverageScope: wpCoreScope(wpPath),
							})
							mu.Unlock()
						}
					}
					if len(extraneous) > 0 {
						collapsed := wpCoreExtraneousFinding(user, wpPath, extraneous)
						// No single file to name, so the install's owner carries
						// the identity correlation needs.
						if owner, ok := installOwner(wpConfig); ok {
							collapsed.TenantID = owner
						}
						mu.Lock()
						findings = append(findings, collapsed)
						mu.Unlock()
					}
					if completed {
						state := "modified"
						if onlyLineEndings {
							state = "verified"
						}
						coverage.record(wpPath, store.WPVerificationResult{State: state})
					}
					// A refusal still reached the worker and finished its job.
					if !reported && !commandRefused(err) {
						work.fail()
					}
				})
				if stop {
					return
				}
			}
		}()
	}

	for index := range wpConfigs {
		if ctx.Err() != nil {
			break
		}
		jobs <- index
	}
	close(jobs)
	wg.Wait()
	batch.abandon(ctx)
	if unverified {
		markCheckIncomplete(ctx, "wp_core")
	} else if reportedOnly {
		markCheckPartial(ctx, "wp_core")
	}
	if !listed || unverified || reportedOnly {
		if listed {
			done[state.WPCoreInventory] = true
		}
		recordCompletedCoverageScopes(ctx, "wp_core", done)
	}

	fmt.Fprintf(os.Stderr, "CMS hash cache: %d verified core files cached\n", cache.Size())

	return findings
}

// wpCoreExtraneousSampleLimit bounds how many wp-cli lines the collapsed
// extra-file finding quotes. Enough to recognise the shape of the damage
// without turning one broken install into a wall of text.
const wpCoreExtraneousSampleLimit = 15

// wpCoreScope names one WordPress install as a unit of the core check.
func wpCoreScope(wpPath string) string { return state.WPCoreScope(wpPath) }

// wpCoreExtraneousFinding collapses every "should not exist" line wp-cli
// reported for one install into a single finding. The lines describe one
// condition -- this core is not the release it claims to be -- and a core
// rebuilt from an older release reports every file the newer one shipped, so
// emitting them per file buries the rest of the scan. Identity is pinned to
// the install so the row survives the operator deleting the files one by one.
func wpCoreExtraneousFinding(user, wpPath string, lines []string) alert.Finding {
	sorted := append([]string(nil), lines...)
	sort.Strings(sorted)
	var details strings.Builder
	fmt.Fprintf(&details, "Path: %s\n", wpPath)
	fmt.Fprintf(&details, "Core files reported as extraneous: %d\n", len(sorted))
	for _, line := range firstN(sorted, wpCoreExtraneousSampleLimit) {
		details.WriteString(line)
		details.WriteString("\n")
	}
	if extra := len(sorted) - wpCoreExtraneousSampleLimit; extra > 0 {
		fmt.Fprintf(&details, "... and %d more\n", extra)
	}
	return alert.Finding{
		Severity:      alert.High,
		Check:         "wp_core_integrity",
		Message:       fmt.Sprintf("WordPress core integrity failure for %s", user),
		Details:       details.String(),
		DedupKey:      "extraneous:" + wpPath,
		CoverageScope: wpCoreScope(wpPath),
	}
}

// cacheWPCoreFiles hashes all PHP files in wp-includes/ and wp-admin/
// for a verified-clean WordPress installation and adds them to the cache.
func cacheWPCoreFiles(cache *CMSHashCache, wpPath string) {
	coreDirs := []string{
		filepath.Join(wpPath, "wp-includes"),
		filepath.Join(wpPath, "wp-admin"),
	}
	// Also cache root-level WP core files
	rootFiles := []string{
		"wp-cron.php", "wp-login.php", "wp-settings.php",
		"wp-load.php", "wp-blog-header.php", "wp-links-opml.php",
		"wp-mail.php", "wp-signup.php", "wp-activate.php",
		"wp-comments-post.php", "wp-trackback.php", "xmlrpc.php",
		"index.php",
	}
	for _, name := range rootFiles {
		path := filepath.Join(wpPath, name)
		if hash := HashFile(path); hash != "" {
			if info, err := osFS.Stat(path); err == nil {
				cache.Add(hash, info.Size())
			}
		}
	}

	for _, dir := range coreDirs {
		_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() {
				return nil
			}
			name := strings.ToLower(info.Name())
			if strings.HasSuffix(name, ".php") || strings.HasSuffix(name, ".js") {
				if hash := HashFile(path); hash != "" {
					cache.Add(hash, info.Size())
				}
			}
			return nil
		})
	}
}

func extractUser(path string) string {
	if InJailMount(path) {
		return "unknown"
	}
	parts := strings.Split(path, "/")
	for i, p := range parts {
		if p == "home" && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return "unknown"
}

// wpCoreScanRoots lists the WordPress installs to verify. Discovery is shared
// (wpinstalls.go): core files are tampered with in subdomain and nested
// installs as readily as in a primary document root.
func wpCoreScanRoots(ctx context.Context) []string {
	found := lookupWPInstalls(ctx, "")
	if found.incomplete || len(found.unread) > 0 {
		// This check settles its findings per install and needs to know
		// whether the list is whole.
		markCheckIncomplete(ctx, "wp_core")
	}
	found.applySkipped(ctx, "wp_core")
	out := make([]string, 0, len(found.installs))
	for _, in := range found.installs {
		out = append(out, in.ConfigPath)
	}
	return out
}
