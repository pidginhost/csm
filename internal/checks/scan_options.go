package checks

import (
	"context"
	"strings"

	"github.com/pidginhost/csm/internal/config"
)

const (
	fullScanMaxFileMBDefault = 16
	fullScanMaxFileMBMax     = 4096
)

// ScanCoverageFailure reports whether a finding means the account scan
// missed part of its scope. Unresolved sites are reported separately.
func ScanCoverageFailure(check string) bool {
	switch check {
	case "check_timeout", "check_panic", "full_scan_file_too_large", "phishing_kit_archive_unscannable", "account_scan", "account_scan_error":
		return true
	}
	return strings.HasSuffix(check, "_incomplete") || strings.HasSuffix(check, "_truncated")
}

// scanForceContent reports whether the current scan should bypass the
// clean-file content cache (phpcontentcache.json). True only when ctx carries
// AccountScanOptions with ForceContent=true, i.e. an explicit full-scan audit.
// Normal scheduled scans and any context without options return false.
func scanForceContent(ctx context.Context) bool {
	opts, ok := ScanOptionsFromContext(ctx)
	return ok && opts.ForceContent
}

// scanForceFileIndex reports whether the current scan is a file-index audit
// run. True only when ctx carries AccountScanOptions with ForceFileIndex=true.
// In audit mode CheckFileIndex enumerates only the in-scope account, bypasses
// the directory mtime cache, and writes none of the three live state files
// (fileindex.current, fileindex.previous, dircache.json).
func scanForceFileIndex(ctx context.Context) bool {
	opts, ok := ScanOptionsFromContext(ctx)
	return ok && opts.ForceFileIndex
}

// scanRespectsIgnores reports whether the current scan should honour
// cfg.Suppressions.IgnorePaths. When ctx carries AccountScanOptions with
// RespectIgnores=false (i.e. an explicit full-scan / audit request), the caller
// wants full coverage and ignore_paths is bypassed. Normal scheduled scans and
// any call without options carry RespectIgnores=true (the safe default).
func scanRespectsIgnores(ctx context.Context, _ *config.Config) bool {
	if opts, ok := ScanOptionsFromContext(ctx); ok {
		return opts.RespectIgnores
	}
	return true
}

// scanMaxFileBytes returns the per-file byte limit for a full-scan context.
// When ctx carries AccountScanOptions, the options MaxFileBytes value is
// returned so an oversized file can be skipped with a warning. Returns 0 for
// all other contexts so normal scheduled scans are completely unaffected.
func scanMaxFileBytes(ctx context.Context) int64 {
	opts, ok := ScanOptionsFromContext(ctx)
	if !ok {
		return 0
	}
	return opts.MaxFileBytes
}

// accountScanMaxFiles returns the effective file cap for the current scan. When
// ctx carries AccountScanOptions (i.e. the caller is RunAccountScanWithOptions),
// the options MaxFiles value wins so a full scan (MaxFiles=0) is uncapped.
// Otherwise it falls back to the config-derived value so normal scheduled scans
// are unaffected.
func accountScanMaxFiles(ctx context.Context, cfg *config.Config) int {
	if opts, ok := ScanOptionsFromContext(ctx); ok {
		return opts.MaxFiles
	}
	return effectiveAccountScanMaxFiles(cfg)
}

// AccountScanOptions controls how RunAccountScanWithOptions enumerates and
// content-scans an account. The zero value is NOT the default: MaxFiles 0 means
// uncapped. Callers use DefaultAccountScanOptions for normal behaviour.
type AccountScanOptions struct {
	MaxFiles       int   // 0 = uncapped path ranking
	ForceContent   bool  // true = bypass clean-file content caches
	ForceFileIndex bool  // true = bypass file-index dir mtime cache, do not write live index
	RespectIgnores bool  // false = also scan suppressions.ignore_paths
	MaxFileBytes   int64 // 0 = use each check's existing per-file limit
	// HomesOnly leaves out the sites of a host without a panel. An automatic
	// scan sets it: a found site authorizes only what an operator starts.
	HomesOnly bool
}

// DefaultAccountScanOptions returns the options that reproduce today's
// RunAccountScan behaviour. All callers that want the existing cap and cache
// semantics should use this rather than constructing AccountScanOptions directly.
func DefaultAccountScanOptions(cfg *config.Config) AccountScanOptions {
	return AccountScanOptions{
		MaxFiles:       effectiveAccountScanMaxFiles(cfg),
		ForceContent:   false,
		ForceFileIndex: false,
		RespectIgnores: true,
		MaxFileBytes:   0,
	}
}

type scanOptionsKey struct{}

// ContextWithScanOptions attaches opts to ctx so that helpers called during a
// scan can read the active options without threading a parameter through every
// call site. Use ScanOptionsFromContext to retrieve them.
func ContextWithScanOptions(ctx context.Context, opts AccountScanOptions) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, scanOptionsKey{}, opts)
}

// ScanOptionsFromContext retrieves the AccountScanOptions stored by
// ContextWithScanOptions. ok is false when the context carries no options,
// which callers should treat as "use defaults".
func ScanOptionsFromContext(ctx context.Context) (AccountScanOptions, bool) {
	if ctx == nil {
		return AccountScanOptions{}, false
	}
	opts, ok := ctx.Value(scanOptionsKey{}).(AccountScanOptions)
	return opts, ok
}

// FullScanOptions builds the canonical option set for an uncapped full-scan
// audit job: no file cap, force content + file-index (bypass the clean-file and
// directory-mtime caches), and the configured per-file byte ceiling.
// respectIgnores is the only caller-chosen knob. Centralised here so the control
// handler and the WebUI enqueue path cannot drift on this security-relevant set.
func FullScanOptions(cfg *config.Config, respectIgnores bool) AccountScanOptions {
	return AccountScanOptions{
		MaxFiles:       0,
		ForceContent:   true,
		ForceFileIndex: true,
		RespectIgnores: respectIgnores,
		MaxFileBytes:   FullScanMaxFileBytes(cfg),
	}
}

// FullScanMaxFileBytes converts cfg.Thresholds.FullScanMaxFileMB to a byte
// limit for per-file content reads during a full-scan job. A configured value
// of 0, negative, or above the validated maximum falls back to 16 MiB so the
// caller never gets an unconstrained or overflowed limit from a bad field.
func FullScanMaxFileBytes(cfg *config.Config) int64 {
	mb := fullScanMaxFileMBDefault
	if cfg != nil && cfg.Thresholds.FullScanMaxFileMB > 0 && cfg.Thresholds.FullScanMaxFileMB <= fullScanMaxFileMBMax {
		mb = cfg.Thresholds.FullScanMaxFileMB
	}
	return int64(mb) * 1024 * 1024
}
