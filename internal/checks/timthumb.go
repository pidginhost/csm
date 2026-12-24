package checks

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// timThumbFixedVersion is the last TimThumb release. The project was abandoned
// in 2014; anything below this carries the CVE-2011-4106 remote-code-execution
// bug that let attackers write PHP into the image cache -- the entry vector in
// the 2026-07-20 cross-account compromise.
const timThumbFixedVersion = "2.8.14"

// timThumbReadHead bounds how much of each candidate file is read: the version
// define and feature constants are always near the top.
const timThumbReadHead = 16 * 1024

// timThumbScanDepth bounds the per-docroot recursive descent. TimThumb ships
// bundled in themes, sometimes several directories deep (framework/scripts).
const timThumbScanDepth = 10

var timThumbVersionRE = timThumbDefineMatcher("VERSION", `['"]([0-9]+(?:\.[0-9]+)*)['"]`)

// timThumbFeatureRE holds the boolean feature constants that make a copy
// directly exploitable, compiled once rather than per scanned file.
var timThumbFeatureRE = map[string]*regexp.Regexp{
	timThumbWebshot:     timThumbFeatureMatcher(timThumbWebshot),
	timThumbExternal:    timThumbFeatureMatcher(timThumbExternal),
	timThumbAllExternal: timThumbFeatureMatcher(timThumbAllExternal),
}

const (
	timThumbWebshot     = "WEBSHOT_ENABLED"
	timThumbExternal    = "ALLOW_EXTERNAL"
	timThumbAllExternal = "ALLOW_ALL_EXTERNAL_SITES"
)

// timThumbFeatureMatcher builds the define('NAME', true) matcher for a feature
// constant.
func timThumbFeatureMatcher(name string) *regexp.Regexp {
	return timThumbDefineMatcher(name, `(true)`)
}

// timThumbFeatureDisabledRE matches define('NAME', false). Absence of a define
// is deliberately NOT treated as disabled: TimThumb sets these defaults
// elsewhere, so a file that simply does not mention the constant tells us
// nothing about whether the feature is on.
var timThumbFeatureDisabledRE = map[string]*regexp.Regexp{
	timThumbWebshot:     timThumbDisabledMatcher(timThumbWebshot),
	timThumbExternal:    timThumbDisabledMatcher(timThumbExternal),
	timThumbAllExternal: timThumbDisabledMatcher(timThumbAllExternal),
}

func timThumbDisabledMatcher(name string) *regexp.Regexp {
	return timThumbDefineMatcher(name, `(false)`)
}

// timThumbFeatureExplicitlyDisabled reports a visible define(NAME, false).
// An unknown name compiles on demand rather than silently reporting false, so a
// new caller cannot get a wrong answer; the map itself is never mutated, which
// keeps concurrent scans race-free.
func timThumbFeatureExplicitlyDisabled(head []byte, name string) bool {
	re, ok := timThumbFeatureDisabledRE[name]
	if !ok {
		re = timThumbDisabledMatcher(name)
	}
	if timThumbDefineValue(head, re) == "" {
		return false
	}
	return !timThumbFeatureEnabled(head, name)
}

// timThumbCandidateName reports whether a filename is a TimThumb-style script by
// convention. Content confirmation happens in looksLikeTimThumb.
func timThumbCandidateName(nameLower string) bool {
	return nameLower == "timthumb.php" || nameLower == "thumb.php"
}

// looksLikeTimThumb confirms a file is actually TimThumb rather than an
// unrelated theme thumbnail helper. It keys on constants unique to TimThumb so
// a generic thumb.php is never flagged.
func looksLikeTimThumb(head []byte) bool {
	lower := bytes.ToLower(head)
	if bytes.Contains(lower, []byte("timthumb")) {
		return true
	}
	// Older or renamed copies without the header name still carry these
	// TimThumb-specific configuration constants.
	if bytes.Contains(lower, []byte("block_external_leechers")) &&
		(bytes.Contains(lower, []byte("webshot")) || bytes.Contains(lower, []byte("allow_external"))) {
		return true
	}
	return false
}

// parseTimThumbVersion extracts the value of TimThumb's VERSION define, or ""
// when it is absent.
func parseTimThumbVersion(head []byte) string {
	return timThumbDefineValue(head, timThumbVersionRE)
}

func timThumbDefineMatcher(name, valuePattern string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)^define\s*\(\s*['"]` + regexp.QuoteMeta(name) +
		`['"]\s*,\s*` + valuePattern + `\s*\)`)
}

// timThumbDefineValue returns a literal from an executable define() call.
// Comment and string text cannot prove a copy is patched or a feature is off,
// so walk only PHP identifiers outside those regions before applying the small
// call matcher.
func timThumbDefineValue(head []byte, matcher *regexp.Regexp) string {
	code := stripPHPCommentsFromCode(string(head))
	inPHP := false
	for i := 0; i < len(code); i++ {
		if !inPHP {
			if i+1 < len(code) && code[i] == '<' && code[i+1] == '?' &&
				(i+5 > len(code) || !strings.EqualFold(code[i:i+5], "<?xml")) {
				inPHP = true
				i++
			}
			continue
		}
		if label, bodyStart, ok := phpHeredocOpen(code, i); ok {
			i = phpHeredocEnd(code, bodyStart, label) - 1
			continue
		}
		if isPHPQuote(code[i]) || code[i] == '`' {
			i = skipPHPString(code, i)
			continue
		}
		if i+1 < len(code) && code[i] == '?' && code[i+1] == '>' {
			inPHP = false
			i++
			continue
		}
		if !isPHPIdentifierStart(code[i]) {
			continue
		}
		end := i + 1
		for end < len(code) && isPHPIdentifierPart(code[end]) {
			end++
		}
		if strings.EqualFold(code[i:end], "define") {
			if match := matcher.FindStringSubmatch(code[i:]); len(match) == 2 {
				return match[1]
			}
		}
		i = end - 1
	}
	return ""
}

// timThumbVersionLess reports whether dotted numeric version a is older than b.
func timThumbVersionLess(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		var av, bv int
		if i < len(as) {
			av, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			bv, _ = strconv.Atoi(bs[i])
		}
		if av != bv {
			return av < bv
		}
	}
	return false
}

// assessTimThumb grades a confirmed TimThumb file. A version below the last
// patched release (or an unparseable one) carries the known RCE and is High; a
// patched-but-abandoned copy is a Warning to remove.
func assessTimThumb(head []byte) (alert.Severity, []string) {
	var reasons []string
	version := parseTimThumbVersion(head)
	exploitable := false
	switch {
	case version == "":
		reasons = append(reasons, "version could not be determined")
		exploitable = true
	case timThumbVersionLess(version, timThumbFixedVersion):
		reasons = append(reasons, fmt.Sprintf("version %s predates the last patch %s (CVE-2011-4106 remote code execution)", version, timThumbFixedVersion))
		exploitable = true
	default:
		reasons = append(reasons, fmt.Sprintf("version %s is deprecated and unmaintained", version))
	}
	if timThumbFeatureEnabled(head, timThumbWebshot) {
		reasons = append(reasons, "WebShot feature is enabled (remote command execution)")
		exploitable = true
	}
	if timThumbFeatureEnabled(head, timThumbExternal) {
		reasons = append(reasons, "external image fetching is enabled (SSRF and cache-poisoning surface)")
		exploitable = true
	}
	if exploitable {
		return alert.High, reasons
	}
	return alert.Warning, reasons
}

// timThumbMitigated reports whether a copy has nothing left to act on: the final
// release, with every remote-fetch and screenshot feature explicitly off. The
// remote-fetch path is what CVE-2011-4106 abused to write PHP into the image
// cache, so with it disabled on the last version there is no fix to apply and no
// residual exposure -- only the fact that the project is abandoned, which
// re-reporting every scan does not help anyone act on.
//
// Anything else (older release, unreadable version, any risky feature on) is
// still reported. This is a judgement about the file's own contents, never about
// where it lives.
func timThumbMitigated(head []byte) bool {
	if parseTimThumbVersion(head) != timThumbFixedVersion {
		return false
	}
	for _, feature := range []string{timThumbWebshot, timThumbExternal, timThumbAllExternal} {
		if !timThumbFeatureExplicitlyDisabled(head, feature) {
			return false
		}
	}
	return true
}

// timThumbFeatureEnabled reports whether a TimThumb boolean constant is defined
// true. Matches define('NAME', true) with optional whitespace. Unknown names
// fall back to compiling on demand so a new caller cannot silently read false.
func timThumbFeatureEnabled(head []byte, name string) bool {
	re, ok := timThumbFeatureRE[name]
	if !ok {
		re = timThumbFeatureMatcher(name)
	}
	return timThumbDefineValue(head, re) != ""
}

// CheckVulnerableTimThumb scans web document roots for bundled TimThumb scripts
// and reports each confirmed instance. Detection-only: TimThumb is legitimate
// (if abandoned) code, so it is never auto-quarantined -- removing it would
// break the theme.
func CheckVulnerableTimThumb(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
	if ctx == nil {
		ctx = context.Background()
	}
	var findings []alert.Finding
	for _, homeEntry := range scanHomeDirsWithCoverage(ctx, "vulnerable_timthumb") {
		if ctx.Err() != nil {
			return findings
		}
		if !homeEntry.IsDir() {
			continue
		}
		homeDir := scanHomeDirPath(homeEntry)
		docRoots := []string{filepath.Join(homeDir, "public_html")}
		subDirs, err := osFS.ReadDir(homeDir)
		markTenantReadError(ctx, "vulnerable_timthumb", err)
		for _, sd := range subDirs {
			if sd.IsDir() && sd.Name() != "public_html" && sd.Name() != "mail" &&
				!strings.HasPrefix(sd.Name(), ".") && sd.Name() != "etc" &&
				sd.Name() != "logs" && sd.Name() != "ssl" && sd.Name() != "tmp" {
				docRoots = append(docRoots, filepath.Join(homeDir, sd.Name()))
			}
		}
		for _, docRoot := range docRoots {
			scanForTimThumb(ctx, docRoot, timThumbScanDepth, &findings)
			if ctx.Err() != nil {
				return findings
			}
		}
	}
	return findings
}

// scanForTimThumb recursively walks dir for TimThumb scripts and appends a
// finding per confirmed instance.
func scanForTimThumb(ctx context.Context, dir string, maxDepth int, findings *[]alert.Finding) {
	if ctx.Err() != nil || maxDepth <= 0 {
		return
	}
	entries, err := osFS.ReadDir(dir)
	if err != nil {
		markTenantReadError(ctx, "vulnerable_timthumb", err)
		return
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		name := entry.Name()
		fullPath := filepath.Join(dir, name)
		if entry.IsDir() {
			scanForTimThumb(ctx, fullPath, maxDepth-1, findings)
			continue
		}
		if !timThumbCandidateName(strings.ToLower(name)) {
			continue
		}
		head, err := readFileHead(fullPath, timThumbReadHead)
		markTenantReadError(ctx, "vulnerable_timthumb", err)
		if head == nil || !looksLikeTimThumb(head) {
			continue
		}
		if timThumbMitigated(head) {
			continue
		}
		severity, reasons := assessTimThumb(head)
		*findings = append(*findings, alert.Finding{
			Severity: severity,
			Check:    "vulnerable_timthumb",
			Message:  fmt.Sprintf("Vulnerable TimThumb image resizer: %s", fullPath),
			Details:  "Remove or replace it. " + strings.Join(reasons, "; ") + ".",
			FilePath: fullPath,
		})
	}
}
