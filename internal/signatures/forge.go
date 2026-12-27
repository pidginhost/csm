package signatures

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/remotedata"
	"github.com/pidginhost/csm/internal/yara"
)

const (
	forgeReleasesURL = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"
	forgeHTTPTimeout = 30 * time.Second
	forgeMaxZIPSize  = 20 * 1024 * 1024
)

var forgeTierAsset = map[string]string{
	"core":     "packages/core/yara-rules-core.yar",
	"extended": "packages/extended/yara-rules-extended.yar",
	"full":     "packages/full/yara-rules-full.yar",
}

var forgeAtomicWrite = atomicio.AtomicWrite

// ForgeUpdate checks for a new YARA Forge release and downloads it if newer.
// An older release is refused with ErrUpdateRollback.
// A detached signature is fetched from the ZIP URL + ".sig" and verified
// against the raw ZIP content before extraction.
func ForgeUpdate(rulesDir, tier, currentVersion, signingKey string, disabledRules []string) (newVersion string, ruleCount int, err error) {
	return ForgeUpdateFromURL(rulesDir, tier, currentVersion, signingKey, "", disabledRules, yara.TestCompile)
}

// ForgeUpdateFromURL is ForgeUpdate with an explicit signed ZIP source. The
// downloadURL may contain {tier} and {version}; the signature is fetched from
// the resolved ZIP URL plus ".sig". compileCheck compiles the downloaded tier
// before it replaces anything on disk; the daemon passes its compile worker so
// downloaded rules never compile in a root process. It is required: an
// omitted check must not fall back to compiling here.
func ForgeUpdateFromURL(rulesDir, tier, currentVersion, signingKey, downloadURL string, disabledRules []string, compileCheck func(string) error) (newVersion string, ruleCount int, err error) {
	if compileCheck == nil {
		return "", 0, errors.New("YARA Forge update: no compile check for the downloaded rules")
	}
	if _, ok := forgeTierAsset[tier]; !ok {
		return "", 0, fmt.Errorf("unknown YARA Forge tier: %q (valid: core, extended, full)", tier)
	}
	if e := requireSigningKey(signingKey); e != nil {
		return "", 0, e
	}
	if strings.TrimSpace(downloadURL) == "" {
		return "", 0, fmt.Errorf("signatures.yara_forge.download_url is required: upstream YARA Forge does not publish CSM detached signatures")
	}

	latestTag, err := forgeResolveLatestTag(downloadURL, tier)
	if err != nil {
		return "", 0, fmt.Errorf("checking YARA Forge release: %w", err)
	}

	outFile := filepath.Join(rulesDir, fmt.Sprintf("yara-forge-%s.yar", tier))
	// Only a nonempty tier can keep the scanner covered during cleanup.
	info, statErr := os.Stat(outFile)
	if statErr != nil && !os.IsNotExist(statErr) {
		return "", 0, fmt.Errorf("checking existing Forge tier: %w", statErr)
	}
	if statErr == nil && !info.Mode().IsRegular() {
		return "", 0, errors.New("existing Forge tier is not a regular file")
	}
	installed := statErr == nil && info.Size() > 0
	if installed && latestTag == currentVersion {
		return currentVersion, 0, nil
	}

	zipURL := forgeDownloadURL(downloadURL, tier, latestTag)
	zipData, err := forgeDownload(zipURL)
	if err != nil {
		return "", 0, fmt.Errorf("downloading YARA Forge %s: %w", tier, err)
	}

	sig, err := fetchSignature(zipURL + ".sig")
	if err != nil {
		return "", 0, fmt.Errorf("YARA Forge signature verification required but failed: %w", err)
	}
	if e := VerifySignature(signingKey, zipData, sig); e != nil {
		return "", 0, fmt.Errorf("YARA Forge signature invalid: %w", e)
	}

	assetPath := forgeTierAsset[tier]
	disabled := mergeDisabledRules(disabledRules)
	yarContent, ruleCount, err := remotedata.ForgeRules(context.Background(), assetPath, disabled, bytes.NewReader(zipData))
	if err != nil {
		return "", 0, fmt.Errorf("extracting YARA Forge rules: %w", err)
	}

	installedTag := ""
	if installed {
		// #nosec G304 -- fixed name pattern in the operator's rules directory.
		current, readErr := os.ReadFile(outFile)
		if readErr != nil {
			return "", 0, fmt.Errorf("reading the installed Forge rules: %w", readErr)
		}
		// The same rules under another tag take nothing away. The installed
		// file may still hold rules that were disabled after its download.
		if !bytes.Equal(yara.StripRules(current, disabled), yarContent) {
			installedTag = currentVersion
		}
	}
	if err := refuseForgeRollback(rulesDir, latestTag, installedTag, yarContent); err != nil {
		return "", 0, err
	}

	if err := compileCheck(string(yarContent)); err != nil {
		return "", 0, fmt.Errorf("YARA compilation test failed (keeping existing rules): %w", err)
	}

	if err := os.MkdirAll(rulesDir, 0700); err != nil {
		return "", 0, fmt.Errorf("creating rules dir: %w", err)
	}
	if installed {
		if err := removeInactiveForgeTiers(rulesDir, tier); err != nil {
			return "", 0, err
		}
		if err := forgeAtomicWrite(outFile, 0600, yarContent); err != nil {
			return "", 0, fmt.Errorf("installing rules: %w", err)
		}
		return latestTag, ruleCount, nil
	}
	if err := forgeAtomicWrite(outFile, 0600, yarContent); err != nil {
		return "", 0, fmt.Errorf("installing rules: %w", err)
	}
	if err := removeInactiveForgeTiers(rulesDir, tier); err != nil {
		return "", 0, err
	}

	return latestTag, ruleCount, nil
}

// refuseForgeRollback rejects a signed release older than the installed one.
// The version tag is not signed, so the creation date inside the signed rules
// decides, across all tiers on disk: a tier change is no way back either. The
// tag decides only between releases of one day and over undated rules, so a
// false tag cannot block later releases. currentTag is empty when it must not
// decide: no recorded version, or the same rules under another tag. Without an
// installed tier there is nothing to roll back, which also lets an operator
// accept an older release.
func refuseForgeRollback(rulesDir, tag, currentTag string, next []byte) error {
	installed := ""
	for tier := range forgeTierAsset {
		path := filepath.Join(rulesDir, fmt.Sprintf("yara-forge-%s.yar", tier))
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) || err == nil && !info.Mode().IsRegular() {
			continue
		}
		var data []byte
		if err == nil {
			// #nosec G304 -- fixed name pattern in the operator's rules directory.
			data, err = os.ReadFile(path)
		}
		if err != nil {
			return fmt.Errorf("reading the installed Forge rules: %w", err)
		}
		installed = max(installed, forgeCreationDate(data))
	}
	offered := forgeCreationDate(next)
	switch {
	case offered == "" && installed != "":
		return fmt.Errorf("%w: YARA Forge release %s has no creation date, the installed one is from %s", ErrUpdateRollback, tag, installed)
	case offered < installed:
		return fmt.Errorf("%w: YARA Forge release %s was created %s, the installed one %s", ErrUpdateRollback, tag, offered, installed)
	case installed != "" && offered > installed:
		return nil
	case currentTag != "" && compareForgeTags(tag, currentTag) < 0:
		return fmt.Errorf("%w: YARA Forge release %s is older than the installed %s", ErrUpdateRollback, tag, currentTag)
	}
	return nil
}

var forgeCreated = regexp.MustCompile(`(?m)^[ \t*]*Creation Date:[ \t]*(\d{4}-\d{2}-\d{2}(?: \d{2}:\d{2})?)[ \t\r]*$`)

// forgeCreationDate reads the date from the comment a Forge tier starts with,
// or "" when there is none. A withdrawal adds the time, so the release it
// replaces on the same day stays older. The results sort as text.
func forgeCreationDate(rules []byte) string {
	header, _, found := bytes.Cut(rules, []byte("*/"))
	if !found || !bytes.HasPrefix(header, []byte("/*")) {
		return ""
	}
	m := forgeCreated.FindSubmatch(header)
	if m == nil {
		return ""
	}
	created := string(m[1])
	if _, err := time.Parse("2006-01-02 15:04"[:len(created)], created); err != nil {
		return ""
	}
	return created
}

func removeInactiveForgeTiers(rulesDir, activeTier string) error {
	for t := range forgeTierAsset {
		if t == activeTier {
			continue
		}
		path := filepath.Join(rulesDir, fmt.Sprintf("yara-forge-%s.yar", t))
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("removing inactive Forge tier %s: %w", t, err)
		}
	}
	return nil
}

func forgeDownloadURL(tmpl, tier, version string) string {
	url := strings.TrimSpace(tmpl)
	url = strings.ReplaceAll(url, "{tier}", tier)
	url = strings.ReplaceAll(url, "{version}", version)
	return url
}

// errForgePointerAbsent signals that the mirror publishes no latest-version
// pointer (404 or a template without a {version} directory), so the caller
// should fall back to the upstream GitHub release tag.
var errForgePointerAbsent = errors.New("mirror latest pointer absent")

// forgeTagPattern constrains a version tag before it is interpolated into a
// download URL. YARA Forge tags are short date/version tokens (e.g. 20260705,
// v2026.04.11); restricting the charset stops a tampered pointer from
// redirecting the download via path traversal.
var forgeTagPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func forgeValidTag(tag string) bool {
	return forgeTagPattern.MatchString(strings.TrimSpace(tag))
}

// forgeDateTag matches a tag that starts with a date, such as 20260705,
// v2026.04.11 or 2026-4-11.
var (
	forgeDateTag = regexp.MustCompile(`^[vV]?(?:(\d{4})(\d{2})(\d{2})|(\d{4})[._-](\d{1,2})[._-](\d{1,2}))(\D.*)?$`)
	forgeTagPart = regexp.MustCompile(`\d+|[A-Za-z]+`)
	// forgePreRelease lists the words that sort a tag before its plain form.
	forgePreRelease = []string{"dev", "alpha", "beta", "pre", "rc"}
)

// compareForgeTags orders every tag forgeValidTag accepts. Dates compare as
// dates in any spelling, other numbers by value and words without case;
// punctuation only separates. A longer tag is newer, except that 1.0-rc1
// precedes 1.0.
func compareForgeTags(a, b string) int {
	x, y := forgeTagParts(a), forgeTagParts(b)
	for i := range max(len(x), len(y)) {
		var p, q string
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		c := cmp.Compare(forgePartRank(p), forgePartRank(q))
		if c == 0 && forgePartRank(p) == forgeNumberRank {
			c = cmp.Compare(len(p), len(q))
		}
		if c = cmp.Or(c, strings.Compare(p, q)); c != 0 {
			return c
		}
	}
	return 0
}

func forgeTagParts(tag string) []string {
	if m := forgeDateTag.FindStringSubmatch(tag); m != nil {
		tag = fmt.Sprintf("%s%02s%02s%s", m[1]+m[4], m[2]+m[5], m[3]+m[6], m[7])
	} else if len(tag) > 1 && (tag[0] == 'v' || tag[0] == 'V') && tag[1] >= '0' && tag[1] <= '9' {
		tag = tag[1:]
	}
	parts := forgeTagPart.FindAllString(strings.ToLower(tag), -1)
	for i, part := range parts {
		if part[0] <= '9' {
			// Without leading zeros the longer number is the larger one.
			parts[i] = "0" + strings.TrimLeft(part, "0")
		}
	}
	return parts
}

const forgeNumberRank = 2

// forgePartRank puts pre-release words before the end of a tag, and other
// words between the end and a number.
func forgePartRank(part string) int {
	if i := slices.Index(forgePreRelease, part); i >= 0 {
		return i - len(forgePreRelease)
	}
	switch {
	case part == "":
		return 0
	case part[0] > '9':
		return 1
	default:
		return forgeNumberRank
	}
}

// forgeLatestPointerURL derives the mirror's latest-version pointer URL from
// the download template. The pointer lives in the directory that holds the
// per-{version} subdirectories:
//
//	https://host/csm/yara-forge/{version}/yara-forge-rules-{tier}.zip
//	                                    -> https://host/csm/yara-forge/latest
//
// Returns ("", false) when the template has no {version} path segment, in
// which case there is no version-scoped directory to point into.
func forgeLatestPointerURL(tmpl, tier string) (string, bool) {
	tmpl = strings.ReplaceAll(strings.TrimSpace(tmpl), "{tier}", tier)
	schemeEnd := strings.Index(tmpl, "://")
	if schemeEnd < 0 {
		return "", false
	}
	authorityStart := schemeEnd + len("://")
	authorityEndRel := strings.IndexAny(tmpl[authorityStart:], "/?#")
	if authorityEndRel < 0 {
		return "", false
	}
	pathStart := authorityStart + authorityEndRel
	if tmpl[pathStart] != '/' {
		return "", false
	}
	pathEnd := len(tmpl)
	if pathEndRel := strings.IndexAny(tmpl[pathStart:], "?#"); pathEndRel >= 0 {
		pathEnd = pathStart + pathEndRel
	}

	const versionPlaceholder = "{version}"
	for search := pathStart; search < pathEnd; {
		rel := strings.Index(tmpl[search:pathEnd], versionPlaceholder)
		if rel < 0 {
			return "", false
		}
		i := search + rel
		after := i + len(versionPlaceholder)
		standaloneSegment := tmpl[i-1] == '/' && (after == pathEnd || tmpl[after] == '/')
		if standaloneSegment {
			base := tmpl[:i]
			if strings.Contains(base, versionPlaceholder) {
				return "", false
			}
			return base + "latest", true
		}
		search = after
	}
	return "", false
}

// forgeLatestTagFromMirror fetches the mirror's latest-version pointer and
// returns the tag it names. It returns errForgePointerAbsent when the pointer
// is not published so the caller can fall back to the GitHub release API.
func forgeLatestTagFromMirror(downloadURL, tier string) (string, error) {
	pointerURL, ok := forgeLatestPointerURL(downloadURL, tier)
	if !ok {
		return "", errForgePointerAbsent
	}

	resp, err := get(context.Background(), pointerURL, forgeHTTPTimeout)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return "", errForgePointerAbsent
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("mirror latest pointer returned %d", resp.StatusCode)
	}

	raw, err := readForgeReply(resp.Body, 128)
	if err != nil {
		return "", fmt.Errorf("reading mirror latest pointer: %w", err)
	}
	tag := strings.TrimSpace(string(raw))
	if !forgeValidTag(tag) {
		return "", fmt.Errorf("mirror latest pointer has invalid tag %q", tag)
	}
	return tag, nil
}

// forgeResolveLatestTag resolves the newest downloadable version. It prefers
// the mirror's own latest pointer -- the mirror only holds versions it has
// signed and published, so resolving from it can never request a version the
// mirror lacks (the root cause of the release-day 404 gap when GitHub outran
// the weekly mirror sync). It falls back to the upstream GitHub release tag
// only when the mirror publishes no pointer, preserving prior behavior for
// older mirror layouts and download_url templates without a {version} segment.
func forgeResolveLatestTag(downloadURL, tier string) (string, error) {
	tag, err := forgeLatestTagFromMirror(downloadURL, tier)
	if err == nil {
		return tag, nil
	}
	if !errors.Is(err, errForgePointerAbsent) {
		return "", err
	}
	tag, err = forgeLatestTag()
	if err != nil {
		return "", err
	}
	if !forgeValidTag(tag) {
		return "", fmt.Errorf("GitHub release has invalid tag %q", tag)
	}
	return tag, nil
}

func forgeLatestTag() (string, error) {
	resp, err := get(context.Background(), forgeReleasesURL, forgeHTTPTimeout)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub API returned %d", resp.StatusCode)
	}

	tag, err := remotedata.ReleaseTag(context.Background(), resp.Body)
	if err != nil {
		return "", fmt.Errorf("reading release JSON: %w", err)
	}
	return tag, nil
}

func readForgeReply(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("forge reply exceeds size limit")
	}
	return data, nil
}

func forgeDownload(url string) ([]byte, error) {
	resp, err := get(context.Background(), url, forgeHTTPTimeout)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download returned %d", resp.StatusCode)
	}

	data, err := readForgeReply(resp.Body, forgeMaxZIPSize)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}
	return data, nil
}
