package checks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf16"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/workerproc"
	"github.com/pidginhost/csm/internal/zipdir"
	"golang.org/x/net/html"
)

// phishingReadSize is how much of an accepted HTML page is analysed. It
// matches the 100 KB acceptance ceiling: reading only the first 16 KB let a
// kit that opens with a large inline stylesheet keep its form past the read
// window and pass as clean.
const phishingReadSize = 100000

// phishingReadBuffers recycles the read windows. Most pages the walk reads
// are a few KB, and allocating and zeroing a fresh window for each one was a
// measurable share of the check's CPU. Only buf[:n] of a reused window holds
// the current file.
var phishingReadBuffers = sync.Pool{New: func() any {
	buf := make([]byte, phishingReadSize)
	return &buf
}}

// phishingScanMaxDepth bounds how deep CheckPhishing recurses below each doc
// root. Real kits land in date-nested WordPress upload folders
// (wp-content/uploads/YYYY/MM/<kit>/), six directory levels below the root, so
// the budget must clear that. No directory is pruned by name: anything the web
// server serves can hold a kit.
const phishingScanMaxDepth = 8

// ---------------------------------------------------------------------------
// Brand impersonation patterns
// ---------------------------------------------------------------------------

// phishingGenericBrandScoreFloor is the score a page matching only the
// "Generic Login" pseudo-brand must reach before it is flagged. The generic
// title patterns ("Sign In", "Secure Access") are ubiquitous on legitimate
// login pages and, unlike a real brand, are not themselves evidence of
// impersonation. A single equally-ubiquitous JS token (window.location,
// fetch) would otherwise clear the normal brand floor and mislabel a
// customer's own login page. Requiring this higher floor forces multiple
// independent signals (external exfil, trust badge, urgency, server-side
// credential capture) that a plain login page does not carry.
const phishingGenericBrandScoreFloor = 7

var googlePhishingTitles = []string{"google drive", "google docs", "google sign", "gmail", "google workspace", "sign in - google accounts"}

var phishingBrands = []struct {
	name          string
	titlePatterns []string
	bodyPatterns  []string
	generic       bool
}{
	{
		name:          "Microsoft/SharePoint",
		titlePatterns: []string{"sharepoint", "onedrive", "microsoft 365", "outlook web", "office 365", "ms online"},
		bodyPatterns:  []string{"sharepoint", "onedrive", "secured by microsoft", "microsoft corporation"},
	},
	{
		name:          "Google",
		titlePatterns: googlePhishingTitles,
		bodyPatterns:  []string{"google drive", "google docs", "accounts.google", "secured by google"},
	},
	{
		name:          "Dropbox",
		titlePatterns: []string{"dropbox", "shared file", "shared folder"},
		bodyPatterns:  []string{"dropbox", "dropbox.com", "secured by dropbox"},
	},
	{
		name:          "DocuSign",
		titlePatterns: []string{"docusign", "document signing", "e-signature"},
		bodyPatterns:  []string{"docusign", "please review and sign", "e-signature"},
	},
	{
		name:          "Adobe",
		titlePatterns: []string{"adobe sign", "adobe document", "adobe acrobat"},
		bodyPatterns:  []string{"adobe sign", "adobe document cloud", "secured by adobe"},
	},
	{
		name:          "WeTransfer",
		titlePatterns: []string{"wetransfer", "file transfer"},
		bodyPatterns:  []string{"wetransfer", "download your files"},
	},
	{
		name:          "Apple/iCloud",
		titlePatterns: []string{"icloud", "apple id", "find my"},
		bodyPatterns:  []string{"icloud.com", "apple id", "secured by apple"},
	},
	{
		name:          "PayPal",
		titlePatterns: []string{"paypal", "pay pal"},
		bodyPatterns:  []string{"paypal.com", "secured by paypal"},
	},
	{
		name:          "Webmail/Roundcube",
		titlePatterns: []string{"roundcube", "horde", "webmail login", "webmail ::", "squirrelmail", "zimbra"},
		bodyPatterns:  []string{"roundcube webmail", "horde login", "zimbra web client", "webmail login"},
		// Note: bare "squirrelmail"/"roundcube" removed from body - sites legitimately
		// link to their server's webmail (e.g. href="squirrelmail/index.php").
	},
	{
		name:          "cPanel/WHM",
		titlePatterns: []string{"cpanel", "whm login", "webhost manager"},
		bodyPatterns:  []string{"cpanel login", "whm login", "webhost manager"},
	},
	{
		name:          "Banking/Financial",
		titlePatterns: []string{"online banking", "bank login", "secure banking", "account login"},
		bodyPatterns:  []string{"online banking", "bank account", "transaction verification"},
	},
	{
		name:          "Generic Login",
		titlePatterns: []string{"secure access", "verify your", "confirm your identity", "account verification", "email verification", "sign in"},
		bodyPatterns:  []string{"verify your identity", "confirm your account", "unusual activity"},
		generic:       true,
	},
}

// ---------------------------------------------------------------------------
// Content-based indicators
// ---------------------------------------------------------------------------

// Credential harvesting patterns in page body.
var harvestIndicators = []string{
	"window.location.href",
	"window.location.replace",
	"window.location =",
	"document.location.href",
	"form.submit()",
	".workers.dev",
	"confirm access",
	"verify your email",
	"confirm your email",
	"verify identity",
	"continue to document",
	"access confirmed, redirecting",
	"secured by microsoft",
	"secured by google",
	"secured by apple",
	"256-bit encrypted",
	"256‑bit encrypted",
	// fetch/XHR exfiltration - silent credential POST without redirect
	"fetch(",
	"xmlhttprequest",
	"$.ajax(",
	"$.post(",
	"navigator.sendbeacon(",
}

// Redirect/exfiltration URL patterns.
var exfilPatterns = []string{
	".workers.dev",
	"//t.co/",
	"/redir?",
	"/redirect?",
	"effi.redir",
	"link?url=",
	"goto_url=",
	"//bit.ly/",
	"//tinyurl.com/",
	"//rb.gy/",
	"//is.gd/",
	"/servlet/effi.redir",
}

// Fake trust badge patterns - security claims in pages not on the brand's domain.
var trustBadgePatterns = []string{
	"secured by microsoft",
	"secured by google",
	"secured by apple",
	"secured by dropbox",
	"secured by adobe",
	"verified by microsoft",
	"protected by microsoft",
	"256-bit encrypted",
	"256‑bit encrypted",
	"ssl secured",
	"bank-level encryption",
	"enterprise security",
}

// Urgency language used to pressure victims.
var urgencyPatterns = []string{
	"expires in",
	"temporary hold",
	"limited time",
	"unusual activity detected",
	"suspicious activity",
	"your account will be",
	"verify within",
	"action required",
	"immediate action",
	"account suspended",
	"access will be revoked",
}

// Embedded asset indicators - phishing kits embed logos to avoid external loading.
var embeddedAssetPatterns = []string{
	"data:image/png;base64,",
	"data:image/svg+xml;base64,",
	"data:image/jpeg;base64,",
}

// ---------------------------------------------------------------------------
// Main check entry point
// ---------------------------------------------------------------------------

// CheckPhishing scans HTML files in user document roots for phishing pages.
// Uses three detection layers:
//  1. Content analysis - brand impersonation + credential harvesting patterns
//  2. Structural analysis - self-contained HTML with embedded assets
//  3. Directory anomaly - lone HTML files in otherwise empty directories
func CheckPhishing(ctx context.Context, cfg *config.Config, st *state.Store) []alert.Finding {
	var findings []alert.Finding
	var homes []string
	for _, entry := range scanHomeDirsWithCoverage(ctx, "phishing") {
		if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") && entry.Name() != "virtfs" {
			homes = append(homes, scanHomeDirPath(entry))
		}
	}

	progress := webScanFrom(ctx)
	first := 0
	if progress != nil {
		// Different home volumes may contain the same account name.
		slices.Sort(homes)
		if raw, ok := st.GetRaw(phishingCursorKey); ok {
			next, _ := strconv.Unquote(raw)
			first, _ = slices.BinarySearch(homes, next)
		}
		if !checkMarkedIncomplete(ctx, "phishing") {
			roots := make(map[string]string, len(homes))
			for _, home := range homes {
				roots[home] = home
			}
			progress.inventory(roots)
		}
	}
	for i := range homes {
		if ctx.Err() != nil {
			return findings
		}
		homeDir := homes[(first+i)%len(homes)]
		// A cut account goes first next time. Skip it only if it already had
		// the whole check. Otherwise the same accounts could always be cut.
		next := homeDir
		if i == 0 {
			next = homes[(first+1)%len(homes)]
		}
		progress.start(next)
		user := filepath.Base(homeDir)
		homeCtx := withUnreadPaths(ctx, homeDir)
		docRoots := []string{filepath.Join(homeDir, "public_html")}
		subDirs, err := osFS.ReadDir(homeDir)
		markScanReadError(homeCtx, "phishing", err)
		for _, sd := range subDirs {
			if sd.IsDir() && sd.Name() != "public_html" && sd.Name() != "mail" &&
				!strings.HasPrefix(sd.Name(), ".") && sd.Name() != "etc" &&
				sd.Name() != "logs" && sd.Name() != "ssl" && sd.Name() != "tmp" {
				docRoots = append(docRoots, filepath.Join(homeDir, sd.Name()))
			}
		}

		for _, docRoot := range docRoots {
			scanForPhishing(homeCtx, docRoot, phishingScanMaxDepth, user, cfg, &findings)
			if ctx.Err() != nil {
				return findings
			}
		}
		progress.finish(homeDir, findings)
	}

	return findings
}

// ---------------------------------------------------------------------------
// Directory scanner
// ---------------------------------------------------------------------------

// phishingCandidateName reports whether any file check in scanForPhishing can
// judge a file of this name. The walk covers millions of files, so the stat
// is paid only for these names.
func phishingCandidateName(nameLower string) bool {
	switch {
	case strings.HasSuffix(nameLower, ".html"), strings.HasSuffix(nameLower, ".htm"):
		return true
	case isExecutablePHPName(nameLower):
		return !isKnownCMSFile(nameLower)
	case strings.HasSuffix(nameLower, ".zip"):
		return isPhishingKitZipName(nameLower)
	}
	return IsCredentialLogName(nameLower)
}

func scanForPhishing(ctx context.Context, dir string, maxDepth int, user string, cfg *config.Config, findings *[]alert.Finding) {
	if ctx.Err() != nil {
		return
	}
	if maxDepth <= 0 {
		return
	}
	entries, err := readAccountDir(ctx, dir)
	if err != nil {
		markAccountDirReadError(ctx, "phishing", dir, err)
		return
	}

	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		name := entry.Name()
		fullPath := filepath.Join(dir, name)

		if scanRespectsIgnores(ctx, cfg) && PathMatchesIgnore(fullPath, cfg.Suppressions.IgnorePaths) {
			continue
		}

		if entry.IsDir() {
			if nestedSite(ctx, fullPath) {
				continue
			}
			// --- Directory anomaly detection ---
			dirResult := analyzeDirectoryStructure(ctx, fullPath, user, cfg)
			if dirResult != nil {
				*findings = append(*findings, *dirResult)
			}

			scanForPhishing(ctx, fullPath, maxDepth-1, user, cfg, findings)
			continue
		}

		nameLower := strings.ToLower(name)
		if !phishingCandidateName(nameLower) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			markPathReadError(ctx, "phishing", fullPath, err)
			continue
		}
		if !info.Mode().IsRegular() {
			if entry.Type().IsRegular() {
				siteReadGapsFrom(ctx).add(fullPath)
			}
			continue
		}
		size := info.Size()

		isHTML := strings.HasSuffix(nameLower, ".html") || strings.HasSuffix(nameLower, ".htm")

		// --- Credential log files ---
		if !strings.HasSuffix(nameLower, ".zip") && !isExecutablePHPName(nameLower) && IsCredentialLogName(nameLower) {
			if size > 0 && size < 10*1024*1024 {
				if result := checkCredentialLog(ctx, fullPath); result != "" {
					*findings = append(*findings, alert.Finding{
						Severity: alert.Critical,
						Check:    "phishing_credential_log",
						Message:  fmt.Sprintf("Harvested credential log file detected: %s", fullPath),
						Details:  fmt.Sprintf("Account: %s\n%s", user, result),
						FilePath: fullPath,
					})
				}
			}
			if !isHTML {
				continue
			}
		}

		// --- HTML/HTM phishing pages ---
		if isHTML {
			// Standard phishing page check (3KB-100KB)
			if size >= 3000 && size <= 100000 {
				result := analyzeHTMLForPhishing(ctx, fullPath)
				if result != nil {
					*findings = append(*findings, alert.Finding{
						Severity:         alert.Critical,
						Check:            "phishing_page",
						ScanFileIdentity: result.scanIdentity,
						Message:          fmt.Sprintf("Phishing page detected (%s impersonation): %s", result.brand, fullPath),
						Details: fmt.Sprintf("Account: %s\nBrand: %s\nScore: %d/10\nIndicators:\n- %s\nSize: %d bytes",
							user, result.brand, result.score, strings.Join(result.indicators, "\n- "), size),
						FilePath: fullPath,
					})
				}
			}

			// --- iframe phishing (tiny HTML files that embed external phishing) ---
			if size > 0 && size < 3000 {
				if result := checkIframePhishing(ctx, fullPath); result != "" {
					*findings = append(*findings, alert.Finding{
						Severity: alert.Critical,
						Check:    "phishing_iframe",
						Message:  fmt.Sprintf("Iframe phishing page detected: %s", fullPath),
						Details:  fmt.Sprintf("Account: %s\n%s", user, result),
						FilePath: fullPath,
					})
				}
			}
			continue
		}

		// --- PHP phishing pages and open redirectors ---
		if isExecutablePHPName(nameLower) {
			// PHP phishing (3KB-100KB) - same brand/content analysis as HTML
			if size >= 3000 && size <= 100000 {
				result := analyzePHPForPhishing(ctx, fullPath)
				if result != nil {
					*findings = append(*findings, alert.Finding{
						Severity: alert.Critical,
						Check:    "phishing_php",
						Message:  fmt.Sprintf("PHP phishing page detected (%s): %s", result.brand, fullPath),
						Details: fmt.Sprintf("Account: %s\nBrand: %s\nScore: %d/10\nIndicators:\n- %s\nSize: %d bytes",
							user, result.brand, result.score, strings.Join(result.indicators, "\n- "), size),
						FilePath: fullPath,
					})
				}
			}
			// PHP open redirector (tiny PHP files under 1KB)
			if size > 0 && size < 1024 {
				if result := checkPHPRedirector(ctx, fullPath); result != "" {
					*findings = append(*findings, alert.Finding{
						Severity: alert.High,
						Check:    "phishing_redirector",
						Message:  fmt.Sprintf("PHP open redirector detected: %s", fullPath),
						Details:  fmt.Sprintf("Account: %s\n%s", user, result),
						FilePath: fullPath,
					})
				}
			}
			continue
		}

		// --- Phishing kit ZIP archives ---
		if strings.HasSuffix(nameLower, ".zip") && size > 1000 && size < 50*1024*1024 && isPhishingKitZipName(nameLower) {
			switch verdict, sum := classifyKitZip(ctx, fullPath); verdict {
			case zipKit:
				*findings = append(*findings, alert.Finding{
					Severity: alert.High,
					Check:    "phishing_kit_archive",
					Message:  fmt.Sprintf("Suspected phishing kit archive: %s", fullPath),
					Details: fmt.Sprintf("Account: %s\nFilename: %s\nSize: %d bytes",
						user, name, size),
					FilePath: fullPath,
				})
			case zipSkipped:
				*findings = append(*findings, alert.Finding{
					Severity: alert.Warning,
					Check:    "phishing_kit_archive_unscannable",
					Message:  "Phishing kit check skipped an archive that made the parse worker fail twice",
					Details: fmt.Sprintf("Account: %s\nPath: %s\nSize: %d bytes\nSHA-256: %s",
						user, fullPath, size, sum),
					FilePath: fullPath,
				})
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Layer 1: Content analysis
// ---------------------------------------------------------------------------

type phishingResult struct {
	scanIdentity string
	brand        string
	score        int
	indicators   []string
}

func analyzeHTMLForPhishing(ctx context.Context, path string) *phishingResult {
	f, err := openAccountContent(ctx, path)
	if err != nil {
		markPathReadError(ctx, "phishing", path, err)
		return nil
	}
	defer func() { _ = f.Close() }()

	bufp := phishingReadBuffers.Get().(*[]byte)
	defer phishingReadBuffers.Put(bufp)
	buf := *bufp
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		markPathIncomplete(ctx, "phishing", path)
	}
	if n == 0 {
		return nil
	}
	content := string(buf[:n])
	contentLower := strings.ToLower(content)

	// Must contain a form or input
	hasForm := strings.Contains(contentLower, "<form") ||
		strings.Contains(contentLower, "<input")
	if !hasForm {
		return nil
	}

	// Must contain email/password input
	hasCredentialInput := hasHTMLCredentialInput(contentLower)
	if !hasCredentialInput {
		return nil
	}

	var indicators []string
	score := 0

	// --- Brand impersonation ---
	brandMatch := ""
	matchedGeneric := false
	titleContent := extractTitle(contentLower)
	passwordInput := hasHTMLPasswordInput(contentLower)

	brandBody := PhishingBrandText(content)
	for _, brand := range phishingBrands {
		titleHit := false
		bodyHit := false

		for _, tp := range brand.titlePatterns {
			if titleNamesBrand(titleContent, tp, passwordInput) {
				titleHit = true
				indicators = append(indicators, fmt.Sprintf("title impersonates '%s'", tp))
				score += 3
				break
			}
		}

		for _, bp := range brand.bodyPatterns {
			if strings.Contains(brandBody, bp) {
				bodyHit = true
				if !titleHit {
					indicators = append(indicators, fmt.Sprintf("body impersonates '%s'", bp))
					score += 2
				}
				break
			}
		}

		if titleHit || bodyHit {
			brandMatch = brand.name
			matchedGeneric = brand.generic
			break
		}
	}

	// --- Credential harvesting / redirect indicators ---
	for _, pattern := range harvestIndicators {
		if strings.Contains(contentLower, pattern) {
			score++
			indicators = append(indicators, fmt.Sprintf("harvest: '%s'", pattern))
		}
	}

	// --- Exfiltration URL patterns ---
	for _, pattern := range exfilPatterns {
		if strings.Contains(contentLower, pattern) {
			score += 2
			indicators = append(indicators, fmt.Sprintf("exfiltration: '%s'", pattern))
		}
	}

	// --- Fake trust badges ---
	for _, pattern := range trustBadgePatterns {
		if strings.Contains(contentLower, pattern) {
			score++
			indicators = append(indicators, fmt.Sprintf("fake trust badge: '%s'", pattern))
		}
	}

	// --- Urgency language ---
	urgencyCount := 0
	for _, pattern := range urgencyPatterns {
		if strings.Contains(contentLower, pattern) {
			urgencyCount++
		}
	}
	if urgencyCount > 0 {
		score++
		indicators = append(indicators, fmt.Sprintf("urgency language (%d patterns)", urgencyCount))
	}

	// --- Embedded Base64 assets (logos embedded to avoid external loading) ---
	embeddedCount := 0
	for _, pattern := range embeddedAssetPatterns {
		embeddedCount += countOccurrences(contentLower, pattern)
	}
	if embeddedCount > 0 {
		score++
		indicators = append(indicators, fmt.Sprintf("embedded base64 assets (%d)", embeddedCount))
	}

	// --- Form action pointing to external domain ---
	if hasExternalFormAction(content) {
		score += 2
		indicators = append(indicators, "form action points to external domain")
	}

	// --- Self-contained page (all CSS inline, no external stylesheets except CDN) ---
	if isSelfContainedHTML(contentLower) {
		score++
		indicators = append(indicators, "self-contained HTML (all styles inline)")
	}

	// --- Person name as filename ---
	baseName := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(path), ".html"), ".htm")
	if looksLikePersonName(baseName) {
		score += 2
		indicators = append(indicators, fmt.Sprintf("filename looks like person name: '%s'", baseName))
	}

	// --- Decision ---
	// Real brand match: need score >= 4 (brand gives 2-3 + at least 1 other
	// signal). Generic pseudo-brand: need a higher floor since its title
	// patterns are ubiquitous on legitimate login pages. No brand: need
	// score >= 6 (multiple strong signals).
	finding := func(brand string) *phishingResult {
		result := &phishingResult{brand: brand, score: score, indicators: indicators}
		if scanIdentityLimit(ctx) != 0 {
			if info, statErr := f.Stat(); statErr == nil && info.Size() == int64(n) {
				result.scanIdentity = accountContentIdentity(ctx, info, fmt.Sprintf("%x", sha256.Sum256(buf[:n])))
			}
		}
		return result
	}
	if brandMatch != "" {
		floor := 4
		if matchedGeneric {
			floor = phishingGenericBrandScoreFloor
		}
		if score >= floor {
			return finding(brandMatch)
		}
	}
	if brandMatch == "" && score >= 6 {
		return finding("Unknown")
	}

	return nil
}

// ---------------------------------------------------------------------------
// Layer 2: Structural analysis helpers
// ---------------------------------------------------------------------------

// Title evidence needs a stricter address match than harvested credential
// logs: empty dot segments and invalid DNS labels can be title separators,
// and must not hide a separate brand name.
var titleEmailPattern = regexp.MustCompile(`[A-Za-z0-9_%+\-]+(?:\.[A-Za-z0-9_%+\-]+)*@(?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}`)

// titleNamesBrand reports whether a title names a brand. A brand inside an
// email address is not impersonation, even when the page has a login widget.
// Password capture or a login title supplies the context for concatenated
// brand names; digits and a standalone @ are decoration, not part of another
// word.
func titleNamesBrand(title, pattern string, passwordInput bool) bool {
	loginTitle := strings.Contains(title, "login") || strings.Contains(title, "log in") ||
		strings.Contains(title, "log-in") || strings.Contains(title, "signin") ||
		strings.Contains(title, "sign in") || strings.Contains(title, "sign-in")
	isLetter := func(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }
	addresses := titleEmailPattern.FindAllStringIndex(title, -1)
	address := 0
	for offset := 0; offset < len(title); {
		idx := strings.Index(title[offset:], pattern)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(pattern)
		for address < len(addresses) && addresses[address][1] <= start {
			address++
		}
		mailbox := address < len(addresses) && addresses[address][0] <= start && end <= addresses[address][1]
		standsAlone := (start == 0 || !isLetter(title[start-1])) &&
			(end == len(title) || !isLetter(title[end]))
		if !mailbox && (standsAlone || loginTitle || passwordInput) {
			return true
		}
		offset = start + 1
	}
	return false
}

// extractTitle pulls the <title> content from HTML.
func extractTitle(contentLower string) string {
	for offset := 0; offset < len(contentLower); {
		idx := strings.Index(contentLower[offset:], "<title")
		if idx < 0 {
			return ""
		}
		start := offset + idx
		afterName := start + len("<title")
		if afterName < len(contentLower) && !isTagBoundary(contentLower[afterName]) {
			offset = afterName
			continue
		}
		openEnd := findTagEnd(contentLower, afterName)
		if openEnd < 0 {
			return ""
		}
		title := contentLower[openEnd+1:]
		for from := 0; ; {
			end := strings.Index(title[from:], "</title")
			if end < 0 {
				return ""
			}
			end += from
			from = end + len("</title")
			// An end tag may hold spaces, a slash or attributes.
			if from < len(title) && strings.IndexByte(">/ \t\n\r\f", title[from]) >= 0 {
				if findTagEnd(title, from) < 0 {
					return ""
				}
				return strings.TrimSpace(title[:end])
			}
		}
	}
	return ""
}

// hasExternalFormAction checks if a <form> action points to a different domain.
func hasExternalFormAction(content string) bool {
	for _, url := range htmlAttrValues(strings.ToLower(content), "form", "action") {
		if isExternalURL(url) {
			return true
		}
	}
	return false
}

// isExternalURL reports whether a raw URL attribute names its own host.
func isExternalURL(raw string) bool {
	return externalPageURL(html.UnescapeString(raw))
}

func externalPageURL(value string) bool {
	// Browsers drop line breaks and tabs and read a backslash as a slash.
	url := strings.NewReplacer("\\", "/", "\t", "", "\n", "", "\r", "").Replace(value)
	url = strings.ToLower(strings.TrimSpace(url))
	return strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://") || strings.HasPrefix(url, "//")
}

func hasHTMLCredentialInput(contentLower string) bool {
	for _, value := range htmlAttrValues(contentLower, "input", "type") {
		switch strings.TrimSpace(value) {
		case "email", "password":
			return true
		}
	}
	for _, value := range htmlAttrValues(contentLower, "input", "name") {
		switch strings.TrimSpace(value) {
		case "email", "pass", "password", "login":
			return true
		}
	}
	for _, value := range htmlAttrValues(contentLower, "input", "placeholder") {
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, "email") ||
			strings.HasPrefix(value, "you@") ||
			strings.HasPrefix(value, "your email") {
			return true
		}
	}
	return strings.Contains(contentLower, "work or school email") ||
		strings.Contains(contentLower, "corporate email")
}

func hasHTMLPasswordInput(contentLower string) bool {
	for _, value := range htmlAttrValues(contentLower, "input", "type") {
		if strings.TrimSpace(value) == "password" {
			return true
		}
	}
	for _, value := range htmlAttrValues(contentLower, "input", "name") {
		switch strings.TrimSpace(value) {
		case "pass", "password", "passwd", "pwd", "passcode":
			return true
		}
	}
	return false
}

func htmlAttrValues(contentLower, tagName, attrName string) []string {
	var values []string
	for _, attrs := range htmlTagAttrs(contentLower, tagName) {
		if value, ok := tagAttrValue(attrs, attrName); ok {
			values = append(values, value)
		}
	}
	return values
}

// htmlTagAttrs returns the attribute text of every tagName start tag.
func htmlTagAttrs(contentLower, tagName string) []string {
	var tags []string
	needle := "<" + tagName
	for offset := 0; offset < len(contentLower); {
		idx := strings.Index(contentLower[offset:], needle)
		if idx < 0 {
			break
		}
		start := offset + idx
		afterName := start + len(needle)
		if afterName < len(contentLower) && !isTagBoundary(contentLower[afterName]) {
			offset = afterName
			continue
		}
		end := findTagEnd(contentLower, afterName)
		if end < 0 {
			break
		}
		tags = append(tags, contentLower[afterName:end])
		offset = end + 1
	}
	return tags
}

func isTagBoundary(c byte) bool {
	return c == '>' || c == '/' || unicode.IsSpace(rune(c))
}

func findTagEnd(content string, start int) int {
	var quote, last byte
	for i := start; i < len(content); i++ {
		c := content[i]
		if quote != 0 {
			if c == quote {
				quote, last = 0, c
			}
			continue
		}
		// A quote opens a value only behind an equals sign. Anywhere else it
		// is part of a name and hides nothing.
		if (c == '"' || c == '\'') && last == '=' {
			quote = c
		}
		if c == '>' {
			return i
		}
		if !unicode.IsSpace(rune(c)) {
			last = c
		}
	}
	return -1
}

func tagAttrValue(attrs, attrName string) (string, bool) {
	for i := 0; i < len(attrs); {
		for i < len(attrs) && (unicode.IsSpace(rune(attrs[i])) || attrs[i] == '/') {
			i++
		}
		nameStart := i
		for i < len(attrs) && attrs[i] != '=' && attrs[i] != '>' &&
			attrs[i] != '/' && !unicode.IsSpace(rune(attrs[i])) {
			i++
		}
		if nameStart == i {
			i++
			continue
		}
		name := attrs[nameStart:i]
		for i < len(attrs) && unicode.IsSpace(rune(attrs[i])) {
			i++
		}
		if i >= len(attrs) || attrs[i] != '=' {
			continue
		}
		i++
		for i < len(attrs) && unicode.IsSpace(rune(attrs[i])) {
			i++
		}
		if i >= len(attrs) {
			return "", false
		}

		value := ""
		if attrs[i] == '"' || attrs[i] == '\'' {
			quote := attrs[i]
			i++
			valueStart := i
			for i < len(attrs) && attrs[i] != quote {
				i++
			}
			value = attrs[valueStart:i]
			if i < len(attrs) {
				i++
			}
		} else {
			valueStart := i
			for i < len(attrs) && attrs[i] != '>' && !unicode.IsSpace(rune(attrs[i])) {
				i++
			}
			value = attrs[valueStart:i]
		}
		if name == attrName {
			return strings.TrimSpace(value), true
		}
	}
	return "", false
}

// isSelfContainedHTML checks if a page has all its CSS inline (embedded <style> tags)
// with no or minimal external stylesheet references - typical of phishing kits.
func isSelfContainedHTML(contentLower string) bool {
	hasInlineStyle := strings.Contains(contentLower, "<style")
	externalCSS := countOccurrences(contentLower, "rel=\"stylesheet\"") +
		countOccurrences(contentLower, "rel='stylesheet'")
	// Allow 1 external CSS (e.g., Font Awesome CDN) - phishing kits often use one
	return hasInlineStyle && externalCSS <= 1
}

// looksLikePersonName checks if a filename looks like a person name (CamelCase
// with 2+ capitalized words, e.g., "PalmerHamilton", "MarilynEsguerra").
func looksLikePersonName(name string) bool {
	if len(name) < 6 {
		return false
	}

	// Count uppercase transitions (start of words in CamelCase)
	upperCount := 0
	for i, c := range name {
		if unicode.IsUpper(c) {
			if i == 0 || unicode.IsLower(rune(name[i-1])) {
				upperCount++
			}
		}
	}

	// 2+ capitalized words, all letters, no common web words
	if upperCount < 2 {
		return false
	}

	allLetters := true
	for _, c := range name {
		if !unicode.IsLetter(c) {
			allLetters = false
			break
		}
	}
	if !allLetters {
		return false
	}

	// Exclude common web filenames
	nameLower := strings.ToLower(name)
	webNames := []string{"index", "default", "portal", "login", "home", "main",
		"readme", "changelog", "license", "manifest", "service"}
	for _, w := range webNames {
		if nameLower == w {
			return false
		}
	}

	return true
}

// ---------------------------------------------------------------------------
// Layer 3: Directory anomaly detection
// ---------------------------------------------------------------------------

// analyzeDirectoryStructure checks if a directory looks like a phishing drop:
// - Contains only 1-3 HTML files and nothing else significant
// - Directory name looks like a business/organization name
// - No CMS markers (wp-config, index.php, etc.)
func analyzeDirectoryStructure(ctx context.Context, dir string, user string, cfg *config.Config) *alert.Finding {
	entries, err := readAccountDir(ctx, dir)
	if err != nil {
		markAccountDirReadError(ctx, "phishing", dir, err)
		return nil
	}

	var htmlFiles []string
	otherFiles := 0
	totalFiles := 0

	for _, entry := range entries {
		if entry.IsDir() {
			return nil // Has subdirectories - likely not a simple phishing drop
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue // Skip dotfiles (.htaccess etc.)
		}
		totalFiles++
		nameLower := strings.ToLower(name)
		if entry.Type().IsRegular() && (strings.HasSuffix(nameLower, ".html") || strings.HasSuffix(nameLower, ".htm")) {
			htmlFiles = append(htmlFiles, name)
		} else {
			otherFiles++
		}
	}

	// Must have exactly 1-3 HTML files and at most 1 other file
	if len(htmlFiles) == 0 || len(htmlFiles) > 3 || otherFiles > 1 {
		return nil
	}

	// Directory name should look like a business/organization (CamelCase or multi-word)
	dirName := filepath.Base(dir)
	if !looksLikeBusinessName(dirName) {
		return nil
	}

	// Verify at least one HTML file has credential inputs (quick check)
	hasPhishingContent := false
	for _, htmlFile := range htmlFiles {
		fullPath := filepath.Join(dir, htmlFile)
		if scanRespectsIgnores(ctx, cfg) && PathMatchesIgnore(fullPath, cfg.Suppressions.IgnorePaths) {
			continue
		}
		if quickPhishingCheck(ctx, fullPath) {
			hasPhishingContent = true
			break
		}
	}
	if !hasPhishingContent {
		return nil
	}

	// Build indicators
	indicators := []string{
		fmt.Sprintf("directory '%s' contains only %d HTML file(s)", dirName, len(htmlFiles)),
		fmt.Sprintf("directory name resembles business/organization: '%s'", dirName),
	}
	for _, h := range htmlFiles {
		baseName := strings.TrimSuffix(strings.TrimSuffix(h, ".html"), ".htm")
		if looksLikePersonName(baseName) {
			indicators = append(indicators, fmt.Sprintf("HTML filename looks like person name: '%s'", baseName))
		}
	}

	return &alert.Finding{
		Severity: alert.High,
		Check:    "phishing_directory",
		Message:  fmt.Sprintf("Suspected phishing directory (lone HTML in business-named folder): %s", dir),
		Details: fmt.Sprintf("Account: %s\nDirectory: %s\nHTML files: %s\nIndicators:\n- %s",
			user, dirName, strings.Join(htmlFiles, ", "), strings.Join(indicators, "\n- ")),
		FilePath: dir,
	}
}

// looksLikeBusinessName checks if a directory name looks like a business or
// organization name rather than a standard web directory.
func looksLikeBusinessName(name string) bool {
	if len(name) < 5 {
		return false
	}

	nameLower := strings.ToLower(name)

	// Skip names that start with tech/dev terms - these are tutorial
	// or test directories, not business names (e.g. "php-email-form",
	// "PHP-Login", "JavaScript Login")
	techPrefixes := []string{
		"php", "javascript", "js-", "css", "html", "python",
		"java", "node", "react", "vue", "angular", "jquery",
		"bootstrap", "wordpress", "wp-", "laravel",
	}
	for _, prefix := range techPrefixes {
		if strings.HasPrefix(nameLower, prefix) {
			return false
		}
	}

	// Skip standard web directories
	standardDirs := []string{
		"images", "img", "css", "js", "fonts", "assets", "static",
		"media", "uploads", "downloads", "files", "docs", "data",
		"api", "admin", "config", "templates", "scripts", "lib",
		"src", "dist", "build", "public", "private", "backup",
		"old", "new", "test", "dev", "staging", "demo",
	}
	for _, sd := range standardDirs {
		if nameLower == sd {
			return false
		}
	}

	// CamelCase detection (e.g., WashingtonGolf, XRFScientificAmericasInc)
	upperTransitions := 0
	for i, c := range name {
		if unicode.IsUpper(c) && i > 0 && unicode.IsLower(rune(name[i-1])) {
			upperTransitions++
		}
	}
	if upperTransitions >= 1 && unicode.IsUpper(rune(name[0])) {
		return true
	}

	// Multi-word with separators (e.g., federated-lighting, northwest_crawlspace)
	if strings.ContainsAny(name, "-_") {
		parts := strings.FieldsFunc(name, func(r rune) bool { return r == '-' || r == '_' })
		if len(parts) >= 2 {
			return true
		}
	}

	// Long lowercase name that doesn't match standard dirs (e.g., "healthcornerpediattrics")
	allLower := true
	for _, c := range name {
		if !unicode.IsLetter(c) {
			allLower = false
			break
		}
	}
	if allLower && len(name) >= 12 {
		return true
	}

	return false
}

// quickPhishingCheck does a fast read of an HTML file and confirms phishing
// shape: a credential-collection form AND at least one phishing-kit signal
// in the page body itself. Used by the directory-anomaly heuristic to
// avoid flagging benign HTML that happens to ship an <input> tag.
//
// A bare "<form> + email/password keyword" gate matches developer demo
// pages, JavaScript login tutorials, contact forms, and password-reset
// stubs. Phishing kits add at least one of:
//   - a form action that posts to an external host (exfiltration target),
//   - a fully self-contained inline-styled HTML body (kits ship one file),
//   - real brand impersonation in the title or visible body (Office/PayPal/etc).
//
// Requiring credential intake plus one of those signals keeps real
// phishing kits in scope while letting tutorials and trivial forms drop
// out without consulting any path-name allowlist.
func quickPhishingCheck(ctx context.Context, path string) bool {
	unread := func() {
		if siteReadGapsFrom(ctx) != nil || ctx.Value(unreadPathsKey{}) == nil {
			markPathIncomplete(ctx, "phishing", path)
			return
		}
		recordUnreadSite(ctx, "phishing", path, "phishing_directory")
	}
	f, err := openAccountContent(ctx, path)
	if err != nil {
		if !os.IsNotExist(err) {
			unread()
		}
		return false
	}
	defer func() { _ = f.Close() }()

	buf := make([]byte, 4096) // first 4KB is enough for the head, form attrs, brand strings
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		unread()
	}
	if n == 0 {
		return false
	}
	content := string(buf[:n])
	contentLower := strings.ToLower(content)

	if !hasHTMLCredentialInput(contentLower) {
		return false
	}

	if hasExternalFormAction(content) {
		return true
	}
	if isSelfContainedHTML(contentLower) {
		return true
	}

	titleContent := extractTitle(contentLower)
	passwordInput := hasHTMLPasswordInput(contentLower)
	bodyContent := visiblePageContent(PhishingBrandText(content), true)
	for _, brand := range phishingBrands {
		if brand.generic {
			continue
		}
		for _, tp := range brand.titlePatterns {
			if titleNamesBrand(titleContent, tp, passwordInput) {
				return true
			}
		}
		for _, bp := range brand.bodyPatterns {
			if strings.Contains(bodyContent, bp) {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Layer 4: PHP phishing pages
// ---------------------------------------------------------------------------

// analyzePHPForPhishing reads a PHP file and checks for embedded HTML with
// brand impersonation. PHP phishing kits often have PHP code at the top
// (credential handling, emailing) and HTML output below.
func analyzePHPForPhishing(ctx context.Context, path string) *phishingResult {
	f, err := openAccountContent(ctx, path)
	if err != nil {
		markPathReadError(ctx, "phishing", path, err)
		return nil
	}
	defer func() { _ = f.Close() }()

	bufp := phishingReadBuffers.Get().(*[]byte)
	defer phishingReadBuffers.Put(bufp)
	buf := *bufp
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		markPathIncomplete(ctx, "phishing", path)
	}
	if n == 0 || !mayBePHPPhishing(buf[:n]) {
		return nil
	}
	return analyzePHPPhishingContent(string(buf[:n]))
}

// phpPhishingPatterns are PHP credential handling indicators. Only truly
// specific patterns belong here - generic functions like mail() and fwrite()
// are handled separately with context checks.
var phpPhishingPatterns = []string{
	"$_post['email']",
	"$_post['password']",
	"$_post['pass']",
	"$_post[\"email\"]",
	"$_post[\"password\"]",
	"$_post[\"pass\"]",
	"$_request['email']",
	"$_request['password']",
}

// mayBePHPPhishing reports whether raw can reach a result in
// analyzePHPPhishingContent, which needs a credential pattern (including
// literal superglobal aliases) or "<form" or "<input" in the content.
// Most PHP files the walk reads hold none of them, and this byte scan rules
// them out without lowercasing a copy of the whole file.
func mayBePHPPhishing(raw []byte) bool {
	// strings.ToLower maps U+0130 to "i" and U+212A to "k", the only
	// non-ASCII runes it turns into ASCII. Content holding either takes the
	// full analysis instead of the ASCII scan below.
	if bytes.Contains(raw, []byte("\u0130")) || bytes.Contains(raw, []byte("\u212a")) {
		return true
	}
	return anchorFollowedByFold(raw, '$', "_post", "_request") ||
		hasRequestAliasBytes(raw) ||
		anchorFollowedByFold(raw, '<', "form", "input")
}

// hasRequestAliasBytes reports whether raw may hold ${'_POST'} or
// $GLOBALS['_POST'] (or _REQUEST). Superglobal names are case-sensitive.
func hasRequestAliasBytes(raw []byte) bool {
	return (bytes.Contains(raw, []byte("${")) || bytes.Contains(raw, []byte("$GLOBALS"))) &&
		(bytes.Contains(raw, []byte("_POST")) || bytes.Contains(raw, []byte("_REQUEST")))
}

// anchorFollowedByFold reports whether some anchor byte in raw is followed by
// one of the lower-case ASCII suffixes, matched under ASCII case folding.
func anchorFollowedByFold(raw []byte, anchor byte, suffixes ...string) bool {
	for i := bytes.IndexByte(raw, anchor); i >= 0; {
		rest := raw[i+1:]
		for _, suffix := range suffixes {
			if hasPrefixFoldASCII(rest, suffix) {
				return true
			}
		}
		next := bytes.IndexByte(rest, anchor)
		if next < 0 {
			return false
		}
		i += 1 + next
	}
	return false
}

func hasPrefixFoldASCII[T string | []byte](b T, lower string) bool {
	if len(b) < len(lower) {
		return false
	}
	for i := 0; i < len(lower); i++ {
		c := b[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// analyzePHPPhishingContent judges the head of a PHP file for credential
// capture behind an impersonated brand.
func analyzePHPPhishingContent(content string) *phishingResult {
	contentLower := strings.ToLower(content)
	// Superglobal names are case-sensitive. Resolve aliases before folding
	// and share that view across credential capture and exfiltration checks.
	php := stripPHPCommentsFromCode(phpCodeOnly(content))
	phpLower := strings.ToLower(php)

	var indicators []string
	score := 0

	// Check for PHP credential handling
	phpCredHandling := false
	for _, pattern := range phpPhishingPatterns {
		if strings.Contains(phpLower, pattern) {
			phpCredHandling = true
			indicators = append(indicators, fmt.Sprintf("PHP credential handling: '%s'", pattern))
			score += 2
			break
		}
	}

	// Must have either PHP credential handling OR HTML form output
	hasForm := strings.Contains(contentLower, "<form") || strings.Contains(contentLower, "<input")
	hasCredentialInput := hasHTMLCredentialInput(contentLower)

	if !phpCredHandling && (!hasForm || !hasCredentialInput) {
		return nil
	}

	// A title brand is strong evidence on its own. A visible body or logo brand
	// is only accepted when the PHP reads a submitted password. Provider names
	// in backend backup, payment, and AJAX integration code are not page
	// impersonation and must not establish a brand.
	brandMatch := ""
	matchedGeneric := false
	pageMarkup := stripPHPBlocks(content)
	markupLower := strings.ToLower(pageMarkup)
	titleContent := extractTitle(markupLower)
	passwordInput := hasHTMLPasswordInput(markupLower)

	if titleContent != "" {
		for _, brand := range phishingBrands {
			for _, tp := range brand.titlePatterns {
				if titleNamesBrand(titleContent, tp, passwordInput) {
					brandMatch = brand.name
					matchedGeneric = brand.generic
					indicators = append(indicators, fmt.Sprintf("title impersonates '%s'", tp))
					score += 3
					break
				}
			}
			if brandMatch != "" {
				break
			}
		}
	}
	// Heredoc labels must still match byte for byte while skipping literals.
	if brandMatch == "" && hasPHPSubmittedPassword(php) {
		bodyContent := visiblePageContent(PhishingBrandText(pageMarkup), true)
		for _, brand := range phishingBrands {
			if brand.generic {
				continue
			}
			for _, bp := range brand.bodyPatterns {
				if strings.Contains(bodyContent, bp) {
					brandMatch = brand.name
					indicators = append(indicators, fmt.Sprintf("body impersonates '%s'", bp))
					score += 2
					break
				}
			}
			if brandMatch != "" {
				break
			}
		}
	}

	// Check harvest/exfil patterns
	for _, pattern := range harvestIndicators {
		if strings.Contains(contentLower, pattern) {
			score++
			indicators = append(indicators, fmt.Sprintf("harvest: '%s'", pattern))
		}
	}
	for _, pattern := range exfilPatterns {
		if strings.Contains(contentLower, pattern) {
			score += 2
			indicators = append(indicators, fmt.Sprintf("exfiltration: '%s'", pattern))
		}
	}

	// PHP-specific exfil: emailing or writing harvested credentials.
	// These only fire when the file also reads from $_POST/$_REQUEST,
	// because a phishing kit must capture form data before exfiltrating it.
	// Without this gate, any PHP file using fwrite()+config keywords triggers.
	hasPostData := strings.Contains(phpLower, "$_post") || strings.Contains(phpLower, "$_request")

	if hasPostData && strings.Contains(contentLower, "mail(") &&
		(strings.Contains(contentLower, "password") || strings.Contains(contentLower, "email")) {
		score += 2
		indicators = append(indicators, "PHP mail() with credential data")
	}

	if hasPostData &&
		(strings.Contains(contentLower, "fwrite(") || strings.Contains(contentLower, "file_put_contents(")) {
		if strings.Contains(contentLower, "password") || strings.Contains(contentLower, "email") ||
			strings.Contains(contentLower, "result") || strings.Contains(contentLower, "log") {
			score += 2
			indicators = append(indicators, "PHP writes credential data to file")
		}
	}

	// Require brand impersonation to flag as phishing.
	// PHP files with $_POST['email'] + mail() are normal (contact forms, CMS user
	// admin, gallery software). Without brand impersonation, these are almost
	// always legitimate applications.
	if brandMatch == "" {
		return nil
	}
	// The generic pseudo-brand ("Sign In" titles) matches a customer's own
	// login.php, which legitimately reads $_POST credentials. Require the
	// higher floor so a real brand or genuine exfil behaviour is needed.
	floor := 4
	if matchedGeneric {
		floor = phishingGenericBrandScoreFloor
	}
	if score >= floor {
		return &phishingResult{brand: brandMatch, score: score, indicators: indicators}
	}

	return nil
}

func hasPHPSubmittedPassword(code string) bool {
	passwordKeys := map[string]bool{
		"password": true,
		"pass":     true,
		"passwd":   true,
		"pwd":      true,
		"passcode": true,
	}
	for i := 0; i < len(code); {
		if label, bodyStart, ok := phpHeredocOpen(code, i); ok {
			i = phpHeredocEnd(code, bodyStart, label)
			continue
		}
		if isPHPQuote(code[i]) {
			i = skipPHPString(code, i) + 1
			continue
		}

		nameLen := 0
		switch {
		case hasPrefixFoldASCII(code[i:], "$_post"):
			nameLen = len("$_post")
		case hasPrefixFoldASCII(code[i:], "$_request"):
			nameLen = len("$_request")
		}
		if nameLen == 0 || (i+nameLen < len(code) && isPHPIdentifierPart(code[i+nameLen])) {
			i++
			continue
		}

		j := skipPHPWhitespace(code, i+nameLen)
		if j >= len(code) || code[j] != '[' {
			i += nameLen
			continue
		}
		j = skipPHPWhitespace(code, j+1)
		if j >= len(code) || !isPHPQuote(code[j]) {
			i += nameLen
			continue
		}
		keyEnd := skipPHPString(code, j)
		if keyEnd <= j || keyEnd >= len(code) || code[keyEnd] != code[j] {
			return false
		}
		key := strings.ToLower(code[j+1 : keyEnd])
		j = skipPHPWhitespace(code, keyEnd+1)
		if j < len(code) && code[j] == ']' && passwordKeys[key] {
			return true
		}
		i += nameLen
	}
	return false
}

func stripPHPBlocks(content string) string {
	codeOnly := phpCodeRegions(content)
	visible := []byte(content)
	for i := range visible {
		switch codeOnly[i] {
		case ' ', '\t', '\n', '\r':
		default:
			visible[i] = ' '
		}
	}
	return string(visible)
}

// isKnownCMSFile returns true for PHP files that are standard CMS files
// and should not be scanned for phishing (too many false positives).
func isKnownCMSFile(nameLower string) bool {
	cmsFiles := map[string]bool{
		"index.php": true, "wp-config.php": true, "wp-login.php": true,
		"wp-cron.php": true, "wp-settings.php": true, "wp-load.php": true,
		"wp-blog-header.php": true, "wp-links-opml.php": true,
		"xmlrpc.php": true, "wp-signup.php": true, "wp-activate.php": true,
		"wp-trackback.php": true, "wp-comments-post.php": true,
		"wp-mail.php": true, "configuration.php": true,
		"config.php": true, "settings.php": true,
	}
	return cmsFiles[nameLower]
}

// ---------------------------------------------------------------------------
// Layer 5: PHP open redirectors
// ---------------------------------------------------------------------------

// checkPHPRedirector reads a small PHP file and checks if it's an open
// redirector - a file that redirects the visitor to a URL from a parameter.
func checkPHPRedirector(ctx context.Context, path string) string {
	f, err := openAccountContent(ctx, path)
	if err != nil {
		markPathReadError(ctx, "phishing", path, err)
		return ""
	}
	defer func() { _ = f.Close() }()

	buf := make([]byte, 1024)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		markPathIncomplete(ctx, "phishing", path)
	}
	if n == 0 {
		return ""
	}
	content := strings.ToLower(string(buf[:n]))

	hasHeader := strings.Contains(content, "header(") &&
		(strings.Contains(content, "location:") || strings.Contains(content, "location :"))

	if !hasHeader {
		return ""
	}

	// Pattern 1: user-controlled redirect target - the URL in header() must
	// come from user input. Just having $_GET anywhere + header() is too broad;
	// normal form handlers use $_POST for data then header() for redirect.
	// Only flag when the redirect URL itself is parameterized.
	userControlledRedirect := false
	redirectPatterns := []string{
		"$_get['url']", "$_get[\"url\"]",
		"$_get['redirect']", "$_get[\"redirect\"]",
		"$_get['r']", "$_get[\"r\"]",
		"$_get['return']", "$_get[\"return\"]",
		"$_get['next']", "$_get[\"next\"]",
		"$_get['goto']", "$_get[\"goto\"]",
		"$_get['link']", "$_get[\"link\"]",
		"$_request['url']", "$_request[\"url\"]",
		"$_request['redirect']", "$_request[\"redirect\"]",
		"header(\"location: \".$_get", "header(\"location: \".$_request",
		"header('location: '.$_get", "header('location: '.$_request",
		"header(\"location:\".$_get", "header('location:'.$_get",
	}
	for _, p := range redirectPatterns {
		if strings.Contains(content, p) {
			userControlledRedirect = true
			break
		}
	}
	if userControlledRedirect {
		return "PHP open redirector: header(Location) with user-supplied URL"
	}

	// Pattern 2: Hardcoded redirect to suspicious domain
	for _, pattern := range exfilPatterns {
		if strings.Contains(content, pattern) {
			return fmt.Sprintf("PHP redirect to suspicious destination matching '%s'", pattern)
		}
	}

	return ""
}

// ---------------------------------------------------------------------------
// Layer 6: Credential log files
// ---------------------------------------------------------------------------

// credentialLogNames are the exact names phishing kits commonly use.
var credentialLogNames = map[string]bool{
	"results.txt": true, "result.txt": true, "log.txt": true,
	"logs.txt": true, "emails.txt": true, "data.txt": true,
	"passwords.txt": true, "creds.txt": true, "credentials.txt": true,
	"victims.txt": true, "output.txt": true, "harvested.txt": true,
	"results.log": true, "emails.log": true, "data.log": true,
	"results.csv": true, "emails.csv": true, "data.csv": true,
	"results.html": true,
}

// IsCredentialLogName reports whether a lower-case file name matches the names
// phishing kits give to harvested credentials.
func IsCredentialLogName(nameLower string) bool {
	if credentialLogNames[nameLower] {
		return true
	}

	// Pattern: contains "result", "victim", "harvested", "credential" in name
	suspiciousWords := []string{"result", "victim", "harvest", "credential", "creds", "stolen"}
	for _, word := range suspiciousWords {
		if strings.Contains(nameLower, word) {
			return true
		}
	}

	return false
}

// emailPattern matches a plausibly-real email address. The old heuristic
// counted any line containing '@', which random binary bytes and stray code
// tokens trip constantly. Requiring a local part, host and TLD keeps the count
// tied to actual addresses.
var (
	emailPattern        = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	emailAddressPattern = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)
)

// htmlLineBreakRe matches the tag that ends a line of a web page, where a kit
// may write no newline at all.
var htmlLineBreakRe = regexp.MustCompile(`(?i)</?br(?:[\s/][^<>]*)?>`)

// credentialLogReadLimit bounds how much of a candidate file is read for
// credential analysis.
const credentialLogReadLimit = 10 * 1024 * 1024

// looksBinary reports whether normalized text bytes still look binary. Images,
// video, fonts, and other files can carry result/harvest in their names and
// incidental email delimiters in their bytes. A NUL or a high share of control
// bytes keeps those files out of the credential parser.
func looksBinary(data []byte) bool {
	control := 0
	for _, b := range data {
		if b == 0x00 {
			return true
		}
		// Bytes >= 0x80 are kept as text so UTF-8 (accented names in an email
		// list) is not misread as binary.
		if b < 0x09 || (b > 0x0d && b < 0x20) || b == 0x7f {
			control++
		}
	}
	return control*10 > len(data)
}

func normalizeCredentialLogText(data []byte) []byte {
	if len(data) >= 3 && data[0] == 0xef && data[1] == 0xbb && data[2] == 0xbf {
		return data[3:]
	}
	isLittleEndian := len(data) >= 2 && data[0] == 0xff && data[1] == 0xfe
	isBigEndian := len(data) >= 2 && data[0] == 0xfe && data[1] == 0xff
	body := data
	var order binary.ByteOrder
	switch {
	case isLittleEndian:
		body = data[2:]
		order = binary.LittleEndian
	case isBigEndian:
		body = data[2:]
		order = binary.BigEndian
	default:
		pairs := len(data) / 2
		if pairs < 4 {
			return data
		}
		evenNUL, oddNUL := 0, 0
		for i := 0; i+1 < len(data); i += 2 {
			if data[i] == 0 {
				evenNUL++
			}
			if data[i+1] == 0 {
				oddNUL++
			}
		}
		switch {
		case oddNUL >= 4 && oddNUL*2 >= pairs && evenNUL*20 <= pairs:
			order = binary.LittleEndian
		case evenNUL >= 4 && evenNUL*2 >= pairs && oddNUL*20 <= pairs:
			order = binary.BigEndian
		default:
			return data
		}
	}

	units := make([]uint16, len(body)/2)
	for i := range units {
		units[i] = order.Uint16(body[i*2:])
	}
	return []byte(string(utf16.Decode(units)))
}

// checkCredentialLog reads a text file and checks if it contains harvested
// credentials (email:password pairs, one per line) or a harvested address list.
func checkCredentialLog(ctx context.Context, path string) string {
	f, err := openAccountContent(ctx, path)
	if err != nil {
		markPathReadError(ctx, "phishing", path, err)
		return ""
	}
	defer func() { _ = f.Close() }()

	// Reject binaries from the head before reading the whole file into memory:
	// images, video, and fonts that carry a "result"/"harvest" keyword in their
	// name would otherwise be slurped in full only to be discarded. The head is
	// decoded first so a UTF-16 dump, whose raw bytes look binary, survives the
	// peek.
	head := make([]byte, 8192)
	hn, err := io.ReadFull(f, head)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		markPathIncomplete(ctx, "phishing", path)
		return ""
	}
	head = head[:hn]
	if hn == 0 || looksBinary(normalizeCredentialLogText(head)) {
		return ""
	}

	rest, err := io.ReadAll(io.LimitReader(f, credentialLogReadLimit+1-int64(hn)))
	if err != nil {
		markPathReadError(ctx, "phishing", path, err)
		return ""
	}
	detail, _ := AnalyzeCredentialLog(append(head, rest...), path)
	return detail
}

// AnalyzeCredentialLog classifies bounded, already-read file content as a
// harvested credential dump (email:password pairs) or address list, returning
// the finding detail, or an empty string, and whether it is a credential dump.
func AnalyzeCredentialLog(data []byte, path string) (detail string, credentials bool) {
	if len(data) == 0 || len(data) > credentialLogReadLimit {
		return "", false
	}
	data = normalizeCredentialLogText(data)
	if looksBinary(data) {
		return "", false
	}

	ext := strings.ToLower(filepath.Ext(path))
	webPage := ext == ".html" || ext == ".htm"
	if webPage {
		data = htmlLineBreakRe.ReplaceAllLiteral(data, []byte("\n"))
	}
	lines := strings.Split(string(data), "\n")
	credentialLines := 0
	emailLines := 0
	nonEmpty := 0

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		nonEmpty++
		if !emailPattern.MatchString(line) {
			continue
		}
		emailLines++
		// Pattern: email:password or email|password or email,password, where the
		// field before the delimiter holds the address and the field after is a
		// non-empty secret token with no whitespace.
		for _, delim := range []string{":", "|", "\t", ","} {
			parts := strings.SplitN(line, delim, 3)
			if len(parts) >= 2 {
				secret := strings.TrimSpace(parts[1])
				address := strings.TrimSpace(parts[0])
				if emailAddressPattern.MatchString(address) && secret != "" && !strings.ContainsAny(secret, " \t") {
					credentialLines++
					break
				}
			}
		}
	}

	// 3+ lines that look like email:password pairs = credential log
	if credentialLines >= 3 {
		return fmt.Sprintf("File contains %d credential-like lines (email:password format) out of %d email lines",
			credentialLines, emailLines), true
	}

	// A harvested address list is dominated by addresses (about one per line).
	// Source files (JavaScript modules, Drupal handlers) legitimately embed a
	// handful of contributor/support addresses among mostly-code lines; those
	// are not harvested lists, so require the addresses to be the majority of
	// non-empty lines. .csv exports of a contact list and HTML contact pages
	// are excluded outright.
	if emailLines >= 10 && emailLines*2 >= nonEmpty && !webPage && ext != ".csv" {
		return fmt.Sprintf("File contains %d email addresses - possible harvested email list", emailLines), false
	}

	return "", false
}

// ---------------------------------------------------------------------------
// Layer 7: Iframe phishing
// ---------------------------------------------------------------------------

var (
	fixedStyle      = regexp.MustCompile(`(?i)(?:^|;)\s*position\s*:\s*fixed\b`)
	fullscreenStyle = regexp.MustCompile(`(?i)(?:^|;)\s*(?:(?:min-)?(?:width|height)\s*:\s*100(?:%|[sld]?v[wh]\b)|position\s*:\s*fixed\b)`)
	simpleSelector  = regexp.MustCompile(`^(\*|[A-Za-z][\w-]*)?((?:[.#][\w-]+)*)$`)
	keyframesRule   = regexp.MustCompile(`(?i)^@(?:-[a-z]+-)?keyframes\s`)
	unquotedURL     = regexp.MustCompile(`(?i)(?:^|[^\w\\\x80-\xff-])url$`)
	selectorPart    = regexp.MustCompile(`[.#][\w-]+`)
)

// checkIframePhishing checks small HTML files for iframe-based phishing -
// a minimal HTML page that just loads an external phishing page in a full-screen iframe.
func checkIframePhishing(ctx context.Context, path string) string {
	f, err := openAccountContent(ctx, path)
	if err != nil {
		markPathReadError(ctx, "phishing", path, err)
		return ""
	}
	defer func() { _ = f.Close() }()

	buf := make([]byte, 3000)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		markPathIncomplete(ctx, "phishing", path)
	}
	if n == 0 {
		return ""
	}
	return iframePhishing(buf[:n])
}

func iframePhishing(page []byte) string {
	// Parse real elements only. Markup in a comment, script or iframe
	// fallback is not a second frame.
	doc, err := html.Parse(bytes.NewReader(page))
	if err != nil {
		return ""
	}
	var frames []*html.Node
	var rules []cssRule
elements:
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode || node.Data != "style" && node.Data != "iframe" {
			continue
		}
		for parent := range node.Ancestors() {
			if parent.Data == "template" {
				continue elements
			}
		}
		if node.Data == "iframe" {
			frames = append(frames, node)
		} else {
			// A comment splits the text of a style element inside an image.
			var css strings.Builder
			for child := range node.ChildNodes() {
				if child.Type == html.TextNode {
					css.WriteString(child.Data)
				}
			}
			rules = append(rules, stylesheetRules(css.String())...)
		}
	}
	shortPage := sync.OnceValue(func() bool { return visibleTextLen(string(page)) <= 40 })
	for _, frame := range frames {
		var src string
		var srcSet, inlineDocument bool
		isFullscreen := styledBy(frame, rules, fullscreenStyle)
		// A fixed wrapper covers the page with whatever it holds.
		for parent := range frame.Ancestors() {
			isFullscreen = isFullscreen || styledBy(parent, rules, fixedStyle)
		}
		for _, attr := range frame.Attr {
			switch attr.Key {
			case "src":
				if !srcSet {
					src, srcSet = strings.ToLower(attr.Val), true
				}
			case "srcdoc":
				inlineDocument = true
			case "width", "height":
				isFullscreen = isFullscreen || strings.TrimSpace(attr.Val) == "100%"
			}
		}
		if inlineDocument || !externalPageURL(src) {
			continue
		}

		// A phishing wrapper is essentially just the iframe - its only purpose is to
		// fill the screen with the external page. A documented embed or demo (e.g.
		// software shipping an "iframe-example.html" with an explanatory paragraph)
		// carries prose around the iframe, so real visible text means this is not a
		// bare redirect wrapper.
		if isFullscreen && shortPage() {
			return fmt.Sprintf("Full-screen iframe loading external URL: %s", src)
		}

		// Even non-fullscreen, check if URL matches known phishing/exfil patterns
		for _, pattern := range exfilPatterns {
			if strings.Contains(src, pattern) {
				return fmt.Sprintf("Iframe loading suspicious external URL matching '%s': %s", pattern, src)
			}
		}
	}

	return ""
}

// ---------------------------------------------------------------------------
// Layer 8: Phishing kit ZIP archives
// ---------------------------------------------------------------------------

// isPhishingKitZipName checks if a ZIP filename matches common phishing kit names.
// Requires 2+ keyword matches to reduce false positives (e.g. "CssCheckboxKit"
// matched "kit" alone, but legitimate UI kits, CSS kits, etc. are common).
func isPhishingKitZipName(nameLower string) bool {
	// High-confidence single-match keywords (brand impersonation in filename)
	singleMatch := []string{
		"office365", "office 365", "sharepoint", "onedrive",
		"microsoft", "outlook", "gmail",
		"dropbox", "docusign", "wetransfer",
		"paypal", "icloud", "netflix",
		"facebook", "instagram", "linkedin",
		"roundcube", "cpanel",
		"phish", "scam",
	}
	for _, kw := range singleMatch {
		if strings.Contains(nameLower, kw) {
			return true
		}
	}

	// Lower-confidence keywords - require 2+ matches to flag.
	// Words like "login", "verify", "secure", "google", "apple", "bank"
	// appear in legitimate archives too.
	multiMatch := []string{
		"login", "verify", "secure", "bank",
		"google", "apple", "adobe", "webmail",
	}
	matches := 0
	for _, kw := range multiMatch {
		if strings.Contains(nameLower, kw) {
			matches++
		}
	}
	return matches >= 2
}

// kitCaptureScripts are filenames phishing kits use for the server-side
// credential-capture step. These names are kit idiom, not generic app files.
var kitCaptureScripts = map[string]bool{
	"next.php": true, "post.php": true, "send.php": true, "grab.php": true,
	"result.php": true, "results.php": true,
}

var kitAntibotScripts = map[string]bool{
	"antibots": true, "blocker": true,
	"antibot.php": true, "blocker.php": true, "bots.php": true, "killbot.php": true,
}

// kitLoginPageWords identify login or verification pages inside an archive.
// The archive prefilter already supplies the brand signal, so repeating brand
// names here would misclassify ordinary provider plugins as login pages.
var kitLoginPageWords = []string{
	"signin", "sign-in", "verify", "login", "log-in", "secure",
}

func isKitCredentialSinkName(base string) bool {
	switch strings.ToLower(filepath.Ext(base)) {
	case ".txt", ".log", ".csv":
		return IsCredentialLogName(base)
	default:
		return false
	}
}

// maxPhishingZipBytes is the largest zip the check inspects. Its central
// directory is streamed one record at a time, so padding a kit with filler
// entries costs reading time, never memory, and cannot hide it.
const maxPhishingZipBytes = 50 * 1024 * 1024

// zipLooksLikeKit inspects a ZIP's central directory (entry names only, no
// decompression) and reports whether the contents match a phishing kit rather
// than a legitimate plugin/theme distribution archive. Filename brand keywords
// alone flagged legitimate plugin zips (Instagram Feed, Facebook articles,
// cPanel eCRM); the archive body is what actually distinguishes a kit: a
// credential sink file, a capture script, a brand-login page, an anti-bot
// blocker. Two signal categories from at least two distinct entries are
// required so one generic result filename cannot decide the archive alone.
func zipLooksLikeKit(ctx context.Context, path string) bool {
	verdict, _ := classifyKitZip(ctx, path)
	return verdict == zipKit
}

// zipVerdict is what the kit check concluded about one zip.
type zipVerdict int

const (
	zipNotKit zipVerdict = iota
	zipKit
	// zipSkipped: the zip made the parse worker fail StrikeLimit times, so
	// it is not sent again. Retrying would cost a worker on every scan and
	// keep the check incomplete forever.
	zipSkipped
)

// classifyKitZip opens path and judges it. A skipped zip comes with its
// SHA-256.
func classifyKitZip(ctx context.Context, path string) (zipVerdict, string) {
	f, err := openAccountContent(ctx, path)
	if err != nil {
		// In a site it means that the file changed after the listing.
		if err != errNonRegularFile || siteReadGapsFrom(ctx) != nil {
			markPathReadError(ctx, "phishing", path, err)
		}
		return zipNotKit, ""
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		markPathReadError(ctx, "phishing", path, err)
		return zipNotKit, ""
	}
	// Out of bounds or not a regular file is a scope decision, not a coverage
	// failure: the caller already gates on the same range, and marking the
	// check incomplete here would stop it ever retiring a stale finding on a
	// host that simply keeps a large archive under a docroot.
	if !info.Mode().IsRegular() || info.Size() <= 1000 || info.Size() >= maxPhishingZipBytes {
		return zipNotKit, ""
	}
	lister := currentZipLister()
	if lister == nil || ctx.Err() != nil {
		markArchiveUnchecked(ctx, "phishing", path)
		return zipNotKit, ""
	}
	if zipStrikes.Len() > 0 {
		sum, hashErr := zipSHA256(f, info)
		if hashErr != nil || ctx.Err() != nil {
			markArchiveUnchecked(ctx, "phishing", path)
			return zipNotKit, ""
		}
		if zipStrikes.Blocked(sum) {
			return zipSkipped, sum
		}
	}
	kit, err := phishingKitZipHasEvidence(ctx, lister, f, info.Size())
	if err != nil {
		workerFailed := errors.Is(err, workerproc.ErrWorkerFailed)
		// A file that is no archive at all must not leave every scan of its
		// site incomplete. One that CSM rejects can still open elsewhere.
		noArchive := siteReadGapsFrom(ctx) != nil && !workerFailed && errors.Is(err, zipdir.ErrFormat) && hasNoZipStructure(ctx, f, info)
		if !noArchive {
			markArchiveUnchecked(ctx, "phishing", path)
		}
		if workerFailed {
			if sum, hashErr := zipSHA256(f, info); hashErr == nil {
				zipStrikes.Record(sum)
				saveZipCrashSample(sum, f, info.Size())
			}
		}
	}
	if kit {
		return zipKit, ""
	}
	return zipNotKit, ""
}

// hasNoZipStructure reports whether f holds no ZIP record signature. A read
// error or a change since before was taken proves nothing.
func hasNoZipStructure(ctx context.Context, f *os.File, before os.FileInfo) bool {
	const overlap = 3 // A signature can lie across two reads.
	buf := make([]byte, overlap+64<<10)
	for off := int64(0); off < before.Size(); off += 64 << 10 {
		n := min(before.Size()-off, int64(len(buf)))
		if _, err := io.ReadFull(io.NewSectionReader(f, off, n), buf[:n]); err != nil || ctx.Err() != nil {
			return false
		}
		for _, signature := range []string{
			"PK\x03\x04", "PK\x01\x02", "PK\x05\x06", // Local, central and end records.
			"PK\x06\x06", "PK\x06\x07", // ZIP64 end and locator.
			"PK\x07\x08", "PK\x06\x08", "PK\x05\x05", // Descriptor, extra data and signature.
		} {
			if bytes.Contains(buf[:n], []byte(signature)) {
				return false
			}
		}
	}
	after, err := f.Stat()
	return err == nil && SameFileVersion(before, after)
}

func zipSHA256(f *os.File, before os.FileInfo) (string, error) {
	h := sha256.New()
	if _, err := io.CopyN(h, io.NewSectionReader(f, 0, before.Size()), before.Size()); err != nil {
		return "", err
	}
	after, err := f.Stat()
	if err != nil {
		return "", err
	}
	// The tenant can rewrite the open inode while the worker runs or while
	// we hash it. Such a failure cannot be charged to the replacement bytes.
	if !SameFileVersion(before, after) {
		return "", errors.New("zip changed while being checked")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// phishingKitZipHasEvidence confirms a bounded ZIP using independent entry-name
// signals. The names come from the parse worker; nothing of the archive is
// parsed or decompressed in this process.
func phishingKitZipHasEvidence(ctx context.Context, lister ZipLister, f *os.File, size int64) (bool, error) {
	if size <= 1000 || size >= maxPhishingZipBytes {
		return false, nil
	}

	capture, credSink, antibot := false, false, false
	brandPages := 0
	// Two distinct evidence entries are all the verdict needs, so at most two
	// names are kept however many entries carry evidence.
	var evidenceEntries []string
	errKit := errors.New("kit evidence complete")
	signals := func() int {
		n := 0
		for _, on := range []bool{capture, credSink, antibot, brandPages >= 1} {
			if on {
				n++
			}
		}
		return n
	}
	err := lister.ListZip(ctx, f, size, maxPhishingZipBytes, func(name string, dir bool) error {
		if dir {
			return nil
		}
		base := name
		if i := strings.LastIndexAny(base, "/\\"); i >= 0 {
			base = base[i+1:]
		}
		base = strings.ToLower(base)

		hasEvidence := false
		if kitCaptureScripts[base] {
			capture = true
			hasEvidence = true
		}
		if isKitCredentialSinkName(base) {
			credSink = true
			hasEvidence = true
		}
		if kitAntibotScripts[base] || strings.Contains(base, "antibot") {
			antibot = true
			hasEvidence = true
		}
		if strings.HasSuffix(base, ".html") || strings.HasSuffix(base, ".htm") || isExecutablePHPName(base) {
			for _, w := range kitLoginPageWords {
				if strings.Contains(base, w) {
					brandPages++
					hasEvidence = true
					break
				}
			}
		}
		if hasEvidence && len(evidenceEntries) < 2 && !slices.Contains(evidenceEntries, name) {
			evidenceEntries = append(evidenceEntries, name)
		}
		if signals() >= 2 && len(evidenceEntries) >= 2 {
			return errKit
		}
		return nil
	})
	if errors.Is(err, errKit) {
		return true, nil
	}
	return false, err
}

func visiblePageContent(s string, includeImageAttrs bool) string {
	doc, err := html.Parse(strings.NewReader(s))
	if err != nil {
		return ""
	}
	hiddenClasses, hiddenIDs := stylesheetHiddenSelectors(doc)

	var content strings.Builder
	var walk func(*html.Node, bool)
	walk = func(node *html.Node, hidden bool) {
		if node.Type == html.ElementNode {
			switch node.Data {
			case "head", "script", "style", "template", "noscript", "iframe":
				hidden = true
			}
			if htmlElementHidden(node, hiddenClasses, hiddenIDs) {
				hidden = true
			}
			if includeImageAttrs && !hidden && node.Data == "img" {
				for _, attr := range node.Attr {
					switch attr.Key {
					case "alt", "title", "aria-label", "src":
						content.WriteByte(' ')
						content.WriteString(attr.Val)
					}
				}
			}
		}
		if node.Type == html.TextNode && !hidden {
			content.WriteByte(' ')
			content.WriteString(node.Data)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child, hidden)
		}
	}
	walk(doc, false)
	return content.String()
}

func htmlElementHidden(node *html.Node, hiddenClasses, hiddenIDs map[string]bool) bool {
	for _, attr := range node.Attr {
		switch attr.Key {
		case "hidden":
			return true
		case "class":
			for _, class := range strings.Fields(attr.Val) {
				if hiddenClasses[class] {
					return true
				}
			}
		case "id":
			if hiddenIDs[attr.Val] {
				return true
			}
		case "aria-hidden":
			if strings.EqualFold(strings.TrimSpace(attr.Val), "true") {
				return true
			}
		case "style":
			if cssDeclarationsHide(attr.Val) {
				return true
			}
		}
	}
	return false
}

func stylesheetHiddenSelectors(doc *html.Node) (map[string]bool, map[string]bool) {
	hiddenClasses := make(map[string]bool)
	hiddenIDs := make(map[string]bool)
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "style" {
			var css strings.Builder
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				if child.Type == html.TextNode {
					css.WriteString(child.Data)
				}
			}
			collectHiddenStylesheetSelectors(css.String(), hiddenClasses, hiddenIDs)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	return hiddenClasses, hiddenIDs
}

func collectHiddenStylesheetSelectors(css string, hiddenClasses, hiddenIDs map[string]bool) {
	forStylesheetRules(css, func(selectors, declarations string) {
		if cssDeclarationsHide(declarations) {
			for _, selector := range strings.Split(selectors, ",") {
				selector = strings.TrimSpace(selector)
				if len(selector) < 2 || strings.ContainsAny(selector, " >+~:[]*") {
					continue
				}
				marker := strings.LastIndexAny(selector, ".#")
				if marker < 0 || !isSimpleCSSIdentifier(selector[marker+1:]) {
					continue
				}
				prefix := selector[:marker]
				if prefix != "" && !isSimpleCSSIdentifier(prefix) {
					continue
				}
				switch selector[marker] {
				case '.':
					hiddenClasses[selector[marker+1:]] = true
				case '#':
					hiddenIDs[selector[marker+1:]] = true
				}
			}
		}
	})
}

// styledBy reports whether the element's own style or a stylesheet rule that
// may select it has a matching declaration.
func styledBy(node *html.Node, rules []cssRule, declaration *regexp.Regexp) bool {
	for _, attr := range node.Attr {
		if attr.Key != "style" {
			continue
		}
		for _, rule := range stylesheetRules(attr.Val) {
			if declaration.MatchString(rule.declarations) {
				return true
			}
		}
	}
	for _, rule := range rules {
		if declaration.MatchString(rule.declarations) && maySelect(rule.selectors, node) {
			return true
		}
	}
	return false
}

// maySelect compares the names in the last part of each selector with the
// element. Anything it cannot resolve counts as a match, so an unusual
// selector does not hide the rule.
func maySelect(selectors string, node *html.Node) bool {
	if node.Type != html.ElementNode {
		return false
	}
	if strings.ContainsAny(selectors, `([\|&@`) {
		return true
	}
	var classes []string
	var id string
	for _, attr := range node.Attr {
		switch attr.Key {
		case "class":
			classes = strings.Fields(attr.Val)
		case "id":
			id = attr.Val
		}
	}
	for selector := range strings.SplitSeq(selectors, ",") {
		selector = strings.Trim(selector, " \r\n\t\f")
		selector = selector[strings.LastIndexAny(selector, " \r\n\t\f>+~")+1:]
		parts := simpleSelector.FindStringSubmatch(selector)
		if parts == nil {
			return true
		}
		matches := parts[1] == "" || parts[1] == "*" || strings.EqualFold(parts[1], node.Data)
		// Without a doctype, class names and IDs ignore case.
		for _, part := range selectorPart.FindAllString(parts[2], -1) {
			sameName := func(name string) bool { return strings.EqualFold(name, part[1:]) }
			if part[0] == '#' {
				matches = matches && sameName(id)
			} else {
				matches = matches && slices.ContainsFunc(classes, sameName)
			}
		}
		if matches {
			return true
		}
	}
	return false
}

type cssRule struct{ selectors, declarations string }

// stylesheetRules returns every block with its own declarations, at any depth.
// Like a browser, it closes open blocks at the end of the text. Declarations
// outside any block, as in a style attribute, have no selector.
func stylesheetRules(css string) []cssRule {
	var rules []cssRule
	open := []cssRule{{}}
	var text strings.Builder
	flush := func() {
		// Animation steps are percentages or timing keywords. They do
		// not select elements on the page.
		if len(open) < 2 || !keyframesRule.MatchString(open[len(open)-2].selectors) {
			open[len(open)-1].declarations += text.String() + ";"
		}
		text.Reset()
	}
	for i := 0; i < len(css); {
		end := i + 1
		switch c := css[i]; {
		case strings.HasPrefix(css[i:], "/*"):
			n := strings.Index(css[i+2:], "*/")
			if n < 0 {
				i = len(css)
			} else {
				i += n + 4
			}
			continue
		case c == '\\':
			end = min(i+2, len(css))
		case c == '"' || c == '\'':
			for end < len(css) && css[end] != c && css[end] != '\n' {
				if css[end] == '\\' {
					end++
				}
				end++
			}
			end = min(end+1, len(css))
		case c == '(' && unquotedURL.MatchString(css[:i]) && !strings.HasPrefix(strings.TrimLeft(css[end:], " \t\r\n\f"), `"`) && !strings.HasPrefix(strings.TrimLeft(css[end:], " \t\r\n\f"), "'"):
			// An address without quotes has no comments in it.
			for end < len(css) && css[end] != ')' {
				if css[end] == '\\' {
					end++
				}
				end++
			}
			end = min(end+1, len(css))
		case c == '{':
			selectors := strings.Trim(text.String(), " \r\n\t\f")
			// Conditional blocks nested in a style rule keep its selector.
			if strings.HasPrefix(selectors, "@") && len(open) > 1 && !keyframesRule.MatchString(selectors) {
				selectors = open[len(open)-1].selectors
			}
			open = append(open, cssRule{selectors: selectors})
			text.Reset()
			i = end
			continue
		case c == '}':
			flush()
			if len(open) > 1 {
				rules = append(rules, open[len(open)-1])
				open = open[:len(open)-1]
			}
			i = end
			continue
		case c == ';':
			flush()
			i = end
			continue
		}
		// A semicolon inside a string, escape or URL cannot introduce
		// another declaration. Keep the token opaque to the matcher.
		text.WriteByte(css[i])
		i = end
	}
	flush()
	return append(rules, open...)
}

func forStylesheetRules(css string, visit func(selectors, declarations string)) {
	css = stripCSSComments(css)
	for {
		open := strings.IndexByte(css, '{')
		if open < 0 {
			return
		}
		closeOffset := strings.IndexByte(css[open+1:], '}')
		if closeOffset < 0 {
			return
		}
		closeIndex := open + 1 + closeOffset
		visit(css[:open], css[open+1:closeIndex])
		css = css[closeIndex+1:]
	}
}

func stripCSSComments(css string) string {
	var stripped strings.Builder
	for len(css) > 0 {
		start := strings.Index(css, "/*")
		if start < 0 {
			stripped.WriteString(css)
			break
		}
		stripped.WriteString(css[:start])
		end := strings.Index(css[start+2:], "*/")
		if end < 0 {
			break
		}
		css = css[start+2+end+2:]
	}
	return stripped.String()
}

func cssDeclarationsHide(declarations string) bool {
	for _, declaration := range strings.Split(strings.ToLower(declarations), ";") {
		parts := strings.SplitN(declaration, ":", 2)
		if len(parts) != 2 {
			continue
		}
		property := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(parts[1]), "!important"))
		if (property == "display" && value == "none") ||
			(property == "visibility" && (value == "hidden" || value == "collapse")) ||
			(property == "opacity" && value == "0") {
			return true
		}
	}
	return false
}

func isSimpleCSSIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

// visibleTextLen counts rendered non-whitespace characters. Script, style,
// template, noscript, iframe fallback, comment, and head contents do not
// document an embed.
func visibleTextLen(s string) int {
	n := 0
	for _, r := range visiblePageContent(s, false) {
		if !unicode.IsSpace(r) {
			n++
		}
	}
	return n
}
