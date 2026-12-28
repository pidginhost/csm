//go:build linux

package daemon

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/pidginhost/csm/internal/checks"
)

// A site can map any file name to PHP with an .htaccess handler. Those files
// run as PHP whatever their extension says, but most of what such a mapping
// covers is still the ordinary page, script or archive its name describes.

// phpOpening matches everything that can start PHP code under some setting an
// account controls: short tags, and the ASP and script tags of PHP 5.
var phpOpening = regexp.MustCompile(`(?i)<(?:\?|%|script\s+language\s*=\s*["']?php)`)

// xmlDeclaration opens XHTML pages. As PHP it is a parse error, so it starts
// no code even where short tags are on.
var xmlDeclaration = regexp.MustCompile(`(?i)<\?xml\s+version`)

func hasPHPOpening(data []byte) bool {
	return phpOpening.Match(xmlDeclaration.ReplaceAll(data, nil))
}

// phpOpeningProbeBytes bounds the read that proves a file holds no PHP. A
// larger file is scanned as PHP without that proof.
const phpOpeningProbeBytes = 1 << 20

// A handler mapping alone does not turn a code sample into PHP. Require
// a stable whole-file read to rule PHP out: the opening can be between the
// two windows the content scan reads.
func (fm *FileMonitor) checkMappedPHP(event fileEvent, nameLower, procInfo string) bool {
	scanned := scannedIdentity(event.fd)
	if scanned == nil || scanned.Size() <= 0 || scanned.Size() > phpOpeningProbeBytes {
		return fm.checkPHPContent(event.fd, event.path, procInfo)
	}
	data := readFromFd(event.fd, int(scanned.Size()))
	if int64(len(data)) != scanned.Size() || hasPHPOpening(data) || !checks.SameFileVersion(scanned, scannedIdentity(event.fd)) {
		return fm.checkPHPContent(event.fd, event.path, procInfo)
	}
	switch {
	case nameLower == ".htaccess", nameLower == ".user.ini", nameLower == "php.ini",
		strings.HasSuffix(nameLower, ".html"), strings.HasSuffix(nameLower, ".htm"),
		strings.HasSuffix(nameLower, ".zip"), isCGIExtension(nameLower):
		// These have their own rule or archive policy.
		return false
	default:
		// Retain the rules for the original extension.
		return fm.scanPHPRules(event.fd, data, scanned, event.path, procInfo, nil).matched
	}
}

// phpRuleExt is the extension the signature rules judge PHP content by: .php
// for a mapped file with PHP in the scanned bytes, else the file's own. An
// archive gets no exception: compressed bytes hold a short opening by chance,
// but they do not match the PHP rules.
func phpRuleExt(path string, data []byte) string {
	if !isPHPSourceExtension(strings.ToLower(filepath.Base(path))) && hasPHPOpening(data) {
		return ".php"
	}
	return filepath.Ext(path)
}
