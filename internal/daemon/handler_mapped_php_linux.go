//go:build linux

package daemon

import (
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/contenttype"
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

// mayHoldPHP is false only when the whole file was read and nothing in it can
// start PHP code. The content scan reads two windows, so an opening between
// them still has to count.
func mayHoldPHP(fd int) bool {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Size > phpOpeningProbeBytes {
		return true
	}
	data := readFromFd(fd, int(st.Size))
	return int64(len(data)) != st.Size || hasPHPOpening(data)
}

// hasOwnContentCheck reports whether a file with this name is judged by a
// check for its own type, whether or not a handler maps it to PHP.
func hasOwnContentCheck(nameLower string) bool {
	return strings.HasSuffix(nameLower, ".html") || strings.HasSuffix(nameLower, ".htm") ||
		strings.HasSuffix(nameLower, ".zip") || isCGIExtension(nameLower)
}

// checkMappedPHP runs the PHP checks on a file a handler maps to PHP. A page
// or script without any PHP in it is left to the check for its type: a link or
// a code sample in its text runs nothing.
func (fm *FileMonitor) checkMappedPHP(event fileEvent, nameLower, procInfo string) bool {
	if hasOwnContentCheck(nameLower) && !mayHoldPHP(event.fd) {
		return false
	}
	return fm.checkPHPContent(event.fd, event.path, procInfo)
}

// phpRuleExt is the extension the signature rules judge PHP content by: .php
// for a mapped file with PHP in the scanned bytes, else the file's own.
// Compressed bytes hold a two-character opening by chance, so an archive needs
// a full one.
func phpRuleExt(path string, data []byte) string {
	ext := filepath.Ext(path)
	if isPHPSourceExtension(strings.ToLower(filepath.Base(path))) {
		return ext
	}
	opened := hasPHPOpening
	if contenttype.IsArchiveFile(path, data) {
		opened = contenttype.HasPHPOpenTag
	}
	if opened(data) {
		return ".php"
	}
	return ext
}
