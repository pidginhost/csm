package checks

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/contenttype"
	"github.com/pidginhost/csm/internal/phar"
)

// BindYARAResponse ties the response to the file descriptor and window the
// engine judged. A batch must never promote an inert head with a busy tail,
// or recover a missing identity by opening a later file at the same name.
func BindYARAResponse(f *alert.Finding, info os.FileInfo, window []byte) {
	if !f.RuleMayQuarantine {
		return
	}
	if info == nil || !info.Mode().IsRegular() || !CanFingerprintContent(info.Size()) || f.ContentSHA256 == "" || len(window) < 512 || int64(len(window)) > info.Size() {
		f.RuleMayQuarantine = false
		return
	}
	if !yaraExecutableEvidence(f.FilePath, window, info.Size()) {
		f.RuleMayQuarantine = false
		return
	}
	f.YARAWindowSize, f.YARAWindowSHA256 = len(window), hashBytes(window)
	if int64(len(window)) == info.Size() && f.YARAWindowSHA256 != f.ContentSHA256 {
		f.RuleMayQuarantine = false
		return
	}
	f.ScanFileIdentity = contentIdentity(info, f.ContentSHA256)
	f.RuleMayQuarantine = f.ScanFileIdentity != ""
}

// A digest completed from a partial read must still cover the matched prefix.
func yaraScannedContent(f alert.Finding, whole []byte, identity string) bool {
	n := f.YARAWindowSize
	if identity == "" || identity != f.ScanFileIdentity || n <= 0 || n > len(whole) {
		return false
	}
	if n == len(whole) {
		return f.YARAWindowSHA256 == f.ContentSHA256
	}
	return hashBytes(whole[:n]) == f.YARAWindowSHA256
}

// The account can add a name to the file or touch it at any time, so neither
// may stop the response. The file and its content are what the engine judged.
func yaraSameTarget(f alert.Finding, info os.FileInfo) bool {
	return f.RuleMayQuarantine && !f.ScanCarryForward && f.ScanFileIdentity != "" &&
		info.Mode().IsRegular() && CanFingerprintContent(info.Size()) &&
		f.ScanFileIdentity == contentIdentity(info, f.ContentSHA256) &&
		(f.Site == nil || siteStillBound(f.Site))
}

// A budget reservation or package lookup may outlive the original stat.
func yaraCurrentTarget(f alert.Finding, expected os.FileInfo) bool {
	info, err := osFS.Lstat(f.FilePath)
	return err == nil && sameFileAndSize(expected, info) && yaraSameTarget(f, info)
}

var (
	yaraCookieValue  = regexp.MustCompile(`s:5:"Value";s:\d+:"(<\?php\s+[^"\x00]+)";`)
	yaraCookieFile   = regexp.MustCompile(`filename";s:\d+:"[^"\x00]+\.php";`)
	yaraHalt         = regexp.MustCompile(`(?i)\b__halt_compiler\s*\(`)
	yaraRequestSink  = regexp.MustCompile(`(?i)\b(?:system|exec|passthru|shell_exec|popen|proc_open|eval)\s*\(\s*@?\s*(?:(?:base64_decode|gzinflate|str_rot13|urldecode|trim|stripslashes)\s*\(\s*)?\$_(?-i:POST|GET|COOKIE|REQUEST)\s*\[`)
	yaraPackedSink   = regexp.MustCompile(`(?i)\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|gzdecode|openssl_decrypt|curl_exec|file_get_contents)\s*\(`)
	yaraRunnerProbe  = regexp.MustCompile(`(?i)\bfunction_exists\s*\(\s*['"](shell_exec|exec|passthru|system|proc_open|popen)['"]\s*\)`)
	yaraRunnerReport = regexp.MustCompile(`(?i)\becho\s+[^;]{0,128}\b(?:implode|join)\s*\([^;]{1,128}\)\s*:\s*ini_get\s*\(\s*['"]disable_functions['"]\s*\)`)
)

// A category covers dual-use tools, documentation and signatures embedded
// as data. Entropy is common in all three. Require independent evidence in
// executable code before allowing a match to change a file.
func yaraExecutableEvidence(path string, data []byte, size int64) bool {
	source := string(data)
	packed := packedRealtimeContent(source)
	candidate := hiddenAdminCandidate(source)
	if !packed && !candidate {
		return false
	}
	// A PHAR can run its deserialization gadget without a PHP handler for
	// its extension. An image containing example PHP alone is not a gadget.
	if metadata := phar.Metadata(data); metadata != nil && int64(len(data)) == size {
		jar, ok := bytes.CutPrefix(metadata, []byte(`O:31:"GuzzleHttp\Cookie\FileCookieJar":`))
		if !packed || !ok || !yaraCookieFile.Match(jar) {
			return false
		}
		_, cookie, ok := bytes.Cut(jar, []byte(`O:27:"GuzzleHttp\Cookie\SetCookie":`))
		if !ok {
			return false
		}
		value := yaraCookieValue.FindSubmatch(cookie)
		return value != nil && yaraSinkInCode(stripPHPStringsFromCode(PHPExecutableCode(string(value[1]))), yaraRequestSink)
	}
	if !contenttype.IsExecutablePHPExt(filepath.Ext(path)) || bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	if start := strings.TrimSpace(source); len(start) <= 5 || !strings.EqualFold(start[:5], "<?php") || !isPHPOpenTagSpace(start[5]) {
		return false
	}
	code, structure := yaraExecutableCode(source)
	if candidate && hiddenAdminInCode(code, structure) {
		return true
	}
	if !packed {
		return false
	}
	if yaraSinkInCode(structure, yaraRequestSink) || yaraSinkInCode(structure, yaraPackedSink) {
		return true
	}
	for offset := 0; offset < len(code); {
		line, _, _ := strings.Cut(code[offset:], "\n")
		if cleanRegexpMaliciousInclude.MatchString(line) && structure[offset+strings.IndexByte(line, '@')] == '@' {
			return true
		}
		offset += len(line) + 1
	}
	// A diagnostics library may test for many backends. Require the probe
	// to print the list of runners or the disabled functions as a fallback.
	if !yaraRunnerReport.MatchString(code) {
		return false
	}
	probe := stripPHPStringsKeeping(code, func(token string) bool {
		if len(token) < 2 {
			return false
		}
		name := strings.ToLower(token[1 : len(token)-1])
		_, runner := phpShellCallNames[name]
		return runner || name == "disable_functions"
	})
	if !yaraRunnerReport.MatchString(probe) {
		return false
	}
	runners := map[string]bool{}
	for offset := 0; offset < len(probe); {
		at := yaraRunnerProbe.FindStringSubmatchIndex(probe[offset:])
		if at == nil {
			break
		}
		start := offset + at[0]
		if yaraFunctionCall(structure, start) {
			runners[strings.ToLower(code[offset+at[2]:offset+at[3]])] = true
			if len(runners) >= 4 {
				return true
			}
		}
		offset += at[1]
	}
	return false
}

// yaraExecutableCode returns the code PHP runs, and the same code with its
// strings blanked. Offsets are the same in both.
func yaraExecutableCode(source string) (code, structure string) {
	// A short tag can be literal page output on the same host.
	views := phpShortTagViews(source)
	code = PHPExecutableCode(views[len(views)-1])
	structure = stripPHPStringsFromCode(code)
	if halt := yaraHalt.FindStringIndex(structure); halt != nil {
		structure, code = structure[:halt[0]], code[:halt[0]]
	}
	return code, structure
}

func yaraSinkInCode(structure string, sink *regexp.Regexp) bool {
	for offset := 0; offset < len(structure); {
		at := sink.FindStringIndex(structure[offset:])
		if at == nil {
			break
		}
		if yaraFunctionCall(structure, offset+at[0]) {
			return true
		}
		offset += at[1]
	}
	return false
}

// A regexp word boundary also matches inside a non-ASCII PHP identifier.
func yaraFunctionCall(structure string, start int) bool {
	if start > 0 && (isPHPNameByte(structure[start-1]) ||
		structure[start-1] == '\\' && start > 1 && isPHPNameByte(structure[start-2])) {
		return false
	}
	return StartsPHPFunctionCall(structure, start)
}
