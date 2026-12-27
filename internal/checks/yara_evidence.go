package checks

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/contenttype"
)

// BindYARAResponse ties the response to the file descriptor and window the
// engine judged. A batch must never promote an inert head with a busy tail,
// or recover a missing identity by opening a later file at the same name.
func BindYARAResponse(f *alert.Finding, info os.FileInfo, window []byte) {
	if !f.RuleMayQuarantine {
		return
	}
	if info == nil || !info.Mode().IsRegular() || !CanFingerprintContent(info.Size()) || f.ContentSHA256 == "" || len(window) < 512 {
		f.RuleMayQuarantine = false
		return
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || !realtimeMatchAt(*f, f.FilePath, window, info) || !yaraExecutableEvidence(f.FilePath, window) {
		f.RuleMayQuarantine = false
		return
	}
	f.FileResponseIdentity = fileResponseIdentity(info)
	f.RuleMayQuarantine = f.FileResponseIdentity != ""
}

func yaraSameTarget(f alert.Finding, info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1 && f.RuleMayQuarantine && !f.ScanCarryForward && f.FileResponseIdentity != "" &&
		f.FileResponseIdentity == fileResponseIdentity(info) &&
		(f.ScanFileIdentity == "" || f.ScanFileIdentity == contentIdentity(info, f.ContentSHA256)) &&
		(f.Site == nil || siteStillBound(f.Site))
}

// A budget reservation or package lookup may outlive the original stat.
func yaraCurrentTarget(f alert.Finding, expected os.FileInfo) bool {
	info, err := osFS.Lstat(f.FilePath)
	return err == nil && SameFileVersion(expected, info) && yaraSameTarget(f, info)
}

var (
	yaraArchiveStub  = regexp.MustCompile(`(?i)<\?php\s+__halt_compiler\s*\(\s*\)\s*;`)
	yaraCookieValue  = regexp.MustCompile(`s:5:"Value";s:\d+:"(<\?php\s+[^"\x00]+)";`)
	yaraCookieFile   = regexp.MustCompile(`filename";s:\d+:"[^"\x00]+\.php";`)
	yaraHalt         = regexp.MustCompile(`(?i)\b__halt_compiler\s*\(`)
	yaraRequestSink  = regexp.MustCompile(`(?i)\b(?:system|exec|passthru|shell_exec|popen|proc_open|eval)\s*\(\s*@?\s*(?:(?:base64_decode|gzinflate|str_rot13|urldecode|trim|stripslashes)\s*\(\s*)?\$_(?:POST|GET|COOKIE|REQUEST)\s*\[`)
	yaraPackedSink   = regexp.MustCompile(`(?i)\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|gzdecode|openssl_decrypt|curl_exec|file_get_contents)\s*\(`)
	yaraRunnerProbe  = regexp.MustCompile(`(?i)\bfunction_exists\s*\(\s*['"](shell_exec|exec|passthru|system|proc_open|popen)['"]\s*\)`)
	yaraRunnerReport = regexp.MustCompile(`(?i)\becho\s+[^;]{0,128}\b(?:implode|join)\s*\([^;]{1,128}\)\s*:\s*ini_get\s*\(\s*['"]disable_functions['"]\s*\)`)
)

// A category covers dual-use tools, documentation and signatures embedded
// as data. Entropy is common in all three. Require independent evidence in
// executable code before allowing a match to change a file.
func yaraExecutableEvidence(path string, data []byte) bool {
	// A PHAR can run its deserialization gadget without a PHP handler for
	// its extension. An image containing example PHP alone is not a gadget.
	if bytes.HasSuffix(data, []byte("GBMB")) && yaraArchiveStub.Match(data) {
		_, jar, ok := bytes.Cut(data, []byte(`O:31:"GuzzleHttp\Cookie\FileCookieJar":`))
		if !ok || !yaraCookieFile.Match(jar) {
			return false
		}
		_, cookie, ok := bytes.Cut(jar, []byte(`O:27:"GuzzleHttp\Cookie\SetCookie":`))
		if !ok {
			return false
		}
		value := yaraCookieValue.FindSubmatch(cookie)
		return value != nil && yaraRequestSink.MatchString(stripPHPStringsFromCode(PHPExecutableCode(string(value[1]))))
	}
	if !contenttype.IsExecutablePHPExt(filepath.Ext(path)) || bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	source := string(data)
	if start := strings.TrimSpace(source); len(start) < 5 || !strings.EqualFold(start[:5], "<?php") {
		return false
	}
	code := PHPExecutableCode(source)
	structure := stripPHPStringsFromCode(code)
	if halt := yaraHalt.FindStringIndex(structure); halt != nil {
		structure, code = structure[:halt[0]], code[:halt[0]]
	}
	for _, sink := range []*regexp.Regexp{yaraRequestSink, yaraPackedSink} {
		for offset := 0; offset < len(structure); {
			at := sink.FindStringIndex(structure[offset:])
			if at == nil {
				break
			}
			if StartsPHPFunctionCall(structure, offset+at[0]) {
				return true
			}
			offset += at[1]
		}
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
		if StartsPHPFunctionCall(structure, offset+at[0]) {
			runners[strings.ToLower(code[offset+at[2]:offset+at[3]])] = true
			if len(runners) >= 4 {
				return true
			}
		}
		offset += at[1]
	}
	return false
}
