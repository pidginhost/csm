package checks

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// fixPerfAllowedRoots scopes performance remediations to per-account web
// content. Same shape as the other fix*AllowedRoots so tests can swap in
// a t.TempDir(); nil means the platform's account roots.
var fixPerfAllowedRoots []string

// FixErrorLogBloat truncates an account-owned error_log file in place.
// Truncating preserves the inode and file ownership so any PHP process
// holding the descriptor keeps appending to the same file without an
// open/reopen race; this is also the safest action because nothing in
// the host needs the historical lines to keep serving traffic.
func FixErrorLogBloat(path string) RemediationResult {
	return FixErrorLogBloatInRoots(path, effectiveFixRoots(fixPerfAllowedRoots))
}

// FixErrorLogBloatInRoots is FixErrorLogBloat with caller-supplied roots.
// The Web UI uses this to include configured account_roots while tests can
// keep writes under t.TempDir().
func FixErrorLogBloatInRoots(path string, allowedRoots []string) RemediationResult {
	return SiteTarget{}.FixErrorLogBloat(path, allowedRoots)
}

// FixErrorLogBloat also reaches the discovered site an operator selected.
func (s SiteTarget) FixErrorLogBloat(path string, allowedRoots []string) RemediationResult {
	if path == "" {
		return RemediationResult{Error: "could not extract file path from finding"}
	}

	resolved, info, pin, err := s.resolve(path, allowedRoots)
	if err != nil {
		return RemediationResult{Error: err.Error()}
	}
	defer pin.close()
	if info.IsDir() {
		return RemediationResult{Error: "refusing to truncate a directory"}
	}
	if filepath.Base(resolved) != "error_log" {
		return RemediationResult{Error: fmt.Sprintf("refusing to truncate non error_log file: %s", resolved)}
	}

	if pin.readOnly(resolved) {
		return siteReadOnly
	}
	oldSize := info.Size()
	if err := pin.truncate(resolved, info); err != nil {
		return RemediationResult{Refused: pin != nil && errors.Is(err, errFileResponseRefused), Error: fmt.Sprintf("truncate failed: %v", err)}
	}

	return RemediationResult{
		Success:     true,
		Action:      fmt.Sprintf("truncate %s", resolved),
		Description: fmt.Sprintf("Emptied error_log (was %s)", humanBytes(oldSize)),
	}
}

// FixDisplayErrorsOn rewrites an INI / .htaccess / .user.ini file so the
// display_errors directive is set to Off. The original line is preserved
// commented out for operator review; an override line is appended at the
// end of the file so the last-write-wins semantics of every supported
// config format land on Off regardless of earlier statements.
//
// Only .user.ini, php.ini, and .htaccess are accepted. wp-config.php and
// other PHP source files require code-level edits this routine does not
// attempt. The caller (web UI) should not advertise the fix for those.
func FixDisplayErrorsOn(path string) RemediationResult {
	return FixDisplayErrorsOnInRoots(path, effectiveFixRoots(fixPerfAllowedRoots))
}

// FixDisplayErrorsOnInRoots is FixDisplayErrorsOn with caller-supplied
// roots. The Web UI uses this to honor account_roots outside /home.
func FixDisplayErrorsOnInRoots(path string, allowedRoots []string) RemediationResult {
	return SiteTarget{}.FixDisplayErrorsOn(path, allowedRoots)
}

// FixDisplayErrorsOn also reaches the discovered site an operator selected.
func (s SiteTarget) FixDisplayErrorsOn(path string, allowedRoots []string) RemediationResult {
	if path == "" {
		return RemediationResult{Error: "could not extract file path from finding"}
	}

	resolved, info, pin, err := s.resolve(path, allowedRoots)
	if err != nil {
		return RemediationResult{Error: err.Error()}
	}
	defer pin.close()
	if info.IsDir() {
		return RemediationResult{Error: "refusing to edit a directory"}
	}

	base := filepath.Base(resolved)
	var (
		isHtaccess bool
		supported  bool
	)
	switch {
	case base == ".user.ini" || base == "php.ini" || strings.HasSuffix(base, ".ini"):
		supported = true
	case base == ".htaccess":
		supported = true
		isHtaccess = true
	}
	if !supported {
		return RemediationResult{Error: fmt.Sprintf("automated display_errors fix only supports .user.ini, php.ini, and .htaccess (got %s)", base)}
	}

	target, err := pin.open(resolved, info)
	if err != nil {
		return RemediationResult{Error: fmt.Sprintf("read failed: %v", err)}
	}
	defer target.Close()
	data, err := readOwnedFile(target.File)
	if err != nil {
		return RemediationResult{Error: fmt.Sprintf("read failed: %v", err)}
	}

	rewritten, changedLines := commentDisplayErrorsLines(data)
	if changedLines == 0 {
		return RemediationResult{Error: "no display_errors directive found in file"}
	}
	if pin.readOnly(resolved) {
		return siteReadOnly
	}

	if isHtaccess {
		rewritten = appendHtaccessOverride(rewritten)
	} else {
		rewritten = appendIniOverride(rewritten)
	}

	if pin != nil {
		target.original = data
	}
	if err := writeCleanedFileAtomic(target, rewritten); err != nil {
		return RemediationResult{Error: err.Error()}
	}

	return RemediationResult{
		Success: true,
		Action:  fmt.Sprintf("disable display_errors in %s", resolved),
		Description: fmt.Sprintf(
			"Commented %d display_errors line(s) and appended an Off override at end of file",
			changedLines,
		),
	}
}

// commentDisplayErrorsLines walks the file line-by-line, comments out any
// non-comment line whose directive is display_errors (matching the
// detector's logic). Returns the rewritten bytes and the count of lines
// changed.
func commentDisplayErrorsLines(data []byte) ([]byte, int) {
	var out bytes.Buffer
	changed := 0
	for _, raw := range bytes.SplitAfter(data, []byte("\n")) {
		if len(raw) == 0 {
			continue
		}
		line := raw
		newline := []byte(nil)
		if bytes.HasSuffix(raw, []byte("\n")) {
			line = raw[:len(raw)-1]
			newline = []byte("\n")
		}
		lineText := string(line)
		trimmed := strings.TrimSpace(lineText)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			out.Write(raw)
			continue
		}
		if !strings.Contains(strings.ToLower(trimmed), "display_errors") {
			out.Write(raw)
			continue
		}
		out.WriteString("# csm: disabled by remediation -- ")
		out.WriteString(lineText)
		out.Write(newline)
		changed++
	}
	return out.Bytes(), changed
}

func appendIniOverride(data []byte) []byte {
	override := "display_errors = Off"
	return appendOverrideLine(data, override, "; csm: appended by remediation")
}

func appendHtaccessOverride(data []byte) []byte {
	override := "php_flag display_errors Off"
	return appendOverrideLine(data, override, "# csm: appended by remediation")
}

func appendOverrideLine(data []byte, directive, marker string) []byte {
	var out bytes.Buffer
	out.Write(data)
	if len(data) > 0 && data[len(data)-1] != '\n' {
		out.WriteByte('\n')
	}
	out.WriteString(marker)
	out.WriteByte('\n')
	out.WriteString(directive)
	out.WriteByte('\n')
	return out.Bytes()
}

// truncate re-checks the target inode after the initial path validation so a
// file swap between validation and mutation fails closed. Like a chmod it
// follows the opened file, wherever its owner moves it.
func (p *sitePin) truncate(path string, expected os.FileInfo) error {
	target, err := p.openFlags(path, expected, os.O_WRONLY)
	if err != nil {
		return err
	}
	defer target.Close()
	if err := target.checkInPlaceWrite(target.Info.Mode().Perm()); err != nil {
		return fmt.Errorf("%w. Nothing was changed", err)
	}
	if err := truncateFile(target.File); err != nil {
		return err
	}
	if err := target.checkInPlaceWrite(target.Info.Mode().Perm()); err != nil {
		return fmt.Errorf("the checked file was emptied, but %v. Check the file at that path", err)
	}
	return nil
}

var truncateFile = func(f *os.File) error { return f.Truncate(0) }

func sameFileIdentity(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return false
	}
	if os.SameFile(a, b) {
		return true
	}
	as, aok := a.Sys().(*syscall.Stat_t)
	bs, bok := b.Sys().(*syscall.Stat_t)
	return aok && bok && as.Dev == bs.Dev && as.Ino == bs.Ino
}
