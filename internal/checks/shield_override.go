package checks

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/phpshield"
)

// Markers CSM puts before a per-directory prepend setting it switched off.
// The original line follows verbatim, so disabling the Shield restores it.
const (
	shieldOffMarkerINI      = "; csm-shield-off: "
	shieldOffMarkerHtaccess = "# csm-shield-off: "
)

var (
	reShieldPrependHtaccess = regexp.MustCompile(`(?im)^[\t ]*php(?:_admin)?_value` + htaccessPreludeSeparatorPattern +
		`auto_prepend_file` + htaccessPreludeSeparatorPattern + htaccessPreludeTargetPattern)
	reShieldPrependINI = regexp.MustCompile(`(?im)^[\t ]*auto_prepend_file[\t ]*=([^\r\n]*)`)
)

// ShieldOverride is a per-directory setting that replaces the prepend value
// PHP Shield is loaded through.
type ShieldOverride struct {
	Line    int
	Text    string
	Target  string
	Cleared bool
	// start and end cover the whole physical lines of the setting.
	start, end int
}

// FindShieldOverrides returns the auto_prepend_file settings in an .htaccess
// or .user.ini file that name anything other than the Shield.
func FindShieldOverrides(path string, content []byte) []ShieldOverride {
	var matches [][]int
	var parse func(raw string) string
	switch filepath.Base(path) {
	case ".htaccess":
		matches = reShieldPrependHtaccess.FindAllSubmatchIndex(content, -1)
		parse = unquoteINIValue
	case ".user.ini":
		matches = reShieldPrependINI.FindAllSubmatchIndex(content, -1)
		parse = iniValue
	default:
		return nil
	}
	var out []ShieldOverride
	for _, m := range matches {
		target := parse(string(content[m[2]:m[3]]))
		if target != "" && filepath.Clean(target) == phpshield.ScriptPath {
			continue
		}
		end := m[1]
		if i := bytes.IndexByte(content[end:], '\n'); i >= 0 {
			end += i + 1
		} else {
			end = len(content)
		}
		out = append(out, ShieldOverride{
			Line:    bytes.Count(content[:m[0]], []byte("\n")) + 1,
			Text:    strings.TrimSpace(string(content[m[0]:m[1]])),
			Target:  target,
			Cleared: target == "" || strings.EqualFold(target, "none"),
			start:   m[0],
			end:     end,
		})
	}
	return out
}

// iniValue returns a php.ini value: quoted text, or text up to a comment.
func iniValue(raw string) string {
	v := strings.TrimSpace(raw)
	if v != "" && (v[0] == '"' || v[0] == '\'') {
		if i := strings.IndexByte(v[1:], v[0]); i >= 0 {
			return v[1 : i+1]
		}
	}
	if i := strings.IndexByte(v, ';'); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

// shieldOverrideChain returns the prelude the Shield should load in place of
// the file's effective setting, which PHP takes from its last line.
func shieldOverrideChain(path string, overrides []ShieldOverride) []phpshield.PreludeEntry {
	if len(overrides) == 0 {
		return nil
	}
	prelude, ok := ChainablePrelude(path, overrides[len(overrides)-1].Target)
	if !ok {
		return nil
	}
	kind := phpshield.PreludeKindHtaccess
	if filepath.Base(path) == ".user.ini" {
		kind = phpshield.PreludeKindUserINI
	}
	return []phpshield.PreludeEntry{{Dir: filepath.Dir(path), Prelude: prelude, Kind: kind}}
}

// ShieldOverrideFindings reports a file whose settings switch the Shield off.
// A recognised plugin prelude is loaded after the Shield once CSM responds,
// so only that case is a Warning.
func ShieldOverrideFindings(path string, content []byte) []alert.Finding {
	overrides := FindShieldOverrides(path, content)
	if len(overrides) == 0 {
		return nil
	}
	severity := alert.Warning
	lines := make([]string, 0, len(overrides))
	for _, o := range overrides {
		if _, ok := ChainablePrelude(path, o.Target); !ok {
			severity = alert.High
		}
		lines = append(lines, fmt.Sprintf("line %d: %s", o.Line, o.Text))
	}
	return []alert.Finding{{
		Severity:  severity,
		Check:     "php_shield_override",
		Message:   fmt.Sprintf("PHP Shield switched off by a per-directory setting: %s", path),
		Details:   "Settings replacing the Shield:\n" + strings.Join(lines, "\n"),
		FilePath:  path,
		Timestamp: time.Now(),
	}}
}

// NeutralizeShieldOverrides comments out every prepend override in path with
// the CSM marker. beforeWrite receives the prelude to chain, taken from the
// same bytes, and runs before the file is replaced; its error refuses the
// change.
func NeutralizeShieldOverrides(path string, beforeWrite func(resolved string, chain []phpshield.PreludeEntry) error) RemediationResult {
	marker := shieldOffMarker(path)
	var count int
	rw, result := rewriteAccountConfigFile(path, nil, func(resolved string, original []byte) ([]byte, string, error) {
		overrides := FindShieldOverrides(resolved, original)
		if len(overrides) == 0 {
			return nil, "", errConfigUnchanged
		}
		if err := beforeWrite(resolved, shieldOverrideChain(resolved, overrides)); err != nil {
			return nil, "", fmt.Errorf("recording the plugin prelude: %w", err)
		}
		count = len(overrides)
		return markShieldOverrides(original, overrides, marker), fmt.Sprintf("PHP Shield: %d prepend setting(s) switched off", count), nil
	})
	if !result.Success || rw.unchanged {
		return result
	}
	return RemediationResult{
		Success:     true,
		Action:      fmt.Sprintf("switched off %d prepend setting(s) in %s", count, rw.resolved),
		Description: fmt.Sprintf("PHP Shield restored for %s (backup: %s)", filepath.Dir(rw.resolved), rw.backupPath),
	}
}

// RestoreShieldOverrides puts back every setting CSM switched off in path,
// leaving every other byte as the customer last wrote it.
func RestoreShieldOverrides(path string) (int, error) {
	marker := []byte(shieldOffMarker(path))
	var count int
	rw, result := rewriteAccountConfigFile(path, nil, func(_ string, original []byte) ([]byte, string, error) {
		lines := bytes.SplitAfter(original, []byte("\n"))
		count = 0
		for i, line := range lines {
			if bytes.HasPrefix(line, marker) {
				lines[i] = line[len(marker):]
				count++
			}
		}
		if count == 0 {
			return nil, "", errConfigUnchanged
		}
		return bytes.Join(lines, nil), fmt.Sprintf("PHP Shield off: %d prepend setting line(s) restored", count), nil
	})
	if !result.Success {
		return 0, errors.New(result.Error)
	}
	if rw.unchanged {
		return 0, nil
	}
	return count, nil
}

func shieldOffMarker(path string) string {
	if filepath.Base(path) == ".user.ini" {
		return shieldOffMarkerINI
	}
	return shieldOffMarkerHtaccess
}

// markShieldOverrides prefixes every physical line of each override.
func markShieldOverrides(content []byte, overrides []ShieldOverride, marker string) []byte {
	var out bytes.Buffer
	pos := 0
	for _, o := range overrides {
		out.Write(content[pos:o.start])
		for _, line := range bytes.SplitAfter(content[o.start:o.end], []byte("\n")) {
			if len(line) > 0 {
				out.WriteString(marker)
				out.Write(line)
			}
		}
		pos = o.end
	}
	out.Write(content[pos:])
	return out.Bytes()
}
