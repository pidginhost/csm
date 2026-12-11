package checks

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/phpshield"
)

// Markers CSM puts before a per-directory prepend setting it switched off.
// The original line follows verbatim. Disabling the Shield restores lines
// with the off marker; a blocked line loaded something other than a cleared
// value or a recognised plugin and stays switched off.
const (
	shieldOffMarkerINI          = "; csm-shield-off: "
	shieldOffMarkerHtaccess     = "# csm-shield-off: "
	shieldBlockedMarkerINI      = "; csm-shield-blocked: "
	shieldBlockedMarkerHtaccess = "# csm-shield-blocked: "
)

var (
	reShieldPrependHtaccess = regexp.MustCompile(`(?im)^[\t ]*php(?:_admin)?_value` + htaccessPreludeSeparatorPattern +
		`auto_prepend_file` + htaccessPreludeSeparatorPattern + htaccessPreludeTargetPattern)
	reShieldPrependINI = regexp.MustCompile(`(?im)^[\t ]*auto_prepend_file[\t ]*=([^\r\n]*)`)
	// Apache passes a PHP_VALUE environment setting to PHP-FPM, which applies
	// it like php_value.
	reShieldPrependEnv = regexp.MustCompile(`(?im)^[\t ]*(?:SetEnv(?:If(?:NoCase)?)?|RewriteRule)\b[^\r\n]*\bPHP_(?:ADMIN_)?VALUE\b[^\r\n]*\bauto_prepend_file[\t ]*=[\t ]*\\?["']?([^"'\s\\\]]*)[^\r\n]*`)
)

// ShieldOverride is a per-directory setting that replaces the prepend value
// PHP Shield is loaded through.
type ShieldOverride struct {
	Line    int
	Text    string
	Target  string
	Cleared bool
	// env marks a PHP_VALUE environment setting, never a plugin's own line.
	env bool
	// start and end cover the whole physical lines of the setting.
	start, end int
}

// FindShieldOverrides returns the auto_prepend_file settings in an .htaccess
// or .user.ini file that name anything other than the Shield.
func FindShieldOverrides(path string, content []byte) []ShieldOverride {
	type match struct {
		idx []int
		env bool
	}
	var matches []match
	var parse func(raw string) string
	switch filepath.Base(path) {
	case ".htaccess":
		for _, m := range reShieldPrependHtaccess.FindAllSubmatchIndex(content, -1) {
			matches = append(matches, match{idx: m})
		}
		for _, m := range reShieldPrependEnv.FindAllSubmatchIndex(content, -1) {
			matches = append(matches, match{idx: m, env: true})
		}
		slices.SortFunc(matches, func(a, b match) int { return a.idx[0] - b.idx[0] })
		parse = unquoteINIValue
	case ".user.ini":
		for _, m := range reShieldPrependINI.FindAllSubmatchIndex(content, -1) {
			matches = append(matches, match{idx: m})
		}
		parse = iniValue
	default:
		return nil
	}
	var out []ShieldOverride
	for _, mm := range matches {
		m := mm.idx
		target := string(content[m[2]:m[3]])
		if !mm.env {
			target = parse(target)
		}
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
			env:     mm.env,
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
	last := overrides[len(overrides)-1]
	if !overrideChainable(path, last) {
		return nil
	}
	prelude, _ := ChainablePrelude(path, last.Target)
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
		if !overrideChainable(path, o) {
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

// overrideChainable reports whether the Shield can load the override's
// target after itself in place of the setting.
func overrideChainable(path string, o ShieldOverride) bool {
	if o.env {
		return false
	}
	_, ok := ChainablePrelude(path, o.Target)
	return ok
}

// shieldOverridesToSwitchOff returns the overrides to comment out. With
// keepChainable, a recognised plugin's setting stays: the installed Shield
// could not load the plugin in its place.
func shieldOverridesToSwitchOff(path string, overrides []ShieldOverride, keepChainable bool) []ShieldOverride {
	if !keepChainable {
		return overrides
	}
	var out []ShieldOverride
	for _, o := range overrides {
		if !overrideChainable(path, o) {
			out = append(out, o)
		}
	}
	return out
}

// NeutralizeShieldOverrides comments out the prepend overrides in path: a
// cleared value or a recognised plugin with the restorable marker, anything
// else with the blocked marker. beforeWrite receives the prelude to chain,
// taken from the same bytes, and runs before the file is replaced; its error
// refuses the change.
func NeutralizeShieldOverrides(path string, keepChainable bool, beforeWrite func(resolved string, chain []phpshield.PreludeEntry) error) RemediationResult {
	var count int
	rw, result := rewriteAccountConfigFile(path, nil, func(resolved string, original []byte) ([]byte, string, error) {
		overrides := shieldOverridesToSwitchOff(resolved, FindShieldOverrides(resolved, original), keepChainable)
		if len(overrides) == 0 {
			return nil, "", errConfigUnchanged
		}
		var chain []phpshield.PreludeEntry
		if !keepChainable {
			chain = shieldOverrideChain(resolved, overrides)
		}
		if err := beforeWrite(resolved, chain); err != nil {
			return nil, "", fmt.Errorf("recording the plugin prelude: %w", err)
		}
		count = len(overrides)
		return markShieldOverrides(resolved, original, overrides), fmt.Sprintf("PHP Shield: %d prepend setting(s) switched off", count), nil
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

// markShieldOverrides prefixes every physical line of each override with
// the restorable marker or, for an unknown target, the blocked marker.
func markShieldOverrides(path string, content []byte, overrides []ShieldOverride) []byte {
	ini := filepath.Base(path) == ".user.ini"
	var out bytes.Buffer
	pos := 0
	for _, o := range overrides {
		marker := shieldOffMarker(path)
		if !o.Cleared && !overrideChainable(path, o) {
			marker = shieldBlockedMarkerHtaccess
			if ini {
				marker = shieldBlockedMarkerINI
			}
		}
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
