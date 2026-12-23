package checks

import (
	"bytes"
	"errors"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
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

// ShieldOverride is a per-directory setting that replaces the prepend value
// PHP Shield is loaded through.
type ShieldOverride struct {
	Line    int
	Text    string
	Target  string
	Cleared bool
	// env marks a PHP_VALUE environment setting, never a plugin's own line.
	env            bool
	scoped, shared bool
	unverified     bool
	module         bool
	marker         string
	// start and end cover the whole physical lines of the setting.
	start, end int
}

// FindShieldOverrides returns the auto_prepend_file settings in an .htaccess
// or .user.ini file that name anything other than the Shield.
func FindShieldOverrides(path string, content []byte) []ShieldOverride {
	return newShieldParser(path).overrides(content)
}

// Platform detection can refresh between parsing the active directives
// and rebuilding the chain. Both must use the same server for a rewrite.
type shieldParser struct {
	path   string
	server platform.WebServer
}

func newShieldParser(path string) shieldParser {
	p := shieldParser{path: path}
	if filepath.Base(path) == ".htaccess" {
		p.server = platform.Detect().WebServer
	}
	return p
}

func (p shieldParser) overrides(content []byte) []ShieldOverride {
	overrides := slices.DeleteFunc(p.settings(content), func(o ShieldOverride) bool {
		return o.Target == phpshield.ScriptPath
	})
	// A partial response can hide a conflicting handler on the next scan.
	// Use the same evidence as the prelude list before switching a plugin.
	if len(overrides) != 0 && filepath.Base(p.path) == ".htaccess" &&
		(bytes.Contains(content, []byte(shieldOffMarkerHtaccess)) || bytes.Contains(content, []byte(shieldBlockedMarkerHtaccess))) {
		settings := p.originalSettings(content)
		if slices.ContainsFunc(settings, func(o ShieldOverride) bool { return o.scoped }) {
			keepShieldPluginsScoped(overrides)
		}
	}
	return overrides
}

func (p shieldParser) settings(content []byte) []ShieldOverride {
	var out []ShieldOverride
	pos, line := 0, 1
	add := func(o ShieldOverride, start, end int) {
		for range shieldConfigLines(p.path, content[pos:start]) {
			line++
		}
		pos = start
		o.Line, o.start, o.end = line, start, end
		o.Text = strings.TrimSpace(string(content[start:end]))
		o.Cleared = o.Target == "" || strings.EqualFold(o.Target, "none")
		out = append(out, o)
	}
	switch filepath.Base(p.path) {
	case ".htaccess":
		var scopes shieldApacheScopes
		condition := false
		for _, logical := range htaccessLogicalByteLines(content) {
			text := strings.TrimSpace(logical.text)
			if text == "" || strings.HasPrefix(text, "#") {
				continue
			}
			if strings.HasPrefix(text, "<") {
				scopes.consume(text, p.server)
				continue
			}
			fields, valid := parseApacheDirectiveFields(text)
			if !valid || len(fields) == 0 {
				continue
			}
			if strings.EqualFold(fields[0], "RewriteCond") {
				condition = true
				continue
			}
			o, ok := apacheShieldSetting(fields, condition)
			if strings.EqualFold(fields[0], "RewriteRule") {
				condition = false
			}
			if ok {
				o.scoped, o.unverified = scopes.restricted, o.unverified || scopes.unverified
				o.module = len(scopes.stack) != 0
				add(o, logical.span.Start, min(logical.span.End+1, len(content)))
			}
		}
		if scopes.invalid || len(scopes.stack) != 0 || !directoryWideShieldSettings(out) {
			keepShieldPluginsScoped(out)
		}
	case ".user.ini":
		for _, setting := range phpshield.PrependSettings(content) {
			add(ShieldOverride{Target: setting.Value, scoped: setting.Scoped, unverified: !setting.ExactKey}, setting.Start, setting.End)
		}
	}
	return out
}

// An unverified handler may repeat the effective plugin, but it cannot
// supply or change the directory-wide choice on its own. Check request
// exceptions before filtering out settings that name the Shield itself.
func directoryWideShieldSettings(settings []ShieldOverride) bool {
	last := lastConfirmedSetting(settings)
	if last == nil {
		return false
	}
	for _, o := range settings {
		// PHP_VALUE can select a different setting for individual requests,
		// independent of the order of php_value directives.
		if o.scoped || o.env != last.env || o.unverified && last.env {
			return false
		}
		// LiteSpeed can apply multiple handlers. Do not choose between
		// conflicting plugin paths by the order of the blocks.
		if (o.module || last.module) && o.Target != last.Target {
			return false
		}
	}
	return true
}

func lastConfirmedSetting(settings []ShieldOverride) *ShieldOverride {
	for i := len(settings) - 1; i >= 0; i-- {
		if !settings[i].unverified {
			return &settings[i]
		}
	}
	return nil
}

func keepShieldPluginsScoped(settings []ShieldOverride) {
	for i := range settings {
		settings[i].scoped = true
	}
}

type shieldApacheScope struct {
	name                   string
	restricted, unverified bool
}

type shieldApacheScopes struct {
	shieldApacheScope
	stack   []shieldApacheScope
	invalid bool
}

func (s *shieldApacheScopes) consume(text string, server platform.WebServer) {
	if s.invalid {
		return
	}
	tag, _, valid := parseApacheContainerTag(text)
	if !valid {
		s.invalid = true
		return
	}
	if tag.closing {
		last := len(s.stack) - 1
		if last < 0 || !strings.EqualFold(s.name, tag.name) {
			s.invalid = true
			return
		}
		s.shieldApacheScope = s.stack[last]
		s.stack = s.stack[:last]
		return
	}
	s.stack = append(s.stack, s.shieldApacheScope)
	s.name = tag.name
	if !strings.EqualFold(tag.name, "IfModule") {
		s.restricted = true
		return
	}
	fields, ok := parseApacheDirectiveFields(tag.label)
	if !strings.HasPrefix(text[1:], tag.name) || !strings.HasSuffix(text, ">") || !ok || len(fields) != 2 || fields[1] == "" {
		s.invalid = true
		return
	}
	if server != platform.WSLiteSpeed || !liteSpeedAppliesModule(fields[1]) {
		s.unverified = true
	}
}

// LiteSpeed Enterprise 6.3 applies these blocks to its own PHP and skips
// lsapi_module, which names Apache's module. Measured, not documented.
var reLiteSpeedPHPModule = regexp.MustCompile(`^(?:LiteSpeed|mod_php[0-9]*\.c|php[0-9]*_module)$`)

func liteSpeedAppliesModule(name string) bool { return reLiteSpeedPHPModule.MatchString(name) }

func apacheShieldSetting(fields []string, condition bool) (ShieldOverride, bool) {
	env := func(key, value string, shared bool) (ShieldOverride, bool) {
		if !strings.EqualFold(key, "PHP_VALUE") && !strings.EqualFold(key, "PHP_ADMIN_VALUE") {
			return ShieldOverride{}, false
		}
		settings := phpshield.PrependSettings([]byte(value))
		if len(settings) == 0 {
			return ShieldOverride{}, false
		}
		target := settings[len(settings)-1].Value
		for _, s := range settings {
			if !s.ExactKey && s.Value != phpshield.ScriptPath {
				target = s.Value // PHP versions may not agree which one is last
			}
		}
		return ShieldOverride{Target: target, env: true, shared: shared}, true
	}
	switch strings.ToLower(fields[0]) {
	case "php_value", "php_admin_value":
		if len(fields) == 3 && strings.EqualFold(fields[1], "auto_prepend_file") {
			return ShieldOverride{Target: fields[2], unverified: fields[1] != "auto_prepend_file"}, true
		}
	case "setenv":
		if len(fields) == 3 {
			return env(fields[1], fields[2], false)
		}
	case "setenvif", "setenvifnocase":
		if len(fields) < 4 {
			break
		}
		for _, arg := range fields[3:] {
			k, v, _ := strings.Cut(arg, "=")
			if o, ok := env(k, v, len(fields) > 4); ok {
				return o, true
			}
		}
	case "rewriterule":
		if len(fields) != 4 {
			break
		}
		flags := strings.Split(strings.Trim(fields[3], "[]"), ",")
		for _, flag := range flags {
			name, arg, _ := strings.Cut(flag, "=")
			if !strings.EqualFold(name, "E") && !strings.EqualFold(name, "env") {
				continue
			}
			k, v, _ := strings.Cut(arg, ":")
			if o, ok := env(k, v, condition || fields[2] != "-" || len(flags) > 1); ok {
				return o, true
			}
		}
	}
	return ShieldOverride{}, false
}

// Keep active settings and both marker kinds in source order.
func (p shieldParser) originalSettings(content []byte) []ShieldOverride {
	off, blocked := shieldOffMarker(p.path), shieldBlockedMarker(p.path)
	if !bytes.Contains(content, []byte(off)) && !bytes.Contains(content, []byte(blocked)) {
		return p.settings(content)
	}
	var original bytes.Buffer
	markers := make(map[int]string)
	for line := range shieldMarkerLines(p.path, content) {
		for _, marker := range []string{off, blocked} {
			if bytes.HasPrefix(line, []byte(marker)) {
				markers[original.Len()] = marker
				line = line[len(marker):]
				break
			}
		}
		original.Write(line)
	}
	settings := p.settings(original.Bytes())
	for i := range settings {
		o := &settings[i]
		o.marker = markers[o.start]
		// A continuation may not borrow a blocked line or mix live
		// text with a marker CSM would have put on every line.
		pos := o.start
		for line := range shieldConfigLines(p.path, original.Bytes()[o.start:o.end]) {
			if markers[pos] != o.marker {
				o.marker = blocked
				break
			}
			pos += len(line)
		}
	}
	return settings
}

func switchedOffPrelude(path string, content []byte) []phpshield.PreludeEntry {
	return newShieldParser(path).prelude(content, shieldOffMarker(path))
}

// A registration can only stand in for a live setting. Restore history can
// only stand in for a marked one. Neither may authorize a blocked line.
func (p shieldParser) prelude(content []byte, marker string) []phpshield.PreludeEntry {
	settings := p.originalSettings(content)
	if len(settings) == 0 || settings[len(settings)-1].marker == shieldBlockedMarker(p.path) {
		return nil
	}
	last := lastConfirmedSetting(settings)
	if last == nil || last.env || last.scoped || last.marker != marker {
		return nil
	}
	if marker == "" {
		// Comments must not change the effective setting or close a scope.
		live := lastConfirmedSetting(p.settings(content))
		if live == nil || live.env || live.scoped || live.Target != last.Target {
			return nil
		}
	}
	if entry, ok := identifyShieldPrelude(p.path, last.Target); ok && entry.Valid() {
		return []phpshield.PreludeEntry{entry}
	}
	return nil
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
	entry, ok := identifyShieldPrelude(path, o.Target)
	return ok && entry.Valid()
}

// shieldOverridesToSwitchOff returns the overrides to comment out. With
// keepChainable, a recognised plugin's setting stays: the installed Shield
// could not load the plugin in its place.
func shieldOverridesToSwitchOff(path string, overrides []ShieldOverride, keepChainable bool) []ShieldOverride {
	// A site-wide list cannot express a request-specific Apache condition.
	keepChainable = keepChainable || slices.ContainsFunc(overrides, func(o ShieldOverride) bool { return o.scoped || o.shared })
	var out []ShieldOverride
	for _, o := range overrides {
		if !o.shared && (!keepChainable || !overrideChainable(path, o)) {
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
	result, _ := neutralizeShieldOverrides(path, nil, keepChainable, nil, beforeWrite)
	return result
}

func neutralizeShieldOverrides(path string, expected os.FileInfo, keepChainable bool, pins []string, beforeWrite func(string, []phpshield.PreludeEntry) error) (RemediationResult, bool) {
	var count int
	var complete bool
	rw, result := SiteTarget{}.rewriteAccountConfigFile(path, expected, func(resolved string, original []byte) ([]byte, string, error) {
		parser := newShieldParser(resolved)
		all := parser.overrides(original)
		overrides := shieldOverridesToSwitchOff(resolved, all, keepChainable)
		complete = len(all) == len(overrides)
		if len(overrides) == 0 {
			return nil, "", errConfigUnchanged
		}
		content, clean := parser.switchOff(original, overrides, keepChainable)
		complete = complete && clean
		if len(content) > htaccessMaxFileBytes {
			return nil, "", refuseFileResponse(errors.New("marked configuration would exceed the restore limit"))
		}
		// A stale master prevents new plugin rewrites. Other masters may
		// still need a plugin already marked in this file.
		chain := parser.prelude(content, shieldOffMarker(resolved))
		if !complete && len(chain) == 0 && registeredPin(pins, resolved) {
			chain = parser.prelude(content, "")
		}
		if err := beforeWrite(resolved, chain); err != nil {
			return nil, "", fmt.Errorf("recording the plugin prelude: %w", err)
		}
		count = len(overrides)
		return content, fmt.Sprintf("PHP Shield: %d prepend setting(s) switched off", count), nil
	})
	if !result.Success || rw.unchanged {
		return result, false
	}
	action := fmt.Sprintf("switched off %d prepend setting(s) in %s", count, rw.resolved)
	return RemediationResult{Success: true, Action: action, Description: fmt.Sprintf("%s (backup: %s)", action, rw.backupPath)}, complete
}

// RestoreShieldOverrides puts back every setting CSM switched off in path,
// leaving every other byte as the customer last wrote it.
func RestoreShieldOverrides(path string) (int, error) {
	marker := []byte(shieldOffMarker(path))
	var count int
	rw, result := SiteTarget{}.rewriteAccountConfigFile(path, nil, func(_ string, original []byte) ([]byte, string, error) {
		lines := slices.Collect(shieldMarkerLines(path, original))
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
		if rw.openErr != nil {
			return 0, rw.openErr
		}
		return 0, errors.New(result.Error)
	}
	if rw.unchanged {
		return 0, nil
	}
	return count, nil
}

// Inside a live quoted value a marker is ordinary text. A commented
// setting, in contrast, has a separate comment on each physical line.
func shieldMarkerLines(path string, content []byte) iter.Seq[[]byte] {
	if filepath.Base(path) == ".user.ini" {
		return phpshield.INIStatements(content, false)
	}
	return bytes.Lines(content)
}

// shieldConfigLines splits a file the way its reader does. A marker missing
// from any of these lines would leave part of a setting live.
func shieldConfigLines(path string, content []byte) iter.Seq[[]byte] {
	if filepath.Base(path) == ".user.ini" {
		return phpshield.INILines(content)
	}
	return bytes.Lines(content)
}

func shieldOffMarker(path string) string {
	if filepath.Base(path) == ".user.ini" {
		return shieldOffMarkerINI
	}
	return shieldOffMarkerHtaccess
}

func shieldBlockedMarker(path string) string {
	if filepath.Base(path) == ".user.ini" {
		return shieldBlockedMarkerINI
	}
	return shieldBlockedMarkerHtaccess
}

// switchOff marks overrides and reads the result again. PHP versions can start
// a setting at different places, so one pass may leave it live in one of them.
func (p shieldParser) switchOff(content []byte, overrides []ShieldOverride, keepChainable bool) ([]byte, bool) {
	for range 4 {
		content = markShieldOverrides(p.path, content, overrides)
		overrides = shieldOverridesToSwitchOff(p.path, p.overrides(content), keepChainable)
		if len(overrides) == 0 {
			return content, true
		}
	}
	return content, false
}

// markShieldOverrides prefixes every physical line of each override with
// the restorable marker or, for an unknown target, the blocked marker.
// Overrides that share a line share its marker.
func markShieldOverrides(path string, content []byte, overrides []ShieldOverride) []byte {
	var out bytes.Buffer
	pos := 0
	for i := 0; i < len(overrides); {
		start, end := overrides[i].start, overrides[i].end
		marker := shieldOffMarker(path)
		for ; i < len(overrides) && (overrides[i].start < end || overrides[i].start == start); i++ {
			o := overrides[i]
			if !o.Cleared && !overrideChainable(path, o) {
				marker = shieldBlockedMarker(path)
			}
			end = max(end, o.end)
			if filepath.Base(path) == ".user.ini" {
				end = phpshield.INILineEnd(content, end)
			}
		}
		out.Write(content[pos:start])
		for line := range shieldConfigLines(path, content[start:end]) {
			out.WriteString(marker)
			out.Write(line)
		}
		pos = end
	}
	out.Write(content[pos:])
	return out.Bytes()
}
