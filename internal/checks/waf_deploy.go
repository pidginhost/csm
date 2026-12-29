package checks

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/integration/webserver"
	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/platform"
)

// userConfPlatform looks again on each deployment: a cPanel host can change
// between Apache and LiteSpeed while the daemon runs.
var userConfPlatform = platform.DetectFreshWithOverrides

// DeployModSecUserConf writes the CSM rules into the first usable cPanel
// ModSecurity user file in dests and makes that file read the CSM overrides.
// It returns the path it wrote, or "" when nothing changed.
//
// The file is shared with operator rules: CSM only creates or rewrites its own
// marker-delimited section. Disabled rules are carried over before the rules
// change, so a web server reload in between never turns one back on.
//
// Apache alone gets the request limits. LiteSpeed reads the same file.
func DeployModSecUserConf(dests []string, src []byte) string {
	return deployModSecUserConf(dests, src, nil)
}

func deployModSecUserConf(dests []string, src []byte, mayDeploy func() bool) string {
	if info := userConfPlatform(); !info.IsCPanel() || info.WebServer != platform.WSApache {
		src = webserver.WithoutRequestLimits(src)
	}
	for _, dest := range dests {
		if _, err := osFS.Stat(filepath.Dir(dest)); err != nil {
			continue
		}
		changed, err := deployUserConf(dest, src, mayDeploy)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ModSecurity deployment to %s failed: %v\n", dest, err)
			return ""
		}
		if changed {
			fmt.Fprintf(os.Stderr, "[%s] Virtual patches deployed to %s\n",
				time.Now().Format("2006-01-02 15:04:05"), dest)
			return dest
		}
		return ""
	}
	return ""
}

func deployUserConf(dest string, src []byte, mayDeploy func() bool) (bool, error) {
	_, onDisk := osFS.(realOS)
	if onDisk {
		lock, err := modsec.LockConfig(dest)
		if err != nil {
			return false, err
		}
		defer lock.Close()
	}
	existing, err := osFS.ReadFile(dest)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if err = checkSectionBounds(existing); err != nil {
		return false, err
	}
	rules := numberRulesForHost(dest, existing, src)
	overrides := filepath.Join(filepath.Dir(dest), "modsec2.csm-overrides.conf")
	var o modsec.Overrides
	if onDisk {
		o, err = modsec.ReadOverrideFile(overrides)
	} else {
		var data []byte
		data, err = osFS.ReadFile(overrides)
		if err == nil || os.IsNotExist(err) {
			o, err = modsec.ParseOverrides(data)
		}
	}
	if err != nil {
		return false, err
	}
	// Acquiring the configuration lock and reading exclusions can take
	// time. Once the first file is published, both files must agree.
	if mayDeploy != nil && !mayDeploy() {
		return false, nil
	}
	changed, _, err := publishUserConf(dest, existing, rules, o, o.Disabled)
	return changed, err
}

const vpActiveOverrides = "# CSM disabled rules for the current numbering"

// ApplyUserConfOverrides changes only the settings for the installed section.
// The caller holds the configuration lock through reload and possible undo.
func ApplyUserConfOverrides(dest string, o modsec.Overrides, disabled []int) (func() error, error) {
	existing, err := osFS.ReadFile(dest)
	if err != nil {
		return nil, err
	}
	if err = checkSectionBounds(existing); err != nil {
		return nil, err
	}
	_, start, ok := markerLineBounds(existing, vpBeginMarker)
	stop, _, closed := markerLineBounds(existing[start:], vpEndMarker)
	if !ok || !closed {
		return nil, errors.New("no complete CSM ModSecurity section")
	}
	rules := existing[start : start+stop]
	if end, _, ok := markerLineBounds(rules, vpActiveOverrides); ok {
		rules = rules[:end]
	}
	_, undo, err := publishUserConf(dest, existing, rules, o, disabled)
	return undo, err
}

func publishUserConf(dest string, existing, rules []byte, o modsec.Overrides, disabled []int) (bool, func() error, error) {
	overrides := filepath.Join(filepath.Dir(dest), "modsec2.csm-overrides.conf")
	parsed, err := modsec.ParseCSMRules(bytes.NewReader(rules))
	if err != nil {
		return false, nil, err
	}
	active := modsec.OverrideIDs(parsed, disabled)
	var saved []int
	for _, id := range disabled {
		saved = append(saved, modsec.RuleIDForms(id)...)
	}
	slices.Sort(saved)
	saved = slices.Compact(saved)
	// Older cPanel installers replace the section and include the original
	// overrides file. When an old number belongs to CRS, keep that file for
	// rollback and put only active removals inside the replaceable section.
	inline := !slices.Equal(active, saved)
	if inline {
		removals, err := o.ActiveRemovals(active)
		if err != nil {
			return false, nil, err
		}
		rules = fmt.Appendf(slices.Clip(bytes.TrimSuffix(rules, []byte("\n"))), "\n%s\n%s", vpActiveOverrides, removals)
	}
	merged, changed := MergeModSecUserConfSection(existing, rules)
	if !changed {
		merged = existing
	}
	begin, _, _ := markerLineBounds(merged, vpBeginMarker)
	if start, end, ok := markerLineBounds(merged, vpOverridesIncludeMarker); ok && (inline || start < begin) {
		stop := nextLineEnd(merged, end)
		if strings.TrimSpace(string(merged[end:stop])) == "Include "+overrides {
			// WithOverridesInclude writes one blank line between the two markers.
			if bytes.HasSuffix(merged[:start], []byte(vpEndMarker+"\n\n")) {
				start--
			}
			merged = removeByteRange(merged, start, stop)
		}
	}
	if inline {
		if modsec.HasOverridesInclude(merged, overrides) {
			return false, nil, errors.New("operator include still references the legacy CSM overrides")
		}
	} else {
		begin, _, _ := markerLineBounds(merged, vpBeginMarker)
		end := begin + vpSectionEnd(merged[begin:])
		merged = append(merged[:end], modsec.WithOverridesInclude(merged[end:], overrides)...)
	}
	next := o.Render(saved)
	transition := next
	if inline && modsec.HasOverridesInclude(existing, overrides) {
		before, err := modsec.ParseCSMRules(bytes.NewReader(existing))
		if err != nil {
			return false, nil, err
		}
		transition = o.Render(modsec.OverrideIDs(append(parsed, before...), disabled))
	}
	var writes []configChange
	undo := func() error {
		for _, change := range slices.Backward(writes) {
			if err := replaceModSecFile(change.path, change.next, change.old, change.mode); err != nil {
				return err
			}
		}
		return nil
	}
	for _, change := range []configChange{
		{overrides, o.Raw, transition, 0640},
		{dest, existing, merged, 0644},
		{overrides, transition, next, 0640},
	} {
		if bytes.Equal(change.old, change.next) {
			continue
		}
		if err := replaceModSecFile(change.path, change.old, change.next, change.mode); err != nil {
			return false, nil, errors.Join(err, undo())
		}
		writes = append(writes, change)
	}
	return !bytes.Equal(merged, existing), undo, nil
}

type configChange struct {
	path      string
	old, next []byte
	mode      os.FileMode
}

func replaceModSecFile(path string, old, next []byte, mode os.FileMode) error {
	if _, onDisk := osFS.(realOS); onDisk {
		if next == nil {
			return modsec.ReplaceOverrides(path, old, nil)
		}
		return atomicio.ReplaceConfig(path, old, next, mode)
	}
	return osFS.WriteFile(path, next, mode)
}

// A legacy or truncated section has no reliable end. Do not let migration
// consume operator directives following the last managed rule.
func checkSectionBounds(data []byte) error {
	begin, start, ok := markerLineBounds(data, vpBeginMarker)
	if ok {
		if end := vpSectionEnd(data[begin:]); end >= 0 {
			if _, _, nested := markerLineBounds(data[start:begin+end], vpBeginMarker); nested {
				return errors.New("nested ModSecurity section markers")
			}
			return nil
		}
	} else {
		begin, start, ok = markerLineBounds(data, vpLegacyMarker)
		if !ok {
			return nil
		}
	}
	end := vpBlockEndBeforePreservedTail(data, begin)
	if end < start || !modsec.IsLegacyRuleBlock(string(lineJoin.ReplaceAll(data[start:end], nil))) {
		return errors.New("cannot identify the end of the ModSecurity section")
	}
	return nil
}

// The rules CSM shipped under its old numbers.
const firstOldRule, lastOldRule = 900001, 900137

var (
	oldRuleIDAction = regexp.MustCompile(`\bid:900\d{3}\b`)
	newRuleIDAction = regexp.MustCompile(`\bid:9900\d{3}\b`)

	// SecRuleRemoveById, SecRuleUpdateTargetById, SecRuleUpdateActionById and
	// the ctl: forms, followed by numbers and ranges.
	ruleExclusion = regexp.MustCompile(`(?i)rule(?:remove|update)(?:target|action)?byid[\s="']+([+\d\s"',-]+)`)
	ruleIDOrRange = regexp.MustCompile(`(\d+)(?:\s*-\s*(\d+))?`)
	lineJoin      = regexp.MustCompile(`\\[ \t]*\r?\n`)
)

// Keep checking after migration: a new site can bring its old exclusions.
func numberRulesForHost(dest string, existing, src []byte) []byte {
	root := filepath.Dir(dest)
	if filepath.Base(root) == "modsec" {
		root = filepath.Dir(root)
	}
	refs, err := oldRuleNumberExclusions(root, filepath.Join(filepath.Dir(dest), "modsec2.csm-overrides.conf"))
	keep := make(map[int]bool, len(refs))
	for _, ref := range refs {
		keep[modsec.CanonicalRuleID(ref.Rule)] = true
	}
	if err != nil {
		scanErr := err
		if begin, _, ok := markerLineBounds(existing, vpBeginMarker); ok {
			if end := vpSectionEnd(existing[begin:]); end >= 0 {
				for _, action := range oldRuleIDAction.FindAll(existing[begin:begin+end], -1) {
					id, _ := strconv.Atoi(string(action[3:]))
					keep[modsec.CanonicalRuleID(id)] = true
				}
				err = nil
			}
		}
		fmt.Fprintf(os.Stderr, "CSM ModSecurity rules keep their previous numbers: cannot read every rule exclusion below %s: %v\n", root, scanErr)
	}
	return newRuleIDAction.ReplaceAllFunc(src, func(action []byte) []byte {
		id, _ := strconv.Atoi(string(action[len("id:"):]))
		forms := modsec.RuleIDForms(id)
		old := forms[len(forms)-1]
		if old < firstOldRule || old > lastOldRule || err == nil && !keep[id] {
			return action
		}
		return fmt.Appendf(nil, "id:%d", old)
	})
}

// RuleExclusion is an operator directive that names a CSM rule by a number
// CSM no longer uses.
type RuleExclusion struct {
	Path string
	Rule int // the old number
}

// OldRuleNumberExclusions finds operator directives in the .conf files below
// root that remove or change a CSM rule by its old number, in files that do
// not name the current number as well. CSM's own section and overrides and the
// vendor rule packs are left out.
func OldRuleNumberExclusions(root string) ([]RuleExclusion, error) {
	return oldRuleNumberExclusions(root, filepath.Join(root, "modsec", "modsec2.csm-overrides.conf"))
}

func oldRuleNumberExclusions(root, overrides string) ([]RuleExclusion, error) {
	var found []RuleExclusion
	err := modsec.WalkRuleFiles(root, func(path string) bool {
		return path == filepath.Join(root, "modsec_vendor_configs")
	}, func(path string, err error) error {
		if err != nil {
			return err
		}
		if path == overrides {
			return nil
		}
		data, err := (realOS{}).ReadRegularFile(path)
		if err != nil {
			return err
		}
		for _, rule := range oldRuleNumbersExcluded(data) {
			found = append(found, RuleExclusion{Path: path, Rule: rule})
		}
		return nil
	})
	return found, err
}

func oldRuleNumbersExcluded(conf []byte) []int {
	conf, _ = RemoveModSecUserConfSections(conf)
	conf = lineJoin.ReplaceAll(conf, nil)
	conf = bytes.ReplaceAll(conf, []byte(`\"`), []byte(`"`))
	// A replacement in a different location, host condition or target
	// cannot retire an exclusion. A full removal covers all targets in
	// the same scope.
	type scope struct {
		parent *scope
		named  map[string]map[int]bool
	}
	current := &scope{}
	type exclusion struct {
		scope *scope
		key   string
		id    int
	}
	var pending []exclusion
	for line := range bytes.Lines(conf) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if line[0] == '<' {
			if bytes.HasPrefix(line, []byte("</")) && current.parent != nil {
				current = current.parent
			} else {
				current = &scope{parent: current}
			}
			continue
		}
		matches := ruleExclusion.FindAllSubmatchIndex(line, -1)
		if len(matches) == 0 {
			continue
		}
		var context strings.Builder
		offset := 0
		for _, m := range matches {
			context.Write(line[offset:m[2]])
			offset = m[3]
		}
		context.Write(line[offset:])
		fullRemoval := strings.HasPrefix(strings.ToLower(string(line)), "secruleremovebyid")
		for _, match := range matches {
			key := context.String()
			if fullRemoval {
				key = ""
			} else if len(matches) > 1 {
				// Group repeated controls only when they affect the same target.
				rest, _, _ := strings.Cut(string(line[match[3]:]), ",")
				key += "\x00" + strings.ToLower(string(line[match[0]:match[2]]))
				if strings.HasPrefix(rest, ";") {
					key += strings.TrimRight(rest, "\"'")
				}
			}
			if current.named == nil {
				current.named = make(map[string]map[int]bool)
			}
			if current.named[key] == nil {
				current.named[key] = make(map[int]bool)
			}
			named := current.named[key]
			for _, m := range ruleIDOrRange.FindAllSubmatch(line[match[2]:match[3]], -1) {
				first, err := strconv.Atoi(string(m[1]))
				if err != nil {
					continue
				}
				last := first
				if len(m[2]) > 0 {
					if last, err = strconv.Atoi(string(m[2])); err != nil {
						continue
					}
				}
				for old := firstOldRule; old <= lastOldRule; old++ {
					if first <= old && old <= last && !named[old] {
						named[old] = true
						pending = append(pending, exclusion{current, key, old})
					}
					id := modsec.CanonicalRuleID(old)
					if first <= id && id <= last {
						named[id] = true
					}
				}
			}
		}
	}
	var old []int
	for _, ref := range pending {
		id := modsec.CanonicalRuleID(ref.id)
		if !ref.scope.named[ref.key][id] && !ref.scope.named[""][id] {
			old = append(old, ref.id)
		}
	}
	slices.Sort(old)
	return slices.Compact(old)
}
