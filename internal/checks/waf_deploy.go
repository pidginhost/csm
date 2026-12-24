package checks

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/modsec"
)

// DeployModSecUserConf writes the CSM rules into the first usable cPanel
// ModSecurity user file in dests and makes that file read the CSM overrides.
// It returns the path it wrote, or "" when nothing changed.
//
// The file is shared with operator rules: CSM only creates or rewrites its own
// marker-delimited section. Disabled rules are carried over before the rules
// change, so a web server reload in between never turns one back on.
func DeployModSecUserConf(dests []string, src []byte) string {
	for _, dest := range dests {
		if _, err := osFS.Stat(filepath.Dir(dest)); err != nil {
			continue
		}
		existing, err := osFS.ReadFile(dest)
		if err != nil && !os.IsNotExist(err) {
			// Present but unreadable: rewriting blind could destroy operator
			// rules, so leave this candidate alone.
			continue
		}
		rules := numberRulesForHost(dest, existing, src)
		overrides := filepath.Join(filepath.Dir(dest), "modsec2.csm-overrides.conf")
		merged, changed := MergeModSecUserConfSection(existing, rules)
		if changed {
			parsed, err := modsec.ParseCSMRules(bytes.NewReader(rules))
			if err == nil {
				err = modsec.UpgradeOverrides(overrides, parsed)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "ModSecurity rules in %s left unchanged: disabled rules could not be carried over: %v\n", dest, err)
				return ""
			}
			// #nosec G306 -- WAF rule file read by Apache/nginx as a different user.
			if err := osFS.WriteFile(dest, merged, 0644); err != nil {
				continue
			}
			fmt.Fprintf(os.Stderr, "[%s] Virtual patches deployed to %s\n",
				time.Now().Format("2006-01-02 15:04:05"), dest)
		}
		modsec.EnsureOverridesInclude(dest, overrides)
		if changed {
			return dest
		}
		return ""
	}
	return ""
}

// The rules CSM shipped under its old numbers.
const firstOldRule, lastOldRule = 900001, 900137

var (
	oldRuleIDAction = regexp.MustCompile(`\bid:900\d{3}\b`)
	newRuleIDAction = regexp.MustCompile(`\bid:9900\d{3}\b`)

	// SecRuleRemoveById, SecRuleUpdateTargetById, SecRuleUpdateActionById and
	// the ctl: forms, followed by numbers and ranges.
	ruleExclusion  = regexp.MustCompile(`(?i)rule(?:remove|update)(?:target|action)?byid[\s="']+([\d\s"',-]+)`)
	ruleIDOrRange  = regexp.MustCompile(`(\d+)(?:\s*-\s*(\d+))?`)
	lineJoin       = regexp.MustCompile(`\\\r?\n`)
	commentedLines = regexp.MustCompile(`(?m)^[ \t]*#.*$`)
)

// numberRulesForHost gives a rule back its old number while an operator
// exclusion on this host still names only that number. A host whose section
// already has nothing but current numbers is not searched again.
func numberRulesForHost(dest string, existing, src []byte) []byte {
	if begin, _, ok := markerLineBounds(existing, vpBeginMarker); ok {
		if end := vpSectionEnd(existing[begin:]); end >= 0 && !oldRuleIDAction.Match(existing[begin:begin+end]) {
			return src
		}
	}
	root := filepath.Dir(dest)
	if filepath.Base(root) == "modsec" {
		root = filepath.Dir(root)
	}
	refs, err := OldRuleNumberExclusions(root)
	keep := make(map[int]bool, len(refs))
	for _, ref := range refs {
		keep[modsec.CanonicalRuleID(ref.Rule)] = true
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "CSM ModSecurity rules keep their old numbers: cannot read every rule exclusion below %s: %v\n", root, err)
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
	var found []RuleExclusion
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if errors.Is(err, os.ErrNotExist) && entry != nil && entry.IsDir() {
			return nil // removed during the walk, or no such layout here
		}
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if strings.HasPrefix(entry.Name(), "modsec_vendor_configs") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".conf") || entry.Name() == "modsec2.csm-overrides.conf" {
			return nil
		}
		// #nosec G304 G122 -- root-owned web server configuration tree.
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Contains(data, []byte("900")) {
			return nil
		}
		for _, rule := range oldRuleNumbersExcluded(data) {
			found = append(found, RuleExclusion{Path: path, Rule: rule})
		}
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		if _, statErr := os.Stat(root); errors.Is(statErr, os.ErrNotExist) {
			return nil, nil
		}
	}
	return found, err
}

func oldRuleNumbersExcluded(conf []byte) []int {
	conf, _ = RemoveModSecUserConfSections(conf)
	conf = lineJoin.ReplaceAll(conf, nil)
	conf = commentedLines.ReplaceAll(conf, nil)
	named := make(map[int]bool)
	for _, directive := range ruleExclusion.FindAllSubmatch(conf, -1) {
		for _, m := range ruleIDOrRange.FindAllSubmatch(directive[1], -1) {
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
				for _, form := range modsec.RuleIDForms(old) {
					if first <= form && form <= last {
						named[form] = true
					}
				}
			}
		}
	}
	var old []int
	for id := range named {
		if current := modsec.CanonicalRuleID(id); current != id && !named[current] {
			old = append(old, id)
		}
	}
	slices.Sort(old)
	return old
}
