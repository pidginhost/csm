package modsec

import (
	"slices"
	"strings"
)

// CSM numbers its rules 9900000-9900999, a range no published rule set uses.
// Up to 4.23 it used 900000-900999, which belongs to OWASP CRS, and a web
// server refuses two rules with one ID. Old numbers still arrive from logs,
// saved settings and hand-installed rule files, so CSM maps every number it
// reads to the current one.
const (
	csmRuleMin    = 9900000
	csmRuleMax    = 9900999
	legacyRuleMin = 900000
	legacyRuleMax = 900999
	legacyOffset  = csmRuleMin - legacyRuleMin
)

// crsSetupIDs are the old CSM numbers the CRS 3 and 4 setup files use too.
var crsSetupIDs = []int{900001, 900010, 900100, 900110, 900115, 900120, 900130}

// CanonicalRuleID returns the current number of a CSM rule and leaves every
// other ID alone.
func CanonicalRuleID(id int) int {
	if id >= legacyRuleMin && id <= legacyRuleMax {
		return id + legacyOffset
	}
	return id
}

// IsCSMRule reports whether id names a CSM rule under either numbering.
func IsCSMRule(id int) bool {
	id = CanonicalRuleID(id)
	return id >= csmRuleMin && id <= csmRuleMax
}

// RuleIDForms returns the current number of a rule and, for a CSM rule, the
// old one. Settings are saved in both, so an older CSM still honors them
// after a rollback.
func RuleIDForms(id int) []int {
	id = CanonicalRuleID(id)
	if !IsCSMRule(id) {
		return []int{id}
	}
	return []int{id, id - legacyOffset}
}

// OverrideIDs returns the IDs to remove so the disabled CSM rules stay off:
// the ID the rule file has now, and the other numbering for the time before
// the next reload and after a rollback. An old number that OWASP CRS uses is
// removed only when the CSM rule itself still has it.
func OverrideIDs(rules []Rule, disabled []int) []int {
	loaded := make(map[int]bool, len(rules))
	for _, r := range rules {
		loaded[r.LoadedID] = true
	}
	var ids []int
	for _, id := range disabled {
		for _, form := range RuleIDForms(id) {
			if !loaded[form] && slices.Contains(crsSetupIDs, form) {
				continue
			}
			ids = append(ids, form)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// IsLegacyRuleBlock recognizes complete CSM chains in joined configuration
// lines. Without an end marker a trailing comment may belong to the operator.
func IsLegacyRuleBlock(text string) bool {
	var chained, ended bool
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			ended = false
			continue
		}
		if _, ok := directiveArgs(line, "SecRule"); !ok {
			return false
		}
		r, hasID := parseBlock(line)
		if chained && hasID || !chained && !IsCSMRule(r.ID) {
			return false
		}
		chained = hasChainAction(line)
		ended = !chained
	}
	return ended
}
