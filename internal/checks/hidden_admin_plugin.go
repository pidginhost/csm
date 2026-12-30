package checks

import (
	"errors"
	"regexp"
	"strings"
)

// errHidesCreatedAdmin marks a plugin file with no site code worth keeping.
var errHidesCreatedAdmin = errors.New("the plugin creates an administrator and hides it - quarantine it whole instead")

// hiddenAdminFacts must all hold. Hosting companies ship support plugins that
// add an administrator and hide it, so concealment alone proves nothing. The
// last fact is what no honest plugin does: date the account before every other
// one, or take it off a security scanner's list of administrators. The group
// names the token that must be code and not text in a string.
var hiddenAdminFacts = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(wp_(?:insert|create)_user)\s*\(`),
	regexp.MustCompile(`(?i)(?:['"]role['"]\s*(=>)|->\s*(set_role)\s*\()\s*['"]administrator['"]`),
	regexp.MustCompile(`(?i)\b(add_(?:filter|action))\s*\(\s*['"]pre_user_query['"]`),
	regexp.MustCompile(`(?i)->\s*(query_where)\s*\.?=[^=]`),
	regexp.MustCompile(`(?i)\b(add_(?:filter|action))\s*\(\s*['"]all_plugins['"]`),
	regexp.MustCompile(`(?i)\b(plugin_basename)\s*\(\s*__FILE__`),
	regexp.MustCompile(`(?i)->\s*(update)\s*\(\s*\$wpdb\s*->\s*users\s*,[^;]{0,300}['"]user_registered['"]\s*=>|\b(wfConfig)\s*::\s*set\s*\(\s*['"]adminUserList['"]`),
}

// hidesCreatedAdmin reports whether source is a plugin that creates an
// administrator, conceals it from the owner and conceals itself.
func hidesCreatedAdmin(source string) bool {
	code, structure := yaraExecutableCode(source)
	for _, fact := range hiddenAdminFacts {
		if !factInCode(code, structure, fact) {
			return false
		}
	}
	return true
}

func factInCode(code, structure string, fact *regexp.Regexp) bool {
	for _, at := range fact.FindAllStringSubmatchIndex(code, -1) {
		for group := 2; group < len(at); group += 2 {
			start, end := at[group], at[group+1]
			if start < 0 || structure[start:end] != code[start:end] {
				continue
			}
			// The other tokens are operators, members or a class.
			name := strings.ToLower(code[start:end])
			if !strings.HasPrefix(name, "wp_") && !strings.HasPrefix(name, "add_") && name != "plugin_basename" ||
				yaraFunctionCall(structure, start) {
				return true
			}
		}
	}
	return false
}
