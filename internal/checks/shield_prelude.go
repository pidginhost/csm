package checks

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/csm/internal/phpshield"
)

// ChainablePrelude reports whether target, named by the auto_prepend_file
// setting in overrideFile, is a security plugin's prelude installed for that
// site. PHP Shield loads such a prelude after itself. The file name alone is
// no evidence: the plugin must sit beside the prelude, in the same account
// as the setting. Layouts were read from Wordfence 9.2.1, MalCare 6.85 and
// NinjaFirewall 4.11; Really Simple Security uses rssslPreludeBound.
func ChainablePrelude(overrideFile, target string) (string, bool) {
	target = unquoteINIValue(strings.TrimSpace(target))
	if !filepath.IsAbs(target) || filepath.Clean(target) != target ||
		!strings.HasSuffix(target, ".php") || target == phpshield.ScriptPath {
		return "", false
	}
	account := RemediationAccountBoundary(overrideFile)
	if account == "" || RemediationAccountBoundary(target) != account {
		return "", false
	}
	dir := filepath.Dir(target)
	var installed bool
	switch filepath.Base(target) {
	case "wordfence-waf.php":
		installed = isRegularFile(filepath.Join(dir, "wp-content", "plugins", "wordfence", "waf", "bootstrap.php"))
	case "malcare-waf.php":
		installed = isRealDir(filepath.Join(dir, "wp-content", "plugins", "malcare-security"))
	case "ninjafirewall.php":
		content := filepath.Dir(dir)
		installed = filepath.Base(dir) == "nfwlog" && filepath.Base(content) == "wp-content" &&
			isRealDir(filepath.Join(content, "plugins", "ninjafirewall"))
	case rssslPreludeName:
		installed = rssslPreludeBound(target, overrideFile)
	}
	if !installed || !isRegularFile(target) {
		return "", false
	}
	return target, true
}

// unquoteINIValue strips one pair of matching quotes, as PHP's ini and
// Apache's php_value parsers do.
func unquoteINIValue(s string) string {
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

func isRegularFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func isRealDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir()
}
