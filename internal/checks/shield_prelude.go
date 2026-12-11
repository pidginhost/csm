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
		probe := filepath.Join(dir, "wp-content", "plugins", "wordfence", "waf", "bootstrap.php")
		installed = isRegularFile(probe) && unaliasedPath(probe)
	case "malcare-waf.php":
		probe := filepath.Join(dir, "wp-content", "plugins", "malcare-security")
		installed = isRealDir(probe) && unaliasedPath(probe)
	case "ninjafirewall.php":
		content := filepath.Dir(dir)
		probe := filepath.Join(content, "plugins", "ninjafirewall")
		installed = filepath.Base(dir) == "nfwlog" && filepath.Base(content) == "wp-content" &&
			isRealDir(probe) && unaliasedPath(probe)
	case rssslPreludeName:
		installed = rssslPreludeBound(target, overrideFile)
	}
	if !installed || !isRegularFile(target) || !unaliasedPath(target) {
		return "", false
	}
	return target, true
}

// unaliasedPath reports whether no component of path is a symlink, so the
// account the path names is the account that owns the file.
func unaliasedPath(path string) bool {
	resolved, err := filepath.EvalSymlinks(path)
	return err == nil && resolved == path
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
