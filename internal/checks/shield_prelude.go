package checks

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/safepath"
)

// ChainablePrelude reports whether target, named by the auto_prepend_file
// setting in overrideFile, is a security plugin's prelude installed for that
// site. PHP Shield loads such a prelude after itself. The file name alone is
// no evidence: the plugin must sit beside the prelude, in the same account
// as the setting. Layouts were read from Wordfence 9.2.1, MalCare 6.85 and
// NinjaFirewall 4.11. Really Simple Security installs directly in wp-content.
func ChainablePrelude(overrideFile, target string) (string, bool) {
	entry, ok := identifyShieldPrelude(overrideFile, unquoteINIValue(strings.TrimSpace(target)))
	return entry.Prelude, ok
}

func identifyShieldPrelude(overrideFile, target string) (phpshield.PreludeEntry, bool) {
	if !filepath.IsAbs(target) || filepath.Clean(target) != target ||
		!strings.HasSuffix(target, ".php") || target == phpshield.ScriptPath {
		return phpshield.PreludeEntry{}, false
	}
	account := RemediationAccountBoundary(overrideFile)
	if account == "" || RemediationAccountBoundary(target) != account {
		return phpshield.PreludeEntry{}, false
	}
	dir := filepath.Dir(target)
	var probe string
	directory := false
	switch filepath.Base(target) {
	case "wordfence-waf.php":
		probe = filepath.Join(dir, "wp-content", "plugins", "wordfence", "waf", "bootstrap.php")
	case "malcare-waf.php":
		probe = filepath.Join(dir, "wp-content", "plugins", "malcare-security")
		directory = true
	case "ninjafirewall.php":
		content := filepath.Dir(dir)
		probe = filepath.Join(content, "plugins", "ninjafirewall")
		if filepath.Base(dir) != "nfwlog" || filepath.Base(content) != "wp-content" {
			return phpshield.PreludeEntry{}, false
		}
		directory = true
	case rssslPreludeName:
		if target != filepath.Join(filepath.Dir(overrideFile), "wp-content", rssslPreludeName) {
			return phpshield.PreludeEntry{}, false
		}
	default:
		return phpshield.PreludeEntry{}, false
	}
	if probe != "" {
		info, err := statPreludePath(probe)
		if err != nil || (directory && !info.IsDir()) || (!directory && !info.Mode().IsRegular()) {
			return phpshield.PreludeEntry{}, false
		}
	}
	info, err := statPreludePath(target)
	if err != nil || !info.Mode().IsRegular() {
		return phpshield.PreludeEntry{}, false
	}
	return phpshield.PreludeEntry{Dir: filepath.Dir(overrideFile), Kind: shieldPreludeKind(overrideFile), Prelude: target, FileID: phpshield.PreludeFileID(info)}, true
}

func shieldPreludeKind(path string) string {
	if filepath.Base(path) == ".user.ini" {
		return phpshield.PreludeKindUserINI
	}
	return phpshield.PreludeKindHtaccess
}

func statPreludePath(path string) (os.FileInfo, error) {
	dir, err := safepath.OpenDirNoFollow(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	return dir.Stat(filepath.Base(path))
}

// unquoteINIValue strips one pair of matching quotes, as PHP's ini and
// Apache's php_value parsers do.
func unquoteINIValue(s string) string {
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}
