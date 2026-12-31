package phpshield

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// maxPHPConfig bounds one file. Hosts with many sites can keep every virtual
// host in one.
const maxPHPConfig = 8 << 20

// RefusedBy returns the configuration files that would stop the PHP reading
// iniDir from opening the Shield. That PHP fails every request once a setting
// loads it. A file CSM cannot read counts too.
//
// Only distribution and Remi PHP are checked. EasyApache, alt-php and LiteSpeed
// PHP get the setting in any case.
//
// shortcut: include directives are not followed, and values from .user.ini or
// .htaccess are not seen. Read them when CSM knows the sites of a distribution
// PHP.
func RefusedBy(iniDir string, globs []string) []string {
	// Installed PHP that links to the same directory reads the setting too.
	aliases, _ := iniDirAliases(iniDir)
	if info, err := os.Stat(iniDir); err == nil {
		for _, dir := range iniDirectories(globs) {
			if other, statErr := os.Stat(dir.path); statErr == nil && dir.installed && os.SameFile(info, other) {
				aliases = append(aliases, dir.aliases...)
			}
		}
	}
	var refused []string
	for _, alias := range aliases {
		refused = append(refused, refusedBy(alias)...)
	}
	slices.Sort(refused)
	return slices.Compact(refused)
}

// LoadedByApache reports whether Apache's PHP module can read iniDir. Only
// Debian keeps the module's settings apart.
func LoadedByApache(iniDir string) bool {
	m := debianIniDir.FindStringSubmatch(iniDir)
	return m == nil || m[3] == "apache2"
}

// webServerDirs are the Apache and nginx directories read below /etc.
var webServerDirs = []string{
	"apache2", "apache2/conf-enabled", "apache2/mods-enabled", "apache2/sites-enabled",
	"httpd/conf", "httpd/conf.d",
	"nginx", "nginx/conf.d", "nginx/default.d", "nginx/sites-enabled", "nginx/snippets",
}

func refusedBy(iniDir string) []string {
	etc, module, fastCGI := filepath.Dir(rhelIniDir), true, true
	if m := debianIniDir.FindStringSubmatch(iniDir); m != nil {
		etc, module = filepath.Join(m[1]+"/", "etc"), m[3] == "apache2"
		fastCGI = !module
	} else if m := remiIniDir.FindStringSubmatch(iniDir); m != nil {
		etc = filepath.Join(m[1]+"/", "etc")
	} else if iniDir != rhelIniDir {
		return nil
	}
	webServer := func(data []byte) bool {
		return module && parseApacheRefusal(data) || fastCGI && parseFastCGIRefusal(data)
	}

	var refused []string
	check := func(path string, restricts func([]byte) bool) {
		if _, err := os.Lstat(path); isAbsent(err) {
			return
		}
		if data, err := readConfigFile(path, maxPHPConfig); err != nil || restricts(data) {
			refused = append(refused, path)
		}
	}
	checkDir := func(dir, suffix string, restricts func([]byte) bool) {
		entries, err := os.ReadDir(dir)
		if err != nil && !isAbsent(err) {
			refused = append(refused, dir)
		}
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), suffix) && (suffix != "" || !entry.IsDir()) {
				check(filepath.Join(dir, entry.Name()), restricts)
			}
		}
	}
	base := filepath.Dir(iniDir)
	check(filepath.Join(base, "php.ini"), parseINIRefusal)
	check(filepath.Join(base, "php-fpm.conf"), parseINIRefusal)
	checkDir(iniDir, ".ini", parseINIRefusal)
	checkDir(filepath.Join(base, "pool.d"), ".conf", parseINIRefusal)
	checkDir(filepath.Join(base, "php-fpm.d"), ".conf", parseINIRefusal)
	check(filepath.Join(etc, "nginx/fastcgi_params"), webServer)
	for _, dir := range webServerDirs {
		suffix := ".conf"
		if filepath.Base(dir) == "sites-enabled" {
			suffix = "" // Hosting panels link sites under names of their own.
		}
		checkDir(filepath.Join(etc, dir), suffix, webServer)
	}
	return refused
}

// parseINIRefusal reports whether a setting in data keeps PHP from opening the
// Shield. It also reads PHP-FPM pools, which use PHP's own ini syntax.
// Every value counts, whatever section or pool it is for.
func parseINIRefusal(data []byte) bool {
	for _, old := range []bool{false, true} {
		for raw := range INIStatements(data, old) {
			key, rest, ok := bytes.Cut(bytes.TrimPrefix(raw, []byte("\ufeff")), []byte("="))
			if !ok {
				continue
			}
			name := strings.TrimSpace(string(key))
			if setting, offset, indexed := strings.Cut(name, "["); indexed && (setting == "php_value" || setting == "php_admin_value") {
				name = strings.Trim(offset, " \t]\"'")
			}
			if name != "open_basedir" && name != "chroot" {
				continue
			}
			value := strings.TrimSpace(string(INIValue(rest, old)))
			// PHP reads these words as an empty value unless they are quoted.
			switch strings.ToLower(value) {
			case "", "none", "no", "off", "false", "null":
				continue
			}
			if value, _ = prependValue([]byte(value), old); value != "" && (name == "chroot" || !coversShield(value)) {
				return true
			}
		}
	}
	return false
}

var apacheOpenBasedir = regexp.MustCompile(`(?m)^[ \t]*(?i:php_(?:admin_)?value)[ \t]+["']?open_basedir["']?[ \t]+(.*)$`)

func parseApacheRefusal(data []byte) bool {
	joined := strings.NewReplacer("\\\r\n", " ", "\\\n", " ").Replace(string(data))
	for _, m := range apacheOpenBasedir.FindAllStringSubmatch(joined, -1) {
		value := strings.Trim(strings.TrimSpace(m[1]), `"'`)
		if value != "" && !strings.EqualFold(value, "none") && !coversShield(value) {
			return true
		}
	}
	return false
}

var fastCGISettings = regexp.MustCompile(`(?m)^[^#\n]*\bPHP_(?:ADMIN_)?VALUE["']?\s+("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s;]+)`)

// parseFastCGIRefusal reads the PHP_VALUE and PHP_ADMIN_VALUE parameters a web
// server passes to PHP. Each holds php.ini lines.
func parseFastCGIRefusal(data []byte) bool {
	for _, m := range fastCGISettings.FindAllSubmatch(data, -1) {
		if parseINIRefusal(bytes.ReplaceAll(bytes.Trim(m[1], `"'`), []byte(`\n`), []byte("\n"))) {
			return true
		}
	}
	return false
}

// coversShield reports whether an open_basedir value lets PHP open the script.
// PHP takes blanks before an entry as part of a relative path.
func coversShield(value string) bool {
	return slices.ContainsFunc(strings.Split(value, ":"), func(dir string) bool {
		dir = filepath.Clean(strings.TrimRight(dir, " \t"))
		return dir == ScriptPath || strings.HasPrefix(ScriptPath, strings.TrimSuffix(dir, "/")+"/")
	})
}
