package phpshield

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/nginxconf"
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
	var refused []string
	for _, alias := range SharedIniDirs(iniDir, globs) {
		refused = append(refused, refusedBy(alias, "")...)
	}
	slices.Sort(refused)
	return slices.Compact(refused)
}

// SharedIniDirs includes versions whose masters outlived package removal.
// They can still share settings with the PHP getting a new file.
func SharedIniDirs(iniDir string, globs []string) []string {
	aliases, _ := iniDirAliases(iniDir)
	if info, err := os.Stat(iniDir); err == nil {
		for _, pattern := range globs {
			dirs, _ := iniCandidates(pattern)
			for _, dir := range dirs {
				if other, err := os.Stat(dir); err == nil && os.SameFile(info, other) {
					names, _ := iniDirAliases(dir)
					aliases = append(aliases, names...)
				}
			}
		}
	}
	slices.Sort(aliases)
	return slices.Compact(aliases)
}

// LoadedByApache reports whether Apache's PHP module can read iniDir. Only
// Debian keeps the module's settings apart.
func LoadedByApache(iniDir string) bool {
	m := debianIniDir.FindStringSubmatch(iniDir)
	return m == nil || m[3] == "apache2"
}

// When verifying coverage, also check whether a site or pool overrides script.
// A global setting in php.ini loses to the scan directory.
func refusedBy(iniDir, script string) []string {
	etc, module, fastCGI := filepath.Dir(rhelIniDir), true, true
	base := filepath.Dir(iniDir)
	poolDir := base
	sapis := []string{"apache2handler", "cgi-fcgi", "cli", "cli-server", "fpm-fcgi", "litespeed", "phpdbg"}
	if m := debianIniDir.FindStringSubmatch(iniDir); m != nil {
		etc, module = filepath.Join(m[1]+"/", "etc"), m[3] == "apache2"
		fastCGI = !module
		sapi := map[string]string{"apache2": "apache2handler", "cgi": "cgi-fcgi", "fpm": "fpm-fcgi", "litespeed": "litespeed"}
		sapis = []string{sapi[m[3]]}
	} else if m := remiIniDir.FindStringSubmatch(iniDir); m != nil {
		etc = filepath.Join(m[1]+"/", "etc")
	} else if m := pleskIniDir.FindStringSubmatch(iniDir); script != "" && m != nil {
		etc = filepath.Join(m[1]+"/", "etc")
	} else if m := directAdminPHP.FindStringSubmatch(filepath.Dir(base)); script != "" && m != nil {
		etc = filepath.Join(m[1]+"/", "etc")
		poolDir = filepath.Join(filepath.Dir(base), "etc")
	} else if iniDir != rhelIniDir {
		return nil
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
		if err != nil {
			// A dangling directory link is different from a missing optional directory.
			if _, statErr := os.Lstat(dir); !isAbsent(err) || !isAbsent(statErr) {
				refused = append(refused, dir)
			}
			return
		}
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), suffix) && (suffix != "" || !entry.IsDir()) {
				check(filepath.Join(dir, entry.Name()), restricts)
			}
		}
	}
	ini := func(data []byte) bool { return parseINIRefusal(data, script, false) }
	check(filepath.Join(base, "php.ini"), ini)
	for _, sapi := range sapis {
		check(filepath.Join(base, "php-"+sapi+".ini"), ini)
	}
	checkDir(iniDir, ".ini", ini)
	pool := func(data []byte) bool { return parseINIRefusal(data, script, true) }
	check(filepath.Join(poolDir, "php-fpm.conf"), pool)
	checkDir(filepath.Join(poolDir, "pool.d"), ".conf", pool)
	checkDir(filepath.Join(poolDir, "php-fpm.d"), ".conf", pool)

	apache := func(data []byte) bool { return parseApacheRefusal(data, module, fastCGI, script) }
	for _, dir := range []string{"apache2", "apache2/conf-enabled", "apache2/mods-enabled", "httpd/conf", "httpd/conf.d", "httpd/conf.modules.d"} {
		checkDir(filepath.Join(etc, dir), ".conf", apache)
	}
	checkDir(filepath.Join(etc, "apache2/mods-enabled"), ".load", apache)
	// Hosting panels link sites under names of their own.
	checkDir(filepath.Join(etc, "apache2/sites-enabled"), "", apache)
	if fastCGI {
		nginx := func(data []byte) bool { return parseFastCGIRefusal(data, script) }
		check(filepath.Join(etc, "nginx/fastcgi_params"), nginx)
		for _, dir := range []string{"nginx", "nginx/conf.d", "nginx/default.d", "nginx/snippets"} {
			checkDir(filepath.Join(etc, dir), ".conf", nginx)
		}
		checkDir(filepath.Join(etc, "nginx/sites-enabled"), "", nginx)
	}
	return refused
}

// parseINIRefusal reports whether a setting in data keeps PHP from opening the
// Shield. It also reads PHP-FPM pools, which use PHP's own ini syntax.
// Every value counts, whatever section or pool it is for.
func parseINIRefusal(data []byte, script string, perRequest bool) bool {
	for _, old := range []bool{false, true} {
		var section string
		for raw := range INIStatements(data, old) {
			raw = bytes.TrimLeft(bytes.TrimPrefix(raw, []byte("\ufeff")), " \t")
			if len(raw) != 0 && raw[0] == '[' {
				section = INISection(raw, section)
				continue
			}
			key, rest, ok := bytes.Cut(raw, []byte("="))
			if !ok {
				continue
			}
			name := strings.TrimSpace(string(key))
			if setting, offset, indexed := strings.Cut(name, "["); indexed {
				setting = strings.TrimSpace(setting)
				switch setting {
				case "php_value", "php_admin_value", "php_flag", "php_admin_flag":
					name = strings.TrimSpace(strings.NewReplacer("\"", "", "'", "").Replace(strings.TrimSuffix(offset, "]")))
					// A flag writes "0" or "1", both relative paths.
					if strings.Contains(name, "${") || name == "open_basedir" && strings.HasSuffix(setting, "_flag") {
						return true
					}
				}
			}
			chroot := strings.EqualFold(name, "chroot")
			prepend := script != "" && name == "auto_prepend_file" && (perRequest || section != "")
			if name != "open_basedir" && !chroot && !prepend {
				continue
			}
			literal := INIValue(rest, old)
			value := strings.TrimLeft(string(literal), " \t")
			// Pool and FastCGI readers append a newline. At EOF in a
			// regular ini file, trailing blanks can be part of the path.
			if trimmed := strings.TrimRight(value, " \t"); perRequest || len(literal) < len(rest) || strings.HasSuffix(trimmed, "\"") {
				value = trimmed
			}
			if prepend {
				if target, _ := prependValue([]byte(value), old); target != script {
					return true
				}
				continue
			}
			// PHP reads these words as an empty value unless they are quoted.
			switch strings.ToLower(value) {
			case "", "none", "no", "off", "false", "null":
				continue
			}
			if value, _ = prependValue([]byte(value), old); value != "" && (chroot || !coversShield(value, script != "")) {
				return true
			}
		}
	}
	return false
}

var apacheArg = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^[:space:]]+`)

func parseApacheRefusal(data []byte, module, fastCGI bool, script string) bool {
	// Apache joins continued lines without inserting any whitespace. Strip
	// only the outer quotes: a PHP_VALUE may itself contain quoted ini values.
	joined := strings.NewReplacer("\\\r\n", "", "\\\n", "").Replace(string(data))
	for line := range strings.SplitSeq(joined, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || !strings.Contains(strings.ToLower(line), "php_") {
			continue
		}
		args := apacheArg.FindAllString(line, -1)
		for i, arg := range args {
			if len(arg) >= 2 && (arg[0] == '"' || arg[0] == '\'') && arg[0] == arg[len(arg)-1] {
				quote := arg[:1]
				args[i] = strings.NewReplacer(`\\`, `\`, `\`+quote, quote).Replace(arg[1 : len(arg)-1])
			}
		}
		if len(args) < 3 {
			continue
		}
		directive := strings.ToLower(args[0])
		switch directive {
		case "php_value", "php_admin_value", "php_flag", "php_admin_flag":
			if !module {
				continue
			}
			if strings.Contains(args[1], "${") || strings.HasSuffix(directive, "_flag") &&
				(args[1] == "open_basedir" || script != "" && args[1] == "auto_prepend_file") {
				return true
			}
			value := args[2]
			if args[1] == "open_basedir" && value != "" && !strings.EqualFold(value, "none") && !coversShield(value, script != "") {
				return true
			}
			if script != "" && args[1] == "auto_prepend_file" && value != script {
				return true
			}
		case "setenv", "proxyfcgisetenvif":
			if fastCGI && fastCGIRefuses(args[len(args)-2], args[len(args)-1], script) {
				return true
			}
		case "setenvif", "setenvifnocase", "setenvifexpr":
			for _, arg := range args[2:] {
				key, value, _ := strings.Cut(arg, "=")
				if fastCGI && fastCGIRefuses(key, value, script) {
					return true
				}
			}
		case "rewriterule":
			for flag := range strings.SplitSeq(strings.Trim(args[len(args)-1], "[]"), ",") {
				name, arg, _ := strings.Cut(flag, "=")
				key, value, _ := strings.Cut(arg, ":")
				if fastCGI && (strings.EqualFold(name, "E") || strings.EqualFold(name, "env")) && fastCGIRefuses(key, value, script) {
					return true
				}
			}
		}
	}
	return false
}

// nginx quotes, escapes and comments belong to tokens, not physical lines.
func parseFastCGIRefusal(data []byte, script string) bool {
	if !bytes.Contains(data, []byte("PHP_")) {
		return false
	}
	next, tokens := 0, 256<<10
	directives, ok := nginxconf.ParseBlocks(string(data), "", nil, &next, &tokens)
	if !ok {
		return true
	}
	for _, d := range directives {
		if d.Name == "fastcgi_param" && len(d.Args) >= 2 && fastCGIRefuses(d.Args[0], d.Args[1], script) {
			return true
		}
	}
	return false
}

func fastCGIRefuses(key, value, script string) bool {
	if key != "PHP_VALUE" && key != "PHP_ADMIN_VALUE" {
		return false
	}
	// Apache expressions can supply escaped line breaks. Check both readings.
	if strings.Contains(value, `\n`) || strings.Contains(value, `\r`) {
		if parseINIRefusal([]byte(value), script, true) {
			return true
		}
		value = strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\t`, "\t").Replace(value)
	}
	// A variable supplying a key or entire settings can hide an open_basedir.
	for line := range INILines([]byte(value)) {
		name, _, _ := strings.Cut(strings.TrimSpace(string(line)), "=")
		if !strings.HasPrefix(name, ";") && (strings.Contains(name, "$") || strings.Contains(name, "%{")) {
			return true
		}
	}
	return parseINIRefusal([]byte(value), script, true)
}

// The Shield checks the owner and mode of the list's directory before
// reading the list. A grant for just the two files cannot establish chaining.
func coversShield(value string, chaining bool) bool {
	// A variable's fallback can contain a whole path list that PHP never uses.
	if strings.Contains(value, "${") {
		s := iniScanner{data: []byte(value)}
		for i := 0; i < len(value); i++ {
			if value[i] == '$' && s.at(i+1) == '{' {
				end := s.variable(i + 2)
				clear(s.data[i:end])
				i = end - 1
			}
		}
		value = string(s.data)
	}
	script, preludes := false, false
	for dir := range strings.SplitSeq(value, ":") {
		// Cleaning ".." across a symlink can turn a different directory
		// into a spelling of /opt/csm. PHP resolves links first.
		if strings.Contains(dir+"/", "/../") {
			continue
		}
		dir = filepath.Clean(dir)
		prefix := strings.TrimSuffix(dir, "/") + "/"
		script = script || dir == ScriptPath || strings.HasPrefix(ScriptPath, prefix)
		preludes = preludes || strings.HasPrefix(PreludeListPath, prefix)
	}
	return script && (!chaining || preludes)
}
