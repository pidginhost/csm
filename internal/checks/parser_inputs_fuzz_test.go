package checks

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/platform"
)

// Files and values an account writes. A hostile entry must not hide the
// honest one that follows it.

func fuzzFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func FuzzAccountDomainMaps(f *testing.F) {
	const row = "shop.example: alice==root==main==shop.example==/home/alice/public_html==192.0.2.1:80==192.0.2.1:443======0==ea-php82"
	f.Add("site.example: bob\n*: nobody\n# note\n")
	f.Add("site.example: bob==root==main==site.example==/home/bob/../../etc==127.0.0.1:80==[2001:db8::1]:443")
	f.Add("*.wild.example: bob==root==sub==site.example==/home/bob/w==2001:db8::2:80")
	f.Add(":\n: x\n\x00: y")
	f.Fuzz(func(t *testing.T, before string) {
		content := before + "\n" + row + "\n*." + row + "\n"
		for domain, owner := range parseUserDomains([]byte(content)) {
			if domain != strings.ToLower(strings.TrimSpace(domain)) || domain == "*" || owner == "" || owner == "nobody" {
				t.Errorf("domain %q of %q", domain, owner)
			}
		}
		if got := parseUserDomains([]byte(before + "\nshop.example: alice\n"))["shop.example"]; got != "alice" {
			t.Errorf("owner = %q", got)
		}
		if !parseLocalDomainsContent(before + "\nShop.example: alice\n")["shop.example"] {
			t.Error("local domain is missing")
		}
		wild, _ := parseWildcardUserdataDomainRootsChecked(content)
		for _, tc := range []struct {
			domain string
			hosts  []vhost
		}{{"shop.example", parseUserdataDomains(content)}, {"*.shop.example", wild}} {
			found := false
			for _, v := range tc.hosts {
				found = found || v.domain == tc.domain && v.user == "alice" && v.docroot == "/home/alice/public_html" && v.ip == "192.0.2.1"
				if !filepath.IsAbs(v.docroot) || filepath.Clean(v.docroot) != v.docroot || !validAccountName.MatchString(v.user) || v.ip != "" && net.ParseIP(v.ip) == nil {
					t.Errorf("unsafe vhost %+v", v)
				}
			}
			if !found {
				t.Errorf("%s is missing", tc.domain)
			}
		}
	})
}

func FuzzCMSConfigFiles(f *testing.F) {
	f.Add([]byte("<?php\ndefine('DB_NAME', 'a');\ndefine( \"DB_USER\", \"b\" ); // x\n$table_prefix = 'wp_';\n"))
	f.Add([]byte("<?php\nclass JConfig {\npublic $host = 'db.example';\npublic $user = 'b';\npublic $password = 'c';\npublic $dbprefix = 'j_';\n}"))
	f.Add([]byte("<?php\n$databases['default']['default'] = array('database' => 'a', 'username' => 'b', 'password' => 'c', 'host' => 'db.example');"))
	f.Add([]byte("<?php\nreturn ['db' => ['table_prefix' => 'm_', 'connection' => ['default' => ['host' => 'db.example', 'dbname' => 'a', 'username' => 'b', 'password' => 'c']]]];"))
	f.Add([]byte("<config><global><resources><db><table_prefix>m_</table_prefix></db><default_setup><connection><host>db.example</host><username>b</username><password>c</password><dbname>a</dbname></connection></default_setup></resources></global></config>"))
	f.Add([]byte("<?php return array('parameters' => array('database_host' => 'db.example', 'database_port' => '3307', 'database_name' => 'a', 'database_user' => 'b', 'database_password' => 'c', 'database_prefix' => 'ps_'));"))
	f.Add([]byte("define('DB_NAME', '"))
	f.Fuzz(func(t *testing.T, data []byte) {
		ctx := context.Background()
		path := fuzzFile(t, "config.php", data)
		login := func(kind, host, name, user, pass string, err error) {
			t.Helper()
			if err != nil && name+user+pass != "" || err == nil && host == "" {
				t.Errorf("%s: login %q on %q, err = %v", kind, name, host, err)
			}
		}
		joomla, err := parseJConfig(ctx, path)
		login("joomla", joomla.dbHost, joomla.dbName, joomla.dbUser, joomla.dbPass, err)
		drupal, err := parseDrupalSettings(ctx, path)
		login("drupal", drupal.dbHost, drupal.dbName, drupal.dbUser, drupal.dbPass, err)
		magento, err := parseMagentoM2(ctx, path)
		login("magento 2", magento.dbHost, magento.dbName, magento.dbUser, magento.dbPass, err)
		if c, err := parseMagentoM1(ctx, path); err == nil && (c.dbHost == "" || c.dbName != strings.TrimSpace(c.dbName)) {
			t.Errorf("magento 1: %q on %q", c.dbName, c.dbHost)
		}
		if c, err := parsePrestaShopParameters(ctx, path); err != nil && c != (prestashopCreds{}) || err == nil && c.dbHost == "" {
			t.Errorf("prestashop: %+v, err = %v", c, err)
		}

		// PHP keeps the first definition, whatever the rest of the file says.
		first := append([]byte("<?php define('DB_NAME', 'first_db');\ndefine('DB_DATABASE', 'first_db');\ndefine('_DB_NAME_', 'first_db');\ndefine('MULTISITE', true); ?>"), data...)
		path = fuzzFile(t, "config.php", first)
		wp, complete := parseWPConfigChecked(path)
		if complete && (wp.dbName != "first_db" || !wp.multisite || wp.dbHost == "") || !complete && wp != (wpDBCreds{}) || parseWPConfig(path) != wp {
			t.Errorf("wordpress: %+v, complete = %v", wp, complete)
		}
		if c, err := parseOpenCartConfig(ctx, path); err == nil && (c.dbName != "first_db" || c.dbHost == "") {
			t.Errorf("opencart: %+v", c)
		}
		if c, err := parsePrestaShopSettingsInc(ctx, path); err == nil && c.dbName != "first_db" {
			t.Errorf("prestashop settings: %+v", c)
		}
	})
}

func FuzzDatabaseValues(f *testing.F) {
	const session = `a:1:{s:3:"x";a:1:{s:2:"ip";s:12:"198.51.100.7";}}`
	f.Add("7\tcheap pills\\nhere\trest")
	f.Add(`BEGIN IF NEW.display_name LIKE '%aB3dE6gH9k%' THEN SET x = 1; END IF; END`)
	f.Add(`a:1:{s:2:"ip";s:9:"127.0.0.1";s:2:"ip";s:8:"10.0.0.1";s:2:"ip";s:9:"203.0.113";}`)
	f.Add(`<script src="https:\/\/cdn.example\/a.js"><script data-src=//x`)
	f.Add(`{"a":"<svg><script\nxlink:href=\"https:\/\/cdn.example.com\/a.js\"><\/script>"}`)
	f.Add("2026-12-24 10:11:12")
	f.Fuzz(func(t *testing.T, value string) {
		if a, b := splitTabRow(value); a+b != "" && a+"\t"+b != value {
			t.Errorf("two columns %q and %q", a, b)
		}
		if a, b, c := splitTabRow3(value); a+b+c != "" && a+"\t"+b+"\t"+c != value {
			t.Errorf("three columns %q, %q and %q", a, b, c)
		}
		// The ID goes into a DELETE statement that runs as root.
		if id, _, ok := splitSpamCandidate(value); ok {
			if strings.Trim(id, "0123456789") != "" || id == "" {
				t.Errorf("post ID %q", id)
			}
		} else if id != "" {
			t.Errorf("refused row has the ID %q", id)
		}
		for _, token := range extractMagicTokens(value) {
			if !validMagicToken(token) || !strings.Contains(normalizeDBPatternBody(value), token) {
				t.Errorf("token %q", token)
			}
		}
		// A string in front must not hide a grant.
		literal := strings.NewReplacer(`\`, `\\`, "'", `\'`).Replace(value)
		if body := "SET @a = '" + literal + `'; UPDATE wp_usermeta SET meta_value='a:1:{s:13:"administrator";b:1;}'`; !grantsAdministrator(dbObjectSQL{create: body}) {
			t.Errorf("no grant in %q", body)
		}
		plain := unescapeStoredSlashes(value)
		if strings.Contains(plain, `\/`) || unescapeStoredSlashes(plain) != plain {
			t.Errorf("slashes left in %q", plain)
		}
		if got := extractMaliciousScriptURL(value + "\n<script src=\"http:\\/\\/198.51.100.7\\/a.js\">"); got == "" {
			t.Error("the injected script is hidden")
		} else if !isAttackerScriptURL(got) {
			t.Errorf("script %q", got)
		}
		// The same loader inside JSON.
		if extractMaliciousScriptURL(value+"\n<script src=\\\"http:\\/\\/198.51.100.7\\/a.js\\\">") == "" {
			t.Error("the escaped script is hidden")
		}
		if at, err := parseWPRegistered(value); err == nil && at.Year() > 0 && !strings.HasPrefix(strings.TrimSpace(value), at.Format(wpRegisteredLayout)[:10]) {
			t.Errorf("registered at %v", at)
		}

		mysqlclient.SetPerAccountQueryForTest(func(context.Context, mysqlclient.Creds, string, ...any) ([]string, error) {
			return []string{value, session}, nil
		})
		defer mysqlclient.SetPerAccountQueryForTest(nil)
		ips, _ := extractSuspiciousSessionIPs(wpDBCreds{dbName: "site", dbUser: "site"}, "wp_", []string{"203.0.113.0/24"})
		if !slices.Contains(ips, "198.51.100.7") {
			t.Errorf("session address is missing from %q", ips)
		}
		for i, ip := range ips {
			if parsed := net.ParseIP(ip); parsed == nil || parsed.IsLoopback() || parsed.IsPrivate() || strings.HasPrefix(ip, "203.0.113.") || slices.Contains(ips[:i], ip) {
				t.Errorf("address %q", ip)
			}
		}
	})
}

func FuzzMailboxPasswordFile(f *testing.F) {
	f.Add([]byte("info:$6$salt$hash:19000::::::\nold:!$6$x:1::\n# note\n"), "ABCDE:3\r\nFGHIJ:x")
	f.Add([]byte(":\n:x\nbox:\n\x00"), ":")
	f.Add([]byte(strings.Repeat("a", 70_000)), "")
	f.Fuzz(func(t *testing.T, data []byte, reply string) {
		path := fuzzFile(t, "shadow", append(slices.Clone(data), "\nlast:$6$salt$last:19000::::::\n"...))
		entries, err := readShadowFile(shadowFile{path: path, account: "alice", domain: "site.example"})
		if err != nil || len(entries) == 0 {
			t.Fatalf("%d entries, err = %v", len(entries), err)
		}
		for _, e := range entries {
			if e.account != "alice" || e.domain != "site.example" || e.mailbox == "" || strings.Contains(e.mailbox+e.hash, ":") || isLockedHash(e.hash) {
				t.Errorf("mailbox %q", e.mailbox)
			}
		}
		if last := entries[len(entries)-1]; last.mailbox != "last" || last.hash != "$6$salt$last" {
			t.Errorf("last mailbox %q", last.mailbox)
		}
		const suffix = "0018A45C4D1DEF81644B54AB7F969B88D65"
		if !strings.Contains(strings.ToUpper(reply), suffix) {
			if got := parseHIBPCount(reply+"\n"+strings.ToLower(suffix)+":7\r\n", suffix); got != 7 {
				t.Errorf("count = %d", got)
			}
		}
	})
}

func FuzzForwarderAndIndexFiles(f *testing.F) {
	f.Add("if $header_to: contains x\nthen\nto \"a@other.example\"\nto \"b@site.example\"\n")
	f.Add("to \"|/bin/x\"\nto\t\"@\"\nto \"")
	f.Fuzz(func(t *testing.T, content string) {
		local := map[string]bool{"site.example": true}
		dests := parseVfilterExternalDests(content+"\nto \"last@other.example\"\nto \"x@SITE.example\"\n", local)
		if !slices.Contains(dests, "last@other.example") || slices.Contains(dests, "x@SITE.example") {
			t.Errorf("destinations %q", dests)
		}
		for _, dest := range dests {
			if !IsExternalDest(dest, local) || strings.ContainsAny(dest, "\"\n") {
				t.Errorf("destination %q", dest)
			}
		}
		entries, err := loadIndex(fuzzFile(t, "index", []byte(content+"\n/home/alice/last.php\n")))
		if err != nil || len(entries) == 0 || entries[len(entries)-1] != "/home/alice/last.php" || slices.Contains(entries, "") {
			t.Errorf("index %q, err = %v", entries, err)
		}
	})
}

func FuzzHtaccessPieces(f *testing.F) {
	f.Add("<FilesMatch \"\\.php$\">\nSetHandler application/x-httpd-php\n</FilesMatch>")
	f.Add("<Files a.txt>\nForceType application/x-httpd-php \\")
	f.Add("https://User@Host.example:8080/x-y_z")
	f.Add("'%{HTTP_HOST}'")
	f.Fuzz(func(t *testing.T, text string) {
		overlay := parsePHPHandlerDirectives([]byte(text + "\n\nAddHandler application/x-httpd-php .evil\n"))
		if _, ok := overlay.exts[".evil"]; !ok {
			t.Error("the added handler is hidden")
		}
		for _, host := range redirectHosts(text) {
			if host == "" || host != strings.ToLower(host) || strings.Contains(host, "/") {
				t.Errorf("host %q", host)
			}
		}
		rest := text
		for _, token := range splitAlnumTokens(text) {
			i := strings.Index(rest, token)
			if token == "" || i < 0 || regexp.MustCompile(`[0-9A-Za-z]`).MatchString(rest[:i]) || regexp.MustCompile(`[^0-9A-Za-z]`).MatchString(token) {
				t.Fatalf("token %q in %q", token, rest)
			}
			rest = rest[i+len(token):]
		}
		if value, ok := unquoteApacheOption(text); ok == (value == "") || strings.ContainsAny(value, `"'`) {
			t.Errorf("option %q, ok = %v", value, ok)
		}
	})
}

func FuzzSieveSequences(f *testing.F) {
	f.Add("c3 a9", `anyof (header :contains "a" "b", not true), size :over 1`)
	f.Add("d800", `(,)`)
	f.Add("110000 20", `[`)
	f.Fuzz(func(t *testing.T, payload, test string) {
		if got, ok := decodeSieveCharacterSequence("hex", payload); ok && !strings.EqualFold(hex.EncodeToString([]byte(got)), paddedHex(payload)) {
			t.Errorf("hex %q gave %q", payload, got)
		}
		if got, ok := decodeSieveCharacterSequence("unicode", payload); ok && len([]rune(got)) != len(strings.Fields(payload)) {
			t.Errorf("unicode %q gave %q", payload, got)
		}
		tokens := tokenizeSieve(test)
		parts, ok := splitSieveTopLevel(tokens, ",")
		if !ok {
			return
		}
		var joined []sieveToken
		for i, part := range parts {
			if len(part) == 0 {
				t.Fatal("empty part")
			}
			if i > 0 {
				joined = append(joined, sieveToken{text: ",", kind: sievePunct})
			}
			joined = append(joined, part...)
		}
		if !slices.Equal(joined, tokens) {
			t.Errorf("parts %v of %v", parts, tokens)
		}
	})
}

func paddedHex(payload string) string {
	var out strings.Builder
	for _, field := range strings.Fields(payload) {
		if len(field) == 1 {
			out.WriteByte('0')
		}
		out.WriteString(field)
	}
	return out.String()
}

func FuzzLockFiles(f *testing.F) {
	f.Add([]byte(`{"packages":[{"name":"a/b","version":"1.0"}],"packages-dev":[{"name":"","version":"2"}]}`))
	f.Add([]byte(`{"packages":{"":{"version":"1"},"node_modules/@a/b":{"version":"2"},"x/node_modules/c":{"version":"3"}}}`))
	f.Add([]byte(`{"dependencies":{"a":{"version":"1","dependencies":{"b":{"version":"2"}}}}}`))
	f.Add([]byte(`{"advisories":[{"id":"X"}]}`))
	f.Add([]byte(`{"dependencies":`))
	f.Fuzz(func(t *testing.T, data []byte) {
		for ecosystem, packages := range map[string][]supplyChainPkg{"composer": parseComposerLock(data), "npm": parsePackageLock(data)} {
			if len(packages) > 0 && !json.Valid(data) {
				t.Errorf("%s: packages from invalid JSON", ecosystem)
			}
			for _, p := range packages {
				if p.Ecosystem != ecosystem || p.Name == "" || p.Version == "" {
					t.Errorf("package %+v", p)
				}
				ab, ok := comparePackageVersions(p.Version, "1.2.0-beta3")
				if ba, okBack := comparePackageVersions("1.2.0-beta3", p.Version); ok != okBack || ab != -ba {
					t.Errorf("version %q compares %d, %v and %d, %v", p.Version, ab, ok, ba, okBack)
				}
			}
		}
		state := t.TempDir()
		path := filepath.Join(state, supplyChainAdvisoryRelPath)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, data, 0o600)); err != nil {
			t.Fatal(err)
		}
		if advisories, err := loadSupplyChainAdvisories(state); err != nil && advisories != nil || err == nil && !json.Valid(data) {
			t.Errorf("%d advisories, err = %v", len(advisories), err)
		}
	})
}

func FuzzPageAndScriptHeads(f *testing.F) {
	f.Add("<html><titlex></titlex><title lang='>'> sign in </title>")
	f.Add("<?php define ('VERSION', '2.8.13'); // define('VERSION', '1')")
	f.Add("<?php /* define('VERSION', '1.0') */ $x = <<<A\ndefine('VERSION', '9')\nA;")
	f.Fuzz(func(t *testing.T, content string) {
		lower := strings.ToLower(content)
		if title := extractTitle(lower); title != strings.TrimSpace(title) || !strings.Contains(lower, title) || strings.Contains(title, "</title>") {
			t.Errorf("title %q", title)
		}
		if !strings.Contains(lower, "<title") {
			if got := extractTitle(lower + "<title>last</title>"); got != "last" {
				t.Errorf("title %q", got)
			}
		}
		if version := parseTimThumbVersion([]byte(content)); strings.Trim(version, "0123456789.") != "" || !strings.Contains(content, version) {
			t.Errorf("version %q", version)
		}
	})
}

func FuzzSettingValues(f *testing.F) {
	f.Add("256M", 128)
	f.Add("E_ALL & ~E_NOTICE | (1 ^ 2)", 0)
	f.Add("((((((((!1", 7)
	f.Add("6.4.beta.3", 2)
	f.Add("'quoted'", -1)
	f.Add("MAILTO = 'ops@site.example'", 2)
	f.Fuzz(func(t *testing.T, value string, n int) {
		number := strconv.Itoa(n)
		if pid, ok := parseProcessPID(value); ok && (pid <= 1 || strings.TrimLeft(value, "+0") != strconv.Itoa(pid)) {
			t.Errorf("PID %d from %q", pid, value)
		}
		if n > 0 && n < 1<<20 {
			if m, g, k := parseMemoryLimit(number+"m"), parseMemoryLimit(" "+number+"G "), parseMemoryLimit(number+"K"); m != n || g != n*1024 || k != n/1024 {
				t.Errorf("%d: %d MB, %d MB, %d MB", n, m, g, k)
			}
			if got, ok := parsePHPIniIntExpression(" " + number + " "); !ok || got != int64(n) {
				t.Errorf("%d: %d, ok = %v", n, got, ok)
			}
		}
		_ = parseMemoryLimit(value)
		first, ok := parsePHPIniIntExpression(value)
		if second, again := parsePHPIniIntExpression("(" + value + ")"); ok && strings.TrimSpace(value) != "" && again && first != second {
			t.Errorf("%q is %d, in parentheses %d", value, first, second)
		}
		if parts := parseVersion(value); value != "" && len(parts) != strings.Count(value, ".")+1 {
			t.Errorf("version %q has %d parts", value, len(parts))
		}
		if got := unquoteINIValue(`"` + value + `"`); got != value {
			t.Errorf("value %q", got)
		}
		if got, ok := unquoteShellSingle(shellQuote(value)); !ok || got != value {
			t.Errorf("shell value %q, ok = %v", got, ok)
		}
		if name, setting, ok := splitCrontabEnv(strings.TrimSpace(value)); ok && !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`).MatchString(name) || !ok && name+setting != "" {
			t.Errorf("setting %q = %q", name, setting)
		}
	})
}

func FuzzAccountPaths(f *testing.F) {
	withJailMountRoots(f, "/home/virtfs")
	f.Add("/home/alice/public_html//x.php")
	f.Add("/home/virtfs/alice/home/alice/x")
	f.Add("Webshell found: /home/alice/x.php (modified), see /etc/passwd")
	f.Add("home")
	f.Fuzz(func(t *testing.T, text string) {
		parts := splitSitePath(text)
		for _, part := range parts {
			if part == "" || strings.Contains(part, "/") {
				t.Errorf("part %q", part)
			}
		}
		if strings.Join(parts, "") != strings.ReplaceAll(text, "/", "") {
			t.Errorf("parts %q", parts)
		}
		if user := extractUser(text); strings.Contains(user, "/") || InJailMount(text) && user != "unknown" {
			t.Errorf("user %q", user)
		}
		// Remediation acts on this path.
		if path := extractFilePathFromMessage(text); path != "" {
			known := slices.ContainsFunc(accountRootPrefixes("/var/tmp/", "/dev/shm/", "/tmp/"), func(root string) bool { return strings.HasPrefix(path, root) })
			if !known || !strings.Contains(text, path) || strings.ContainsAny(path, " ,\n)") {
				t.Errorf("path %q", path)
			}
		}
	})
}

func FuzzWAFSwitch(f *testing.F) {
	f.Add("server {\n modsecurity on;\n}")
	f.Add("# SecRuleEngine On\nLoadModule security2_module x")
	f.Fuzz(func(t *testing.T, contents string) {
		for server, line := range map[platform.WebServer]string{platform.WSNginx: "modsecurity on;", platform.WSApache: "SecRuleEngine On", platform.WSLiteSpeed: "module mod_security {"} {
			info := platform.Info{WebServer: server}
			if !modsecEnabledInConfig(info, line+"\n"+contents) {
				t.Errorf("%v: the switch is hidden", server)
			}
			if server != platform.WSLiteSpeed && modsecEnabledInConfig(info, "# "+strings.ReplaceAll(contents, "\n", " ")) {
				t.Errorf("%v: a comment switches it on", server)
			}
		}
	})
}

func FuzzOOMTime(f *testing.F) {
	f.Add("2026-12-24T10:11:12,000001+0200 Out of memory", true)
	f.Add("[Thu Dec 24 10:11:12 2026] Killed process 1 (x)", false)
	f.Add("[]", false)
	f.Fuzz(func(t *testing.T, line string, iso bool) {
		if at, ok := parseDmesgOOMTime(line, iso); !ok && !at.IsZero() {
			t.Errorf("refused line gave %v", at)
		}
		want := time.Date(2026, 12, 24, 10, 11, 12, 0, time.Local)
		// The process name at the end of the line is the account's choice.
		if at, ok := parseDmesgOOMTime(want.Format("[Mon Jan _2 15:04:05 2006] ")+line, false); !ok || !at.Equal(want) {
			t.Errorf("time %v, ok = %v", at, ok)
		}
		if at, ok := parseDmesgOOMTime(want.Format("2006-01-02T15:04:05,000000-0700 ")+line, true); !ok || !at.Equal(want) {
			t.Errorf("ISO time %v, ok = %v", at, ok)
		}
	})
}

func FuzzTranslationCacheIsInert(f *testing.F) {
	inert := regexp.MustCompile(`(?s)'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\$])*"|/\*.*?(?:\*/|$)|(?://|#)[^\r\n]*`)
	word := regexp.MustCompile(`(?i)[a-z_\x80-\xff][a-z0-9_\x80-\xff]*`)
	f.Add([]byte("<?php\nreturn ['a'=>'b','messages'=>array(\"x\\0\" . 'y' => -1, 'z' => [true, null,],)];\n"))
	f.Add([]byte("<?php return ['a']; // ?><?php system('id');"))
	f.Add([]byte("<?php return ['a' . $_GET['x']];"))
	f.Add([]byte("<?php return [\"{$x}\"];"))
	f.Add([]byte("<?php return ['a' => system('id')];"))
	f.Add([]byte("<?php return " + strings.Repeat("[", 40) + strings.Repeat("]", 40) + ";"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if !IsWPTranslationCacheBytesComplete(data, true) {
			return
		}
		code, ok := strings.CutPrefix(strings.TrimSpace(strings.TrimPrefix(string(data), "\xef\xbb\xbf")), "<?php")
		if !ok {
			t.Fatalf("%q does not start as PHP", data)
		}
		for _, part := range inert.FindAllString(code, -1) {
			if (part[0] == '#' || strings.HasPrefix(part, "//")) && (strings.Contains(part, "?>") || strings.HasPrefix(part, "#[")) {
				t.Fatalf("comment %q ends early in %q", part, data)
			}
		}
		rest := inert.ReplaceAllString(code, " ")
		if strings.ContainsAny(rest, "$?<`'\"&@!") {
			t.Fatalf("%q is left of %q", rest, data)
		}
		for _, name := range word.FindAllString(rest, -1) {
			if !slices.Contains([]string{"return", "array", "true", "false", "null"}, strings.ToLower(name)) {
				t.Fatalf("name %q in %q", name, data)
			}
		}
	})
}
