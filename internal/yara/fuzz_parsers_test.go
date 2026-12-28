package yara

import (
	"bytes"
	"regexp"
	"testing"
)

func FuzzUnitCommand(f *testing.F) {
	for _, command := range []string{
		"/tmp/", "/shm/", "%T/", "%V/", "curl", "wget", "ncat", "netcat", "nc", "nc.traditional", "nc.openbsd",
		`"/tm"p/x`, `"\x2ftmp\x2fx"`, `/\164mp/x`, `/\u0074m\U00000070/x`, `'/\\tmp/x'`, `exec\scurl`, `\777\Uffffffff\`,
	} {
		f.Add([]byte(command))
	}
	f.Fuzz(func(t *testing.T, command []byte) {
		// Check each pattern alone so another word or decoding cannot mask a miss.
		for _, evidence := range []*regexp.Regexp{unitSuspect, unitElse} {
			if got, want := unitNames(evidence, command), evidence.Match(command); got != want {
				t.Errorf("unitNames(%s, %q) = %t, want %t", evidence, command, got, want)
			}
		}
		plain := unquoted(command)
		if bytes.ContainsAny(plain, `"'\`) {
			t.Errorf("unquoted(%q) = %q keeps a quote or a backslash", command, plain)
		}
		if bytes.ContainsAny(command, "\r\n\x00") {
			return
		}
		// Neither reading may hide what the other shows.
		want := unitSuspect.Match(command) || unitSuspect.Match(plain)
		if got := suspiciousUnit([]byte("ExecStart=/x " + string(command) + "\n")); got != want {
			t.Errorf("suspiciousUnit(%q) = %t, want %t", command, got, want)
		}
	})
}

// Whatever stands around a crawler redirect, or in a comment inside it, hides
// nothing.
func FuzzCrawlerRedirect(f *testing.F) {
	for _, text := range []string{
		"", `\`, `RewriteCond \`, "// users'", `"RewriteRule ^ - [F]"`, `\nRewriteRule a "b [`, "RewriteCond \\\n RewriteRule ' https://a.b [r]", "\ufeff\t[NC,]", "REWRITERULE \\\r\n[",
		`'rewritecond http_user_agent yandex\nrewriterule ^\n https://a.b "[p`,
	} {
		f.Add([]byte(text))
	}
	const test, rule = "RewriteCond %{HTTP_USER_AGENT} Googlebot\n", "RewriteRule ^ https://spam.example/ [L]\n"
	f.Fuzz(func(t *testing.T, text []byte) {
		crawlerRedirect(text)
		comment := bytes.ReplaceAll(text, []byte("\n"), nil)
		for _, content := range []string{
			string(text) + "\n" + test + rule,
			test + rule + string(text),
			test + "# " + string(comment) + "\n" + rule,
			string(text) + "\n" + `$s = "RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://spam.example/ [R]\n";`,
		} {
			if !crawlerRedirect([]byte(content)) {
				t.Errorf("redirect hidden in %q", content)
			}
		}
	})
}
