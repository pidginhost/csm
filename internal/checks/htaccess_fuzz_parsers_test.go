package checks

import "testing"

func FuzzHtaccessLegacyPrelude(f *testing.F) {
	f.Add("RewriteRule .* - [E=PHP_VALUE:auto_prepend_file=none]\n")
	f.Add("SetEnv PHP_VALUE \"auto_prepend_file=\\\"/etc/csm/prelude file.php\\\"\"\n")
	f.Add("RewriteRule .* - [E=NOTE:auto_prepend_file='/etc/csm-prelude.php',E=%1:auto_append_file=/tmp/x.php]\n")
	f.Add("RewriteCond %{HTTP:X-N} (.+)\nRewriteRule .* - [E=%1:auto_prepend_file=/tmp/x.php]\n")
	f.Add("php_value auto_prepend_file /home/example/other/wp-content/advanced-headers.php\n")
	f.Add("AddHandler x-custom .haxor .cgix .suspected\n")
	f.Add("AddHandler x-custom HAXOR cgix\n")
	f.Add("AddHandler x-custom .html # .haxor\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, content string) {
		if len(content) > htaccessMaxFileBytes {
			return
		}
		body := []byte(content)
		findings, matches := auditHtaccessLegacyContent("/home/example/public_html/.htaccess", body, htaccessSuspiciousPatterns, htaccessSafePatterns)
		if len(findings) != len(matches) {
			t.Fatalf("findings=%d matches=%d", len(findings), len(matches))
		}
		var ranges []htaccessByteRange
		handlerRanges := make(map[htaccessByteRange]bool)
		for i, match := range matches {
			span := match.Range
			if span.Start < 0 || span.Start >= span.End || span.End > len(body) {
				t.Fatalf("invalid removal span=%+v for %d bytes", span, len(body))
			}
			if span.Start > 0 && body[span.Start-1] != '\n' {
				t.Fatalf("removal starts inside a physical line: %+v", span)
			}
			if findings[i].Check == "htaccess_handler_abuse" {
				if handlerRanges[span] {
					t.Fatalf("duplicate handler finding for range: %+v", span)
				}
				handlerRanges[span] = true
			}
			if !match.Retain {
				ranges = append(ranges, span)
			}
		}
		if cleaned := applyRangeRemoval(body, mergeRanges(ranges)); len(ranges) > 0 && len(cleaned) >= len(body) {
			t.Fatal("removal spans did not remove any bytes")
		}
	})
}

// Cleaning only drops whole directives: what stays reads as it did before.
func FuzzHtaccessCleanKeepsWholeDirectives(f *testing.F) {
	f.Add("RewriteCond %{HTTPS} on\nRewriteRule ^ https://evil.xyz/ \\\n[L]\nRewriteRule . /index.php [L]\n")
	f.Add("RewriteCond \"%{HTTP_USER_AGENT}\" \\\r\ngooglebot\r\nRewriteRule ^ https://evil.example/ [L]\r\n")
	f.Add("<FilesMatch \"\\.php$\">\nRequire all granted\n</FilesMatch> \\\nswallowed\n# note \\\nHeader set X-Track-Id 1\n")
	f.Add("<Files a> \\\nHeader set X-Track-Id 1\n</Files>\nHeader set X-Track-Id 1")
	f.Add("RewriteRule \\.jpg$ - [H=application/x-httpd-php]\nAddHandler cgi-script .cgi # .alfa\n")
	f.Fuzz(func(t *testing.T, content string) {
		if len(content) > htaccessMaxFileBytes {
			return
		}
		cleaned, _, err := cleanHtaccessContent("/home/example/public_html/uploads/.htaccess", []byte(content), nil)
		if err != nil {
			return
		}
		before := htaccessLogicalByteLines([]byte(content))
		for _, line := range htaccessLogicalByteLines(cleaned) {
			if line.text == "" {
				continue
			}
			for len(before) > 0 && before[0].text != line.text {
				before = before[1:]
			}
			if len(before) == 0 {
				t.Fatalf("cleaning %q to %q made the line %q", content, cleaned, line.text)
			}
			before = before[1:]
		}
	})
}
