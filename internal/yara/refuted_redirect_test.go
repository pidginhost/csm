package yara

import (
	"strings"
	"testing"
	"time"
)

const crawlerTest = "RewriteCond %{HTTP_USER_AGENT} Googlebot [NC]\n"

func TestCrawlerRedirect(t *testing.T) {
	for name, tc := range map[string]struct {
		content string
		want    bool
	}{
		"redirect":                      {crawlerTest + "RewriteRule ^ https://spam.example/ [R=302,L]\n", true},
		"long pattern before the name":  {"RewriteCond %{HTTP_USER_AGENT} (" + strings.Repeat("a", 9000) + "|Googlebot)\nRewriteRule ^ https://spam.example/ [R]\n", true},
		"long rule pattern":             {crawlerTest + "RewriteRule ^(" + strings.Repeat("a", 9000) + ")?$ https://spam.example/ [R]\n", true},
		"escaped newline in a test":     {"RewriteCond %{HTTP_USER_AGENT} (\\n|Googlebot)\nRewriteRule ^ https://spam.example/ [R]\n", true},
		"rule named in a test":          {"RewriteCond %{HTTP_USER_AGENT} (\\nRewriteRule|Googlebot)\nRewriteRule ^ https://spam.example/ [R]\n", true},
		"rule quoted in a comment":      {crawlerTest + "# \"RewriteRule ^ - [F]\"\nRewriteRule ^ https://spam.example/ [R]\n", true},
		"test over two lines":           {"RewriteCond %{HTTP_USER_AGENT} \\\n Googlebot\nRewriteRule ^ https://spam.example/ [R]\n", true},
		"flags on the next line":        {crawlerTest + "RewriteRule ^ https://spam.example/ \\\r\n [L]\r\n", true},
		"word after the flags":          {crawlerTest + "RewriteRule ^ https://spam.example/ [L] # x\n", true},
		"bracket in the address":        {crawlerTest + "RewriteRule ^ https://spam.example/?a[]=1 [L]\n", true},
		"space in a quoted address":     {crawlerTest + "RewriteRule ^ \"https://spam.example/a b\" [L]\n", true},
		"no space after a quote":        {crawlerTest + "RewriteRule \"^\"https://spam.example/ [L]\n", true},
		"escaped space in a pattern":    {crawlerTest + "RewriteRule ^a\\ b https://spam.example/ [L]\n", true},
		"quoted flags":                  {crawlerTest + "RewriteRule ^ - \"[NC,E=A:1]\"\nRewriteRule ^ https://spam.example/ \"[L]\"\n", true},
		"many flags":                    {crawlerTest + "RewriteRule ^ https://spam.example/ [" + strings.Repeat("NC,", 3_000) + "L]\n", true},
		"byte order mark":               {"\ufeff" + crawlerTest + "RewriteRule ^ https://spam.example/\n", true},
		"written by PHP":                {`<?php $r = "RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ http://spam.example/$1 [R=302,L]\n";`, true},
		"written newline in a pattern":  {"<?php $r = 'RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^(\\n)? http://spam.example/ [R]\n';", true},
		"quoted address in PHP text":    {"<?php $r = \"RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ 'http://spam.example/' [L]\n\";", true},
		"written by PHP in two strings": {`<?php fwrite($f, 'RewriteCond %{HTTP_USER_AGENT} bingbot'."\n".'RewriteRule ^ http://spam.example/ [R,L]');`, true},

		"block":                          {crawlerTest + "RewriteRule ^ - [F]\nRewriteRule ^ https://www.example.com/ [R=301,L]\n", false},
		"block named like a passing one": {crawlerTest + "RewriteRule ^[c] - [F]\nRewriteRule ^ https://www.example.com/ [R=301,L]\n", false},
		"rendering service":              {crawlerTest + "RewriteRule ^(.*)$ https://prerender.example/$1 [L,P]\n", false},
		"rendering service, no space":    {crawlerTest + "RewriteRule ^(.*)$ \"https://prerender.example/$1\"[NC,proxy]\n", false},
		"own host":                       {crawlerTest + "RewriteRule ^ https://%{HTTP_HOST}/m [R,L]\n", false},
		"this machine":                   {crawlerTest + "RewriteRule ^ http://127.0.0.1:8080/ [R,L]\n", false},
		"redirect before the test":       {"RewriteRule ^ https://www.example.com/ [R]\n" + crawlerTest + "RewriteRule ^ - [F]\n", false},
		"commented test":                 {"# " + crawlerTest + "RewriteRule ^ https://www.example.com/ [R]\n", false},
		"commented redirect":             {crawlerTest + "# RewriteRule ^ https://www.example.com/ [R]\nRewriteRule ^ - [F]\n", false},
		"visitor test":                   {"RewriteCond %{HTTP_USER_AGENT} Mobile\nRewriteRule ^ https://m.example.com/ [R]\n", false},
		"block written by PHP":           {`<?php $r = "RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ - [F]\nRewriteRule ^ http://www.example.com/$1 [R=302,L]\n";`, false},
		"flags added by PHP":             {`<?php $r = 'RewriteCond %{HTTP_USER_AGENT} Googlebot' . $n . 'RewriteRule ^ https://prerender.example/' . $path . ' [P,L]';`, false},
		"flags of a later rule":          {`<?php $r = "RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://prerender.example/ [P]\nRewriteRule ^ https://www.example.com/ [R=301]\n";`, false},
		// Program text on one line, as in a bundled script.
		"many strings on one line": {strings.Repeat(`a("RewriteCond %{HTTP_USER_AGENT} Googlebot\n","RewriteRule ^ - [F]\n");`, 9000) + `"https://www.example.com/"`, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := crawlerRedirect([]byte(tc.content)); got != tc.want {
				t.Errorf("crawlerRedirect = %t, want %t", got, tc.want)
			}
		})
	}
}

// Every directive below reaches to the end of the line.
func TestCrawlerRedirectStaysLinear(t *testing.T) {
	const test = `"RewriteCond HTTP_USER_AGENT Googlebot `
	for name, content := range map[string]string{
		"tests":        strings.Repeat(test, 5_000),
		"agents":       "RewriteCond " + strings.Repeat("HTTP_USER_AGENT ", 12_500),
		"flags":        strings.Repeat(test+`"RewriteRule a https://a.test [NC, `, 2_666) + ",F]",
		"passes":       strings.Repeat(test+`"RewriteRule a b [E=`, 3_333) + ",F]",
		"no end":       strings.Repeat(test+`"RewriteRule a b [E=`, 3_333),
		"quotes":       strings.Repeat(test+`"RewriteRule 'a `, 3_500),
		"spaces":       strings.Repeat(test+`"RewriteRule a\ `, 3_500),
		"hosts":        strings.Repeat(test+`"RewriteRule a https://a.`, 3_000),
		"written line": strings.Repeat(`\nrewritecond http_user_agent googlebot\nrewriterule ^\n http://a.test/ [p]`, 2_083),
		"white space":  strings.Repeat(" ", 100_000) + "RewriteCond" + strings.Repeat(" ", 100_000),
		"continuation": strings.Repeat(crawlerTest+"RewriteRule a \\\n", 3_166),
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			crawlerRedirect([]byte(content))
			if took := time.Since(start); took > 5*time.Second {
				t.Errorf("judging %d bytes took %s", len(content), took)
			}
		})
	}
}
