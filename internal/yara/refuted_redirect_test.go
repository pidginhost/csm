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

func TestCrawlerRedirectBoundaries(t *testing.T) {
	const redirect = "RewriteRule ^ https://spam.example/ [R,L]\n"
	const renderer = "RewriteRule ^ https://render.example/"
	const scriptTest = `$rules = "RewriteCond %{HTTP_USER_AGENT} Googlebot\n`
	for name, tc := range map[string]struct {
		content string
		want    bool
	}{
		"quoted commands":                       {"'RewriteCond' %{HTTP_USER_AGENT} Googlebot\n\"RewriteRule\" ^ https://spam.example/ [L]\n", true},
		"continued pattern":                     {crawlerTest + "RewriteRule ^(one|\\\ntwo) https://spam.example/ [L]\n", true},
		"continued host":                        {crawlerTest + "RewriteRule ^ https://spam.\\\r\nexample/ [R]\n", true},
		"escaped vertical tab":                  {crawlerTest + "RewriteRule ^(one|a\\\vb) https://spam.example/ [L]\n", true},
		"quoted pattern ends in backslashes":    {crawlerTest + `RewriteRule "^(one|two)|three\\" https://spam.example/ [L]`, true},
		"escaped scheme":                        {crawlerTest + `RewriteRule ^ \https://spam.example/ [L]`, true},
		"escaped scheme in quotes":              {crawlerTest + `RewriteRule ^ "\https://spam.example/" [R]`, true},
		"quoted condition expression":           {`RewriteCond expr "%{HTTP_USER_AGENT} =~ /Googlebot/"` + "\n" + redirect, true},
		"continued chain":                       {crawlerTest + "RewriteRule ^ - [ch\\\nain]\n" + redirect, true},
		"double backslash before continuation":  {crawlerTest + "RewriteRule ^one\\\\\n.two https://spam.example/ [R]\n", true},
		"end of continued comment":              {crawlerTest + "# text \\\n# more \\\nRewriteRule ^ - [F]\n" + redirect, true},
		"rule with literal newline pattern":     {crawlerTest + `RewriteRule ^(\n)? https://spam.example/ [R]`, true},
		"quoted arguments on continued command": {crawlerTest + "RewriteRule \"^index\"\\\n\"https://spam.example/\" [L]\n", true},

		"escaped scheme with proxy":       {crawlerTest + `RewriteRule ^ \https://render.example/ [P]`, false},
		"proxy with flag spacing and tab": {crawlerTest + renderer + " [L, P]\t# [R]\n", false},
		"continued proxy":                 {crawlerTest + renderer + " [L,pro\\\nxy]\n", false},
		"proxy after long value":          {crawlerTest + renderer + " [E=NAME:" + strings.Repeat("x", 5000) + ",P]\n", false},
		"long block":                      {crawlerTest + "RewriteRule ^ - [E=NAME:" + strings.Repeat("x", 5000) + ",F]\n" + redirect, false},
		"proxy with bracket in value":     {crawlerTest + renderer + " [E=LABEL:bot[1],P]\n", false},
		"proxy with flag in query":        {crawlerTest + renderer + "?x=[R] [P,L]\n", false},
		"proxy URL ending in backslashes": {crawlerTest + `RewriteRule ^ "https://render.example/a\\" [P,L]`, false},
		"block with trailing text":        {crawlerTest + renderer + " [F] # previously [R]\n", false},
		"error status":                    {crawlerTest + renderer + " [R=410,L]\n", false},
		"same host with chain-like flags": {crawlerTest + "RewriteRule ^ https://%{HTTP_HOST}/ [NC]\n" + redirect, false},
		"condition in comment":            {"# \"RewriteCond %{HTTP_USER_AGENT} Googlebot\"\n" + redirect, false},
		"rule in comment":                 {crawlerTest + "# \"RewriteRule ^ https://spam.example/ [R]\"\nRewriteRule ^ - [F]\n", false},
		"longer command":                  {"RewriteCondition %{HTTP_USER_AGENT} Googlebot\n" + redirect, false},
		"proxy on continued path":         {crawlerTest + renderer + "path\\\nmore [P,L]\n", false},
		"proxy on escaped blank":          {crawlerTest + renderer + "a\\\vb [P,L]\n", false},
		"block after continuation":        {crawlerTest + "RewriteRule ^ - [F]\\\n\n" + redirect, false},
		"proxy with flag spacing":         {crawlerTest + renderer + " [L, P] # [R]\n", false},

		"script tabs":                                 {scriptTest + `RewriteRule\t^\thttps://spam.example/\t[R,L]\n";`, true},
		"script pattern after physical newline":       {"$s = \"RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule \\\"^a b\\\" https://spam.example/ [R]\";", true},
		"script quoted target after physical newline": {"$s = \"RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ \\\"https://spam.example/\\\" [R]\";", true},
		"script after apostrophe":                     {"/* site's defaults */ " + scriptTest + `RewriteRule ^ https://spam.example/ [R]\n";`, true},
		"script after unrelated newline":              {`echo "\n"; ` + scriptTest + `RewriteRule ^ https://spam.example/ [R]\n";`, true},
		"condition behind script text":                {`$s = "RewriteEngine On\nRewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://spam.example/ [R]\n";`, true},
		"quoted pattern in script":                    {scriptTest + `RewriteRule \"^a b\" https://spam.example/ [R]\n";`, true},
		"quoted substitution and implicit redirect":   {scriptTest + "RewriteRule ^ 'https://spam.example/' [L]\";", true},
		"separate implicit redirect":                  {`fwrite($f, "RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://spam.example/");`, true},
		"script environment flag":                     {scriptTest + `RewriteRule ^ - [E=BOT:1]\nRewriteRule ^ https://spam.example/ [L]\n";`, true},
		"program test pattern":                        {`a("RewriteCond %{HTTP_USER_AGENT} (\\n|Googlebot)\nRewriteRule ^ https://spam.example/ [R]")`, true},
		"script redirect with variable path":          {scriptTest + `RewriteRule ^ https://spam.example/" . $path . " [R,L]";`, true},
		"written lines without quotes":                {`RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://spam.example/ [R]\n`, true},
		"script single quoted condition":              {"$s = 'RewriteCond %{HTTP_USER_AGENT} (\\n|Googlebot)\nRewriteRule ^ https://spam.example/ [R]';", true},
		"script separate literal condition":           {`$s = 'RewriteCond %{HTTP_USER_AGENT} Googlebot' . "\n" . 'RewriteRule ^ https://spam.example/ [L]';`, true},

		"escaped flags in script":             {scriptTest + `RewriteRule ^ https://render.example/ \"[P,L]\"\n";`, false},
		"multiline script with escaped flags": {"$s = \"RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://render.example/ \\\"[P,L]\\\"\";", false},
		"script spaced proxy flag":            {scriptTest + `RewriteRule ^ https://render.example/ \"[NC, P]\"\n";`, false},
		"commented rule in a script":          {scriptTest + `# RewriteRule ^ https://spam.example/ [R]\nRewriteRule ^ - [F]\n";`, false},
		"unrelated strings":                   {`a("RewriteCond %{HTTP_USER_AGENT} Mobile","Googlebot","RewriteRule ^ https://m.example/ [R]")`, false},
		"separate flags":                      {scriptTest + `RewriteRule ^ https://render.example/ [P]"; b("RewriteRule ^ https://www.example/ [R]");`, false},
		"quoted proxy in script":              {scriptTest + `RewriteRule ^ \"https://render.example/a b\" [P,L]\n";`, false},
		"script block on same line":           {scriptTest + `RewriteRule ^ - [F]\nRewriteRule ^ https://www.example/ [R]\n";`, false},
		"bundled strings with proxy":          {strings.Repeat(scriptTest+`RewriteRule ^ https://render.example/ [P]"; b("RewriteRule ^ https://www.example/ [R]");`, 5_000), false},
		"mixed line endings in script":        {"$s = \"RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://render.example/ [P]\\nRewriteRule ^ https://www.example/ [R]\";", false},
		"multiline script proxy":              {"$s = \"RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://render.example/ [P]\";", false},
		"mixed line endings with block":       {"$s = \"RewriteCond %{HTTP_USER_AGENT} Googlebot\\nRewriteRule ^ - [F]\nRewriteRule ^ https://www.example/ [R]\";", false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := !MatchRefuted("spam_htaccess_redirect", []byte(tc.content)); got != tc.want {
				t.Errorf("match = %t, want %t", got, tc.want)
			}
		})
	}
}

// Every directive below reaches to the end of the line.
func TestCrawlerRedirectStaysLinear(t *testing.T) {
	const test = `"RewriteCond HTTP_USER_AGENT Googlebot `
	for name, content := range map[string]string{
		"tests":         strings.Repeat(test, 5_000),
		"agents":        "RewriteCond " + strings.Repeat("HTTP_USER_AGENT ", 12_500),
		"flags":         strings.Repeat(test+`"RewriteRule a https://a.test [NC, `, 2_666) + ",F]",
		"passes":        strings.Repeat(test+`"RewriteRule a b [E=`, 3_333) + ",F]",
		"joined blanks": strings.Repeat("         \\\n", 55_000),
		"bundled rules": strings.Repeat(test+` "RewriteRule a b [E=`, 10_500),
		"no end":        strings.Repeat(test+`"RewriteRule a b [E=`, 3_333),
		"quotes":        strings.Repeat(test+`"RewriteRule 'a `, 3_500),
		"spaces":        strings.Repeat(test+`"RewriteRule a\ `, 3_500),
		"hosts":         strings.Repeat(test+`"RewriteRule a https://a.`, 3_000),
		"written line":  strings.Repeat(`\nrewritecond http_user_agent googlebot\nrewriterule ^\n http://a.test/ [p]`, 2_083),
		"white space":   strings.Repeat(" ", 100_000) + "RewriteCond" + strings.Repeat(" ", 100_000),
		"continuation":  strings.Repeat(crawlerTest+"RewriteRule a \\\n", 3_166),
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
