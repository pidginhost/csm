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

// Every configuration here was tried on Apache 2.4.72 with a crawler's name.
func TestCrawlerRedirectAsApacheReadsIt(t *testing.T) {
	const redirect = "RewriteRule ^ https://spam.example/ [R,L]\n"
	const script = `$s = "RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://spam.example/ [R,L]\n";`
	to := func(target string) string { return crawlerTest + "RewriteRule ^ " + target + " [R,L]\n" }
	for name, tc := range map[string]struct {
		content string
		want    bool
	}{
		"crawler name on two lines":  {"RewriteCond %{HTTP_USER_AGENT} Goo\\\nglebot\n" + redirect, true},
		"directive on two lines":     {crawlerTest + "Rewrite\\\nRule ^ https://spam.example/ [R,L]\n", true},
		"quoted name without blank":  {crawlerTest + "\"RewriteRule\"^ https://spam.example/ [R,L]\n", true},
		"block in a skipped module":  {crawlerTest + "<IfModule no_such.c>\nRewriteRule ^ - [F]\n</IfModule>\n" + redirect, true},
		"block in nested sections":   {crawlerTest + "<IfModule a.c>\n<IfDefine B>\n</IfDefine>\nRewriteRule ^ - [F]\n</IfModule>\n" + redirect, true},
		"block for other files":      {crawlerTest + "<Files x.txt>\nRewriteRule ^ - [F]\n</Files>\n" + redirect, true},
		"block in a false condition": {crawlerTest + "<If \"false\">\nRewriteRule ^ - [F]\n</If>\n" + redirect, true},
		"skipped block from PHP":     {`$s = "RewriteCond %{HTTP_USER_AGENT} Googlebot\n<IfModule a.c>\nRewriteRule ^ - [F]\n</IfModule>\nRewriteRule ^ https://spam.example/ [R]\n";`, true},
		"redirect in a section":      {crawlerTest + "<IfModule mod_rewrite.c>\n" + redirect + "</IfModule>\n", true},
		"user before the host":       {to("https://good@spam.example/"), true},
		"own host as the user":       {to("https://%{HTTP_HOST}@spam.example/"), true},
		"escaped dot":                {to(`https://spam\.example/`), true},
		"escaped scheme":             {to(`h\ttps://spam.example/`), true},
		"escaped slashes":            {to(`https:\/\/spam.example/`), true},
		"scheme variable":            {to("%{REQUEST_SCHEME}://spam.example/"), true},
		"variable in the scheme":     {to("ht%{ENV:x}tps://spam.example/"), true},
		"variable before the host":   {to("https://%{ENV:x}spam.example/"), true},
		"host below another domain":  {to("https://%{HTTP_HOST}.spam.example/"), true},
		"path in a variable":         {to("https://spam.example%{REQUEST_URI}"), true},
		"port":                       {to("https://%{ENV:x}spam.example:8443/"), true},
		"number as the address":      {to("http://3405803781/"), true},
		"IPv6":                       {to("http://[2001:db8::1]/"), true},
		"mark without subrequests":   {crawlerTest + "RewriteRule ^ - [E=BOT:1,NS]\nRewriteCond %{ENV:BOT} 1\n" + redirect, true},
		"stray quote before PHP":     {"<?php // the users' rules\n" + script, true},
		"open quote before PHP":      {"<?php /* 5\" */ " + script, true},
		"stray quote, single quoted": {"<?php // the users' rules\n" + strings.ReplaceAll(script, `"`, "'"), true},

		"PHP after a continued test":         {"<?php /*\nRewriteCond \\\n*/ " + script, true},
		"PHP after an attribute":             {"<?php\n#[A] function f() { " + strings.ReplaceAll(script, `\nRewriteRule`, "\nRewriteRule") + " }", true},
		"slash in a variable name":           {to("https://%{ENV:a/b}spam.example/"), true},
		"question mark in a name":            {to("https://%{ENV:a?b}spam.example/"), true},
		"at sign in a name":                  {to("https://spam.example%{ENV:@}/"), true},
		"scheme mark in a name":              {to("%{ENV:a://b}https://spam.example/"), true},
		"slash in a name before":             {to("%{ENV:a/b}https://spam.example/"), true},
		"variable in a variable":             {to("https://%{ENV:%{ENV:x}/}spam.example/"), true},
		"unknown map":                        {to("https://${nomap:a/b}spam.example/"), true},
		"empty capture ends the host":        {to("https://spam.example.%1/"), true},
		"empty variable ends the host":       {to("https://spam.example.%{ENV:x}/"), true},
		"empty variable before the end":      {to("https://spam%{ENV:x}.co.uk/"), true},
		"host below another, two endings":    {to("https://%{HTTP_HOST}.spam.co.uk/"), true},
		"escaped variable name":              {to(`https://spam.example.%{HTTP\_HOST}/`), true},
		"escaped path variable":              {to(`https://%{REQUEST\_URI}spam.example/`), true},
		"escaped brace in a variable":        {to(`https://%{ENV:a\}/}spam.example/`), false},
		"map named as the own host":          {to("https://spam.example.${http:host}/"), true},
		"variable below a shared host":       {to("https://%{ENV:x}.github.io/"), true},
		"test after a list ending in a dot":  {"DirectoryIndex \"a.html\" .\n" + crawlerTest + redirect, true},
		"redirect after text and a dot":      {crawlerTest + "RewriteRule ^ - [E=A:1] \"x\" .\nRewrite\\\nRule ^ https://spam.example/ [R,L]\n", true},
		"redirect after a dot and a comment": {crawlerTest + "RewriteRule ^ - [E=A:1] \"x\" .\n# \\nRewriteRule ^ - [F] x\n" + redirect, true},
		"PHP behind a hash sign":             {"<?php // 5\" wide\n$x = \"\n# \"; " + script, true},
		"own host in a header":               {to("https://%{HTTP:Host}/"), false},
		"own name, ending in two parts":      {to("https://www.%1.co.uk/"), false},
		"block in a limit section":           {crawlerTest + "<Limit GET>\nRewriteRule ^ - [F]\n</Limit>\n" + redirect, false},
		"block after a section":              {crawlerTest + "<IfModule a.c>\n</IfModule>\nRewriteRule ^ - [F]\n" + redirect, false},
		"test and block in a module":         {"<IfModule a.c>\n" + crawlerTest + "RewriteRule ^ - [F]\n</IfModule>\n" + redirect, false},
		"path that looks like a host":        {to("//spam.example/"), false},
		"own host":                           {to("%{REQUEST_SCHEME}://%{HTTP_HOST}:%{SERVER_PORT}/m"), false},
		"own host from a condition":          {to("https://www.%1/"), false},
		"own name, other ending":             {to("https://%1.com/"), false},
		"local name":                         {to("http://localhost:8080/"), false},
		"local number":                       {to("http://2130706433/"), false},
		"local IPv6":                         {to("http://[::1]/"), false},
		"address in the query":               {to("/go?u=https://docs.example/"), false},
		"internal rewrite":                   {crawlerTest + "RewriteRule ^(.*)$ /render.php?u=$1 [QSA]\n" + redirect, false},
		"mark that ends the round":           {crawlerTest + "RewriteRule ^ - [E=BOT:1,NS,L]\n" + redirect, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := !MatchRefuted("spam_htaccess_redirect", []byte(tc.content)); got != tc.want {
				t.Errorf("match = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestCrawlerRedirectPairing(t *testing.T) {
	const redirect = "RewriteRule ^ https://spam.example/ [R,L]\n"
	const proxy = "RewriteRule ^ https://render.example/ [P,L]\n"
	const script = `$r = "RewriteCond %{HTTP_USER_AGENT} Googlebot\n`
	const multiline = "$r = \"RewriteEngine On\n" + crawlerTest
	for name, tc := range map[string]struct {
		content string
		want    bool
	}{
		"literal newline in rule pattern":                     {crawlerTest + `RewriteRule ^|\nRewriteRule https://spam.example/ [L]`, true},
		"literal newline before condition flags":              {"RewriteCond %{HTTP_USER_AGENT} Googlebot|\\nRewriteRule [NC]\n" + redirect, true},
		"literal newline before proxy flags":                  {crawlerTest + `RewriteRule ^ https://render.example/\nRewriteRule [P]`, false},
		"quoted pattern containing rule text":                 {"RewriteCond %{HTTP_USER_AGENT} \"Googlebot|\\nRewriteRule ^ - [F] \"\n" + redirect, true},
		"path contains at sign":                               {crawlerTest + "RewriteRule ^ https://spam.example%{REQUEST_URI}@%{HTTP_HOST} [R]", true},
		"current host with path containing at sign":           {crawlerTest + "RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI}@docs.example/ [R]", false},
		"expanded loopback":                                   {crawlerTest + "RewriteRule ^ http://[0:0:0:0:0:0:0:1]/ [R]", false},
		"numeric address with a zero padded octet":            {crawlerTest + "RewriteRule ^ http://192.0.2.010/ [R]", true},
		"numeric loopback with padded octets":                 {crawlerTest + "RewriteRule ^ http://0177.0.0.01/ [R]", false},
		"address in two numbers":                              {crawlerTest + "RewriteRule ^ http://192.520/ [R]", true},
		"loopback in two numbers":                             {crawlerTest + "RewriteRule ^ http://127.1/ [R]", false},
		"numeric address through a variable":                  {crawlerTest + "RewriteRule ^ http://192.0.2.1%{REQUEST_URI} [R]", true},
		"own host with two prefixes":                          {crawlerTest + "RewriteRule ^ https://www.mobile.%{HTTP_HOST}/ [R]", false},
		"block inside rewrite module":                         {crawlerTest + "<IfModule rewrite_module>\nRewriteRule ^ - [F]\n</IfModule>\n" + redirect, false},
		"proxy inside rewrite module":                         {crawlerTest + "<IfModule mod_rewrite.c>\n" + proxy + "</IfModule>\n" + redirect, false},
		"skippable outer section":                             {crawlerTest + "<IfDefine X>\n<IfModule mod_rewrite.c>\n" + proxy + "</IfModule>\nRewriteRule ^ - [F]\n</IfDefine>\n" + redirect, true},
		"indented string after unmatched quote":               {`/* 5" */ $r = "  RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://spam.example/ [R]";`, true},
		"continued script host":                               {script + `RewriteRule ^ https://spam.\\\nexample/ [R]";`, true},
		"continued script flags":                              {script + `RewriteRule ^ https://render.example/ \\\n [P,L]\n";`, false},
		"continued script comment":                            {script + `# note \\\nRewriteRule ^ - [F]\nRewriteRule ^ https://spam.example/ [R]";`, true},
		"proxy concatenated on next line":                     {script + "RewriteRule ^ https://render.example/\"\n . $path . \" [P,L]\\n\";", false},
		"flags after array access":                            {script + `RewriteRule ^ https://render.example/" . $args["path"] . " [P,L]\n";`, false},
		"flags in a method argument":                          {`const rules = "RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://spam.example/".includes(" [P]");`, true},
		"bundled templates":                                   {strings.Repeat("a(`RewriteCond %{HTTP_USER_AGENT} Googlebot\\nRewriteRule ^ https://render.example/ [P,L]`);", 7_500), false},
		"host from later capture":                             {crawlerTest + "RewriteRule ^ https://www.%2/ [R]", false},
		"host begins with a variable and ends with a path":    {crawlerTest + "RewriteRule ^ https://%{ENV:prefix}spam.example$1 [R]", true},
		"external address with empty variable in suffix":      {crawlerTest + "RewriteRule ^ https://spam.e%{ENV:empty}xample/ [R]", true},
		"flag like text in script with a block":               {`const rules = "RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ - [F]\nRewriteRule ^ https://www.example/ [R]";`, false},
		"literal escape before block":                         {"RewriteCond %{HTTP_USER_AGENT} (Googlebot|\\n)\nRewriteRule ^ - [F]\n" + `# "RewriteRule ^ https://www.example/ [R]"`, false},
		"two scripts and a block":                             {`a("RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ - [F]"); b("RewriteRule ^ https://www.example/ [R]")`, false},
		"continued proxy in a multiline script":               {multiline + "RewriteRule ^ https://render.example/\" . $path . \" [P,L]\\n\";", false},
		"continued flags in a multiline script":               {multiline + `RewriteRule ^ https://render.example/ \\\n [P,L]\n";`, false},
		"continued proxy in raw lines":                        {crawlerTest + `RewriteRule ^ https://render.example/ [P]\nRewriteRule ^ https://www.example/ [R]`, false},
		"written block before raw lines":                      {`RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ - [F]` + "\n" + redirect, false},
		"crawler in a template":                               {"const rules = `RewriteCond %{HTTP_USER_AGENT} Googlebot\\nRewriteRule ^ https://spam.example/ [R]`;", true},
		"continued redirect in a multiline script":            {multiline + "RewriteRule ^ https://spam.example/\" . $path . \" [R,L]\\n\";", true},
		"continued redirect flags in a multiline script":      {multiline + `RewriteRule ^ https://spam.example/ \\\n [R,L]\n";`, true},
		"unquoted copy of a continued redirect":               {crawlerTest + `RewriteRule ^ https://spam.example/ \\\n [R,L]\n`, true},
		"unquoted copy of a continued proxy":                  {crawlerTest + `RewriteRule ^ https://render.example/ \\\n [P,L]\n`, false},
		"multiline script with the operator on the next line": {multiline + "RewriteRule ^ https://render.example/\"\n . $path . \" [P,L]\\n\";", false},
		"multiline script with flags in the next string":      {multiline + "RewriteRule ^ https://render.example/ \" . \"[P,L]\\n\";", false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := !MatchRefuted("spam_htaccess_redirect", []byte(tc.content)); got != tc.want {
				t.Errorf("match = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestCrawlerRedirectDestinations(t *testing.T) {
	const prefix = crawlerTest + "RewriteRule ^ "
	const script = `const rules = "RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://render.example/`
	const multiline = "const rules = `RewriteEngine On\n" + crawlerTest
	const redirect = "RewriteRule ^ https://spam.example/ [R,L]\n"
	for name, tc := range map[string]struct {
		content string
		want    bool
	}{
		"apostrophe in user information":             {prefix + "https://o'brien@spam.example/ [R,L]", true},
		"apostrophe before own host":                 {prefix + "https://first.last's@%{HTTP_HOST}/ [R,L]", false},
		"file path followed by at sign":              {prefix + "https://spam.example%{REQUEST_FILENAME}@%{HTTP_HOST} [R,L]", true},
		"local host before file path":                {prefix + "https://%{HTTP_HOST}%{REQUEST_FILENAME}@docs.example/ [R,L]", false},
		"missing map named like a header":            {prefix + "https://spam.example.${http:host}/ [R,L]", true},
		"proxy at end of multiline template":         {multiline + "RewriteRule ^ https://render.example/ [P,L]`;", false},
		"proxy after split expression":               {multiline + "RewriteRule ^ https://render.example/` +\n path + ` [P,L]`;", false},
		"proxy after fallback path":                  {script + `" + (path || "") + " [P,L]";`, false},
		"proxy after a function call":                {script + `" + url.get("path") + " [P,L]";`, false},
		"unrelated argument":                         {script + `".concat(path, " [P,L]");`, true},
		"proxy with quoted path index":               {script + `" + args["path"] + " [P,L]";`, false},
		"proxy after quoted URL in template":         {multiline + "RewriteRule ^ 'https://render.example/' [P,L]`;", false},
		"proxy with quoted flags in template":        {multiline + "RewriteRule ^ https://render.example/ '[P,L]'`;", false},
		"block before another redirect":              {multiline + "RewriteRule ^ - [F]\n" + redirect + "`;", false},
		"proxy in raw string with a literal newline": {prefix + `https://render.example/\nRewriteRule [P] # old rule`, false},
		"bundled templates with path fallback":       {strings.Repeat(script+`" + (path || "") + " [P,L]";`, 7000), false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := !MatchRefuted("spam_htaccess_redirect", []byte(tc.content)); got != tc.want {
				t.Errorf("match = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestCrawlerRedirectExpressions(t *testing.T) {
	const redirect = "RewriteRule ^ https://spam.example/ [R,L]\n"
	const writer = `"RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://spam.example/ [R,L]\n"`
	const renderer = `"RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://render.example/"`
	const multiline = "const rules = `RewriteEngine On\n" + crawlerTest + "RewriteRule ^ https://render.example/`"
	longPath := ` + args` + strings.Repeat(`["path"]`, 80) + ` + " [P,L]";`
	for name, tc := range map[string]struct {
		content string
		want    bool
	}{
		"writer in a function argument":   {`<?php echo "wrote " . file_put_contents(".htaccess", ` + writer + `) . " bytes";`, true},
		"writer after a proxy":            {renderer + ` + render(` + writer + `) + " [P,L]";`, true},
		"two commented strings":           {"# \"RewriteCond %{HTTP_USER_AGENT} Googlebot\"\n# \"RewriteRule ^ https://docs.example/ [R]\"\n", false},
		"quoted examples beside a block":  {"# \"RewriteCond %{HTTP_USER_AGENT} Googlebot\"\n" + crawlerTest + "RewriteRule ^ - [F]\n# \"RewriteRule ^ https://docs.example/ [R]\"\n", false},
		"directive in trailing comment":   {strings.TrimSuffix(crawlerTest, "\n") + " # old\\nRewriteRule ^ - [F]\n" + redirect, true},
		"empty capture between slashes":   {crawlerTest + "RewriteRule ^ https:/%1/spam.example/ [R,L]\n", true},
		"empty variable after colon":      {crawlerTest + "RewriteRule ^ https:%{ENV:x}//spam.example/ [R,L]\n", true},
		"proxy after long expression":     {renderer + longPath, false},
		"bundled long expressions":        {strings.Repeat(renderer+longPath, 900), false},
		"multiline long expression":       {multiline + longPath, false},
		"multiline path before operator":  {multiline + " + path +\n ` [P,L]`;", false},
		"multiline operator on own line":  {multiline + "\n +\n path + ` [P,L]`;", false},
		"proxy after spaced operator":     {renderer + " +" + strings.Repeat(" ", 600_000) + `" [P,L]";`, false},
		"proxy with a named path":         {renderer + ` + args["rewriteRule"] + " [P,L]";`, false},
		"proxy with a named function":     {renderer + ` + rewriteRulePath(url) + " [P,L]";`, false},
		"multiline path after operator":   {multiline + " + path\n + ` [P,L]`;", false},
		"proxy across several lines":      {multiline + " +\n path +\n query +\n ` [P,L]`;", false},
		"proxy with trailing spaces":      {multiline + "   \n + path + ` [P,L]`;", false},
		"map default starts path":         {crawlerTest + "RewriteRule ^ https://spam.example${missing:key|/}@%{HTTP_HOST} [R,L]\n", true},
		"map default on own host":         {crawlerTest + "RewriteRule ^ https://%{HTTP_HOST}${missing:key|%{REQUEST_URI}}@docs.example [R,L]\n", false},
		"nested map default":              {crawlerTest + "RewriteRule ^ https://${missing:key|${other:key|spam.example}}/ [R,L]\n", true},
		"map key is not a path":           {crawlerTest + "RewriteRule ^ https://${missing:a/b|}spam.example/ [R,L]\n", true},
		"bar inside variable":             {crawlerTest + "RewriteRule ^ https://%{ENV:foo|/}spam.example/ [R,L]\n", true},
		"script tabs before nested path":  {`"RewriteCond\t%{HTTP_USER_AGENT}\tGooglebot\nRewriteRule\t^\thttps://render.example/" + args["path"] + " [P,L]";`, false},
		"multiline path with two pieces":  {multiline + " + `files/` + args['path'] + ` [P,L]`;", false},
		"copied lines before path":        {`RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://render.example/" +` + "\n path + \" [P,L]\";", false},
		"multiline rule with script tabs": {multiline + " + path + `\\t[P,L]`;", false},
		"method argument after path":      {renderer + ` + path.concat(" [P,L]");`, true},
	} {
		t.Run(name, func(t *testing.T) {
			if got := !MatchRefuted("spam_htaccess_redirect", []byte(tc.content)); got != tc.want {
				t.Errorf("match = %t, want %t", got, tc.want)
			}
		})
	}
}

// A rule can let everyone but the crawler out, so that a redirect without a
// condition reaches only the crawler.
func TestCrawlerRedirectAfterVisitorsLeft(t *testing.T) {
	const (
		test     = "RewriteCond %{HTTP_USER_AGENT} !Googlebot\n"
		leave    = test + "RewriteRule ^ - [L]\n"
		redirect = "RewriteRule ^ https://spam.example/ [R=302,L]\n"
		module   = "<IfModule mod_rewrite.c>\n"
		script   = `$s = "RewriteCond %{HTTP_USER_AGENT} !Googlebot\nRewriteRule `
	)
	for name, tc := range map[string]struct {
		content string
		want    bool
	}{
		"visitors leave":              {leave + redirect, true},
		"leave with END":              {test + "RewriteRule ^(.*)$ - [NC,END]\n" + redirect, true},
		"leave for a page":            {test + "RewriteRule .* /index.php [L,QSA]\n" + redirect, true},
		"visitors refused":            {test + "RewriteRule ^ - [F]\n" + redirect, true},
		"skip that never runs":        {test + "RewriteRule ^ - [S=1,L]\n" + redirect, true},
		"list of crawlers":            {"RewriteCond %{HTTP_USER_AGENT} \"!(Googlebot|bingbot|Slurp)\" [NC]\nRewriteRule ^ - [L]\n" + redirect, true},
		"two crawler tests":           {test + "RewriteCond %{HTTP_USER_AGENT} !bingbot\nRewriteRule ^ - [L]\n" + redirect, true},
		"browser words of a crawler":  {"RewriteCond %{HTTP_USER_AGENT} \"!Mozilla.*Googlebot\"\nRewriteRule ^ - [L]\n" + redirect, true},
		"other rules in between":      {leave + "RewriteRule ^old$ /new [L]\nRewriteCond %{REQUEST_URI} !^/x\n" + redirect, true},
		"rewrite module":              {module + leave + "</IfModule>\n" + redirect, true},
		"empty section in between":    {leave + "<IfModule a.c>\n</IfModule>\n" + redirect, true},
		"outer test after inner list": {leave + "<Files other.html>\n" + leave + "</Files>\n" + redirect, true},
		"outer test after optional":   {leave + "<IfModule a.c>\n" + leave + "</IfModule>\n" + redirect, true},
		"pending test in optional":    {"<IfDefine BOTS>\n" + test + "</IfDefine>\nRewriteRule ^ - [L]\n" + redirect, true},
		"test in nested optional":     {"<IfDefine BOTS>\n<IfModule a.c>\n" + test + "</IfModule>\n</IfDefine>\nRewriteRule ^ - [L]\n" + redirect, true},
		"condition around own list":   {test + "<Files other.html>\nRewriteRule ^ - [F]\n</Files>\nRewriteRule ^ - [L]\n" + redirect, true},
		"own section in between":      {leave + "<Files x.txt>\nRewriteRule ^ - [F]\n</Files>\n" + redirect, true},
		"both in a section":           {"<IfModule a.c>\n" + leave + redirect + "</IfModule>\n", true},
		"refusal in a section":        {leave + "<IfModule a.c>\nRewriteRule ^ - [F]\n</IfModule>\n" + redirect, true},
		"name on two lines":           {"RewriteCond %{HTTP_USER_AGENT} !Google\\\nbot\nRewriteRule ^ - [L]\n" + redirect, true},
		"written by PHP":              {script + `^ - [L]\nRewriteRule ^ https://spam.example/ [R=302,L]\n";`, true},
		"written by PHP, two strings": {"<?php fwrite($f, 'RewriteCond %{HTTP_USER_AGENT} !Googlebot'.\"\\n\".'RewriteRule ^ - [L]'.\"\\n\".'RewriteRule ^ https://spam.example/ [R,L]');", true},

		"one folder":                {test + "RewriteRule ^shop/ - [L]\n" + redirect, false},
		"home page only":            {test + "RewriteRule ^$ - [L]\n" + redirect, false},
		"every page but the home":   {test + "RewriteRule . - [L]\n" + redirect, false},
		"second condition":          {test + "RewriteCond %{REQUEST_URI} ^/shop/\nRewriteRule ^ - [L]\n" + redirect, false},
		"second condition first":    {"RewriteCond %{HTTPS} on\n" + leave + redirect, false},
		"browsers stay as well":     {"RewriteCond %{HTTP_USER_AGENT} !(Mozilla|Googlebot)\nRewriteRule ^ - [L]\n" + redirect, false},
		"crawler leaves":            {crawlerTest + "RewriteRule ^ - [L]\n" + redirect, false},
		"other visitors leave":      {"RewriteCond %{HTTP_USER_AGENT} !Mobile\nRewriteRule ^ - [L]\n" + redirect, false},
		"visitors only start over":  {test + "RewriteRule ^ /a [N]\n" + redirect, false},
		"chain to the redirect":     {test + "RewriteRule ^ - [L,C]\n" + redirect, false},
		"chain before the test":     {"RewriteRule ^shop/ - [C]\n" + leave + redirect, false},
		"skip before the test":      {"RewriteRule ^shop/ - [S=1]\n" + leave + redirect, false},
		"everyone leaves after":     {leave + "RewriteRule ^ - [F]\n" + redirect, false},
		"own host":                  {leave + "RewriteRule ^ https://%{HTTP_HOST}/m [R,L]\n", false},
		"rendering service":         {leave + "RewriteRule ^(.*)$ https://render.example/$1 [P,L]\n", false},
		"leave in a skipped module": {"<IfModule a.c>\n" + leave + "</IfModule>\n" + redirect, false},
		"leave for other files":     {"<Files x.txt>\n" + leave + "</Files>\n" + redirect, false},
		"redirect in own section":   {leave + "<Files old.html>\n" + redirect + "</Files>\n", false},
		"unrelated inner redirect":  {crawlerTest + "<Files old.html>\n" + redirect + "</Files>\nRewriteRule ^ - [F]\n", false},
		"unrelated inner test":      {"<Files old.html>\n" + test + "</Files>\nRewriteRule ^ - [L]\n" + redirect, false},
		"unrelated expression":      {crawlerTest + "<If \"true\">\n" + redirect + "</If>\nRewriteRule ^ - [F]\n", false},
		"optional with other test":  {"<IfDefine BOTS>\n" + test + "RewriteCond %{HTTPS} on\n</IfDefine>\nRewriteRule ^ - [L]\n" + redirect, false},
		"consumed inside optional":  {crawlerTest + "<IfModule a.c>\nRewriteRule ^ - [F]\n" + redirect + "</IfModule>\n", false},
		"another host":              {"<VirtualHost *:80>\n" + leave + "</VirtualHost>\n<VirtualHost *:81>\n" + redirect + "</VirtualHost>\n", false},
		"leave in a comment":        {test + "# note \\\nRewriteRule ^ - [L]\nRewriteRule ^a - [L]\n" + redirect, false},
		"folder written by PHP":     {script + `^shop/ - [L]\nRewriteRule ^ https://www.example.com/ [R=302,L]\n";`, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := !MatchRefuted("spam_htaccess_redirect", []byte(tc.content)); got != tc.want {
				t.Errorf("match = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestCrawlerRedirectContinuedCommentSections(t *testing.T) {
	const before = "<Files page>\n# note \\\n" + `</Files>\n`
	const after = `\n<Files other>` + "\n</Files>\nRewriteRule ^ https://other.example/ [R]\n"
	if !crawlerRedirect([]byte(crawlerTest + before + "RewriteRule ^ - [F]" + after)) {
		t.Error("comment consumed the outer test")
	}
	if crawlerRedirect([]byte(before + "RewriteCond %{HTTP_USER_AGENT} Googlebot" + after)) {
		t.Error("comment added a test to the outer section")
	}
}

func TestCrawlerRedirectCopiedSections(t *testing.T) {
	const redirect = "RewriteRule ^ https://other.example/ [R,L]\n"
	const stop = "RewriteRule ^ - [F]\n"
	for name, tc := range map[string]struct {
		content string
		want    bool
	}{
		"rule inside":      {crawlerTest + "<Files page>\n" + redirect + "</Files>\n" + stop, false},
		"test inside":      {"<Files page>\n" + crawlerTest + "</Files>\n" + redirect, false},
		"independent stop": {crawlerTest + "<Directory /site>\n" + stop + "</Directory>\n" + redirect, true},
		"both inside":      {"<Files page>\n" + crawlerTest + redirect + "</Files>\n", true},
	} {
		copied := strings.ReplaceAll(tc.content, "\n", `\n`)
		for _, src := range []string{copied, "$s = '" + copied + "';", "$s = \"" + copied + "\";"} {
			if got := crawlerRedirect([]byte(src)); got != tc.want {
				t.Errorf("%s in %q: match = %v, want %v", name, src, got, tc.want)
			}
		}
	}
}

// Every directive below reaches to the end of the line.
func TestCrawlerRedirectStaysLinear(t *testing.T) {
	const test = `"RewriteCond HTTP_USER_AGENT Googlebot `
	for name, content := range map[string]string{
		"nested map defaults":          crawlerTest + "RewriteRule ^ https://" + strings.Repeat("${missing:key|", 40_000) + "spam.example" + strings.Repeat("}", 40_000),
		"multiline expressions":        strings.Repeat(crawlerTest+"RewriteRule ^ https://render.example/\" +\n path +\n \" [P,L]\";\n", 6000),
		"adjacent quoted directives":   "RewriteCond HTTP_USER_AGENT Googlebot " + strings.Repeat(`\n"RewriteRule"x`, 37_500),
		"shared blanks inside":         "RewriteCond HTTP_USER_AGENT Googlebot " + strings.Repeat(`\n"RewriteRule"x`, 20_000) + strings.Repeat(" ", 300_000) + "#",
		"shared trailing blanks":       "RewriteCond HTTP_USER_AGENT Googlebot " + strings.Repeat(`\n"RewriteRule"x`, 20_000) + strings.Repeat(" ", 300_000),
		"overlapping string arguments": strings.Repeat(`"RewriteRule x y"+('\'`, 30_000),
		"array indexes":                `"RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://render.example/" . $args` + strings.Repeat(`["path"]`, 75_000) + ` . " [P,L]";`,
		"raw blocks":                   strings.Repeat(`RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ - [F]\n`, 10_000),
		"empty strings":                "rewriterule " + strings.Repeat("\"\".(", 10_000),
		"open expressions":             "%{x}rewriterule " + strings.Repeat("\\\r\n[\\`+(rewritecond ", 28_000),
		"variables":                    crawlerTest + "RewriteRule ^ https://" + strings.Repeat("%{", 100_000),
		"tests":                        strings.Repeat(test, 5_000),
		"agents":                       "RewriteCond " + strings.Repeat("HTTP_USER_AGENT ", 12_500),
		"flags":                        strings.Repeat(test+`"RewriteRule a https://a.test [NC, `, 2_666) + ",F]",
		"quoted flag values":           crawlerTest + "RewriteRule ^ https://render.example/ [" + strings.Repeat(`F,E="A:x,R",`, 50_000) + "P]",
		"passes":                       strings.Repeat(test+`"RewriteRule a b [E=`, 3_333) + ",F]",
		"joined blanks":                strings.Repeat("         \\\n", 55_000),
		"bundled rules":                strings.Repeat(test+` "RewriteRule a b [E=`, 10_500),
		"no end":                       strings.Repeat(test+`"RewriteRule a b [E=`, 3_333),
		"quotes":                       strings.Repeat(test+`"RewriteRule 'a `, 3_500),
		"spaces":                       strings.Repeat(test+`"RewriteRule a\ `, 3_500),
		"hosts":                        strings.Repeat(test+`"RewriteRule a https://a.`, 3_000),
		"written line":                 strings.Repeat(`\nrewritecond http_user_agent googlebot\nrewriterule ^\n http://a.test/ [p]`, 2_083),
		"white space":                  strings.Repeat(" ", 100_000) + "RewriteCond" + strings.Repeat(" ", 100_000),
		"continuation":                 strings.Repeat(crawlerTest+"RewriteRule a \\\n", 3_166),
		"rules after visitors left":    "RewriteCond %{HTTP_USER_AGENT} !Googlebot\nRewriteRule ^ - [L]\n" + strings.Repeat("RewriteRule ^a /b [NC,E=A:1]\n", 20_000),
		"tests for visitors":           strings.Repeat("RewriteCond %{HTTP_USER_AGENT} !Googlebot|"+strings.Repeat("a|", 200)+"\n", 1_500),
		"open sections":                strings.Repeat("<Files a>\n<IfModule b>\nRewriteRule ^ - [L]\n", 15_000),
		"names in pieces":              strings.Repeat("RewriteCond %{HTTP_USER_AGENT} Google\\\nbot\nRewriteRule ^ - [F]\n", 8_000),
	} {
		// Counting coverage is far slower. Other jobs run the full size.
		if testing.CoverMode() != "" {
			content = content[:min(len(content), 200_000)]
		}
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			crawlerRedirect([]byte(content))
			if took := time.Since(start); took > 5*time.Second {
				t.Errorf("judging %d bytes took %s", len(content), took)
			}
		})
	}
}

// When R, P, F and G are repeated, the last one decides.
func TestCrawlerRedirectLastActionFlag(t *testing.T) {
	for flags, want := range map[string]bool{
		"R=404,R=302,L":     true,
		"R=404,R,L":         true,
		"R=410,redirect":    true,
		"F,R=302,L":         true,
		"forbidden,R=302":   true,
		"G,R,L":             true,
		"G,R=302,L":         true,
		"P,R=302,L":         true,
		"F,E=A:1,R=302":     true,
		"F, R=301 ,L":       true,
		"R=302,R=404,L":     false,
		"R=302,F,L":         false,
		"R,G":               false,
		"R=302,P,L":         false,
		"R=404,R=302,R=410": false,
		"F,R,F":             false,
		"F,L,NC":            false,

		`F,R=302,E="A:x,P,y"`:               true,
		`P,ENV='A:x] y',redirect=permanent`: true,
		`F,E="A:x,R=302,y"`:                 false,
		`R=302,G,ENV='A:x,R,y'`:             false,
		"F,R=invalid":                       false,
		"R=302,R=404suffix":                 false,
		"R=302,R=0404":                      false,
		"P,R=0404":                          false,
		"F,R=temp":                          true,
		"P,R=seeother":                      true,
		"G,redirect=":                       true,
		"R=404,R=0302":                      false,
		"R=0302":                            true,
		"F,R=3xx":                           false,
		"F,R=30":                            false,
		// Escaped quotes in a configuration file do not hold a value together.
		`R=404,E=\"A:x,R=302,E=B:y\"`: true,
		`F,E=\'A:x,R,E=B:y\'`:         true,
	} {
		t.Run(flags, func(t *testing.T) {
			rule := crawlerTest + "RewriteRule ^ https://spam.example/ [" + flags + "]\n"
			if got := crawlerRedirect([]byte(rule)); got != want {
				t.Errorf("crawlerRedirect = %v, want %v", got, want)
			}
		})
	}
	// A refused crawler never reaches the next rule, whatever else is set.
	for _, flags := range []string{"F,E=A:1", "E=A:1,F", "C,G", "S=1,R=404"} {
		rules := crawlerTest + "RewriteRule ^ - [" + flags + "]\nRewriteRule ^ https://www.example.com/ [R=301,L]\n"
		if crawlerRedirect([]byte(rules)) {
			t.Errorf("[%s] followed by a redirect for everyone was reported", flags)
		}
	}
}

func TestCrawlerRedirectActionBoundaries(t *testing.T) {
	const rule = "RewriteRule ^ https://render.example/ "
	for _, content := range []string{
		crawlerTest + rule + "[R=302,P]# previous [R]\n",
		crawlerTest + rule + "[R=302,F] # previous [R]\n",
		"$rules = \"RewriteEngine On\n" + crawlerTest + rule + `[F,E=\"A:x,y\"]";`,
	} {
		if crawlerRedirect([]byte(content)) {
			t.Errorf("reported a redirect in %q", content)
		}
	}
	// The same line in a configuration file redirects, so it is reported.
	if !crawlerRedirect([]byte("$rules = \"RewriteEngine On\n" + crawlerTest + rule + `[F,E=\"A:x,R,y\"]";`)) {
		t.Error("missed a redirect behind an escaped quote")
	}
}

func TestCrawlerRedirectCopiedFlags(t *testing.T) {
	const condition = `RewriteCond %{HTTP_USER_AGENT} Googlebot\n`
	const rule = "RewriteRule ^ https://other.example/ "
	const flags = `[R=302,E=\"A:x,F,E=B:y\"]`
	for content, want := range map[string]bool{
		condition + rule + flags:                                            true,
		condition + rule + `[R=302,ENV=\'A:x,P,E=B:y\']`:                    true,
		condition + `RewriteRule ^ - [E=\"A:x,F,E=B:y\"]\n` + rule + "[R]":  true,
		condition + rule + `[R=404,E=\"A:x,R=302,E=B:y\"]`:                  true,
		condition + rule + `[R=302,E=\"A:x,R=302,E=B:y\",F]`:                false,
		condition + rule + `[R=404,E="A:x,R=302,E=B:y"]`:                    false,
		crawlerTest + rule + flags + `\n`:                                   true,
		crawlerTest + rule + `\\\n ` + flags:                                true,
		crawlerTest + rule + `[R=302,E=\"A:x,y\",F]\n`:                      false,
		crawlerTest + rule + flags:                                          false,
		`$rules = "` + condition + rule + flags + `";`:                      true,
		`$rules = "` + condition + rule + `[R=404,E=\"A:x,R=302,E=B:y\"]";`: false,
	} {
		if got := crawlerRedirect([]byte(content)); got != want {
			t.Errorf("%q matched = %v, want %v", content, got, want)
		}
	}
}
