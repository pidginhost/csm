package checks

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/platform"
)

const loader = "https://loader.example.tk/a.js"

func TestInjectedLoaderIsFoundWhereverTheTagNamesIt(t *testing.T) {
	for name, content := range map[string]string{
		"data-src after src":      `<script src="` + loader + `" data-src="https://www.google.com/a.js"></script>`,
		"data-src before src":     `<script data-src="https://www.google.com/a.js" src="` + loader + `"></script>`,
		"second src ignored":      `<script src="` + loader + `" src="https://www.google.com/a.js"></script>`,
		"bracket in a value":      `<script data-x="a>b" src="` + loader + `"></script>`,
		"entity in the address":   `<script src="https&#58;//loader.example.tk/a.js"></script>`,
		"line break in address":   "<script src=\"ht\ntps://loader.example.tk/a.js\"></script>",
		"space before address":    `<script src=" ` + loader + `"></script>`,
		"backslashes":             `<script src="https:\\loader.example.tk\a.js"></script>`,
		"tag that never ends":     `<script src="` + loader + `" data-src="https://www.google.com/a.js"`,
		"stored slashes":          `<script src='https:\/\/loader.example.tk\/a.js' data-src='https:\/\/www.google.com\/a.js'></script>`,
		"inside another value":    `<script a="><script src=` + loader + `></script>`,
		"trusted name as user":    `<script src="https://www.google.com:x@loader.example.tk/a.js"></script>`,
		"trusted name in a query": `<script src="https://loader.example.tk?.google.com/a.js"></script>`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := extractMaliciousScriptURL(content); !strings.Contains(got, "loader.example.tk") {
				t.Errorf("option: found %q", got)
			}
			if !hasMaliciousExternalScriptInPost(content) {
				t.Error("post: not found")
			}
		})
	}
}

func TestTrustedLoadersAreNotFlagged(t *testing.T) {
	for _, content := range []string{
		`<script src="https://www.google.com/a.js" data-src="https://cdn.jquery.com/b.js"></script>`,
		`<script async src="https://www.google.com:443/a.js?x=src=//loader.example.tk"></script>`,
		`<script data-x="a>b">var x = 1;</script><img src="http://old.example.com/a.png">`,
	} {
		if got := extractMaliciousScriptURL(content); got != "" {
			t.Errorf("%s: found %q", content, got)
		}
	}
}

func TestLoaderWithATrustedDataSrcIsRemoved(t *testing.T) {
	keep := `<script src="https://www.google.com/a.js"></script>`
	bad := `<script src="` + loader + `" data-src="https://www.google.com/b.js"></script>`
	if got := removeMaliciousScripts(keep + bad); got != keep {
		t.Errorf("standalone: %q", got)
	}
	if got := removeMaliciousScripts(keep + "</style>" + bad + "<style>"); got != keep {
		t.Errorf("style break: %q", got)
	}
}

func TestNewScriptHostsIncludeEverySrc(t *testing.T) {
	got := externalScriptHosts(`<script src="https://one.example.com/a.js" data-src="https://two.example.com/b.js"></script>`)
	slices.Sort(got)
	if !slices.Equal(got, []string{"one.example.com", "two.example.com"}) {
		t.Errorf("hosts %q", got)
	}
}

func TestFilesContainerIsReadAsApacheDoes(t *testing.T) {
	for name, tc := range map[string]struct {
		open    string
		runs    []string
		inert   []string
		finding bool
	}{
		"wildcard extension": {`<Files "evil.*">`, []string{"evil.jpg"}, nil, true},
		"wildcard name":      {`<Files "logo*">`, []string{"logo.png", "logo"}, nil, true},
		"everything":         {`<Files *>`, []string{"a.jpg"}, nil, true},
		"class in extension": {`<Files "a.[jg]pg">`, []string{"a.jpg"}, nil, true},
		"php and a tail":     {`<Files "*.php*">`, []string{"a.php.jpg"}, nil, true},
		"regex":              {`<Files ~ "\.jpg$">`, []string{"a.jpg"}, []string{"a.png"}, true},
		"regex by name":      {`<Files ~ "^logo">`, []string{"logo.png"}, nil, true},
		"quoted tilde":       {`<Files "~" '\.jpg$'>`, []string{"a.jpg"}, []string{"a.png"}, true},
		"unclosed regex":     {`<Files ~ "\.jpg$>`, []string{"a.jpg"}, nil, true},
		"plain extension":    {`<Files "*.inc">`, []string{"a.inc"}, []string{"a.jpg"}, true},
		"exact name":         {`<Files "logo.png">`, []string{"logo.png"}, []string{"a.png"}, true},
		"regex for php":      {`<Files ~ "\.php$">`, nil, []string{"a.jpg"}, false},
		"wildcard for php":   {`<Files "*.php">`, nil, []string{"a.jpg"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			body := tc.open + "\nSetHandler application/x-httpd-php\n</Files>\n"
			overlay := phpHandlerOverlay{}.mergeHtaccess([]byte(body))
			for _, file := range tc.runs {
				if !overlay.executes(file) {
					t.Errorf("%s runs as PHP but is not scanned", file)
				}
			}
			for _, file := range tc.inert {
				if overlay.executes(file) {
					t.Errorf("%s does not run as PHP", file)
				}
			}
			findings, _ := auditHtaccessLegacyContent("/home/alice/public_html/.htaccess", []byte(body), nil, nil)
			if (len(findings) > 0) != tc.finding {
				t.Errorf("findings %+v", findings)
			}
		})
	}
}

func TestSpamRedirectHostIsReadPastVariables(t *testing.T) {
	for target, want := range map[string]bool{
		`https://spam.example.tk%{REQUEST_URI}`:             true,
		`https://spam.example.tk$1`:                         true,
		`https://spam.example.tk:443%{REQUEST_URI}`:         true,
		`https://spam.example.tk%{REQUEST_URI}.example.com`: true,
		`https://%{HTTP_HOST}.example.tk/$1`:                true,
		`https://$1.example.tk/`:                            true,
		`https://a.b%1.example.tk/`:                         true,
		`https://spam\.example\.tk/`:                        true,
		`https://www.example.com@spam.example.tk/`:          true,
		`https://spam.example.tk./`:                         true,
		`"https://spam.example.tk/$1"`:                      true,
		`https://www.example.com%{REQUEST_URI}`:             false,
		`https://%{HTTP_HOST}%{REQUEST_URI}`:                false,
		`https://www.%{HTTP_HOST}/$1`:                       false,
		`https://www.example.com/a.tk`:                      false,
		`https://www.example.com?a=b.tk`:                    false,
	} {
		if got := len(detectSpamRedirect([]byte("RewriteRule ^(.*)$ "+target+" [L,R=302]\n"), "")) > 0; got != want {
			t.Errorf("%s: flagged %v", target, got)
		}
	}
}

func TestErrorDocumentHostIsReadPastVariables(t *testing.T) {
	const path = "/home/acmegroup/public_html/.htaccess"
	for target, want := range map[string]bool{
		`https://www.acmegroup.example%{REQUEST_URI}`:  false,
		`https://acmegroup.tk%{REQUEST_URI}`:           true,
		`https://192.0.2.7%{REQUEST_URI}`:              true,
		`https://acmegroup.example$1.other.example.tk`: true,
		`"https://acmegroup.tk/"`:                      true,
	} {
		if got := len(detectErrorDocumentHijack([]byte("ErrorDocument 404 "+target+"\n"), path)) > 0; got != want {
			t.Errorf("%s: flagged %v", target, got)
		}
	}
}

// Every flagged line answers with a redirect to the named host on Apache 2.4.
func TestRedirectSchemeIsReadAsApacheDoes(t *testing.T) {
	for line, want := range map[string]bool{
		`RewriteRule ^ h\ttps://spam.example.tk/ [R=302,L]`:                      true,
		`RewriteRule ^ \h\t\t\p\s\:\/\/spam.example.tk/ [R=302,L]`:               true,
		`RewriteRule ^ https:\/\/spam.example.tk/ [R=302,L]`:                     true,
		`RewriteRule ^ %{REQUEST_SCHEME}://spam.example.tk/ [R=302,L]`:           true,
		`RewriteRule ^ "%{REQUEST_SCHEME}://spam.example.tk/" [R=302,L]`:         true,
		`RewriteRule ^ %{REQUEST_SCHEME}s://spam.example.tk/ [R=302,L]`:          true,
		`RewriteRule ^ h%{ENV:none}ttps://spam.example.tk/ [R=302,L]`:            true,
		`RewriteRule ^ %{ENV:a/b}https://spam.example.tk/ [R=302,L]`:             true,
		`RewriteRule ^ ${none:%{HTTP_HOST}}https://spam.example.tk/ [R=302,L]`:   true,
		`RewriteRule ^ %{ENV:a{b}c}https://spam.example.tk/ [R=302,L]`:           true,
		`RewriteRule ^(p)age h$2ttps://spam.example.tk/ [R=302,L]`:               true,
		`RewriteRule ^ http:/%{ENV:none}/spam.example.tk/ [R=302,L]`:             true,
		`RewriteRule ^ %{REQUEST_SCHEME}:%{ENV:none}//spam.example.tk/ [R=302]`:  true,
		`Redirect 302 "%{REQUEST_SCHEME}://spam.example.tk/"`:                    true,
		`Redirect %{REQUEST_SCHEME}://spam.example.tk/`:                          true,
		`Redirect 302 / "https://spam.example.tk/`:                               true,
		`Redirect "/page"https://spam.example.tk/`:                               true,
		`RedirectMatch 302 ^ h\ttps://spam.example.tk/`:                          true,
		`RedirectMatch 302 ^ "h\\ttps://spam.example.tk/"`:                       true,
		`RedirectMatch 302 ^/(p)age h$2ttps://spam.example.tk/`:                  true,
		`RewriteRule ^ %{REQUEST_SCHEME}://%{HTTP_HOST}/new [R=301,L]`:           false,
		`RewriteRule ^ %{REQUEST_SCHEME}://www.example.com%{REQUEST_URI} [R]`:    false,
		`RewriteRule ^ http%{ENV:protossl}://www.%{HTTP_HOST}%{REQUEST_URI} [L]`: false,
		`RewriteRule ^(.*)$ index.php?u=%{REQUEST_SCHEME}://a.example.tk/ [L]`:   false,
		`RewriteRule ^ /go/%{REQUEST_SCHEME}://a.example.tk/ [L]`:                false,
		`RewriteRule ^(.*)$ %{DOCUMENT_ROOT}/cache/$1 [L]`:                       false,
		`RedirectMatch 301 ^/old/(.*)\.tk$ /new/$1`:                              false,
	} {
		if got := len(detectSpamRedirect([]byte(line+"\n"), "")) > 0; got != want {
			t.Errorf("%s: flagged %v", line, got)
		}
	}
}

func TestErrorDocumentArgumentsAreReadAsApacheDoes(t *testing.T) {
	const path = "/home/acmegroup/public_html/.htaccess"
	for line, want := range map[string]bool{
		`ErrorDocument "404" https://spam.example.tk/`:           true,
		`ErrorDocument '404' "https://spam.example.tk/"`:         true,
		`ErrorDocument "404"https://spam.example.tk/`:            true,
		`"ErrorDocument" "404" https://spam.example.tk/`:         true,
		`ErrorDocument " 404" https://spam.example.tk/`:          true,
		`ErrorDocument +404 https://spam.example.tk/`:            true,
		`ErrorDocument 404\ https://spam.example.tk/`:            true,
		`ErrorDocument 404 "https://spam.example.tk/`:            true,
		`ErrorDocument 404 https:\/\/spam.example.tk/`:           true,
		`ErrorDocument 404 https:%{ENV:none}//spam.example.tk/`:  true,
		`ErrorDocument "404" /errors/404.html`:                   false,
		`ErrorDocument "404" https://www.acmegroup.example/404`:  false,
		`ErrorDocument "404" "See https://spam.example.tk/"`:     false,
		`ErrorDocument 404 %{REQUEST_SCHEME}://spam.example.tk/`: false,
		`# ErrorDocument "404" https://spam.example.tk/`:         false,
		`ErrorDocument "404"`:                                    false,
		`Header set X-Note "ErrorDocument 404 https://a.b.tk/"`:  false,
	} {
		if got := len(detectErrorDocumentHijack([]byte(line+"\n"), path)) > 0; got != want {
			t.Errorf("%s: flagged %v", line, got)
		}
	}
}

func TestTitleEndTagForms(t *testing.T) {
	for _, end := range []string{"</title>", "</title >", "</title\n>", "</title/>", "</title x='y'>"} {
		if got := extractTitle("<title>sign </titlex> in" + end + "<p>rest</p></title>"); got != "sign </titlex> in" {
			t.Errorf("%q: title %q", end, got)
		}
	}
}

// A folder name can end in a line break, and what follows it in the path must
// not become a known file of its own.
func TestIndexKeepsLineBreaksInNames(t *testing.T) {
	const planted = "/home/alice/public_html/wp-content/uploads/shell.php"
	want := []string{
		"/home/alice/public_html/wp-content/uploads/a\n" + planted,
		"/home/alice/public_html/wp-content/uploads/b.php\r",
		"/home/alice/public_html/wp-content/uploads/\"c\\n\xff.php",
		"/home/alice/public_html/wp-content/uploads/d.php",
	}
	path := filepath.Join(t.TempDir(), "index")
	if err := writeIndex(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := loadIndex(path)
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("index %q, err = %v", got, err)
	}
	if slices.Contains(got, planted) {
		t.Error("the planted path counts as known")
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.HasSuffix(string(data), "\n"+want[3]+"\n") {
		t.Errorf("an ordinary path is no longer stored as is: %q, err = %v", data, err)
	}
}

func TestModsecSwitchIsNotAPath(t *testing.T) {
	for name, tc := range map[string]struct {
		server platform.WebServer
		config string
		want   bool
	}{
		"apache log path":        {platform.WSApache, "CustomLog /var/log/mod_security2.log common", false},
		"apache include":         {platform.WSApache, "IncludeOptional conf.d/mod_security2.conf", false},
		"apache condition":       {platform.WSApache, "<IfModule security2_module>\nSecDataDir /var/cache/modsecurity\n</IfModule>", false},
		"apache negation":        {platform.WSApache, "<IfModule !mod_security2.c>\nServerTokens Prod\n</IfModule>", false},
		"apache other module":    {platform.WSApache, "LoadModule status_module modules/mod_status.so", false},
		"apache module":          {platform.WSApache, "  loadmodule security2_module /usr/lib/apache2/modules/mod_security2.so", true},
		"apache quoted module":   {platform.WSApache, `LoadModule "security2_module" "modules/mod_security2.so"`, true},
		"apache split line":      {platform.WSApache, "LoadModule \\\n security2_module modules/mod_security2.so", true},
		"apache split comment":   {platform.WSApache, "# off \\\nLoadModule security2_module modules/mod_security2.so", false},
		"apache tab":             {platform.WSApache, "SecRuleEngine\tOn", true},
		"apache after long line": {platform.WSApache, "# " + strings.Repeat("x", 70<<10) + "\nSecRuleEngine On", true},
		"nginx after long line":  {platform.WSNginx, "# " + strings.Repeat("x", 70<<10) + "\nmodsecurity on;", true},
		"litespeed XML comment":  {platform.WSLiteSpeed, "<!-- disabled\n<modsecurity>1</modsecurity>\n-->", false},
		"litespeed condition":    {platform.WSLiteSpeed, "<IfModule mod_security>", false},
		"litespeed path":         {platform.WSLiteSpeed, "<fileName>/var/log/mod_security/audit.log</fileName>", false},
		"litespeed file":         {platform.WSLiteSpeed, "<fileName>modsecurity.conf</fileName>", false},
		"litespeed comment":      {platform.WSLiteSpeed, "# module mod_security {", false},
		"litespeed module":       {platform.WSLiteSpeed, "module mod_security {", true},
		"litespeed enable":       {platform.WSLiteSpeed, "<enableModSecurity>1</enableModSecurity>", true},
		"litespeed element":      {platform.WSLiteSpeed, "<modsecurity>1</modsecurity>", true},
	} {
		if got := modsecEnabledInConfig(platform.Info{WebServer: tc.server}, tc.config); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Debian loads the module from a .load file, and cPanel numbers its own
// module files.
func TestModsecIsDetectedFromItsModuleFile(t *testing.T) {
	for _, file := range []string{"mods-enabled/security2.load", "conf.modules.d/800-mod_security2.conf"} {
		dir := t.TempDir()
		path := filepath.Join(dir, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("LoadModule security2_module modules/mod_security2.so\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if !modsecDetected(platform.Info{WebServer: platform.WSApache, ApacheConfigDir: dir}, func(err error) {}) {
			t.Errorf("%s: not detected", file)
		}
	}
}

func TestScriptSourcesInStoredFragments(t *testing.T) {
	for name, tag := range map[string]string{
		"cross-scheme without slashes": `<script src="http:loader.example.tk/a.js"></script>`,
		"cross-scheme with one slash":  `<script src="https:/loader.example.tk/a.js"></script>`,
		"mixed slashes":                `<script src="https:\/loader.example.tk/a.js"></script>`,
		"punctuation in user":          `<script src="https://www.google.com'@loader.example.tk/a.js"></script>`,
		"space in user":                `<script src="https:// @loader.example.tk/a.js"></script>`,
		"leading control":              `<script src="&#1;https://loader.example.tk/a.js"></script>`,
		"after unrelated markup":       `<textarea><script data-x=">" src="https&#58;//loader.example.tk/a.js"></script>`,
		"adjacent fragment":            `<script data-src=//www.google.com/<script/src=//loader.example.tk/a.js></script>`,
		"long broken prefix":           strings.Repeat(`<script a="`, 50001) + `<script src="https&#58;//loader.example.tk/a.js"></script>`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := extractMaliciousScriptURL(tag); !strings.Contains(got, "loader.example.tk") || !hasMaliciousExternalScriptInPost(tag) {
				t.Errorf("missing loader, got %.120q", got)
			}
		})
	}
}

func TestScriptRemovalUsesCompleteLiteralTags(t *testing.T) {
	keep := `<script src="https://www.google.com/x"></script>`
	for _, tag := range []string{
		`<script data-x="a>b" src="` + loader + `"></script>`,
		`<script src="https&#58;//loader.example.tk/a.js"></script>`,
		`<script src=" ` + loader + `"></script>`,
	} {
		for _, bad := range []string{tag, "</style>" + tag + "<style>"} {
			if got := removeMaliciousScripts(keep + bad); got != keep {
				t.Errorf("got %q, want %q", got, keep)
			}
		}
	}
	escaped := `<script src='https:\/\/loader.example.tk\/a.js' data-src='https://www.google.com/x'></script>`
	if got := removeMaliciousScripts(escaped); got != escaped {
		t.Errorf("rewrote escaped markup: %q", got)
	}
}

func TestApacheFilePatternsWithVariableExtensions(t *testing.T) {
	for _, tc := range []struct {
		open, file string
		want       bool
	}{
		{`<Files ~ "\.[jg]pg$">`, "a.jpg", true},
		{`<FilesMatch "\.[jg]pg$">`, "a.jpg", true},
		{`<Files ~ "\.jpe?g$">`, "a.jpeg", true},
		{`<Files ~ "\.php">`, "a.php.png", true},
		{`<Files ~ "\.(jpg|p[nd]g)$">`, "a.png", true},
		{`<Files ~ "\.jpg$>`, "a.txt", false},
		{`<Files ~ "\.php$>`, "a.txt", false},
		{`<Files "a.jpg>`, "a.jpg", true},
	} {
		closeTag := "</Files>"
		if strings.HasPrefix(tc.open, "<FilesMatch") {
			closeTag = "</FilesMatch>"
		}
		body := []byte(tc.open + "\nSetHandler application/x-httpd-php\n" + closeTag + "\n")
		if got := parsePHPHandlerDirectives(body).executes(tc.file); got != tc.want {
			t.Errorf("%s on %s: got %t", tc.open, tc.file, got)
		}
		findings, _ := auditHtaccessLegacyContent("/home/alice/public_html/.htaccess", body, nil, nil)
		if want := !strings.Contains(tc.open, `\.php`); (len(findings) != 0) != want {
			t.Errorf("%s: findings %v", tc.open, findings)
		}
	}
}

func TestApacheVersionedPHPFiles(t *testing.T) {
	body := []byte(`<FilesMatch "\.(php[0-9]?|phtml)$">
    SetHandler application/x-httpd-php
</FilesMatch>`)
	overlay := phpHandlerOverlay{}.mergeHtaccess(body)
	for _, file := range []string{"a.php", "a.php0", "a.php1", "a.php9", "a.phtml"} {
		if !overlay.executes(file) {
			t.Errorf("missing %s", file)
		}
	}
	if overlay.executes("a.php99") || overlay.executes("a.php.jpg") || overlay.executes("a.png") {
		t.Error("versioned PHP pattern matched unrelated files")
	}
	if findings, _ := auditHtaccessLegacyContent("/home/alice/public_html/.htaccess", body, nil, nil); len(findings) != 0 {
		t.Errorf("standard PHP handler flagged: %v", findings)
	}
}

func TestApachePHPPatternRequiresAnActiveSuffix(t *testing.T) {
	for _, tc := range []struct{ pattern, file string }{
		{`[\.php[57]$`, "logo7"},
		{`\.[\.php[57]$`, "a.p"},
		{`[[:digit:](]|\.php[57]$`, "logo7"},
		{`[](]|\.php[57]$`, "logo]"},
		{`\Q(\E|\.php[57]$`, "logo("},
		{`(?x)^logo#\.php$`, "logo"},
		{`^logo(*ACCEPT)\.php[57]$`, "logo"},
		{`\.php[--9]$`, "a.php-"},
		{`\.php\D$`, "a.phps"},
	} {
		body := []byte(`<FilesMatch "` + tc.pattern + "\">\nSetHandler application/x-httpd-php\n</FilesMatch>\n")
		if !parsePHPHandlerDirectives(body).executes(tc.file) {
			t.Errorf("%s: missed %q", tc.pattern, tc.file)
		}
		findings, spans := auditHtaccessLegacyContent("/home/alice/public_html/.htaccess", body, nil, nil)
		if len(findings) != 1 || !strings.Contains(findings[0].Message, "handler remap") || len(spans) != 1 {
			t.Errorf("%s: expected one handler remap and removal span, got %v, %v", tc.pattern, findings, spans)
		}
	}
}

func TestApacheVersionedPHPWithOtherExtensions(t *testing.T) {
	for _, tc := range []struct {
		version, ext string
		remaps       int
	}{
		{`php[0-9]?`, "pht", 0},
		{`php[0-9]?`, "jpg", 1},
		{`php[39]?`, "pht", 0},
		{`PHP\d?`, "pht", 0},
	} {
		body := []byte(`<FilesMatch "\.(` + tc.version + "|" + tc.ext + `)$">
SetHandler application/x-httpd-php
</FilesMatch>`)
		overlay := phpHandlerOverlay{}.mergeHtaccess(body)
		if !overlay.executes("a.php9") || !overlay.executes("a."+tc.ext) || overlay.executes("a.png") || overlay.executes("a.php99") {
			t.Errorf("%s: expected only single-digit PHP and the named extensions", body)
		}
		findings, spans := auditHtaccessLegacyContent("/home/alice/public_html/.htaccess", body, nil, nil)
		if len(findings) != tc.remaps || len(spans) != tc.remaps {
			t.Errorf("%s: unexpected findings %v, spans %v", body, findings, spans)
		}
	}
}

func TestPHPNameScopeInheritance(t *testing.T) {
	merge := func(parent phpHandlerOverlay, pattern string) phpHandlerOverlay {
		return parent.mergeHtaccess([]byte(`<Files ~ "` + pattern + "\">\nForceType application/x-httpd-php\n</Files>\n"))
	}
	parent := merge(phpHandlerOverlay{}, `\.php[09]?$`)
	child := merge(parent, `\.php\d*$`)
	loose := merge(child, `\.phtml`)
	if !parent.executes("a.php9") || parent.executes("a.php90") || !child.executes("a.php90") || child.executes("a.phtml.jpg") {
		t.Error("versioned PHP patterns leaked across directory scopes")
	}
	if !loose.executes("a.phtml.jpg") || !merge(loose, `\.php[09]?$`).executes("a.phtml.jpg") {
		t.Error("a narrower mapping discarded the inherited unanchored pattern")
	}
}

// Sites select their PHP version with many spellings of the same pattern.
// None of them is a remap, but a loose one also reaches "a.php.jpg".
func TestPatternsThatNameOnlyPHPAreNotRemaps(t *testing.T) {
	for _, pattern := range []string{
		`\.php[345]?$`, `\.php[0-9]*$`, `\.php\d*$`, `\.php(5|7)?$`, `\.php74$`, `\.(php|php[3-8]|phtml)$`,
		`(\.php|\.phtml)$`, `(?i:\.php)$`, `\.(?i:php|phtml)$`, `^index\.php[57]$`, `\.php[57]$|\.phtml$`,
		`\.php`, `\.(php|phtml)`, `(?i)^index\.PHP[345]?$`, `^[[:alpha:]|]+\.php[57]$`,
		`^[(?x]+\.php[57]$`, `^[(*]+\.php[57]$`, `^\(*index\.php[57]$`, `^\\\\Example\.php[57]$`,
	} {
		body := []byte(`<FilesMatch "` + pattern + "\">\nSetHandler application/x-httpd-php\n</FilesMatch>\n")
		if findings, _ := auditHtaccessLegacyContent("/home/alice/public_html/.htaccess", body, nil, nil); len(findings) != 0 {
			t.Errorf("%s: %v", pattern, findings)
		}
		overlay := phpHandlerOverlay{}.mergeHtaccess(body)
		if overlay.executes("a.png") {
			t.Errorf("%s: every file counts as PHP", pattern)
		}
		if strings.HasSuffix(pattern, ")") || strings.HasSuffix(pattern, "p") {
			if !overlay.executes("a.php.jpg") {
				t.Errorf("%s: a.php.jpg runs as PHP but is not scanned", pattern)
			}
		} else if strings.Contains(pattern, `\d*`) && !overlay.executes("a.php74") {
			t.Errorf("%s: a.php74 runs as PHP but is not scanned", pattern)
		}
	}
	for _, pattern := range []string{`^(?!wp-).*\.php$`, `^(index|admin)\.php[57]$`, `(?i)\.php[57]$`} {
		body := []byte(`<FilesMatch "` + pattern + "\">\nSetHandler application/x-httpd-php\n</FilesMatch>\n")
		if findings, _ := auditHtaccessLegacyContent("/home/alice/public_html/.htaccess", body, nil, nil); len(findings) != 0 {
			t.Errorf("%s: %v", pattern, findings)
		}
	}
	// Each of these runs a.jpg as PHP: what follows .jpg is a comment or is
	// never reached.
	for _, pattern := range []string{
		`(?x)\.jpg$#\.php`, `(?x)\.jpg$#\.php$`, `(?x)\.jpg$#\.php[57]$`, `(?x)\.jpg$#\.inc$`, `(?ix)\.jpg$#\.php$`,
		`\.jpg(?#\.(php)`, `\.jpg(?#\.(php)$`, `\.jpg(*ACCEPT)\.php$`, `(?x)\.jpg$#|\.php$`,
		`[\E][]|\.jpg$|x]\.php$`, `[^\E][]|\.jpg$|x]\.php$`, `\.jpg$|\c\.php$`,
	} {
		body := []byte(`<FilesMatch "` + pattern + "\">\nSetHandler application/x-httpd-php\n</FilesMatch>\n")
		if findings, _ := auditHtaccessLegacyContent("/home/alice/public_html/.htaccess", body, nil, nil); len(findings) == 0 {
			t.Errorf("%s: the remap is not reported", pattern)
		}
		if !(phpHandlerOverlay{}).mergeHtaccess(body).executes("a.jpg") {
			t.Errorf("%s: a.jpg runs as PHP but is not scanned", pattern)
		}
	}
	for _, pattern := range []string{`\.php\.jpg$`, `\.(php|jpg)$`, `\.php[a-z]$`, `\.php|logo`, `\.(php[57]|inc)$`, `\.php[57]$|\.jpg$`} {
		body := []byte(`<FilesMatch "` + pattern + "\">\nSetHandler application/x-httpd-php\n</FilesMatch>\n")
		if findings, _ := auditHtaccessLegacyContent("/home/alice/public_html/.htaccess", body, nil, nil); len(findings) == 0 {
			t.Errorf("%s: the remap is not reported", pattern)
		}
	}
}

// Hidden text and unreadable classes cannot establish a filename restriction.
func TestUnreadablePatternIsNotTargeted(t *testing.T) {
	for _, pattern := range []string{
		`^(a|.*)\.php$`, `^(a[\Qb\E]|.*)\.php$`, `^(a[\cA]|.*)\.php$`, `^(a[\E][]|.*|x])\.php$`,
		`^(a\Q(\E|.*)\.php$`, `^(a(?#()|.*)\.php$`, `^(a\c(|.*)\.php$`, `^(a[b|.*)\.php$`,
		`^(?x:.*)\.php$`, `^(?ix:.*)\.php$`, `(?#comment)\.php$`, `^(*ACCEPT)\.php$`,
		`^(a[)]|.*)\.php$`, `^[]a]*.*\.php$`, `^[[:alpha:]b]*.*\.php$`,
	} {
		if filesMatchPatternIsTargeted(pattern) {
			t.Errorf("%s counts as targeted", pattern)
		}
	}
	for _, pattern := range []string{`^(index|admin)\.php$`, `^wp-[a-z]+\.php$`, `^(wp-[(?x]|admin)\.php$`} {
		if !filesMatchPatternIsTargeted(pattern) {
			t.Errorf("%s does not count as targeted", pattern)
		}
	}
}

func TestFilesMatchShieldUsesApacheEscapes(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		want    int
	}{
		{`^(?x:.*)\.php$`, 1},
		{`^(a\\Q(\\E|.*)\.php$`, 1},
		{`^(a\\(|.*)\.php$`, 1},
		{`^(a\\(|admin)\.php$`, 0},
	} {
		body := []byte(`  <FilesMatch "` + tc.pattern + "\">\nRequire all granted\n</FilesMatch>\n")
		if got := detectFilesMatchShield(body, ""); len(got) != tc.want {
			t.Errorf("%s: expected %d shield findings, got %v", tc.pattern, tc.want, got)
		}
	}
}

func TestUnreadableFilesMatchScansAll(t *testing.T) {
	for _, pattern := range []string{`\.php$|[broken`, `^a[\E]\.php$`, `^(?x:.*)\.php$`, `^a\Qb\E\.php$`} {
		body := []byte(`<FilesMatch "` + pattern + "\">\nSetHandler application/x-httpd-php\n</FilesMatch>\n")
		if !parsePHPHandlerDirectives(body).scanAll {
			t.Errorf("%s: expected every file to be scanned", pattern)
		}
	}
}

func TestAddressWithoutAHostIsNoLoader(t *testing.T) {
	for _, address := range []string{"https:// /a.js", "// /a.js"} {
		if got := extractMaliciousScriptURL(`<script src="` + address + `"></script>`); got != "" {
			t.Errorf("%s: found %q", address, got)
		}
	}
	// A browser accepts a space in the user part and loads from the host.
	for _, address := range []string{"https:// @loader.example.tk/a.js", "// @loader.example.tk/a.js", "https&#58;// @loader.example.tk/a.js", "https://a b@loader.example.tk/a.js"} {
		if tag := `<script src="` + address + `"></script>`; extractMaliciousScriptURL(tag) == "" || !hasMaliciousExternalScriptInPost(tag) {
			t.Errorf("%s: missed", address)
		}
	}
}

func TestLoaderThatCannotBeRemovedStaysReported(t *testing.T) {
	value := `<script src="` + loader + `" data-src="https://www.google.com/a.js">window.x = 1</script>`
	if cleaned, refusal := cleanOptionValue("widget_text", value); refusal == "" {
		t.Errorf("cleaned to %q", cleaned)
	}
	if !optionInjectionRemains("widget_text", value) {
		t.Error("the loader is no longer reported")
	}
}

func TestApacheRedirectQuoting(t *testing.T) {
	for _, rule := range []string{
		`RewriteRule ^test$ https://user'foo@spam.example.tk/x [R=302,L]`,
		`RewriteRule ^test$ "https://user'foo@spam.example.tk/x" [R=302,L]`,
		`RewriteRule "^test( bar)?$" "https://spam.example.tk" [R=302,L]`,
	} {
		if got := detectSpamRedirect([]byte(rule), ""); len(got) != 1 {
			t.Errorf("missed %s", rule)
		}
	}
	if got := detectErrorDocumentHijack([]byte(`ErrorDocument 404 "https://acmegroup.example'foo@spam.example.tk/x"`), "/home/acmegroup/public_html/.htaccess"); len(got) != 1 {
		t.Error("missed external error document")
	}
}

func TestTitleRequiresCompleteHTMLEndTag(t *testing.T) {
	for _, body := range []string{"before</title\v>after", "before</title\x85>after"} {
		if got := extractTitle("<title>" + body + "</title>"); got != body {
			t.Errorf("got %q, want %q", got, body)
		}
	}
	if got := extractTitle("<title>login</title "); got != "" {
		t.Errorf("title with truncated end tag: %q", got)
	}
}

func TestIndexFormatAcrossVersions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "index")
	const ordinary = "/home/alice/a.php"
	const quoted = `"/home/alice/b.php"`
	if err := os.WriteFile(path, []byte(ordinary+"\n"+quoted+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := loadIndex(path); err != nil || !slices.Equal(got, []string{ordinary, quoted}) {
		t.Fatalf("changed legacy entries: %q, err %v", got, err)
	}
	if err := writeIndex(path, []string{ordinary, "/home/alice/a\n/home/alice/b.php"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Older readers split only at newlines and group by directory.
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 2 || !slices.Equal(groupEntriesByUploadDir(lines)["/home/alice"], []string{ordinary}) {
		t.Errorf("legacy reader sees %q", lines)
	}
}

func TestModsecApacheConfigLayouts(t *testing.T) {
	withMockCmd(t, &mockCmd{})
	for _, tc := range []struct {
		name, file string
		panel      platform.Panel
		server     platform.WebServer
	}{
		{"RHEL main", "conf/httpd.conf", platform.PanelNone, platform.WSApache},
		{"cPanel compatibility link", "conf.modules.d/800-mod_security2.conf", platform.PanelCPanel, platform.WSApache},
		{"cPanel LiteSpeed", "conf.modules.d/800-mod_security2.conf", platform.PanelCPanel, platform.WSLiteSpeed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, tc.file)
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("LoadModule security2_module modules/mod_security2.so\n"), 0644); err != nil {
				t.Fatal(err)
			}
			info := platform.Info{OS: platform.OSAlma, Panel: tc.panel, WebServer: tc.server, ApacheConfigDir: root}
			if tc.panel == platform.PanelCPanel && tc.server == platform.WSApache {
				conf := filepath.Join(root, "conf")
				if err := os.Mkdir(conf, 0755); err != nil {
					t.Fatal(err)
				}
				info.ApacheConfigDir = filepath.Join(t.TempDir(), "conf")
				if err := os.Symlink(conf, info.ApacheConfigDir); err != nil {
					t.Fatal(err)
				}
			}
			if !modsecDetected(info, nil) {
				t.Error("module not found")
			}
		})
	}
}
