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
		"litespeed path":         {platform.WSLiteSpeed, "<fileName>/var/log/mod_security/audit.log</fileName>", false},
		"litespeed file":         {platform.WSLiteSpeed, "<fileName>modsecurity.conf</fileName>", false},
		"litespeed comment":      {platform.WSLiteSpeed, "# module mod_security {", false},
		"litespeed module":       {platform.WSLiteSpeed, "module mod_security {", true},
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
