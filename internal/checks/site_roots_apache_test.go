package checks

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/platform"
)

type apacheRootsCase struct {
	name       string
	files      map[string]string
	wantRoots  []string
	wantIssues []string
}

// apacheSiteRootsFor writes files below a temporary directory, "@" standing
// for it in names and contents, extracts site roots from @/main.conf and
// formats the results with "@" restored.
func apacheSiteRootsFor(t *testing.T, root string, files map[string]string) (roots, issues []string) {
	t.Helper()
	at := func(s string) string { return strings.ReplaceAll(s, "@", root) }
	back := func(s string) string { return strings.ReplaceAll(s, root, "@") }
	for name, content := range files {
		p := at(name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(at(content)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cands, siteIssues := apacheSiteRoots(assembleApacheConfigFrom(auditWebConfigInput{}, at("@/main.conf")), nil)
	for _, c := range cands {
		s := c.Source
		if s.Family != platform.WSApache || s.Uses != siteSourceUses(s.Conditional) || len(s.Links) != 0 ||
			!filepath.IsAbs(c.Path) || filepath.Clean(c.Path) != c.Path {
			t.Errorf("candidate %+v: want an Apache source, uses matching its conditional status, no links and a clean absolute path", c)
		}
		cond := ""
		if s.Conditional {
			cond = " cond"
		}
		roots = append(roots, back(fmt.Sprintf("%s = %s %s %s:%d%s", c.Path, s.Kind, s.Path, s.File, s.Line, cond)))
	}
	for _, i := range siteIssues {
		if i.Source.Family != platform.WSApache || i.Remedy == "" {
			t.Errorf("issue %+v: want an Apache source and a remedy", i)
		}
		sev := "gap"
		if i.Severity == SiteIssueWarn {
			sev = "warn"
		}
		issues = append(issues, back(fmt.Sprintf("%s %s:%d %s %s: %s", sev, i.Source.File, i.Source.Line, i.Source.Kind, i.Path, i.Reason)))
	}
	return roots, issues
}

func runApacheRootsCases(t *testing.T, cases []apacheRootsCase, setup func(t *testing.T, root string)) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if setup != nil {
				setup(t, root)
			}
			roots, issues := apacheSiteRootsFor(t, root, tc.files)
			if !slices.Equal(roots, tc.wantRoots) {
				t.Errorf("roots:\n got %q\nwant %q", roots, tc.wantRoots)
			}
			if !slices.Equal(issues, tc.wantIssues) {
				t.Errorf("issues:\n got %q\nwant %q", issues, tc.wantIssues)
			}
		})
	}
}

func TestApacheSiteRootsDocumentRoot(t *testing.T) {
	runApacheRootsCases(t, []apacheRootsCase{
		{
			name:      "last unconditional value in the main server",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/a\nDocumentRoot @/b\n"},
			wantRoots: []string{"@/b = DocumentRoot @/b @/main.conf:2"},
		},
		{
			name: "vhosts inherit the main value",
			files: map[string]string{"@/main.conf": "DocumentRoot @/m\n<VirtualHost *:80>\nDocumentRoot @/v1\n</VirtualHost>\n" +
				"<VirtualHost *:8080>\n</VirtualHost>\n<VirtualHost *:81>\nServerName www.example.test\n</VirtualHost>\n"},
			wantRoots: []string{"@/m = DocumentRoot @/m @/main.conf:1", "@/v1 = DocumentRoot @/v1 @/main.conf:3"},
		},
		{
			name: "shared root on 80 and a conditional 443",
			files: map[string]string{"@/main.conf": "<VirtualHost *:80>\nDocumentRoot @/shop\n</VirtualHost>\n" +
				"<IfModule ssl_module>\n<VirtualHost *:443>\nDocumentRoot \"@/shop/\"\n</VirtualHost>\n</IfModule>\n"},
			wantRoots: []string{"@/shop = DocumentRoot @/shop @/main.conf:2", "@/shop = DocumentRoot @/shop/ @/main.conf:6 cond"},
		},
		{
			name:       "empty vhost without a main value",
			files:      map[string]string{"@/main.conf": "ServerName example.test\n<VirtualHost *:80>\n</VirtualHost>\n"},
			wantIssues: []string{"gap @/main.conf:2 DocumentRoot : virtual host has no DocumentRoot"},
		},
		{
			name:       "lone main server without a value",
			files:      map[string]string{"@/main.conf": "ServerName example.test\n"},
			wantIssues: []string{"gap @/main.conf:0 DocumentRoot : no DocumentRoot and no virtual hosts"},
		},
		{
			name: "a vhost in an early include uses the final ServerRoot",
			files: map[string]string{
				"@/main.conf":      "ServerRoot @/one\nInclude vhost.conf\nServerRoot @/two\n",
				"@/one/vhost.conf": "<VirtualHost *:80>\nDocumentRoot site\n</VirtualHost>\n",
			},
			wantRoots: []string{"@/two/site = DocumentRoot site @/one/vhost.conf:2"},
		},
		{
			name:      "an enclosing setting replaces all nested read-time choices",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/d\n<IfDefine Outer>\n<IfModule mod_ssl.c>\nDocumentRoot ${Ignored}\n</IfModule>\nDocumentRoot @/v\n</IfDefine>\n"},
			wantRoots: []string{"@/d = DocumentRoot @/d @/main.conf:1", "@/v = DocumentRoot @/v @/main.conf:6 cond"},
		},
		{
			name:      "relative value resolves against the final ServerRoot",
			files:     map[string]string{"@/main.conf": "DocumentRoot htdocs\nServerRoot @/srv\n"},
			wantRoots: []string{"@/srv/htdocs = DocumentRoot htdocs @/main.conf:1"},
		},
		{
			name:      "relative value resolves against the default ServerRoot",
			files:     map[string]string{"@/main.conf": "DocumentRoot ./htdocs/\n"},
			wantRoots: []string{"@/htdocs = DocumentRoot ./htdocs/ @/main.conf:1"},
		},
		{
			name: "conditional ServerRoot leaves relative values ambiguous",
			files: map[string]string{"@/main.conf": "<IfDefine Alt>\nServerRoot @/alt\n</IfDefine>\nDocumentRoot htdocs\n" +
				"<VirtualHost *:80>\nDocumentRoot site\n</VirtualHost>\n<VirtualHost *:81>\nDocumentRoot @/abs\n</VirtualHost>\n"},
			wantRoots: []string{"@/abs = DocumentRoot @/abs @/main.conf:9"},
			wantIssues: []string{
				"gap @/main.conf:2  @/alt: ServerRoot in a section",
				"gap @/main.conf:4 DocumentRoot htdocs: relative path with unknown ServerRoot",
				"gap @/main.conf:5 DocumentRoot site: relative path with unknown ServerRoot",
			},
		},
		{
			name: "variables stay unexpanded even with Define",
			files: map[string]string{"@/main.conf": "Define Site @/a\nDocumentRoot ${Site}\n<VirtualHost *:80>\nDocumentRoot ${Site}/v\n</VirtualHost>\n" +
				"<VirtualHost *:81>\n</VirtualHost>\n"},
			wantIssues: []string{
				"gap @/main.conf:2 DocumentRoot ${Site}: variable-dependent path",
				"gap @/main.conf:3 DocumentRoot ${Site}/v: variable-dependent path",
				"gap @/main.conf:6 DocumentRoot ${Site}: variable-dependent path",
			},
		},
		{
			name:       "malformed value",
			files:      map[string]string{"@/main.conf": "DocumentRoot @/a @/b\n"},
			wantIssues: []string{"gap @/main.conf:1 DocumentRoot : malformed directive"},
		},
		{
			name: "conditional possibilities keep the unconditional fallback",
			files: map[string]string{"@/main.conf": "<IfModule alt_module>\nDocumentRoot @/dead\n</IfModule>\nDocumentRoot @/a\n" +
				"<IfModule x_module>\nDocumentRoot @/b\n</IfModule>\n<IfDefine Y>\nDocumentRoot @/c\nDocumentRoot @/c2\n</IfDefine>\n"},
			wantRoots: []string{
				"@/a = DocumentRoot @/a @/main.conf:4",
				"@/b = DocumentRoot @/b @/main.conf:6 cond",
				"@/c2 = DocumentRoot @/c2 @/main.conf:10 cond",
			},
		},
		{
			name:       "a vhost inheriting a conditional-only main value",
			files:      map[string]string{"@/main.conf": "<IfModule x_module>\nDocumentRoot @/c\n</IfModule>\n<VirtualHost *:80>\n</VirtualHost>\n"},
			wantRoots:  []string{"@/c = DocumentRoot @/c @/main.conf:2 cond"},
			wantIssues: []string{"gap @/main.conf:4 DocumentRoot : virtual host has no DocumentRoot"},
		},
		{
			name:       "conditional-only main value without vhosts",
			files:      map[string]string{"@/main.conf": "<IfModule x_module>\nDocumentRoot @/c\n</IfModule>\n"},
			wantRoots:  []string{"@/c = DocumentRoot @/c @/main.conf:2 cond"},
			wantIssues: []string{"gap @/main.conf:0 DocumentRoot : no DocumentRoot and no virtual hosts"},
		},
		{
			name:       "conditional-only vhost value without a main fallback",
			files:      map[string]string{"@/main.conf": "<VirtualHost *:80>\n<IfModule x_module>\nDocumentRoot @/c\n</IfModule>\n</VirtualHost>\n"},
			wantRoots:  []string{"@/c = DocumentRoot @/c @/main.conf:3 cond"},
			wantIssues: []string{"gap @/main.conf:1 DocumentRoot : virtual host has no DocumentRoot"},
		},
		{
			name:      "conditional-only vhost value falls back to the main value",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/m\n<VirtualHost *:80>\n<IfModule x_module>\nDocumentRoot @/c\n</IfModule>\n</VirtualHost>\n"},
			wantRoots: []string{"@/m = DocumentRoot @/m @/main.conf:1", "@/c = DocumentRoot @/c @/main.conf:4 cond"},
		},
		{
			name: "include expansion order decides the last value",
			files: map[string]string{
				"@/main.conf":     "DocumentRoot @/a\nInclude @/conf.d/*.conf\n",
				"@/conf.d/b.conf": "DocumentRoot @/b\n",
				"@/conf.d/c.conf": "<VirtualHost *:80>\nDocumentRoot @/c\n</VirtualHost>\n",
			},
			wantRoots: []string{"@/b = DocumentRoot @/b @/conf.d/b.conf:1", "@/c = DocumentRoot @/c @/conf.d/c.conf:2"},
		},
		{
			name: "a later main value overrides an included one",
			files: map[string]string{
				"@/main.conf":     "Include @/conf.d/*.conf\nDocumentRoot @/a\n",
				"@/conf.d/b.conf": "DocumentRoot @/b\n",
			},
			wantRoots: []string{"@/a = DocumentRoot @/a @/main.conf:2"},
		},
		{
			name:      "a value in a lost scope is scan evidence only and replaces nothing",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/m\n<VirtualHost *:80\nDocumentRoot @/v\n</VirtualHost>\n"},
			wantRoots: []string{"@/m = DocumentRoot @/m @/main.conf:1", "@/v = DocumentRoot @/v @/main.conf:3 cond"},
			wantIssues: []string{
				"gap @/main.conf:2  : malformed container tag",
				"gap @/main.conf:4  : mismatched container",
			},
		},
		{
			// The lost section lasts to the end of its file; a later value
			// in the including file must not replace what it held.
			name: "a later value does not replace one in a lost scope",
			files: map[string]string{
				"@/main.conf": "Include @/bad.conf\nDocumentRoot @/m\n",
				"@/bad.conf":  "<VirtualHost *:80\nDocumentRoot @/v\n",
			},
			wantRoots:  []string{"@/m = DocumentRoot @/m @/main.conf:2", "@/v = DocumentRoot @/v @/bad.conf:2 cond"},
			wantIssues: []string{"gap @/bad.conf:1  : malformed container tag"},
		},
		{
			name: "a failed include keeps independent roots",
			files: map[string]string{
				"@/main.conf": "DocumentRoot @/m\nInclude @/missing.conf\n<VirtualHost *:80>\nDocumentRoot @/v\n</VirtualHost>\n",
			},
			wantRoots:  []string{"@/m = DocumentRoot @/m @/main.conf:1", "@/v = DocumentRoot @/v @/main.conf:4"},
			wantIssues: []string{"gap @/main.conf:2  @/missing.conf: unreadable: open @/missing.conf: no such file or directory"},
		},
	}, nil)
}

// mod_vhost_alias builds one directory per host name or address, so none of
// these names a site, and an ordinary DocumentRoot beside them still does.
func TestApacheSiteRootsVirtualTemplates(t *testing.T) {
	const reason = ": per-host path template"
	runApacheRootsCases(t, []apacheRootsCase{
		{
			name: "every directive, in the main server and in a virtual host",
			files: map[string]string{"@/main.conf": "DocumentRoot @/m\nVirtualDocumentRoot @/hosts/%0/docs\nVirtualScriptAlias @/hosts/%0/cgi\n" +
				"<VirtualHost *:80>\nDocumentRoot @/v\nvirtualdocumentrootip @/ip/%4\nVirtualScriptAliasIP \"@/ip/%4/my cgi\"\n</VirtualHost>\n"},
			wantRoots: []string{"@/m = DocumentRoot @/m @/main.conf:1", "@/v = DocumentRoot @/v @/main.conf:5"},
			wantIssues: []string{
				"gap @/main.conf:2 VirtualDocumentRoot @/hosts/%0/docs" + reason,
				"gap @/main.conf:3 VirtualScriptAlias @/hosts/%0/cgi" + reason,
				"gap @/main.conf:6 VirtualDocumentRootIP @/ip/%4" + reason,
				"gap @/main.conf:7 VirtualScriptAliasIP @/ip/%4/my cgi" + reason,
			},
		},
		{
			name: "none adds nothing and replaces an earlier template",
			files: map[string]string{"@/main.conf": "DocumentRoot @/m\nVirtualDocumentRoot @/hosts/%0\nVirtualDocumentRootIP None\nVirtualScriptAlias none\n" +
				"<VirtualHost *:80>\nVirtualDocumentRoot none\n</VirtualHost>\n"},
			wantRoots: []string{"@/m = DocumentRoot @/m @/main.conf:1"},
		},
		{
			name:       "the last value of a scope wins and documents and scripts are separate",
			files:      map[string]string{"@/main.conf": "DocumentRoot @/m\nVirtualDocumentRoot @/old/%0\nVirtualScriptAlias @/cgi/%0\nVirtualDocumentRootIP @/new/%1\n"},
			wantRoots:  []string{"@/m = DocumentRoot @/m @/main.conf:1"},
			wantIssues: []string{"gap @/main.conf:4 VirtualDocumentRootIP @/new/%1" + reason, "gap @/main.conf:3 VirtualScriptAlias @/cgi/%0" + reason},
		},
		{
			name: "conditional values stay possible beside the unconditional one",
			files: map[string]string{"@/main.conf": "DocumentRoot @/m\n<IfModule early>\nVirtualDocumentRoot @/early/%0\n</IfModule>\nVirtualDocumentRoot none\n" +
				"<IfModule vhost_alias_module>\nVirtualDocumentRoot @/late/%0\n</IfModule>\n"},
			wantRoots:  []string{"@/m = DocumentRoot @/m @/main.conf:1"},
			wantIssues: []string{"gap @/main.conf:7 VirtualDocumentRoot @/late/%0" + reason},
		},
		{
			name: "variables and malformed values",
			files: map[string]string{"@/main.conf": "DocumentRoot @/m\nVirtualDocumentRoot ${Base}/%0\nVirtualScriptAlias @/a @/b\n" +
				"<VirtualHost *:80>\nVirtualDocumentRoot hosts/%0\nVirtualScriptAlias ${\n</VirtualHost>\n"},
			wantRoots: []string{"@/m = DocumentRoot @/m @/main.conf:1"},
			wantIssues: []string{
				"gap @/main.conf:2 VirtualDocumentRoot ${Base}/%0" + reason,
				"gap @/main.conf:3 VirtualScriptAlias : malformed directive",
				"gap @/main.conf:5 VirtualDocumentRoot hosts/%0: malformed directive",
				"gap @/main.conf:6 VirtualScriptAlias ${: malformed variable reference",
			},
		},
	}, nil)
}

// Only a literal directory before the variable is kept: without a known
// ServerRoot a relative path names none.
func TestApacheVariableRootPrefixes(t *testing.T) {
	for conf, want := range map[string][]string{
		"DocumentRoot /srv/a/${X}/web\n":                                 {"/srv/a"},
		"DocumentRoot ${X}/srv/a\n":                                      nil,
		"DocumentRoot /${X}\n":                                           nil,
		"ServerRoot /etc/h\nDocumentRoot a/b${X}\n":                      {"/etc/h/a"},
		"ServerRoot ${R}\nDocumentRoot a/b/${X}\n":                       nil,
		"DocumentRoot /srv/a/${X}\n<VirtualHost *:80>\n</VirtualHost>\n": {"/srv/a"},
		"DocumentRoot /srv/a/${X}\nDocumentRoot /srv/b\n":                nil,
		"VirtualDocumentRoot /srv/a/%%%0/x\n":                            {"/srv/a"},
		"VirtualDocumentRoot /srv/%%/${X}/%0\n":                          {"/srv/%"},
		"VirtualDocumentRoot /srv/all\n":                                 {"/srv/all"},
		"VirtualScriptAlias /srv/a/%0\nAliasMatch ^/(x) /srv/b/$1\n":     nil,
	} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "main.conf"), []byte(conf), 0o644); err != nil {
			t.Fatal(err)
		}
		r := &siteRootsResolver{}
		apacheSiteRoots(assembleApacheConfigFrom(auditWebConfigInput{}, filepath.Join(root, "main.conf")), r)
		if !slices.Equal(r.variable, want) || len(r.refused) != 0 {
			t.Errorf("%q: prefixes %q refused %q, want %q", conf, r.variable, r.refused, want)
		}
	}
}

func TestApacheSiteRootsAliases(t *testing.T) {
	runApacheRootsCases(t, []apacheRootsCase{
		{
			name: "every filesystem target",
			files: map[string]string{"@/main.conf": "Alias /a @/x\nAlias /b \"@/my files/\"\nAlias /a2 @/x\nScriptAlias /cgi-bin/ \\\n    @/cgi/\n" +
				"<Location /s>\nAlias @/single\n</Location>\n<IfModule alias_module>\nAlias /icons/ @/icons/\n</IfModule>\n" +
				"<VirtualHost *:80>\nDocumentRoot @/v\nalias /va @/va\n</VirtualHost>\nAliasMatch \"^/k(.*)\" \"@/const\"\nScriptAliasMatch ^/run @/run\n"},
			wantRoots: []string{
				"@/v = DocumentRoot @/v @/main.conf:13",
				"@/x = Alias @/x @/main.conf:1",
				"@/my files = Alias @/my files/ @/main.conf:2",
				"@/x = Alias @/x @/main.conf:3",
				"@/cgi = ScriptAlias @/cgi/ @/main.conf:4",
				"@/single = Alias @/single @/main.conf:7",
				"@/icons = Alias @/icons/ @/main.conf:10 cond",
				"@/va = Alias @/va @/main.conf:14",
				"@/const = AliasMatch @/const @/main.conf:16",
				"@/run = ScriptAliasMatch @/run @/main.conf:17",
			},
		},
		{
			name:       "single argument aliases are expressions, ordinary aliases are literal",
			files:      map[string]string{"@/main.conf": "DocumentRoot @/d\n<LocationMatch ^/(.*)>\nAlias @/site/$1\nScriptAlias @/cgi/$0\n</LocationMatch>\nAlias /fixed @/fixed/$1\nAlias /literal @/fixed/%{name}\n"},
			wantRoots:  []string{"@/d = DocumentRoot @/d @/main.conf:1", "@/fixed/$1 = Alias @/fixed/$1 @/main.conf:6", "@/fixed/%{name} = Alias @/fixed/%{name} @/main.conf:7"},
			wantIssues: []string{"gap @/main.conf:3 Alias @/site/$1: expression-dependent path", "gap @/main.conf:4 ScriptAlias @/cgi/$0: expression-dependent path"},
		},
		{
			name: "unsupported targets keep valid siblings",
			files: map[string]string{"@/main.conf": "DocumentRoot @/d\nDefine Base @/x\nAlias /v ${Base}/y\nAlias /r relative/dir\n" +
				"AliasMatch ^/b(.*) @/x$1\nScriptAliasMatch ^/e(.*) @/x\\$1\n<Location /e>\nAlias \"@/%{HTTP_HOST}\"\n</Location>\n" +
				"Alias @/lonely\nAlias /ok @/ok\nScriptAlias /m\n"},
			wantRoots: []string{"@/d = DocumentRoot @/d @/main.conf:1", "@/ok = Alias @/ok @/main.conf:11"},
			wantIssues: []string{
				"gap @/main.conf:3 Alias ${Base}/y: variable-dependent path",
				"gap @/main.conf:4 Alias relative/dir: relative path",
				"gap @/main.conf:5 AliasMatch @/x$1: target depends on the matched URL",
				`gap @/main.conf:6 ScriptAliasMatch @/x\\$1: unsupported backslash escape`,
				"gap @/main.conf:8 Alias @/%{HTTP_HOST}: expression-dependent path",
				"gap @/main.conf:10 Alias : malformed directive",
				"gap @/main.conf:12 ScriptAlias : malformed directive",
			},
		},
	}, nil)
}

// userDirHomes models local accounts below @/home. Every fixture directory
// belongs to the test user, so accounts that should match the owner carry
// that UID and dave carries another one.
func userDirHomes(accounts ...string) func(t *testing.T, root string) {
	return func(t *testing.T, root string) {
		t.Helper()
		me := uint32(os.Getuid())
		for _, dir := range []string{"home/alice/public_html", "home/alice/www", "home/bob/public_html", "home/eve", "srv/carol/public_html", "home/dave/public_html"} {
			if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		all := map[string]platform.SiteAccount{
			"alice": {Name: "alice", UID: me, Home: root + "/home/alice"},
			"bob":   {Name: "bob", UID: me, Home: root + "/home/bob/"},
			"eve":   {Name: "eve", UID: me, Home: root + "/home/eve"},
			"carol": {Name: "carol", UID: me, Home: root + "/srv/carol"},
			"dave":  {Name: "dave", UID: me + 1, Home: root + "/home/dave"},
			"ghost": {Name: "ghost", UID: me, Home: root + "/home/ghost"},
		}
		var list []platform.SiteAccount
		for _, name := range accounts {
			list = append(list, all[name])
		}
		prevAccounts, prevBases := siteAccounts, accountHomeRoots
		t.Cleanup(func() { siteAccounts, accountHomeRoots = prevAccounts, prevBases })
		siteAccounts = func() ([]platform.SiteAccount, error) { return list, nil }
		accountHomeRoots = func() []string { return []string{root + "/home"} }
	}
}

func TestApacheSiteRootsUserDir(t *testing.T) {
	runApacheRootsCases(t, []apacheRootsCase{
		{
			name:      "no UserDir means no mapping",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/d\n"},
			wantRoots: []string{"@/d = DocumentRoot @/d @/main.conf:1"},
		},
		{
			name:  "first existing literal alternative per user",
			files: map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir www public_html\n"},
			wantRoots: []string{
				"@/d = DocumentRoot @/d @/main.conf:1",
				"@/home/alice/www = UserDir www @/main.conf:2",
				"@/home/bob/public_html = UserDir public_html @/main.conf:2",
			},
		},
		{
			name:  "global disable keeps enabled users and named disables win",
			files: map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir public_html\nUserDir disabled bob\nUserDir disabled\nUserDir enabled alice bob\n"},
			wantRoots: []string{
				"@/d = DocumentRoot @/d @/main.conf:1",
				"@/home/alice/public_html = UserDir public_html @/main.conf:2",
			},
		},
		{
			name:  "a conditional disable cannot hide a mapping",
			files: map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir public_html\n<IfDefine NoUsers>\nUserDir disabled\nUserDir disabled alice\n</IfDefine>\n"},
			wantRoots: []string{
				"@/d = DocumentRoot @/d @/main.conf:1",
				"@/home/alice/public_html = UserDir public_html @/main.conf:2",
				"@/home/bob/public_html = UserDir public_html @/main.conf:2",
			},
		},
		{
			name:  "a conditional enable is scan evidence only",
			files: map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir public_html\nUserDir disabled\n<IfModule userdir_module>\nUserDir enabled bob\n</IfModule>\n"},
			wantRoots: []string{
				"@/d = DocumentRoot @/d @/main.conf:1",
				"@/home/bob/public_html = UserDir public_html @/main.conf:2 cond",
			},
		},
		{
			name:  "a conditional global enable and directory",
			files: map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir disabled\n<IfDefine Users>\nUserDir enabled\nUserDir www\n</IfDefine>\n"},
			wantRoots: []string{
				"@/d = DocumentRoot @/d @/main.conf:1",
				"@/home/alice/www = UserDir www @/main.conf:5 cond",
			},
		},
		{
			name: "a vhost inherits a conditional global enable",
			files: map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir disabled\n<IfDefine Users>\nUserDir enabled\n</IfDefine>\n" +
				"<VirtualHost *:80>\nDocumentRoot @/v\nUserDir www\n</VirtualHost>\n"},
			wantRoots: []string{
				"@/d = DocumentRoot @/d @/main.conf:1",
				"@/v = DocumentRoot @/v @/main.conf:7",
				"@/home/alice/www = UserDir www @/main.conf:8 cond",
			},
		},
		{
			// Only the two hosts with local UserDir directives invoke
			// mod_userdir's merge hook.
			name: "main settings then vhost overrides",
			files: map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir public_html\nUserDir disabled alice\n" +
				"<VirtualHost *:80>\nDocumentRoot @/v\n</VirtualHost>\n" +
				"<VirtualHost *:81>\nDocumentRoot @/w\nUserDir www\nUserDir disabled\nUserDir enabled alice\n</VirtualHost>\n" +
				"<VirtualHost *:82>\nDocumentRoot @/z\nUserDir disabled\n</VirtualHost>\n"},
			wantRoots: []string{
				"@/d = DocumentRoot @/d @/main.conf:1",
				"@/v = DocumentRoot @/v @/main.conf:5",
				"@/w = DocumentRoot @/w @/main.conf:8",
				"@/z = DocumentRoot @/z @/main.conf:14",
				"@/home/bob/public_html = UserDir public_html @/main.conf:2",
				"@/home/alice/www = UserDir www @/main.conf:9",
			},
		},
		{
			// Settings inside a conditional virtual host hold whenever it
			// exists; its mappings stay scan evidence only.
			name: "a conditional vhost honours its own settings",
			files: map[string]string{"@/main.conf": "DocumentRoot @/d\n<IfModule ssl_module>\n<VirtualHost *:443>\nDocumentRoot @/s\n" +
				"UserDir public_html\nUserDir disabled alice\n</VirtualHost>\n</IfModule>\n"},
			wantRoots: []string{
				"@/d = DocumentRoot @/d @/main.conf:1",
				"@/s = DocumentRoot @/s @/main.conf:4 cond",
				"@/home/bob/public_html = UserDir public_html @/main.conf:5 cond",
			},
		},
		{
			name: "a conditional vhost without settings inherits the whole main configuration",
			files: map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir public_html\nUserDir disabled alice\n" +
				"<IfModule ssl_module>\n<VirtualHost *:443>\nDocumentRoot @/s\n</VirtualHost>\n</IfModule>\n"},
			wantRoots: []string{
				"@/d = DocumentRoot @/d @/main.conf:1",
				"@/s = DocumentRoot @/s @/main.conf:6 cond",
				"@/home/bob/public_html = UserDir public_html @/main.conf:2",
				"@/home/bob/public_html = UserDir public_html @/main.conf:2 cond",
			},
		},
		{
			name:      "named lists match like Apache tables and retain registered spelling",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir public_html\nUserDir disabled\nUserDir enabled ALICE Bob\nUserDir disabled BOB\n"},
			wantRoots: []string{"@/d = DocumentRoot @/d @/main.conf:1", "@/home/alice/public_html = UserDir public_html @/main.conf:2"},
		},
		{
			name:      "a global enable and an explicitly disabled user need no directory",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir enabled\nUserDir enabled alice\nUserDir disabled alice\n"},
			wantRoots: []string{"@/d = DocumentRoot @/d @/main.conf:1"},
		},
		{
			name:      "only a conditional local setting can drop the inherited named disable",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir www\nUserDir disabled alice\n<VirtualHost *:80>\n<IfDefine Users>\nUserDir enabled\n</IfDefine>\n</VirtualHost>\n"},
			wantRoots: []string{"@/d = DocumentRoot @/d @/main.conf:1", "@/home/alice/www = UserDir www @/main.conf:2 cond"},
		},
		{
			name:      "an explicit vhost setting drops the inherited named disable",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir www\nUserDir disabled alice\n<VirtualHost *:80>\nUserDir enabled\n</VirtualHost>\n"},
			wantRoots: []string{"@/d = DocumentRoot @/d @/main.conf:1", "@/home/alice/www = UserDir www @/main.conf:2"},
		},
		{
			name:       "named enable after a global disable still needs a directory",
			files:      map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir disabled\nUserDir enabled alice\n<VirtualHost *:80>\nUserDir enabled\n</VirtualHost>\n"},
			wantRoots:  []string{"@/d = DocumentRoot @/d @/main.conf:1"},
			wantIssues: []string{"gap @/main.conf:3 UserDir : enabled without a directory name"},
		},
		{
			name:       "only the named enable needs a directory",
			files:      map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir enabled\nUserDir enabled alice\n<VirtualHost *:80>\nUserDir enabled\n</VirtualHost>\n"},
			wantRoots:  []string{"@/d = DocumentRoot @/d @/main.conf:1"},
			wantIssues: []string{"gap @/main.conf:3 UserDir : enabled without a directory name"},
		},
		{
			name:  "unsupported alternatives keep valid siblings",
			files: map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir public_html ../escape /srv/*/www http://www.example.test/~* /var/web sub/*/x a/../b \"\"\n"},
			wantRoots: []string{
				"@/d = DocumentRoot @/d @/main.conf:1",
				"@/home/alice/public_html = UserDir public_html @/main.conf:2",
				"@/home/bob/public_html = UserDir public_html @/main.conf:2",
			},
			wantIssues: []string{
				"gap @/main.conf:2 UserDir ../escape: parent traversal",
				"gap @/main.conf:2 UserDir /srv/*/www: template",
				"gap @/main.conf:2 UserDir http://www.example.test/~*: redirect",
				"gap @/main.conf:2 UserDir /var/web: absolute path template",
				"gap @/main.conf:2 UserDir sub/*/x: template",
				"gap @/main.conf:2 UserDir a/../b: parent traversal",
				"gap @/main.conf:2 UserDir : empty directory name",
			},
		},
		{
			name:       "an alternative after an unsupported one is uncertain",
			files:      map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir /var/web www\n"},
			wantRoots:  []string{"@/d = DocumentRoot @/d @/main.conf:1", "@/home/alice/www = UserDir www @/main.conf:2 cond"},
			wantIssues: []string{"gap @/main.conf:2 UserDir /var/web: absolute path template"},
		},
		{
			name:      "a nested global enable is superseded by an enclosing disable",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir www\nUserDir disabled\n<IfDefine Outer>\n<IfDefine Inner>\nUserDir enabled\n</IfDefine>\nUserDir disabled\n</IfDefine>\n"},
			wantRoots: []string{"@/d = DocumentRoot @/d @/main.conf:1"},
		},
		{
			name:       "a variable alternative preserves literal siblings and replacement order",
			files:      map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir public_html\nUserDir www ${Other} public_html\n"},
			wantRoots:  []string{"@/d = DocumentRoot @/d @/main.conf:1", "@/home/alice/www = UserDir www @/main.conf:3", "@/home/bob/public_html = UserDir public_html @/main.conf:3 cond"},
			wantIssues: []string{"gap @/main.conf:3 UserDir ${Other}: variable-dependent path"},
		},
		{
			name:       "variables stay unexpanded",
			files:      map[string]string{"@/main.conf": "DocumentRoot @/d\nDefine Dir public_html\nUserDir ${Dir}\n"},
			wantRoots:  []string{"@/d = DocumentRoot @/d @/main.conf:1"},
			wantIssues: []string{"gap @/main.conf:3 UserDir ${Dir}: variable-dependent path"},
		},
		{
			name:       "enabled users must be eligible accounts",
			files:      map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir public_html\nUserDir disabled\nUserDir enabled alice root\n"},
			wantRoots:  []string{"@/d = DocumentRoot @/d @/main.conf:1", "@/home/alice/public_html = UserDir public_html @/main.conf:2"},
			wantIssues: []string{"gap @/main.conf:4 UserDir root: enabled user is not an eligible local account"},
		},
	}, userDirHomes("alice", "bob", "eve"))

	runApacheRootsCases(t, []apacheRootsCase{
		{
			name:      "homes outside bases or with another owner are gaps",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir public_html\n"},
			wantRoots: []string{"@/d = DocumentRoot @/d @/main.conf:1", "@/home/alice/public_html = UserDir public_html @/main.conf:2"},
			wantIssues: []string{
				"gap @/main.conf:2 UserDir @/srv/carol: home outside account bases",
				"gap @/main.conf:2 UserDir @/home/dave: home not owned by the account",
			},
		},
		{
			name:      "disabled users are skipped",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir public_html\nUserDir disabled carol dave\n"},
			wantRoots: []string{"@/d = DocumentRoot @/d @/main.conf:1", "@/home/alice/public_html = UserDir public_html @/main.conf:2"},
		},
	}, userDirHomes("alice", "carol", "dave", "ghost"))

	runApacheRootsCases(t, []apacheRootsCase{
		{
			// apr_stat fails the same way for the web server worker, so
			// mod_userdir moves to the next alternative. A tenant link
			// must not make discovery incomplete.
			name:      "a looping per-user folder is absent",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir loop public_html\n"},
			wantRoots: []string{"@/d = DocumentRoot @/d @/main.conf:1", "@/home/alice/public_html = UserDir public_html @/main.conf:2", "@/home/eve/public_html = UserDir public_html @/main.conf:2"},
		},
		{
			name:      "a per-user folder whose link names too long a path is absent",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir long public_html\n"},
			wantRoots: []string{"@/d = DocumentRoot @/d @/main.conf:1", "@/home/alice/public_html = UserDir public_html @/main.conf:2", "@/home/eve/public_html = UserDir public_html @/main.conf:2"},
		},
	}, func(t *testing.T, root string) {
		userDirHomes("alice", "eve")(t, root)
		if err := os.Mkdir(filepath.Join(root, "home/eve/public_html"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("loop", filepath.Join(root, "home/eve/loop")); err != nil {
			t.Fatal(err)
		}
		// One component longer than NAME_MAX fails resolution.
		if err := os.Symlink(strings.Repeat("n", 300), filepath.Join(root, "home/eve/long")); err != nil {
			t.Fatal(err)
		}
	})

	runApacheRootsCases(t, []apacheRootsCase{
		{
			// root and the web server worker can see a denied folder
			// differently, so it may be the one served: the alternatives
			// after it are scan evidence only.
			name:       "a denied per-user folder is a gap",
			files:      map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir denied public_html\n"},
			wantRoots:  []string{"@/d = DocumentRoot @/d @/main.conf:1", "@/home/alice/public_html = UserDir public_html @/main.conf:2 cond"},
			wantIssues: []string{"gap @/main.conf:2 UserDir @/home/alice/denied: per-user folder unreadable"},
		},
	}, func(t *testing.T, root string) {
		userDirHomes("alice")(t, root)
		// root reads through DAC denials, so the denial is injected.
		prev := userDirStat
		t.Cleanup(func() { userDirStat = prev })
		userDirStat = func(path string) (os.FileInfo, error) {
			if filepath.Base(path) == "denied" {
				return nil, &os.PathError{Op: "stat", Path: path, Err: syscall.EACCES}
			}
			return os.Stat(path)
		}
	})

	runApacheRootsCases(t, []apacheRootsCase{
		{
			name:       "failed account enumeration",
			files:      map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir public_html\n"},
			wantRoots:  []string{"@/d = DocumentRoot @/d @/main.conf:1"},
			wantIssues: []string{"gap @/main.conf:2 UserDir : account enumeration failed: read local accounts: denied"},
		},
	}, func(t *testing.T, root string) {
		userDirHomes()(t, root)
		siteAccounts = func() ([]platform.SiteAccount, error) { return nil, errors.New("read local accounts: denied") }
	})
}

// An issue never carries the raw directive line or arguments other than
// the affected one, and escapes control bytes in what it does carry.
func TestApacheSiteRootsIssueText(t *testing.T) {
	lines := []apacheConfigLine{
		{File: "/etc/apache2/a\x1b.conf", Line: 1, Text: "Alias /secret-url-token \"rel\x1bdir\""},
		{File: "/etc/apache2/a\x1b.conf", Line: 2, Text: "DocumentRoot /var/www/site"},
	}
	_, issues := apacheSiteRoots(apacheAssembly{File: "/etc/apache2/a\x1b.conf", Lines: lines, ServerRoot: "/etc/apache2"}, nil)
	if len(issues) != 1 {
		t.Fatalf("issues = %+v, want one", issues)
	}
	got := fmt.Sprintf("%+v", issues[0])
	if strings.Contains(got, "secret-url-token") || strings.Contains(got, "\x1b") ||
		issues[0].Path != `rel\x1bdir` || issues[0].Source.File != `/etc/apache2/a\x1b.conf` {
		t.Fatalf("issue = %s", got)
	}
}

func TestApacheUserDirHomeAndFolderTypes(t *testing.T) {
	runApacheRootsCases(t, []apacheRootsCase{
		{
			name:      "a non-directory shadows the next alternative but is not a site root",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir file public_html\n"},
			wantRoots: []string{"@/d = DocumentRoot @/d @/main.conf:1"},
		},
		{
			name:      "a trailing slash requires a directory before selecting an alternative",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir file/ public_html\n"},
			wantRoots: []string{"@/d = DocumentRoot @/d @/main.conf:1", "@/home/alice/public_html = UserDir public_html @/main.conf:2"},
		},
	}, func(t *testing.T, root string) {
		userDirHomes("alice", "ghost")(t, root)
		if err := os.Symlink("ghost", filepath.Join(root, "home/ghost")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "home/alice/file"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	})
}

type userDirCountingOS struct {
	OS
	lookups int
}

func (fs *userDirCountingOS) Lstat(path string) (os.FileInfo, error) {
	fs.lookups++
	return fs.OS.Lstat(path)
}

func TestApacheUserDirLookupsPerSnapshot(t *testing.T) {
	root := t.TempDir()
	userDirHomes("alice", "bob")(t, root)
	prev := userDirStat
	fs := &userDirCountingOS{OS: osFS}
	t.Cleanup(func() { userDirStat = prev; SetOS(fs.OS) })
	SetOS(fs)
	stats := 0
	userDirStat = func(path string) (os.FileInfo, error) {
		stats++
		return os.Stat(path)
	}
	files := map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir www public_html\n" +
		strings.Repeat("<VirtualHost *:80>\nUserDir enabled\n</VirtualHost>\n", 100) +
		"<IfDefine More>\n<VirtualHost *:81>\n</VirtualHost>\n</IfDefine>\n"}
	for pass := 1; pass <= 2; pass++ {
		roots, issues := apacheSiteRootsFor(t, root, files)
		want := []string{"@/d = DocumentRoot @/d @/main.conf:1",
			"@/home/alice/www = UserDir www @/main.conf:2", "@/home/bob/public_html = UserDir public_html @/main.conf:2",
			"@/home/alice/www = UserDir www @/main.conf:2 cond", "@/home/bob/public_html = UserDir public_html @/main.conf:2 cond"}
		if !slices.Equal(roots, want) || len(issues) != 0 {
			t.Fatalf("roots %q, issues %q, want %q without issues", roots, issues, want)
		}
		if stats != pass*3 || fs.lookups != pass*2 {
			t.Fatalf("pass %d: %d folder and %d home lookups, want 3 and 2 per snapshot", pass, stats, fs.lookups)
		}
	}
}

func TestApacheUserDirUntrustedHomes(t *testing.T) {
	runApacheRootsCases(t, []apacheRootsCase{
		{
			name:      "a linked home and a parent component cannot establish ownership",
			files:     map[string]string{"@/main.conf": "DocumentRoot @/d\nUserDir public_html\n"},
			wantRoots: []string{"@/d = DocumentRoot @/d @/main.conf:1"},
			wantIssues: []string{
				"gap @/main.conf:2 UserDir @/home/ghost: home not owned by the account",
				"gap @/main.conf:2 UserDir @/home/link/../alice: home outside account bases",
			},
		},
	}, func(t *testing.T, root string) {
		userDirHomes("ghost", "alice")(t, root)
		accounts, err := siteAccounts()
		if err != nil {
			t.Fatal(err)
		}
		accounts[1].Home = root + "/home/link/../alice"
		for link, target := range map[string]string{"ghost": "alice", "link": "../srv/carol"} {
			if err := os.Symlink(target, filepath.Join(root, "home", link)); err != nil {
				t.Fatal(err)
			}
		}
	})
}
