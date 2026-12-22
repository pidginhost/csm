package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/platform"
)

type nginxRootsCase struct {
	name       string
	prefix     string
	files      map[string]string
	wantRoots  []string
	wantIssues []string
}

// Only replace the directory marker, leaving named locations like @fallback intact.
func nginxSiteRootsFor(t *testing.T, root, prefix string, files map[string]string) (roots, issues []string) {
	t.Helper()
	at := func(s string) string { return strings.ReplaceAll(s, "@/", root+"/") }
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
	dirs, readerIssues := nginxDirectivesFrom(auditWebConfigInput{}, at("@/nginx.conf"))
	cands, siteIssues := nginxSiteRoots(dirs, readerIssues, at(prefix), nil)
	for _, c := range cands {
		s := c.Source
		if s.Family != platform.WSNginx || s.Uses != siteSourceUses(s.Conditional) || len(s.Links) != 0 ||
			!filepath.IsAbs(c.Path) || filepath.Clean(c.Path) != c.Path {
			t.Errorf("candidate %+v: want an nginx source, uses matching its conditional status, no links and a clean absolute path", c)
		}
		cond := ""
		if s.Conditional {
			cond = " cond"
		}
		roots = append(roots, back(fmt.Sprintf("%s = %s %s %s:%d%s", c.Path, s.Kind, s.Path, s.File, s.Line, cond)))
	}
	for _, i := range siteIssues {
		if i.Source.Family != platform.WSNginx || i.Remedy == "" {
			t.Errorf("issue %+v: want an nginx source and a remedy", i)
		}
		sev := "gap"
		if i.Severity == SiteIssueWarn {
			sev = "warn"
		}
		issues = append(issues, back(fmt.Sprintf("%s %s:%d %s %s: %s", sev, i.Source.File, i.Source.Line, i.Source.Kind, i.Path, i.Reason)))
	}
	return roots, issues
}

func runNginxRootsCases(t *testing.T, cases []nginxRootsCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			roots, issues := nginxSiteRootsFor(t, t.TempDir(), tc.prefix, tc.files)
			if !slices.Equal(roots, tc.wantRoots) {
				t.Errorf("roots:\n got %q\nwant %q", roots, tc.wantRoots)
			}
			if !slices.Equal(issues, tc.wantIssues) {
				t.Errorf("issues:\n got %q\nwant %q", issues, tc.wantIssues)
			}
		})
	}
}

func nginxMain(lines ...string) map[string]string {
	return map[string]string{"@/nginx.conf": strings.Join(lines, "\n") + "\n"}
}

func TestNginxSiteRootsEffective(t *testing.T) {
	runNginxRootsCases(t, []nginxRootsCase{
		{
			name:      "http root declared after the server",
			files:     nginxMain("http {", "server {", "listen 80;", "}", "root @/h;", "}"),
			wantRoots: []string{"@/h = root @/h @/nginx.conf:5"},
		},
		{
			name: "sibling servers keep their own roots",
			files: nginxMain("http {", "server {", "root @/a;", "}", "server {", "listen 81;", "}",
				"server {", "root @/b;", "}", "root @/h;", "}"),
			wantRoots: []string{"@/a = root @/a @/nginx.conf:3", "@/h = root @/h @/nginx.conf:11", "@/b = root @/b @/nginx.conf:9"},
		},
		{
			name: "an unused http default contributes nothing",
			files: nginxMain("http {", "root @/h;", "server {", "root @/s;", "location /x {", "}", "}",
				"server {", "location / {", "root @/l;", "}", "}", "}"),
			wantRoots: []string{"@/s = root @/s @/nginx.conf:4", "@/l = root @/l @/nginx.conf:10"},
		},
		{
			name: "nested and included locations",
			files: map[string]string{
				"@/nginx.conf":   "http {\nserver {\nroot @/s;\ninclude @/sites/*.conf;\n}\n}\n",
				"@/sites/a.conf": "location /x {\nroot @/x;\nlocation /x/y {\nalias @/y/;\n}\nlocation /x/z {\n}\n}\n",
			},
			wantRoots: []string{"@/s = root @/s @/nginx.conf:3", "@/x = root @/x @/sites/a.conf:2", "@/y = alias @/y/ @/sites/a.conf:4"},
		},
		{
			name:      "a root inside a location if is conditional",
			files:     nginxMain("http {", "server {", "root @/s;", "location /a {", "if ($http_x) {", "root @/i;", "}", "}", "}", "}"),
			wantRoots: []string{"@/s = root @/s @/nginx.conf:3", "@/i = root @/i @/nginx.conf:6 cond"},
		},
		{
			name: "stream, mail and unrelated blocks are ignored",
			files: nginxMain("events {", "}", "stream {", "server {", "root @/st;", "}", "}", "mail {", "server {", "root @/m;", "}", "}",
				"http {", "types {", "root @/t;", "}", "map $host $x {", "root @/map;", "}", "server {", "root @/w;", "}", "}"),
			wantRoots: []string{"@/w = root @/w @/nginx.conf:21"},
		},
		{
			name:      "an http root shared by two servers is one source",
			files:     nginxMain("http {", "root @/h;", "server {", "listen 80;", "}", "server {", "listen 81;", "}", "}"),
			wantRoots: []string{"@/h = root @/h @/nginx.conf:2"},
		},
		{
			name: "server file test reads the http root before location selection",
			files: nginxMain("http {", "root @/h;", "server {", "if (!-e ${document_root}$uri) { return 404; }",
				"location / { root @/l; }", "}", "}"),
			wantRoots: []string{"@/l = root @/l @/nginx.conf:5", "@/h = root @/h @/nginx.conf:2"},
		},
		{
			name:   "location file test runs before its conditional root takes effect",
			prefix: "@/p",
			files: nginxMain("http {", "server {", "location / {", "if (-d $request_filename) { root @/dir; return 403; }",
				"return 404;", "}", "}", "}"),
			wantRoots: []string{"@/dir = root @/dir @/nginx.conf:4 cond", "@/p/html = root html @/nginx.conf:2"},
		},
	})
}

func TestNginxSiteRootsMappings(t *testing.T) {
	runNginxRootsCases(t, []nginxRootsCase{
		{
			name: "directory and single-file aliases keep the declared path",
			files: nginxMain("http {", "server {", "root @/s;", "location /d/ {", "alias @/d/;", "}",
				"location = /robots.txt {", "alias @/files/robots.txt;", "}", "}", "}"),
			wantRoots: []string{"@/s = root @/s @/nginx.conf:3", "@/d = alias @/d/ @/nginx.conf:5",
				"@/files/robots.txt = alias @/files/robots.txt @/nginx.conf:8"},
		},
		{
			name:       "conflicting mappings in one block",
			files:      nginxMain("http {", "root @/h;", "server {", "root @/a;", "root @/b;", "location /c {", "root @/c;", "alias @/c2/;", "}", "}", "}"),
			wantIssues: []string{"gap @/nginx.conf:5 root @/b: conflicting mappings", "gap @/nginx.conf:8 alias @/c2/: conflicting mappings"},
		},
		{
			name: "unsupported mapping contexts",
			files: nginxMain("http {", "root @/h;", "server {", "alias @/sa/;", "if ($x) {", "root @/si;", "}", "location /l {",
				"if ($y) {", "alias @/li/;", "}", "limit_except GET {", "root @/le;", "}", "}", "}", "}"),
			wantIssues: []string{"gap @/nginx.conf:4 alias @/sa/: unsupported mapping context", "gap @/nginx.conf:6 root @/si: unsupported mapping context",
				"gap @/nginx.conf:10 alias @/li/: unsupported mapping context", "gap @/nginx.conf:13 root @/le: unsupported mapping context"},
		},
		{
			name:       "an alias in http leaves its servers unresolved",
			prefix:     "@/p",
			files:      nginxMain("http {", "alias @/ha/;", "server {", "listen 80;", "}", "}"),
			wantIssues: []string{"gap @/nginx.conf:2 alias @/ha/: unsupported mapping context"},
		},
		{
			name:       "a variable root does not fall back to http",
			files:      nginxMain("http {", "root @/h;", "server {", "root @/sites/$host;", "}", "}"),
			wantIssues: []string{"gap @/nginx.conf:4 root @/sites/$host: variable-dependent path"},
		},
		{
			name:       "a regex substitution in an alias",
			files:      nginxMain("http {", "server {", "root @/s;", "location ~ ^/u/([a-z]+)/(.*)$ {", "alias @/home/$1/www/$2;", "}", "}", "}"),
			wantRoots:  []string{"@/s = root @/s @/nginx.conf:3"},
			wantIssues: []string{"gap @/nginx.conf:5 alias @/home/$1/www/$2: target depends on the matched URL"},
		},
		{
			name: "an invalid override does not inherit",
			files: nginxMain("http {", "root @/h;", "server {", "location / {", "root;", "}", "}",
				"server {", "root @/a @/b;", "}", "}"),
			wantIssues: []string{"gap @/nginx.conf:5 root : malformed directive", "gap @/nginx.conf:9 root : malformed directive"},
		},
		{
			name:       "block mappings cannot select a root",
			files:      nginxMain("http {", "root @/h;", "server {", "root @/a {}", "location / {", "alias @/b {}", "}", "}", "}"),
			wantIssues: []string{"gap @/nginx.conf:4 root : malformed directive", "gap @/nginx.conf:6 alias : malformed directive"},
		},
		{
			name:       "a named location cannot have an alias",
			files:      nginxMain("http {", "server {", "root @/s;", "location @fallback {", "alias @/files/;", "}", "}", "}"),
			wantRoots:  []string{"@/s = root @/s @/nginx.conf:3"},
			wantIssues: []string{"gap @/nginx.conf:5 alias @/files/: unsupported mapping context"},
		},
		{
			name:       "cleaning through a possible link cannot authorize a different directory",
			prefix:     "@/p",
			files:      nginxMain("http {", "server {", "root @/link/../www;", "location /a {", "alias link/../assets/;", "}", "}", "}"),
			wantIssues: []string{"gap @/nginx.conf:3 root @/link/../www: parent traversal", "gap @/nginx.conf:5 alias link/../assets/: parent traversal"},
		},
	})
}

func TestNginxSiteRootsConditionalIssue(t *testing.T) {
	dirs, ok := parseNginxDirectives("http { server { root /www; location / { if ($host) { root; } } } }", "nginx.conf")
	if !ok {
		t.Fatal("parse failed")
	}
	_, issues := nginxSiteRoots(dirs, nil, "", nil)
	if len(issues) != 1 || !issues[0].Source.Conditional || issues[0].Reason != "malformed directive" {
		t.Fatalf("want one conditional malformed directive, got %+v", issues)
	}
}

func TestNginxSiteRootsPrefix(t *testing.T) {
	relative := nginxMain("http {", "server {", "root www;", "location /a/ {", "alias assets/;", "}", "}", "}")
	runNginxRootsCases(t, []nginxRootsCase{
		{
			name:      "an uncovered server uses html below the prefix",
			prefix:    "@/p",
			files:     nginxMain("http {", "server {", "listen 80;", "}", "}"),
			wantRoots: []string{"@/p/html = root html @/nginx.conf:2"},
		},
		{
			name:       "an uncovered server without a prefix",
			files:      nginxMain("http {", "server {", "listen 80;", "}", "}"),
			wantIssues: []string{"gap @/nginx.conf:2 root html: no root is set and the location of nginx's default html directory is unknown"},
		},
		{
			name:       "a relative prefix is not verified",
			prefix:     "p",
			files:      nginxMain("http {", "server {", "listen 80;", "}", "}"),
			wantIssues: []string{"gap @/nginx.conf:2 root html: no root is set and the location of nginx's default html directory is unknown"},
		},
		{
			name:       "a prefix crossing an unresolved parent is not verified",
			prefix:     "@/link/../p",
			files:      nginxMain("http {", "server {", "listen 80;", "}", "}"),
			wantIssues: []string{"gap @/nginx.conf:2 root html: no root is set and the location of nginx's default html directory is unknown"},
		},
		{
			name:      "relative paths resolve below the prefix",
			prefix:    "@/p",
			files:     relative,
			wantRoots: []string{"@/p/www = root www @/nginx.conf:3", "@/p/assets = alias assets/ @/nginx.conf:5"},
		},
		{
			name:  "relative paths without a prefix",
			files: relative,
			wantIssues: []string{"gap @/nginx.conf:3 root www: relative path with unknown nginx prefix",
				"gap @/nginx.conf:5 alias assets/: relative path with unknown nginx prefix"},
		},
		{
			name:      "an unused relative http root is quiet",
			files:     nginxMain("http {", "root html;", "server {", "root @/s;", "}", "}"),
			wantRoots: []string{"@/s = root @/s @/nginx.conf:4"},
		},
		{
			name:       "a used relative http root without a prefix",
			files:      nginxMain("http {", "root html;", "server {", "listen 80;", "}", "}"),
			wantIssues: []string{"gap @/nginx.conf:2 root html: relative path with unknown nginx prefix"},
		},
	})
}

// The server opens on line 2 of every case; without a prefix an uncovered
// implicit default is a gap there.
func TestNginxSiteRootsImplicitDefault(t *testing.T) {
	const proxy = "proxy_pass http://192.0.2.10;"
	const gap = "gap @/nginx.conf:2 root html: no root is set and the location of nginx's default html directory is unknown"
	type defaultCase struct {
		name      string
		body      []string
		http      []string
		wantRoots []string
		covered   bool
	}
	cases := []defaultCase{
		{name: "sole location / with its own root", body: []string{"location / {", "root @/l;", "}"},
			wantRoots: []string{"@/l = root @/l @/nginx.conf:4"}, covered: true},
		{name: "sole location / with an alias and its own lookups", body: []string{"location / {", "alias @/l/;", "try_files $uri /index.html;", "error_page 404 /404.html;", "}"},
			wantRoots: []string{"@/l = alias @/l/ @/nginx.conf:4"}, covered: true},
		{name: "sole location / proxy", body: []string{"location / {", proxy, "proxy_set_header Host $host;", "}"}, covered: true},
		{name: "sole location / return", body: []string{"location / {", "return 301 https://example.test$request_uri;", "}"}, covered: true},
		{name: "catch-all ^~ / proxy", body: []string{"location ^~ / {", proxy, "}"}, covered: true},
		{name: "compact catch-all proxy", body: []string{"location ^~/ {", proxy, "}"}, covered: true},
		{name: "CORS preflight", body: []string{"location / {", "if ($request_method = OPTIONS) {",
			"add_header Access-Control-Allow-Origin * always;", "add_header Content-Length 0;", "return 204;", "}", proxy, "}"}, covered: true},
		{name: "maintenance flag outside root", body: []string{"if (-f @/maintenance) { return 503; }", "return 301 https://example.test;"}, covered: true},
		{name: "server return before break", body: []string{"return 404;", "break;"}, covered: true},
		{name: "location return before file test", body: []string{"location / {", "return 404;", "if (-e $request_filename) { return 403; }", "}"}, covered: true},
		{name: "return preempts local try_files", body: []string{"location / {", "try_files $uri =404;", "return 301 https://example.test;", "}"}, covered: true},
		{name: "conditional mapping beside a proxy", body: []string{"location / {", "if ($host) { root @/dir; return 403; }", proxy, "}"},
			wantRoots: []string{"@/dir = root @/dir @/nginx.conf:4 cond"}, covered: true},
		{name: "return preempts proxy storage", body: []string{"location / {", "proxy_store on;", proxy, "return 404;", "}"}, covered: true},
		{name: "nested proxy overrides inherited storage", body: []string{"location / {", "return 404;", "location /api {", "proxy_store off;", proxy, "}", "}"},
			http: []string{"proxy_store on;"}, covered: true},
		{name: "proxy stores outside root", body: []string{"location / {", "proxy_store @/cache$uri;", proxy, "}"}, covered: true},
		{name: "proxy headers replaced locally", body: []string{"proxy_set_header X-Path $realpath_root;", "location / {", "proxy_set_header Host $host;", proxy, "}"}, covered: true},
		{name: "server return", body: []string{"listen 80;", "return 301 https://example.test$request_uri;"}, covered: true},
		{name: "explicit root on a proxy site", body: []string{"root @/s;", "location / {", proxy, "}"},
			wantRoots: []string{"@/s = root @/s @/nginx.conf:3"}, covered: true},
		{name: "http root on a proxy site", body: []string{"location / {", proxy, "}"}, http: []string{"root @/h;"}, covered: true},
		{name: "other location with its own root beside a proxy", body: []string{"location / {", proxy, "}", "location /static/ {", "root @/st;", "}"},
			wantRoots: []string{"@/st = root @/st @/nginx.conf:7"}, covered: true},
		{name: "acme root beside a redirecting location /", body: []string{"listen 80;", "location /.well-known/acme-challenge/ {", "root @/certbot;", "}",
			"location / {", "return 301 https://$host$request_uri;", "}"},
			wantRoots: []string{"@/certbot = root @/certbot @/nginx.conf:5"}, covered: true},
		{name: "nested location under its parent's root", body: []string{"location / {", "root @/l;", "location /x/ {", "}", "}"},
			wantRoots: []string{"@/l = root @/l @/nginx.conf:4"}, covered: true},
		{name: "terminal proxy location beside the catch-all", body: []string{"location / {", "return 404;", "}", "location /api/ {", proxy, "}"}, covered: true},
		{name: "location if that only returns beside the proxy", body: []string{"location / {", "if ($request_method = OPTIONS) {", "return 204;", "}",
			"proxy_pass http://192.0.2.10:8080;", "}"}, covered: true},
		{name: "server if that only returns, certbot shape", body: []string{"if ($host = example.test) {", "return 301 https://$host$request_uri;", "}",
			"listen 80;", "server_name example.test;", "return 404;"}, covered: true},
		{name: "server if that only sets", body: []string{"if ($x) {", "set $y 1;", "}", "return 404;"}, covered: true},
		{name: "server return beside a location", body: []string{"return 404;", "location /a {", "}"}, covered: true},
		{name: "server return beside an acme root", body: []string{"listen 80;", "location /.well-known/acme-challenge/ {", "root @/acme;", "}",
			"return 301 https://$host$request_uri;"},
			wantRoots: []string{"@/acme = root @/acme @/nginx.conf:5"}, covered: true},
		{name: "server try_files beside a catch-all", body: []string{"try_files $uri =404;", "location / {", "root @/l;", "}"},
			wantRoots: []string{"@/l = root @/l @/nginx.conf:5"}, covered: true},

		{name: "server try_files beside a catch-all return", body: []string{"try_files $uri =404;", "location / {", "return 404;", "}"}, covered: true},
		{name: "server try_files beside an acme root and a redirect", body: []string{"try_files $uri =404;", "location /.well-known/acme-challenge/ {", "root @/acme;", "}",
			"location / {", "return 301 https://$host$request_uri;", "}"},
			wantRoots: []string{"@/acme = root @/acme @/nginx.conf:5"}, covered: true},

		{name: "server try_files beside a catch-all proxy", body: []string{"try_files $uri =404;", "location / {", proxy, "}"}},
		{name: "http try_files beside a catch-all proxy", body: []string{"location / {", proxy, "}"}, http: []string{"try_files $uri =404;"}},
		{name: "proxy for /api alone", body: []string{"location /api {", proxy, "}"}},
		{name: "server file test before return", body: []string{"if ( !-x $request_filename ) { return 403; }", "return 404;"}},
		{name: "file test before proxy", body: []string{"location / {", "if (-f $request_filename) { return 403; }", proxy, "}"}},
		{name: "file test through a variable", body: []string{"set $path $request_filename;", "if (!-f $path) { return 403; }", "return 404;"}},
		{name: "realpath lookup before return", body: []string{"set $path $realpath_root;", "return 404;"}},
		{name: "proxy header resolves the root", body: []string{"location / {", "proxy_set_header X-Path ${realpath_root};", proxy, "}"}},
		{name: "inherited proxy header resolves the root", body: []string{"proxy_set_header X-Path $realpath_root;", "location / {", proxy, "}"}},
		{name: "response header resolves the root", body: []string{"location / {", "return 200;", "add_header X-Path $realpath_root;", "}"}},
		{name: "proxy store ON is a literal path", body: []string{"location / {", "proxy_store ON;", proxy, "}"}, covered: true},
		{name: "conditional error_page after return", body: []string{"location / {", "if ($host) { return 403; error_page 403 /403.html; }", proxy, "}"}},
		{name: "proxy stores under root", body: []string{"location / {", "proxy_store on;", proxy, "}"}},
		{name: "proxy stores at request path", body: []string{"location / {", "proxy_store ${request_filename};", proxy, "}"}},
		{name: "nested proxy inherits storage", body: []string{"location / {", "return 404;", "location /api {", proxy, "}", "}"}, http: []string{"proxy_store on;"}},
		{name: "another method uses fastcgi", body: []string{"location / {", proxy, "limit_except GET { fastcgi_pass 192.0.2.20:9000; }", "}"}},
		{name: "server try_files without a catch-all", body: []string{"try_files $uri =404;", "location /a/ {", "root @/a;", "}"},
			wantRoots: []string{"@/a = root @/a @/nginx.conf:5"}},
		{name: "competing location", body: []string{"location / {", proxy, "}", "location /static/ {", "}"}},
		{name: "inheriting php location", body: []string{"location / {", "return 301 https://example.test$request_uri;", "}",
			"location ~ \\.php$ {", "fastcgi_pass 192.0.2.20:9000;", "}"}},
		{name: "inheriting proxy location with try_files", body: []string{"location / {", proxy, "}", "location /app/ {", "try_files $uri @x;", proxy, "}"}},
		{name: "nested location", body: []string{"location / {", proxy, "location /x {", "}", "}"}},
		{name: "named location", body: []string{"location / {", "return 404;", "}", "location @fallback {", "}"}},
		{name: "exact location", body: []string{"location = / {", "return 204;", "}"}},
		{name: "regex location", body: []string{"location ~ / {", "return 204;", "}"}},
		{name: "conditional proxy", body: []string{"location / {", "if ($x) {", proxy, "}", "}"}},
		{name: "location if with a rewrite beside the proxy", body: []string{"location / {", "if ($x) {", "rewrite ^ /y break;", "}", proxy, "}"}},
		{name: "proxy for some methods", body: []string{"location / {", "limit_except GET {", proxy, "}", "}"}},
		{name: "rewrite in the location", body: []string{"location / {", "rewrite ^/old /new;", proxy, "}"}},
		{name: "try_files in the location", body: []string{"location / {", "try_files $uri @x;", proxy, "}"}},
		{name: "error_page in the location", body: []string{"location / {", "error_page 502 /502.html;", proxy, "}"}},
		{name: "fastcgi handler in the location", body: []string{"location / {", proxy, "fastcgi_pass 192.0.2.20:9000;", "}"}},
		{name: "break before a location return", body: []string{"location / {", "break;", "return 404;", "}"}},
		{name: "server rewrite", body: []string{"rewrite ^ /x;", "return 404;"}},
		{name: "server if that can skip the return", body: []string{"if ($x) {", "rewrite ^ /y break;", "}", "return 404;"}},
		{name: "server if holding a block", body: []string{"if ($x) {", "if ($y) {", "return 404;", "}", "}", "return 404;"}},
		{name: "server break", body: []string{"break;", "return 404;"}},
		{name: "server error_page", body: []string{"error_page 404 /404.html;", "return 404;"}},
		{name: "server error_page beside a catch-all", body: []string{"error_page 404 /404.html;", "location / {", proxy, "}"}},
		{name: "http error_page", body: []string{"return 404;"}, http: []string{"error_page 404 /404.html;"}},
		{name: "own root location / with a server rewrite", body: []string{"rewrite ^ /x;", "location / {", "root @/l;", "}"},
			wantRoots: []string{"@/l = root @/l @/nginx.conf:5"}},
	}
	var rc []nginxRootsCase
	for _, c := range cases {
		lines := append([]string{"http {", "server {"}, c.body...)
		lines = append(append(lines, "}"), c.http...)
		var issues []string
		if !c.covered {
			issues = []string{gap}
		}
		rc = append(rc, nginxRootsCase{name: c.name, files: nginxMain(append(lines, "}")...), wantRoots: c.wantRoots, wantIssues: issues})
	}
	runNginxRootsCases(t, rc)
}

// Reader problems come first, converted once, so the snapshot builder
// never converts them again.
func TestNginxSiteRootsReaderIssuesFirst(t *testing.T) {
	dirs, ok := parseNginxDirectives("http {\nserver {\nroot /var/www/site;\n}\n}\n", "/etc/nginx/nginx.conf")
	if !ok {
		t.Fatal("parse failed")
	}
	ri := webConfigIssue{File: "/etc/nginx/nginx.conf", Line: 3, Target: "/etc/nginx/missing.conf", Reason: "unreadable"}
	roots, issues := nginxSiteRoots(dirs, []webConfigIssue{ri}, "", nil)
	if len(roots) != 1 || roots[0].Path != "/var/www/site" {
		t.Fatalf("roots = %+v", roots)
	}
	if len(issues) != 1 || fmt.Sprintf("%+v", issues[0]) != fmt.Sprintf("%+v", siteIssueFromConfig(platform.WSNginx, ri)) {
		t.Fatalf("issues = %+v", issues)
	}
}

// An issue never carries arguments other than the affected one, and
// escapes control bytes in what it does carry.
func TestNginxSiteRootsIssueText(t *testing.T) {
	text := "http {\nserver {\nroot \"/var/www/a\x1bb/$host\";\nlocation /x {\nroot /var/www/x /secret-url-token;\n}\n}\n}\n"
	dirs, ok := parseNginxDirectives(text, "/etc/nginx/a\x1b.conf")
	if !ok {
		t.Fatal("parse failed")
	}
	_, issues := nginxSiteRoots(dirs, nil, "", nil)
	if len(issues) != 2 {
		t.Fatalf("issues = %+v, want two", issues)
	}
	got := fmt.Sprintf("%+v", issues)
	if strings.Contains(got, "secret-url-token") || strings.Contains(got, "\x1b") ||
		issues[0].Path != `/var/www/a\x1bb/$host` || issues[0].Source.File != `/etc/nginx/a\x1b.conf` {
		t.Fatalf("issues = %s", got)
	}
}
