package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

func TestEscapeSiteText(t *testing.T) {
	for in, want := range map[string]string{
		"/var/www/shop":       "/var/www/shop",
		"/srv/caf\u00e9":      "/srv/caf\u00e9",
		"a\x1b[31mb":          `a\x1b[31mb`,
		"line\nnext\r":        `line\x0anext\x0d`,
		"tab\there":           `tab\x09here`,
		`back\slash`:          `back\\slash`,
		"bidi\u202eexe.php":   `bidi\u202eexe.php`,
		"c1\u0085":            `c1\x85`,
		"bad\xffbyte":         `bad\xffbyte`,
		"del\x7f":             `del\x7f`,
		"literal \\x1b stays": `literal \\x1b stays`,
	} {
		if got := EscapeSiteText(in); got != want {
			t.Errorf("EscapeSiteText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSiteIssueEscapesEveryField(t *testing.T) {
	src := SiteSource{Family: platform.WSApache, Kind: "Alias\n", File: "/etc/a\x1b.conf", Line: 4, Path: "/x\ny", Links: []string{"/l\x00"}, TenantLinks: []string{"/t\x00"}}
	got := newSiteIssue(src, "/p\r", "reason\x07", "remedy\x1b", SiteIssueWarn)
	want := SiteIssue{
		Source:   SiteSource{Family: platform.WSApache, Kind: `Alias\x0a`, File: `/etc/a\x1b.conf`, Line: 4, Path: `/x\x0ay`, Links: []string{`/l\x00`}, TenantLinks: []string{`/t\x00`}},
		Path:     `/p\x0d`,
		Reason:   `reason\x07`,
		Remedy:   `remedy\x1b`,
		Severity: SiteIssueWarn,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("newSiteIssue = %+v, want %+v", got, want)
	}
	if src.Links[0] != "/l\x00" || src.TenantLinks[0] != "/t\x00" {
		t.Fatal("newSiteIssue changed the caller's link chain")
	}
}

func TestSiteIssueFromConfig(t *testing.T) {
	got := siteIssueFromConfig(platform.WSNginx, webConfigIssue{File: "/etc/nginx/a\nb.conf", Line: 7, Target: "/etc/nginx/x\x1b*.conf", Reason: "no include match"})
	if got.Severity != SiteIssueGap || got.Source.Family != platform.WSNginx || got.Source.File != `/etc/nginx/a\x0ab.conf` ||
		got.Source.Line != 7 || got.Path != `/etc/nginx/x\x1b*.conf` || got.Reason != "no include match" || got.Remedy == "" {
		t.Fatalf("siteIssueFromConfig = %+v", got)
	}
	// A main-file failure carries no invented line.
	if got := siteIssueFromConfig(platform.WSApache, webConfigIssue{File: "/etc/apache2/apache2.conf", Reason: "unreadable"}); got.Source.Line != 0 || got.Severity != SiteIssueGap {
		t.Fatalf("main-file issue = %+v", got)
	}
}

func TestSiteUseBits(t *testing.T) {
	bits := []SiteUse{SiteUseScan, SiteUseGrant, SiteUseFileAction, SiteUseAccountResponse}
	var all SiteUse
	for _, b := range bits {
		if b == 0 || all&b != 0 {
			t.Fatalf("SiteUse bit %b is zero or overlaps %b", b, all)
		}
		all |= b
	}
	if siteSourceUses(false) != all || siteSourceUses(true) != SiteUseScan {
		t.Fatalf("siteSourceUses = %b, %b; want %b and scan only", siteSourceUses(false), siteSourceUses(true), all)
	}
	// The zero severity is a gap, so an unset issue never reads as complete.
	var zero SiteIssue
	if zero.Severity != SiteIssueGap {
		t.Fatal("zero SiteIssue severity is not a gap")
	}
}

func TestSiteRootsDeepestByComponent(t *testing.T) {
	s := SiteRoots{Roots: []SiteRoot{
		{Path: "/srv/site", Account: "alice"},
		{Path: "/srv/site-old", Account: "alice"},
		{Path: "/srv/site/blog", Account: "bob"},
	}, Complete: true}
	for path, want := range map[string]string{
		"/srv/site/index.php":         "/srv/site",
		"/srv/site":                   "/srv/site",
		"/srv/site-old/index.php":     "/srv/site-old",
		"/srv/site/blog/wp-login.php": "/srv/site/blog",
		"/srv/site/blog":              "/srv/site/blog",
		"/srv/site/blogs/x.php":       "/srv/site",
		"/srv/other/x.php":            "",
		"/srv":                        "",
	} {
		root, ok := s.Deepest(path)
		if root.Path != want || ok != (want != "") {
			t.Errorf("Deepest(%s) = %q %t, want %q", path, root.Path, ok, want)
		}
	}
	if got := s.Nested("/srv/site"); !slices.Equal(got, []string{"/srv/site/blog"}) {
		t.Fatalf("Nested(/srv/site) = %q", got)
	}
	if got := s.Nested("/srv/site-old"); len(got) != 0 {
		t.Fatalf("Nested(/srv/site-old) = %q", got)
	}
}

// Walking each owner's roots while pruning every nested root, of any
// owner, visits each file once, under its deepest root.
func TestSiteRootsOwnerWalksVisitEachFileOnce(t *testing.T) {
	base := t.TempDir()
	files := []string{"site/a.php", "site/blog/b.php", "site/blog/deep/c.php", "site-old/d.php", "u1/e.php", "u2/f.php"}
	for _, f := range files {
		p := filepath.Join(base, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	at := func(rel string) string { return filepath.Join(base, rel) }
	s := SiteRoots{Roots: []SiteRoot{
		{Path: at("site"), Account: "alice"},
		{Path: at("site-old"), Account: "alice"},
		{Path: at("site/blog"), Account: "bob"},
		{Path: at("u1")},
		{Path: at("u2")},
	}, Complete: true}
	slices.SortFunc(s.Roots, func(a, b SiteRoot) int { return strings.Compare(a.Path, b.Path) })

	visits := map[string][]string{}
	for _, account := range []string{"alice", "bob", ""} {
		for _, root := range s.ForAccount(account) {
			skip := s.Nested(root.Path)
			err := filepath.WalkDir(root.Path, func(path string, e os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if e.IsDir() && slices.Contains(skip, path) {
					return filepath.SkipDir
				}
				if !e.IsDir() {
					rel, _ := filepath.Rel(base, path)
					visits[rel] = append(visits[rel], strings.TrimPrefix(root.Path, base+"/"))
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	want := map[string][]string{
		"site/a.php": {"site"}, "site/blog/b.php": {"site/blog"}, "site/blog/deep/c.php": {"site/blog"},
		"site-old/d.php": {"site-old"}, "u1/e.php": {"u1"}, "u2/f.php": {"u2"},
	}
	if !reflect.DeepEqual(visits, want) {
		t.Fatalf("visits %v, want %v", visits, want)
	}
	// Unattributed sites stay separate records with their own paths.
	if got := s.ForAccount(""); len(got) != 2 || got[0].Path == got[1].Path {
		t.Fatalf("unattributed roots %+v", got)
	}
}

func TestSiteRootsCopiesAreIndependent(t *testing.T) {
	s := SiteRoots{Roots: []SiteRoot{{Path: "/srv/a", Account: "alice", Sources: []SiteSource{{Kind: "root", Links: []string{"/srv/l"}, TenantLinks: []string{"/srv/l"}, Uses: SiteUseScan}}}},
		Issues: []SiteIssue{{Source: SiteSource{Links: []string{"/srv/l"}, TenantLinks: []string{"/srv/l"}}, Reason: "r"}}}
	c := s.clone()
	c.Roots[0].Sources[0].Links[0], c.Roots[0].Sources[0].Uses, c.Issues[0].Source.Links[0] = "x", 0, "x"
	c.Roots[0].Sources[0].TenantLinks[0], c.Issues[0].Source.TenantLinks[0] = "x", "x"
	own := s.ForAccount("alice")
	own[0].Sources[0].Links[0] = "y"
	deep, _ := s.Deepest("/srv/a/x")
	deep.Sources[0].Uses = 0
	if s.Roots[0].Sources[0].Links[0] != "/srv/l" || s.Roots[0].Sources[0].Uses != SiteUseScan || s.Issues[0].Source.Links[0] != "/srv/l" {
		t.Fatalf("copies alias the snapshot: %+v", s)
	}
	if s.Roots[0].Sources[0].TenantLinks[0] != "/srv/l" || s.Issues[0].Source.TenantLinks[0] != "/srv/l" {
		t.Fatalf("copies share the tenant links: %+v", s)
	}
}

// The runner attaches one lazy snapshot per run: checks that use it share
// one discovery, a run without consumers discovers nothing, and the next
// run discovers again.
func TestRunParallelSiteRootsPerRun(t *testing.T) {
	var mu sync.Mutex
	detections := 0
	prev := siteRootsPlatform
	t.Cleanup(func() { siteRootsPlatform = prev })
	siteRootsPlatform = func() platform.Info {
		mu.Lock()
		defer mu.Unlock()
		detections++
		return platform.Info{ApacheState: platform.ServiceInactive, NginxState: platform.ServiceInactive}
	}
	consumer := func(context.Context, *config.Config, *state.Store) []alert.Finding { return nil }
	user := func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
		if s := siteRootsFrom(ctx, cfg); !s.Complete {
			t.Errorf("snapshot %+v", s)
		}
		return nil
	}
	runParallel(&config.Config{}, nil, []namedCheck{{name: "webshell", fn: consumer}}, "test", true)
	if detections != 0 {
		t.Fatalf("a run without consumers discovered %d times", detections)
	}
	checks := []namedCheck{{name: "webshell", fn: user}, {name: "db_content", fn: user}, {name: "php_taint_deep", fn: user}}
	for run := 1; run <= 2; run++ {
		runParallel(&config.Config{}, nil, checks, "test", true)
		if detections != run {
			t.Fatalf("after run %d: %d discoveries, want one per run", run, detections)
		}
	}
}

// A caller waiting on the run's discovery stops at its own deadline with an
// incomplete snapshot; the discovery goes on for the callers still waiting.
func TestSiteRootsRunWaitHonorsCallerContext(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	prev := siteRootsPlatform
	t.Cleanup(func() { siteRootsPlatform = prev })
	siteRootsPlatform = func() platform.Info {
		close(started)
		<-release
		return platform.Info{ApacheState: platform.ServiceInactive, NginxState: platform.ServiceInactive}
	}
	run := WithSiteRoots(context.Background(), nil)
	full := make(chan SiteRoots)
	go func() { full <- siteRootsFrom(run, nil) }()
	<-started

	short, cancel := context.WithCancel(run)
	cancel()
	got := siteRootsFrom(short, nil)
	if got.Complete || len(got.Roots) != 0 || len(got.Issues) != 1 || got.Issues[0].Severity != SiteIssueGap ||
		got.Issues[0].Reason != "discovery cancelled: context canceled" {
		t.Fatalf("short caller got %+v, want an incomplete cancellation gap", got)
	}
	close(release)
	if s := <-full; !s.Complete || len(s.Issues) != 0 {
		t.Fatalf("waiting caller got %+v, want the full discovery", s)
	}
	// A later short caller gets the finished result, not a cancellation.
	late, cancelLate := context.WithCancel(run)
	cancelLate()
	if s := siteRootsFrom(late, nil); !s.Complete {
		t.Fatalf("caller after discovery got %+v", s)
	}
}

// Deepest uses the index built once with the snapshot: a lookup allocates
// nothing per root.
func TestSiteRootsDeepestIndexBuiltOnce(t *testing.T) {
	r := siteRootsResolver{ctx: context.Background(), byPath: map[string]int{}}
	for i := range 500 {
		r.roots = append(r.roots, SiteRoot{Path: fmt.Sprintf("/srv/site%03d", i)})
	}
	s := r.snapshot()
	for _, snap := range []SiteRoots{s, s.clone()} {
		if allocs := testing.AllocsPerRun(50, func() { snap.Deepest("/srv/site123/wp-admin/x.php") }); allocs > 1 {
			t.Fatalf("Deepest allocated %.0f times per lookup", allocs)
		}
		if root, ok := snap.Deepest("/srv/site123/wp-admin/x.php"); !ok || root.Path != "/srv/site123" {
			t.Fatalf("Deepest = %q %t", root.Path, ok)
		}
	}
	// A caller that changed its copy still gets answers from its own roots.
	c := s.clone()
	c.Roots = c.Roots[:10]
	if root, ok := c.Deepest("/srv/site123/x.php"); ok {
		t.Fatalf("trimmed copy returned %q", root.Path)
	}
}

// A root built from a variable or a URL match is a gap: scans and purges
// must not read it as complete.
func TestVariablePathIssuesStayGaps(t *testing.T) {
	const nginx, apache = "nginx", "apache"
	for _, tc := range []struct {
		name, server, conf string
		reason             string
	}{
		{"nginx variable", nginx, "http {\n server {\n  root /srv/$host;\n }\n}\n", "variable-dependent path"},
		{"nginx capture", nginx, "http {\n server {\n  root /srv/a;\n  location ~ ^/(x)/ {\n   alias /srv/$1;\n  }\n }\n}\n", "target depends on the matched URL"},
		{"nginx relative", nginx, "http {\n server {\n  root sites/a;\n }\n}\n", "relative path with unknown nginx prefix"},
		{"nginx parent traversal", nginx, "http {\n server {\n  root /srv/../x;\n }\n}\n", "parent traversal"},
		{"apache variable", apache, "DocumentRoot ${SITES}/a\n", "variable-dependent path"},
		{"apache alias variable", apache, "DocumentRoot /srv/a\nAlias /x ${SITES}/x\n", "variable-dependent path"},
		{"apache alias expression", apache, "DocumentRoot /srv/a\n<Location /x>\nAlias /srv/%{HTTP_HOST}\n</Location>\n", "expression-dependent path"},
		{"apache alias capture", apache, "DocumentRoot /srv/a\nAliasMatch ^/(x)/ /srv/$1\n", "target depends on the matched URL"},
		{"apache default user directory variable", apache, "DocumentRoot /srv/a\nUserDir ${NAME:-public_html}\n", "variable-dependent path"},
		{"apache user directory variable", apache, "DocumentRoot /srv/a\nUserDir ${NAME}\n", "variable-dependent path"},
		{"apache later user directory variable", apache, "DocumentRoot /srv/a\nUserDir /srv/a/* ${NAME}\n", "variable-dependent path"},
		{"apache per-host template", apache, "DocumentRoot /srv/a\nVirtualDocumentRoot /srv/%0\n", "per-host path template"},
		{"apache relative", apache, "ServerRoot ${ROOT}\nDocumentRoot a\n", "relative path with unknown ServerRoot"},
		{"apache no root", apache, "ServerName example.test\n", "no DocumentRoot and no virtual hosts"},
		// The include hides whole sites, not one path.
		{"apache variable include", apache, "DocumentRoot /srv/a\nInclude ${CONF}/x.conf\n", "variable-dependent include"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			main := filepath.Join(t.TempDir(), "main.conf")
			if err := os.WriteFile(main, []byte(tc.conf), 0o600); err != nil {
				t.Fatal(err)
			}
			var issues []SiteIssue
			if tc.server == nginx {
				dirs, readIssues := nginxDirectivesFrom(auditWebConfigInput{}, main)
				_, issues = nginxSiteRoots(dirs, readIssues, "", nil)
			} else {
				_, issues = apacheSiteRoots(assembleApacheConfigFrom(auditWebConfigInput{}, main), nil)
			}
			i := slices.IndexFunc(issues, func(i SiteIssue) bool { return i.Reason == tc.reason })
			if i < 0 {
				t.Fatalf("no %q issue in %+v", tc.reason, issues)
			}
			if got := issues[i]; got.Severity != SiteIssueGap {
				t.Fatalf("issue = %+v, want a gap", got)
			}
		})
	}
}

// A virtual host inheriting an indeterminate main root has the same cause.
func TestInheritedVariablePathIsReported(t *testing.T) {
	main := filepath.Join(t.TempDir(), "main.conf")
	if err := os.WriteFile(main, []byte("DocumentRoot ${SITES}\n<VirtualHost *:80>\n</VirtualHost>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, issues := apacheSiteRoots(assembleApacheConfigFrom(auditWebConfigInput{}, main), nil)
	if len(issues) != 2 || issues[0].Reason != "variable-dependent path" || issues[1].Reason != "variable-dependent path" || issues[1].Source.Line != 2 {
		t.Fatalf("issues = %+v, want the main server and virtual host lines, both variable-dependent", issues)
	}
}

// The build host's own web server is never the one a test describes.
func TestPinSiteDiscoveryIgnoresHostLiteSpeed(t *testing.T) {
	platform.ResetForTest()
	t.Cleanup(platform.ResetForTest)
	panel, server := platform.PanelNone, platform.WSLiteSpeed
	conf := t.TempDir()
	platform.SetOverrides(platform.Overrides{Panel: &panel, WebServer: &server, ApacheConfigDir: conf, NginxConfigDir: conf})
	if got := platform.Detect().WebServer; got != platform.WSLiteSpeed {
		t.Fatalf("fixture detects %q, want LiteSpeed", got)
	}
	t.Cleanup(PinSiteDiscoveryForTest())
	if info := siteRootsPlatform(); info.ApacheConfigDir != "" || info.NginxConfigDir != "" {
		t.Fatal("pinned discovery retained host config directories")
	}
	if got := ResolveSiteRoots(context.Background(), nil); !got.Complete || len(got.Issues) != 0 {
		t.Fatalf("pinned discovery = %+v, want complete and empty", got)
	}
}

// A dynamic component is reported as the reason, whatever else is wrong
// with the path. No input here should become a literal candidate or change
// discovery completeness.
func TestSiteVariableWithOtherGap(t *testing.T) {
	for _, tc := range []struct {
		name, directive, reason string
	}{
		{"nginx traversal", "root /srv/$host/../site;", "variable-dependent path"},
		{"nginx capture traversal", "root /srv/../$1;", "target depends on the matched URL"},
		{"nginx relative", "root sites/$host;", "variable-dependent path"},
		{"nginx control", "root /srv/\\t$host;", "variable-dependent path"},
		{"nginx forbidden", "root /etc/$host;", "variable-dependent path"},
		{"nginx invalid variable", "root /srv/${bad;", "malformed"},
		{"nginx malformed", "root /srv/$;", "malformed"},
		{"document root", "DocumentRoot /etc/${SITE}", "variable-dependent path"},
		{"apache malformed", "DocumentRoot /srv/${SITE", "malformed"},
		{"alias control", "Alias /a /srv/\x1b${SITE}", "variable-dependent path"},
		{"alias relative", "Alias /a sites/${SITE}", "variable-dependent path"},
		{"alias capture", "AliasMatch ^/(.*) /srv/../$1", "target depends on the matched URL"},
		{"alias malformed expression", "<Location /x>\nAlias /srv/%{HTTP_HOST\n</Location>", "malformed"},
		{"alias escape", "AliasMatch ^/a /srv/a\\b", "escape"},
		{"user name", "UserDir disabled ${NAME}", "user name"},
		{"user redirect", "UserDir https://${HOST}/", "redirect"},
		{"user template", "UserDir /srv/${SITE}/*", "template"},
		{"user later control", "UserDir ${SITE} public\x1b_html", "control characters"},
		{"user later traversal", "UserDir ${SITE} ../other", "parent traversal"},
		{"user later variable", "UserDir /srv/a/* ../${SITE}", "parent traversal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			main := filepath.Join(t.TempDir(), "main.conf")
			conf := "DocumentRoot /srv/a\n" + tc.directive + "\n"
			nginx := strings.HasPrefix(tc.directive, "root ")
			if nginx {
				conf = "http { server { " + tc.directive + " } }\n"
			}
			if err := os.WriteFile(main, []byte(conf), 0o600); err != nil {
				t.Fatal(err)
			}
			var roots []siteRootCandidate
			var issues []SiteIssue
			if nginx {
				dirs, readIssues := nginxDirectivesFrom(auditWebConfigInput{}, main)
				roots, issues = nginxSiteRoots(dirs, readIssues, "", nil)
			} else {
				roots, issues = apacheSiteRoots(assembleApacheConfigFrom(auditWebConfigInput{}, main), nil)
			}
			wantRoot := !nginx && !strings.HasPrefix(tc.directive, "DocumentRoot ")
			if wantRoot && (len(roots) != 1 || roots[0].Path != "/srv/a") || !wantRoot && len(roots) != 0 {
				t.Fatalf("unexpected candidates: %+v", roots)
			}
			if !slices.ContainsFunc(issues, func(i SiteIssue) bool {
				return i.Severity == SiteIssueGap && strings.Contains(i.Reason, tc.reason) && i.Remedy != ""
			}) {
				t.Fatalf("want a failure for %q, got %+v", tc.reason, issues)
			}
		})
	}
}

func TestInheritedDocumentRootOtherGap(t *testing.T) {
	main := filepath.Join(t.TempDir(), "main.conf")
	if err := os.WriteFile(main, []byte("DocumentRoot /srv/\x1b${SITE}\n<VirtualHost *:80>\n</VirtualHost>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, issues := apacheSiteRoots(assembleApacheConfigFrom(auditWebConfigInput{}, main), nil)
	if len(issues) != 2 {
		t.Fatalf("want main and inherited failures, got %+v", issues)
	}
	for n, i := range issues {
		if i.Severity != SiteIssueGap || i.Source.Line != n+1 || i.Reason != "variable-dependent path" {
			t.Errorf("issue = %+v, want variable failure on line %d", i, n+1)
		}
	}
}

func TestSiteConfigRemedies(t *testing.T) {
	for _, tc := range []struct{ reason, want string }{
		{"invalid ServerRoot", "ServerRoot"},
		{"variable-dependent include", "literal"},
		{"include cycle", "cycle"},
		{"untrusted: /srv/conf: group or other writable", "writable"},
	} {
		got := siteIssueFromConfig(platform.WSApache, webConfigIssue{Reason: tc.reason})
		if !strings.Contains(got.Remedy, tc.want) {
			t.Errorf("%s: remedy %q lacks %q", tc.reason, got.Remedy, tc.want)
		}
	}
	if !strings.Contains(remedySiteMainFile, "conf/httpd.conf") || !strings.Contains(remedySiteMainFile, "primary") {
		t.Errorf("main file remedy ignores layout or secondary server: %s", remedySiteMainFile)
	}
	for _, remedy := range []string{remedySiteLiteralPath, remedyApacheUserDir, remedyNginxPrefix} {
		if !strings.Contains(remedy, "account_roots") || !strings.Contains(remedy, "incomplete") {
			t.Errorf("remedy %q should distinguish scan coverage from complete discovery", remedy)
		}
	}
	if !strings.Contains(remedySiteTreeOwner, "link") || !strings.Contains(remedySiteSharedAll, "group") {
		t.Errorf("remedies omit a link owner or group write access: %s, %s", remedySiteTreeOwner, remedySiteSharedAll)
	}
}
