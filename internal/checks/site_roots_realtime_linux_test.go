//go:build linux

package checks

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/platform"
)

// Sites whose names carry every glob character a pattern consumer reads.
var plainGlobSites = []string{"srv/[br", "srv/a*b", `srv/back\slash`, "srv/q?x"}

func (h *plainSiteHost) globSites(t *testing.T) []string {
	t.Helper()
	var conf strings.Builder
	for _, rel := range plainGlobSites {
		h.dir(t, rel)
		conf.WriteString("server {\n root \"@/" + strings.ReplaceAll(rel, `\`, `\\`) + "\";\n}\n")
	}
	h.conf(t, "etc/nginx/c.conf", plainSiteC+conf.String())
	out := make([]string, len(plainGlobSites))
	for i, rel := range plainGlobSites {
		out[i] = h.p(rel)
	}
	return out
}

func quoted(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = quoteGlobPath.Replace(p)
	}
	return out
}

// Realtime admission covers every discovered site with no account_roots,
// as an escaped literal next to the configured globs, from one discovery.
func TestPlainHostRealtimePatternsCoverDiscoveredSites(t *testing.T) {
	h := newPlainSiteHost(t)
	glob := h.globSites(t)
	sites := append(slices.Clone(glob), h.sites()...)
	slices.Sort(sites)

	before := h.detections
	php, doc := RealtimeRootPatterns(h.cfg)
	if n := h.detections - before; n != 1 {
		t.Fatalf("one startup capture ran %d discoveries, want 1", n)
	}
	want := quoted(sites)
	if !slices.Equal(php, want) || !slices.Equal(doc, want) {
		t.Fatalf("php %q doc %q, want %q", h.rel(php), h.rel(doc), h.rel(want))
	}
	if got := PHPConfigRealtimeRootPatterns(h.cfg); !slices.Equal(got, want) {
		t.Fatalf("PHP config patterns %q, want %q", h.rel(got), h.rel(want))
	}
	if got := RealtimeDocumentRootPatterns(h.cfg); !slices.Equal(got, want) {
		t.Fatalf("document root patterns %q, want %q", h.rel(got), h.rel(want))
	}
	for i, p := range want {
		if matched, err := filepath.Match(p, sites[i]); err != nil || !matched {
			t.Fatalf("pattern %q does not match its own site: %v", h.rel([]string{p}), err)
		}
	}
	if matched, _ := filepath.Match(quoteGlobPath.Replace(h.p("srv/a*b")), h.p("srv/axb")); matched {
		t.Fatal("an escaped star matched a lookalike name")
	}

	// A configured glob stays a glob, ahead of the discovered literals.
	configured := h.p("srv/*/htdocs")
	h.cfg.AccountRoots = []string{configured}
	php, _ = RealtimeRootPatterns(h.cfg)
	if len(php) != len(want)+1 || php[0] != configured || !slices.Equal(php[1:], want) {
		t.Fatalf("patterns with a configured glob %q", h.rel(php))
	}
}

// An empty discovery on a host without a panel still names the whole
// served set, so no substring guess can stand in for it.
func TestPlainHostRealtimePatternsEmptyDiscoveryIsKnown(t *testing.T) {
	h := newPlainSiteHost(t)
	h.set(func(i *platform.Info) { i.NginxState = platform.ServiceInactive })
	php, doc := RealtimeRootPatterns(h.cfg)
	if php == nil || doc == nil || len(php) != 0 || len(doc) != 0 {
		t.Fatalf("php %q (nil=%t) doc %q (nil=%t), want empty and non-nil", php, php == nil, doc, doc == nil)
	}
}

// The exec and dropper indexes take unescaped paths from a fresh discovery
// on each refresh, so a retargeted site is mapped on the next one.
func TestPlainHostRealtimeIndexesUseFreshLiteralPaths(t *testing.T) {
	h := newPlainSiteHost(t)
	glob := h.globSites(t)
	idx := NewDocrootIndex(ResolveWebRoots(h.cfg))
	for _, site := range append(glob, h.sites()...) {
		if got := idx.Lookup(filepath.Join(site, "x.php")); got != site {
			t.Fatalf("lookup in %q = %q", h.rel([]string{site}), h.rel([]string{got}))
		}
	}
	h.dir(t, "srv/a*bc")
	h.dir(t, "srv/axb")
	for _, other := range []string{"srv/a*bc/x.php", "srv/axb/x.php", "srv/a/x.php"} {
		if got := idx.Lookup(h.p(other)); got != "" {
			t.Fatalf("lookalike %s mapped to %q", other, h.rel([]string{got}))
		}
	}
	if got := idx.Lookup(h.p("var/www/a/b/x.php")); got != h.p("var/www/a/b") {
		t.Fatalf("nested site mapped to %q", h.rel([]string{got}))
	}

	h.dir(t, "srv/new")
	h.conf(t, "etc/nginx/c.conf", "server {\n root @/srv/new;\n}\n")
	idx = NewDocrootIndex(ResolveWebRoots(h.cfg))
	if idx.Lookup(h.p("srv/new/x.php")) == "" || idx.Lookup(h.p("var/www/c/x.php")) != "" {
		t.Fatal("refresh kept the retargeted site's old root")
	}
	if got, _ := resolveWebRootsChecked(t.Context(), h.cfg); !slices.Contains(got, h.p("srv/new")) {
		t.Fatalf("next scheduled cycle roots %q miss the new site", h.rel(got))
	}
}

func realtimeDropper(t *testing.T, path string) alert.Finding {
	t.Helper()
	if err := os.WriteFile(path, []byte(generateHighEntropyPHP(8000)), 0o644); err != nil {
		t.Fatal(err)
	}
	return alert.Finding{Severity: alert.Critical, Check: "signature_match_realtime", FilePath: path,
		Message: "Signature match [test]: " + path, Details: "Category: dropper\nDescription: test\nMatched: goto"}
}

func fileResponseAttempts(t *testing.T, statePath string) int {
	t.Helper()
	state, err := readFileResponseState(filepath.Join(statePath, fileResponseStateName), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return len(state.Attempts)
}

func quarantinedActions(actions []alert.Finding) int {
	n := 0
	for _, a := range actions {
		if a.Check == "auto_response" && a.RemediationStatus == "quarantined" {
			n++
		}
	}
	return n
}

// noDiscovery fails the test if a response decision reads the web server
// configuration or asks for service state.
func (h *plainSiteHost) noDiscovery(t *testing.T, decide func()) {
	t.Helper()
	h.takeReads()
	before := h.detections
	decide()
	if n, reads := h.detections-before, h.takeReads(); n != 0 || len(reads) != 0 {
		t.Fatalf("response decision ran %d platform detections and read %v", n, reads)
	}
}

// Discovery never changes automatic responses: a Critical realtime match
// in a site found only from the web server configuration takes the same
// response path as anywhere else, and that path reads no discovery.
func TestPlainHostDiscoveredSiteKeepsAutomaticResponse(t *testing.T) {
	cfg, _ := fileResponseFixture(t, "")
	h := newPlainSiteHost(t)
	findings := []alert.Finding{realtimeDropper(t, h.p("var/www/c/evil.php"))}
	var actions []alert.Finding
	h.noDiscovery(t, func() { actions = AutoQuarantineFiles(cfg, findings) })
	if quarantinedActions(actions) != 1 || fileResponseAttempts(t, cfg.StatePath) != 1 {
		t.Fatalf("batch response changed in a discovered site: %+v", actions)
	}

	inline := realtimeDropper(t, h.p("var/www/a/b/inline.php"))
	scanned, err := os.Lstat(inline.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(inline.FilePath)
	var quarantined bool
	h.noDiscovery(t, func() {
		_, quarantined, _ = InlineQuarantineGatedIdentified(cfg, &inline, inline.FilePath, data, scanned)
	})
	if !quarantined || fileResponseAttempts(t, cfg.StatePath) != 2 {
		t.Fatal("inline response changed in a discovered site")
	}
}

// A missing server or unresolved directive cannot retire a site. A later
// complete discovery can, even when the directory itself still exists.
func TestPlainHostRealtimeRefreshKeepsSitesAcrossDiscoveryGaps(t *testing.T) {
	for name, breakSite := range plainSiteBreaks {
		t.Run(name, func(t *testing.T) {
			h := newPlainSiteHost(t)
			root, path := h.p("var/www/c"), h.p("var/www/c/x")
			idx := RefreshDocrootIndex(h.cfg, nil)
			if idx.Lookup(path) != root {
				t.Fatal("missing initial site")
			}
			breakSite(t, h)
			if NewDocrootIndex(ResolveWebRoots(h.cfg)).Lookup(path) != "" {
				t.Fatal("fixture still resolves the site")
			}
			idx = RefreshDocrootIndex(h.cfg, idx)
			if idx.Lookup(path) != root {
				t.Fatal("lost site during partial discovery")
			}
			h.restore(t)
			h.set(func(i *platform.Info) { i.NginxState = platform.ServiceInactive })
			if RefreshDocrootIndex(h.cfg, idx).Lookup(path) != "" {
				t.Fatal("stale site after complete refresh")
			}
		})
	}
	for _, server := range []platform.WebServer{platform.WSLiteSpeed, platform.WSNginx} {
		t.Run(string(server), func(t *testing.T) {
			h := newPlainSiteHost(t)
			root, path := h.p("var/www/c"), h.p("var/www/c/x")
			idx := RefreshDocrootIndex(h.cfg, nil)
			if idx.Lookup(path) != root {
				t.Fatal("missing initial site")
			}
			h.set(func(i *platform.Info) {
				i.WebServer = server
				i.NginxState = platform.ServiceInactive
				if server == platform.WSNginx {
					i.NginxState = platform.ServiceUnknown
				}
			})
			if NewDocrootIndex(ResolveWebRoots(h.cfg)).Lookup(path) != "" {
				t.Fatal("fixture still resolves the site")
			}
			if RefreshDocrootIndex(h.cfg, idx).Lookup(path) != root {
				t.Fatal("lost site with unknown coverage")
			}
		})
	}
}
