//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func htmlChecks(t *testing.T, body, path string) map[string]alert.Severity {
	t.Helper()
	file := filepath.Join(t.TempDir(), "page.html")
	if err := os.WriteFile(file, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	ch := make(chan alert.Finding, 10)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch}
	fm.checkHTMLPhishing(openRawFd(t, file), path, "pi")
	return drainChecks(ch)
}

// The size and form conditions belong to the brand heuristic. The rules judge
// every page a site serves.
func TestHTMLPagesMeetTheSignatureRules(t *testing.T) {
	useRealtimeRules(t, strings.ReplaceAll(realtimeHighRule, ".php", ".html"))
	const page = "/home/a/public_html/page.html"
	filler := strings.Repeat("<p>ordinary text</p>\n", 40)
	for _, tc := range []struct {
		name, body, path string
		want             []string
	}{
		{"no form", filler + "EVIL_MARKER_A", page, []string{"signature_match_realtime"}},
		{"form without a login field", `<form><input name="q"></form>` + filler + "EVIL_MARKER_A", page, []string{"signature_match_realtime"}},
		{"login field", `<form><input type="password"></form>` + filler + "EVIL_MARKER_A", page, []string{"signature_match_realtime"}},
		{"small page", "EVIL_MARKER_A", page, []string{"signature_match_realtime"}},
		{"large page", "EVIL_MARKER_A" + strings.Repeat("x", 600000), page, []string{"signature_match_realtime"}},
		{"brand page", phishingBody + "EVIL_MARKER_A", page, []string{"phishing_realtime", "signature_match_realtime"}},
		{"brand page above the heuristic size", phishingBody + strings.Repeat("x", 600000), page, nil},
		{"clean page", filler, page, nil},
		{"outside a document root", filler + "EVIL_MARKER_A", "/home/a/page.html", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := htmlChecks(t, tc.body, tc.path)
			if len(got) != len(tc.want) {
				t.Errorf("findings = %v, want %v", got, tc.want)
			}
			for _, check := range tc.want {
				if _, ok := got[check]; !ok {
					t.Errorf("missing %s in %v", check, got)
				}
			}
		})
	}
}

// A size-limited rule judges the whole page, not the part that was read.
func TestHTMLPageSizeReachesTheSignatureRules(t *testing.T) {
	useRealtimeRules(t, strings.ReplaceAll(realtimeHighRule, ".php", ".html")+"    max_file_bytes: 20000\n")
	const page = "/home/a/public_html/page.html"
	if got := htmlChecks(t, "EVIL_MARKER_A"+strings.Repeat("x", 19000), page); len(got) != 1 {
		t.Errorf("page inside the rule limit: findings = %v, want one", got)
	}
	if got := htmlChecks(t, "EVIL_MARKER_A"+strings.Repeat("x", 30000), page); len(got) != 0 {
		t.Errorf("page above the rule limit: findings = %v, want none", got)
	}
}

func TestHTMLPagesAgainstShippedRules(t *testing.T) {
	rules, err := os.ReadFile(filepath.Join("..", "..", "configs", "malware.yml"))
	if err != nil {
		t.Fatal(err)
	}
	useRealtimeRules(t, string(rules))
	const page = "/home/a/public_html/page.html"
	faq := "<h1>Shipping questions</h1><p>You get a delivery notification by email with the tracking number. We ship with UPS and DHL.</p>"
	shop := "<h1>Products</h1><script>fetch('https://api.example.workers.dev/v1/products').then(show);</script>"
	newsletter := `<form action="/newsletter" method="post"><input type="email" name="email"></form>`
	filler := strings.Repeat("<p>ordinary text</p>\n", 40)
	for _, body := range []string{faq, shop, faq + newsletter, shop + newsletter, faq + shop + newsletter} {
		if got := htmlChecks(t, body+filler, page); len(got) != 0 {
			t.Errorf("ordinary page raised %v: %s", got, body)
		}
	}
	spam := `<div style="display:none">online casino, free spins</div>`
	for _, body := range []string{spam, spam + newsletter} {
		if got := htmlChecks(t, body+filler, page); len(got) != 1 {
			t.Errorf("spam page findings = %v, want one: %s", got, body)
		}
	}
}

func TestHTMLSignatureInTemporaryDocRoot(t *testing.T) {
	t.Setenv("TMPDIR", "/tmp")
	useRealtimeRules(t, strings.ReplaceAll(realtimeHighRule, ".php", ".html"))
	for _, name := range []string{"page.html", ".temp.42.page.HTM"} {
		for _, mode := range []os.FileMode{0o644, 0o755} {
			t.Run(name+"/"+mode.String(), func(t *testing.T) {
				root := t.TempDir()
				path := filepath.Join(root, name)
				if err := os.WriteFile(path, []byte("EVIL_MARKER_A"), mode); err != nil {
					t.Fatal(err)
				}
				ch := make(chan alert.Finding, 8)
				fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch, docRootPatterns: newWebRootSet([]string{root})}
				event, admit := fm.classifyEvent(path, openRawFd(t, path))
				if !admit || event.dropperOnly {
					t.Fatal("page did not reach content analysis")
				}
				fm.analyzeFile(event)
				got := drainChecks(ch)
				if got["signature_match_realtime"] != alert.High {
					t.Errorf("missing page signature in %v", got)
				}
				if _, ok := got["executable_in_tmp_realtime"]; ok != (mode&0o111 != 0) {
					t.Errorf("wrong executable verdict in %v", got)
				}
			})
		}
	}
}

func TestTemporaryPublicHTMLNeedsHostedTree(t *testing.T) {
	fm := tempAdmissionMonitor(t)
	fd := tempRootFile(t, "public_html/index.html", 0o644)
	if admitTempEvent(t, fm, fd) {
		t.Error("a directory name alone made temporary files a site")
	}
}
