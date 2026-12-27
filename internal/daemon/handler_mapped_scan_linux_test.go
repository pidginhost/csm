//go:build linux

package daemon

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/yara"
)

// analyzeMapped writes body as name in a document root whose .htaccess is
// htaccess, and returns the findings of the write as the reader admits it.
func analyzeMapped(t *testing.T, htaccess, name string, mode os.FileMode, body []byte) map[string]alert.Severity {
	t.Helper()
	root := eventFilterDir(t)
	fm := newDropperWiringTestMonitor(root, time.Minute)
	ch := make(chan alert.Finding, 32)
	fm.alertCh = ch
	fm.docRootPatterns = newWebRootSet([]string{root})
	if err := os.WriteFile(filepath.Join(root, ".htaccess"), []byte(htaccess), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, name)
	if err := os.WriteFile(path, body, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	event, admit := fm.classifyEvent(path, openRawFd(t, path))
	if !admit || !event.phpExecutable {
		t.Fatalf("%s %o: admit=%v phpExecutable=%v, want the handler mapping recognized", name, mode, admit, event.phpExecutable)
	}
	fm.analyzeFile(event)
	return drainChecks(ch)
}

func phpHandlerFor(ext string) string {
	return "AddHandler application/x-httpd-php " + ext + "\n"
}

func TestHandlerMappedExtensionsGetPHPScan(t *testing.T) {
	for _, ext := range []string{".custom", ".jpg", ".html", ".HTM", ".zip", ".pl", ".cgi", ".py", ".sh", ".rb"} {
		for _, mode := range []os.FileMode{0o644, 0o755} {
			t.Run(ext+"/"+mode.String(), func(t *testing.T) {
				got := analyzeMapped(t, phpHandlerFor(ext), "x"+ext, mode, []byte("<?php system($_POST['c']);"))
				if got["webshell_content_realtime"] != alert.Critical {
					t.Fatalf("findings = %v, want a Critical webshell_content_realtime", got)
				}
			})
		}
	}
}

// Every way PHP can start code counts, wherever in the file it stands.
func TestHandlerMappedPageRecognizesEveryPHPOpening(t *testing.T) {
	filler := strings.Repeat("<p>plain page text</p>\n", 1500)
	for name, body := range map[string]string{
		"short tag":        "<? system($_POST['c']);",
		"echo tag":         "<?=system($_POST['c'])?>",
		"label after xml":  "<?xml:system($_POST['c']);",
		"asp tag":          "<% system($_POST['c']); %>",
		"script tag":       "<SCRIPT  language = 'php' >system($_POST['c']);</script>",
		"middle, then end": filler + "<?php /*" + strings.Repeat("-", 40000) + "*/ eval(base64_decode($x));",
		"after chunk size": strings.Repeat("-", 65535) + "<?php /*" + strings.Repeat("-", 40000) + "*/ eval(base64_decode($x));",
	} {
		t.Run(name, func(t *testing.T) {
			got := analyzeMapped(t, phpHandlerFor(".html"), "x.html", 0o644, []byte(body))
			if len(got) == 0 {
				t.Fatal("PHP in a handler-mapped page raised no finding")
			}
		})
	}
}

// Older sites map .html to PHP for the whole account. A page or script that
// holds no PHP runs nothing, so the PHP checks have nothing to judge in it.
func TestHandlerMappedFileWithoutPHPStaysQuiet(t *testing.T) {
	for name, tc := range map[string]struct{ ext, body string }{
		"paste link":  {".html", "<html><body><a href=\"https://pastebin.com/raw/abc123\">config</a></body></html>"},
		"tutorial":    {".html", "<html><body><pre>system($_GET['c'])</pre></body></html>"},
		"xhtml":       {".html", "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<html><body><pre>system($_GET['c'])</pre></body></html>"},
		"large page":  {".html", "<html><body>" + strings.Repeat("<p>text</p>\n", 20000) + "<pre>eval(base64_decode($x))</pre></body></html>"},
		"python tool": {".py", "import urllib.request\nurllib.request.urlopen('https://pastebin.com/raw/abc123')\n"},
	} {
		for _, mode := range []os.FileMode{0o644, 0o755} {
			t.Run(name+"/"+mode.String(), func(t *testing.T) {
				if got := analyzeMapped(t, phpHandlerFor(tc.ext), "page"+tc.ext, mode, []byte(tc.body)); len(got) != 0 {
					t.Fatalf("findings = %v, want none for a file without PHP", got)
				}
			})
		}
	}
}

// A harmless PHP opening must not replace the checks of the file's own type.
func TestHandlerMappedPageKeepsPhishingCheck(t *testing.T) {
	page := `<html><head><title>OneDrive</title></head><body><?php echo 'pastebin.com/raw/x'; ?>
<h1>Sign in to OneDrive</h1><form><input type="email"><input type="password"></form>
<script>fetch("https://login.example.com/collect")</script>` + strings.Repeat("<p>secured</p>", 40) + `</body></html>`
	got := analyzeMapped(t, phpHandlerFor(".html"), "index.html", 0o644, []byte(page))
	if got["phishing_realtime"] != alert.Critical || got["php_dropper_realtime"] != alert.Critical {
		t.Fatalf("findings = %v, want the phishing page and the PHP in it", got)
	}
}

func TestHandlerMappedFileMeetsPHPRules(t *testing.T) {
	useRealtimeRules(t, realtimeHighRule)
	for _, ext := range []string{".custom", ".html", ".jpg", ".pl", ".zip"} {
		got := analyzeMapped(t, phpHandlerFor(ext), "x"+ext, 0o644, []byte("<?php echo 'EVIL_MARKER_A'; ?>"))
		if got["signature_match_realtime"] != alert.High {
			t.Errorf("%s: findings = %v, want the PHP rule to match", ext, got)
		}
	}
}

// PHP runs past leading archive bytes, so a mapped archive is a program.
func TestHandlerMappedArchiveReachesBothRuleEngines(t *testing.T) {
	useRealtimeRules(t, realtimeHighRule)
	previous := yara.Active()
	yara.SetActive(matchingFanotifyYARABackend{})
	t.Cleanup(func() { yara.SetActive(previous) })
	var archive bytes.Buffer
	w := zip.NewWriter(&archive)
	if _, err := w.Create("readme.txt"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	archive.WriteString("<?php echo 'EVIL_MARKER_A'; ?>")
	got := analyzeMapped(t, phpHandlerFor(".zip"), "x.zip", 0o644, archive.Bytes())
	if got["signature_match_realtime"] != alert.High || got["yara_match_realtime"] != alert.Critical {
		t.Fatalf("findings = %v, want both rule engines to scan the archive", got)
	}
}

// A shell under a mapped extension gets the response a .php shell gets.
func TestHandlerMappedShellIsQuarantined(t *testing.T) {
	root := t.TempDir()
	t.Cleanup(checks.SetQuarantineDirForTest(filepath.Join(root, "quarantine")))
	cfg := &config.Config{StatePath: root}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.QuarantineFiles = true
	docroot := dropperWebrootFixture(t)
	fm := newDropperWiringTestMonitor(docroot, time.Minute)
	fm.cfg = cfg
	ch := make(chan alert.Finding, 32)
	fm.alertCh = ch
	fm.docRootPatterns = newWebRootSet([]string{docroot})
	if err := os.WriteFile(filepath.Join(docroot, ".htaccess"), []byte(phpHandlerFor(".html")), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(docroot, "x.html")
	if err := os.WriteFile(path, []byte("<?php system($_POST['c']);"), 0o755); err != nil {
		t.Fatal(err)
	}
	event, _ := fm.classifyEvent(path, openRawFd(t, path))
	fm.analyzeFile(event)
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("the shell is still served: %v, findings %v", err, drainChecks(ch))
	}
}
