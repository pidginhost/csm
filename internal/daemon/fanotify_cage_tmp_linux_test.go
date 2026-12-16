//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// CageFS mounts ~/.cagefs/tmp as the account's /tmp, so PHP there is judged by
// content like PHP in any other temporary directory.

const cageTmpCleanTemplate = `<?php
class __TwigTemplate_0a1b2c extends Template {
    protected function doDisplay(array $context, array $blocks = []) {
        echo "<h1>"; echo twig_escape_filter($this->env, $context["title"], "html"); echo "</h1>";
    }
}
`

func analyzeCageTmpProbe(t *testing.T, roots []string, path, content string) []alert.Finding {
	t.Helper()
	probe := filepath.Join(t.TempDir(), "probe.php")
	if err := os.WriteFile(probe, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	ch := make(chan alert.Finding, 8)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch, accountRootPatterns: roots}
	if !fm.isInteresting(path) {
		t.Fatalf("isInteresting(%q) = false, want the write analyzed", path)
	}
	fm.analyzeFile(fileEvent{path: path, fd: openRawFd(t, probe)})
	return drainFindings(ch)
}

func TestCleanPHPInCageTmpIsQuiet(t *testing.T) {
	for _, tc := range []struct {
		name  string
		roots []string
		path  string
	}{
		{"template cache", []string{"/home/*"}, "/home/alice/.cagefs/tmp/cache/0a/0a1b2c.php"},
		{"directly in tmp", []string{"/home/*"}, "/home/alice/.cagefs/tmp/0a1b2c.php"},
		{"further home partition", []string{"/home/*"}, "/home2/alice/.cagefs/tmp/cache/0a1b2c.php"},
		{"default account roots", nil, "/home/alice/.cagefs/tmp/cache/0a1b2c.phtml"},
		{"redundant separators", []string{"/home/*"}, "/home/alice//.cagefs//tmp/0a1b2c.php"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := analyzeCageTmpProbe(t, tc.roots, tc.path, cageTmpCleanTemplate); len(got) != 0 {
				t.Fatalf("got %+v, want no findings for clean PHP", got)
			}
		})
	}
}

func TestMaliciousPHPInCageTmpIsCritical(t *testing.T) {
	const path = "/home/alice/.cagefs/tmp/cache/0a1b2c.php"
	got := analyzeCageTmpProbe(t, []string{"/home/*"}, path, "<?php sys"+"tem($_GET['c']); ?>")
	if len(got) != 1 || got[0].Check != "webshell_content_realtime" || got[0].Severity != alert.Critical || got[0].FilePath != path {
		t.Fatalf("got %+v, want one Critical webshell_content_realtime", got)
	}
}

func TestSignatureMatchInCageTmpIsReported(t *testing.T) {
	useRealtimeRules(t, realtimeHighRule)
	const path = "/home/alice/.cagefs/tmp/cache/0a1b2c.php"
	got := analyzeCageTmpProbe(t, []string{"/home/*"}, path, "<?php echo 'EVIL_MARKER_A'; ?>")
	if len(got) != 1 || got[0].Check != "signature_match_realtime" || got[0].FilePath != path {
		t.Fatalf("got %+v, want one signature_match_realtime", got)
	}
}

func TestPHPElsewhereInCageDirStaysCritical(t *testing.T) {
	for _, path := range []string{
		"/home/alice/.cagefs/evil.php",
		"/home/alice/.cagefs/var/cache/evil.php",
		"/home/alice/.cagefs/tmpfiles/evil.php",
		"/home/alice/.cagefs/TMP/evil.php",
		"/home/alice/public_html/.cagefs/tmp/evil.php",
		"/opt/data/.cagefs/tmp/evil.php",
		"/home/alice/.cagefs/tmp/.ssh/evil.php",
		"/home/alice/.cagefs/tmp/x/.cagefs/tmp/evil.php",
	} {
		t.Run(path, func(t *testing.T) {
			got := analyzeCageTmpProbe(t, []string{"/home/*"}, path, cageTmpCleanTemplate)
			if len(got) != 1 || got[0].Check != "php_in_sensitive_dir_realtime" || got[0].Severity != alert.Critical {
				t.Fatalf("got %+v, want one Critical php_in_sensitive_dir_realtime", got)
			}
		})
	}
}
