//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/wpcheck"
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
	event, admit := fm.classifyEvent(path, openRawFd(t, probe))
	if !admit || event.dropperOnly {
		t.Fatalf("expected content analysis for %q", path)
	}
	fm.analyzeFile(event)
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
		{"custom account root", []string{"/srv/users/*"}, "/srv/users/alice/.cagefs/tmp/.temp.1.cache.PHP"},
		{"nested mail", nil, "/home/alice/.cagefs/tmp/mail/cache.php"},
		{"nested config", nil, "/home/alice/.cagefs/tmp/.config/cache.php"},
		{"uploads cache", nil, "/home/alice/.cagefs/tmp/wp-content/uploads/cache.php"},
		{"language cache", nil, "/home/alice/.cagefs/tmp/wp-content/languages/cache.php"},
		{"upgrade cache", nil, "/home/alice/.cagefs/tmp/wp-content/upgrade/cache.php"},
		{"unpacked cache", nil, "/home/alice/.cagefs/tmp/wp-content/upgrade/cache/views/cache.php"},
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
	for _, path := range []string{
		"/home/alice/.cagefs/tmp/cache/0a1b2c.php",
		"/home/alice/.cagefs/tmp/cache/.config/.temp.1.cache.PHP",
		"/home/alice/.cagefs/tmp/wp-content/uploads/cache.php",
		"/home/alice/.cagefs/tmp/wp-content/languages/cache.php",
		"/home/alice/.cagefs/tmp/wp-content/upgrade/cache.php",
	} {
		t.Run(path, func(t *testing.T) {
			got := analyzeCageTmpProbe(t, []string{"/home/*"}, path, "<?php echo 'EVIL_MARKER_A'; ?>")
			if len(got) != 1 || got[0].Check != "signature_match_realtime" || got[0].Severity != alert.High || got[0].FilePath != path {
				t.Fatalf("got %+v, want one High signature_match_realtime at %s", got, path)
			}
		})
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
		"/home/.ssh/.cagefs/tmp/evil.php",
		"/home2/.cpanel/.cagefs/tmp/evil.php",
		"/home/.gnupg/.cagefs/tmp/evil.php",
		"/home/.cagefs/.cagefs/tmp/evil.php",
		"/home/alice/.cagefs/tmp/.ssh/evil.php",
		"/home/alice/.cagefs/tmp/.config/.cpanel/evil.php",
		"/home/alice/.cagefs/tmp/cache/.gnupg/evil.php",
		"/home/alice/.cagefs/tmp/.cagefs/tmp/evil.php",
		"/home/alice/.cagefs/tmp/x/.cagefs/tmp/evil.php",
	} {
		t.Run(path, func(t *testing.T) {
			got := analyzeCageTmpProbe(t, []string{"/home/*"}, path, cageTmpCleanTemplate)
			if len(got) != 1 || got[0].Check != "php_in_sensitive_dir_realtime" || got[0].Severity != alert.Critical || got[0].FilePath != path {
				t.Fatalf("got %+v, want one Critical php_in_sensitive_dir_realtime", got)
			}
		})
	}
}

func TestCageTmpStagedPHPWaitsForChecksum(t *testing.T) {
	for _, lateHeader := range []bool{false, true} {
		name := "cache only"
		if lateHeader {
			name = "late package mismatch"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			staging := filepath.Join(root, "alice/.cagefs/tmp/wp-content/upgrade/cache")
			path := filepath.Join(staging, "views/view.php")
			fake := &fakeWPVerifier{
				describe: describeStagedPlugin(staging, "views", "", wpcheck.VerdictNoVersion),
				verify:   func(wpcheck.Verification) wpcheck.Verdict { return wpcheck.VerdictMismatch },
			}
			fm, ch := newStagedPackageMonitor(t, fake)
			fm.accountRootPatterns = []string{filepath.Join(root, "*")}
			analyzeStaged(t, fm, path)
			if n := fm.stagedPackages().pendingCount(); n != 1 {
				t.Fatalf("queued %d files, want one awaiting a possible header", n)
			}
			if lateHeader {
				fake.describe = describeStagedPlugin(staging, "views", "1.0", wpcheck.VerdictReady)
			}
			fm.drainStagedPackages(time.Now().Add(2 * stagedPackageTimeout))
			if n := fm.stagedPackages().pendingCount(); n != 0 {
				t.Fatalf("%d files still pending after timeout", n)
			}
			got := drainFindings(ch)
			if lateHeader {
				if len(got) != 1 || got[0].Check != "php_in_sensitive_dir_realtime" || got[0].Severity != alert.Warning || got[0].FilePath != path {
					t.Fatalf("got %+v, want one checksum mismatch at %s", got, path)
				}
			} else if len(got) != 0 {
				t.Fatalf("got %+v for a clean cache without a package header", got)
			}
		})
	}
}
