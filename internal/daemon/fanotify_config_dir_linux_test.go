//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// A .config directory holds settings, but a site can serve files from one like
// from any other directory, so they get the same content checks, with or
// without the execute bit.

func analyzeConfigDirProbe(t *testing.T, path, content string, mode os.FileMode) map[string]alert.Severity {
	t.Helper()
	probe := filepath.Join(t.TempDir(), "probe")
	if err := os.WriteFile(probe, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	ch := make(chan alert.Finding, 8)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch, accountRootPatterns: []string{"/home/*"}}
	event, admit := fm.classifyEvent(path, openRawFd(t, probe))
	if !admit || event.dropperOnly {
		t.Fatalf("%s was not admitted for content analysis", path)
	}
	fm.analyzeFile(event)
	got := map[string]alert.Severity{}
	for _, f := range drainFindings(ch) {
		if _, dup := got[f.Check]; dup || f.FilePath != path {
			t.Fatalf("unexpected finding %+v", f)
		}
		got[f.Check] = f.Severity
	}
	return got
}

func TestFilesInConfigDirAreScanned(t *testing.T) {
	const shell = "<?php sys" + "tem($_GET['c']); ?>"
	const clean = "<?php return ['debug' => false];\n"
	const perl = "#!/usr/bin/perl\nuse CGI; my $c = param('cmd'); print `$c`; sys" + "tem($c); read(STDIN, $b, $ENV{CONTENT_LENGTH});\n"
	for _, tc := range []struct {
		name, path, content string
		mode                os.FileMode
		want                []string
	}{
		{"webshell in a site", "/home/alice/public_html/.config/a.php", shell, 0o644, []string{"webshell_content_realtime"}},
		{"upper-case extension", "/home/alice/public_html/.config/a.PHTML", shell, 0o644, []string{"webshell_content_realtime"}},
		{"atomic save", "/home/alice/public_html/.config/.temp.1.a.php", shell, 0o644, []string{"webshell_content_realtime"}},
		{"staged source", "/home/alice/public_html/.config/a.phps", shell, 0o644, []string{"webshell_content_realtime"}},
		{"account home", "/home/alice/.config/app/a.php", shell, 0o644, []string{"webshell_content_realtime"}},
		{"uploads", "/home/alice/public_html/wp-content/uploads/.config/a.php", shell, 0o644, []string{"php_in_uploads_realtime"}},
		{"executable webshell", "/home/alice/public_html/.config/a.php", shell, 0o755, []string{"executable_in_config_realtime", "webshell_content_realtime"}},
		{"executable webshell in tmp", "/tmp/.config/a.php", shell, 0o755, []string{"executable_in_config_realtime", "webshell_content_realtime"}},
		{"script backdoor", "/home/alice/public_html/.config/a.pl", perl, 0o644, []string{"cgi_backdoor_realtime"}},
		{"executable script backdoor", "/home/alice/public_html/.config/a.pl", perl, 0o755, []string{"executable_in_config_realtime", "cgi_backdoor_realtime"}},
		{"phishing page", "/home/alice/public_html/.config/login.html", phishingBody, 0o644, []string{"phishing_realtime"}},
		{"phishing kit archive", "/home/alice/public_html/.config/office365-login.zip", "PK\x03\x04", 0o644, []string{"phishing_kit_realtime"}},
		{"harvested logins", "/home/alice/public_html/.config/results.txt", strings.Repeat("user@example.com:password\n", 20), 0o644, []string{"credential_log_realtime"}},
		{"hosted image", "/home/alice/public_html/.config/icon.PNG", string(testPNG(t)) + remoteFetchPayload, 0o644, []string{"php_in_image_realtime"}},
		{"clean script", "/home/alice/.config/app/run.sh", "#!/bin/sh\necho ok\n", 0o644, nil},
		{"clean page", "/home/alice/public_html/.config/index.html", "<html><body>ok</body></html>", 0o644, nil},
		{"clean PHP", "/home/alice/public_html/.config/settings.php", clean, 0o644, nil},
		{"executable clean PHP", "/home/alice/.config/app/settings.php", clean, 0o755, []string{"executable_in_config_realtime"}},
		{"plain settings", "/home/alice/.config/app/settings.json", "{}", 0o644, nil},
		{"dropped binary in tmp", "/tmp/.config/worker", "\x7fELF", 0o755, []string{"executable_in_config_realtime"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := analyzeConfigDirProbe(t, tc.path, tc.content, tc.mode)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for _, check := range tc.want {
				severity := alert.Critical
				if check == "phishing_kit_realtime" {
					severity = alert.High
				}
				if got[check] != severity {
					t.Fatalf("got %v, want %s %s", got, severity, check)
				}
			}
		})
	}
}

func TestConfigDirInheritedPHPHandler(t *testing.T) {
	root := eventFilterDir(t)
	dir := filepath.Join(root, ".config")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".htaccess"), []byte("AddHandler application/x-httpd-php .custom\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	useRealtimeRules(t, strings.ReplaceAll(realtimeHighRule, ".php", ".custom"))
	fm := newDropperWiringTestMonitor(root, time.Minute)
	ch := make(chan alert.Finding, 8)
	fm.alertCh = ch
	fm.docRootPatterns = newWebRootSet([]string{root})
	path := filepath.Join(dir, "page.custom")
	if err := os.WriteFile(path, []byte("<?php echo 'EVIL_MARKER_A'; ?>"), 0o644); err != nil {
		t.Fatal(err)
	}
	event, admit := fm.classifyEvent(path, openRawFd(t, path))
	if !admit || !event.phpExecutable {
		t.Fatal("configured PHP handler was not recognized")
	}
	fm.analyzeFile(event)
	got := drainFindings(ch)
	if len(got) != 1 || got[0].Check != "signature_match_realtime" || got[0].Severity != alert.High || got[0].FilePath != path {
		t.Fatalf("findings = %+v, want the PHP signature match", got)
	}
}
