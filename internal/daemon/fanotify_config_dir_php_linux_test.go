//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// A .config directory holds settings, but a site can serve PHP from one like
// from any other directory, so PHP there is scanned with or without the
// execute bit.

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

func TestPHPInConfigDirIsScanned(t *testing.T) {
	const shell = "<?php sys" + "tem($_GET['c']); ?>"
	const clean = "<?php return ['debug' => false];\n"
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
				if got[check] != alert.Critical {
					t.Fatalf("got %v, want Critical %s", got, check)
				}
			}
		})
	}
}
