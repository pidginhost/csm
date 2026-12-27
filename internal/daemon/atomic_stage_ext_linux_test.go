//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

// A staging name whose final name would have no extension is still a PHP file
// to the web server, so it must meet the PHP content checks as it is.
func TestAtomicStageNameWithExecutableExtensionIsScanned(t *testing.T) {
	for _, name := range []string{".temp.1.a.php", ".temp.1.php", ".temp.1.PHTML"} {
		for _, dropper := range []bool{true, false} {
			root := eventFilterDir(t)
			fm := newDropperWiringTestMonitor(root, time.Minute)
			if !dropper {
				fm.dropper = nil
			}
			fm.docRootPatterns = newWebRootSet([]string{root})
			ch := make(chan alert.Finding, 32)
			fm.alertCh = ch
			path := filepath.Join(root, name)
			if err := os.WriteFile(path, []byte("<?php system($_POST['c']);"), 0o644); err != nil {
				t.Fatal(err)
			}
			event, admit := fm.classifyEvent(path, openRawFd(t, path))
			if !admit || event.dropperOnly {
				t.Errorf("%s dropper=%v: admit=%v dropperOnly=%v, want content analysis", name, dropper, admit, event.dropperOnly)
				continue
			}
			fm.analyzeFile(event)
			if got := drainChecks(ch); got["webshell_content_realtime"] != alert.Critical {
				t.Errorf("%s dropper=%v: findings = %v, want a Critical webshell_content_realtime", name, dropper, got)
			}
		}
	}
}
