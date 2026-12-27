//go:build linux

package daemon

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

// A dropped write must get the decision its live event would have had, and
// only a handler mapping makes these files PHP.
func TestReconcileDropsScansHandlerMappedPHP(t *testing.T) {
	for _, ext := range []string{".custom", ".jpg", ".html"} {
		for _, mode := range []os.FileMode{0o644, 0o755} {
			t.Run(ext+"/"+mode.String(), func(t *testing.T) {
				root := eventFilterDir(t)
				fm := newDropperWiringTestMonitor(root, time.Minute)
				ch := make(chan alert.Finding, 32)
				fm.alertCh = ch
				fm.docRootPatterns = newWebRootSet([]string{root})
				if err := os.WriteFile(filepath.Join(root, ".htaccess"), []byte(phpHandlerFor(ext)), 0o644); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(root, "x"+ext)
				if err := os.WriteFile(path, []byte("<?php system($_POST['c']);"), mode); err != nil {
					t.Fatal(err)
				}
				fm.recordDroppedDir(path)
				fm.reconcileDrops()
				if got := drainChecks(ch); got["webshell_content_realtime"] != alert.Critical {
					t.Fatalf("findings = %v, want the mapped PHP recovered", got)
				}
				if got := requireReconcileQueue(t, fm); got.DroppedTotal != 0 || got.Depth != 0 {
					t.Fatalf("complete recovery reported a loss: %+v", got)
				}
			})
		}
	}
}

// Recovery opens every recent file to decide, but analyzes only what a live
// write would have. A socket raises no write event, so it is no loss.
func TestReconcileDropsAppliesLiveAdmission(t *testing.T) {
	root := eventFilterDir(t)
	fm := newDropperWiringTestMonitor(root, time.Minute)
	fm.docRootPatterns = newWebRootSet([]string{root})
	for name, mode := range map[string]os.FileMode{"plain.custom": 0o644, "notes.txt": 0o644, "tool": 0o755, "a.php": 0o644} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("<?php return true;"), mode); err != nil {
			t.Fatal(err)
		}
	}
	unreadableCandidate(t, filepath.Join(root, "app.sock"))
	previous := fileAnalyzer
	defer func() { fileAnalyzer = previous }()
	var analyzed []string
	fileAnalyzer = func(_ *FileMonitor, event fileEvent) {
		analyzed = append(analyzed, filepath.Base(event.path))
		if want := filepath.Base(event.path) == "tool"; event.dropperOnly != want {
			t.Errorf("%s: dropperOnly = %v, want %v", event.path, event.dropperOnly, want)
		}
	}
	fm.recordDroppedDir(filepath.Join(root, "a.php"))
	fm.reconcileDrops()
	if want := []string{"a.php", "tool"}; !slices.Equal(analyzed, want) {
		t.Fatalf("recovery analyzed %v, want %v", analyzed, want)
	}
	if got := requireReconcileQueue(t, fm); got.DroppedTotal != 0 || got.Depth != 0 {
		t.Fatalf("complete recovery reported a loss: %+v", got)
	}
}
