package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

func TestForwarderWatcherReportsOversizedFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a file owned by an account")
	}
	dir := t.TempDir()
	old := valiasesDir
	valiasesDir = dir
	t.Cleanup(func() { valiasesDir = old })
	path := filepath.Join(dir, "example.com")
	if err := os.WriteFile(path, []byte("info: user@example.net\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 1<<30); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	alerts := make(chan alert.Finding, 4)
	(&ForwarderWatcher{alertCh: alerts}).handleFileChange("example.com")
	close(alerts)
	for f := range alerts {
		if f.Check == "email_suspicious_forwarder" && strings.Contains(f.Message, "too large") {
			return
		}
	}
	t.Error("oversized forwarder file was not reported")
}
