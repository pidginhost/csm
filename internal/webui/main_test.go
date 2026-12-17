package webui

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

// TestMain keeps the firewall save path off the test host's socket table: its
// open connections must not add warnings to a settings test.
func TestMain(m *testing.M) {
	config.SetProcNetPath(filepath.Join(os.TempDir(), "csm-webui-test-no-proc-net"))
	os.Exit(m.Run())
}
