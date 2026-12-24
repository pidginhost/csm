package webui

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/modsec"
)

// TestMain keeps the firewall save path off the test host's socket table: its
// open connections must not add warnings to a settings test.
func TestMain(m *testing.M) {
	// The test host's web server and accounts are not part of any test.
	checks.PinSiteDiscoveryForTest()
	config.SetProcNetPath(filepath.Join(os.TempDir(), "csm-webui-test-no-proc-net"))
	os.Exit(modsec.RunTestsWithLockDir(m.Run))
}
