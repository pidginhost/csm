package parseworker

import (
	"os"
	"testing"

	"github.com/pidginhost/csm/internal/phar"
)

// The race detector and the coverage counters of all packages slow a split down
// several times. The worker is this program too, so both sides get more time.
func TestMain(m *testing.M) {
	if testing.CoverMode() != "" {
		phar.SplitTimeout *= 5
		pharTimeout *= 5
	}
	os.Exit(m.Run())
}
