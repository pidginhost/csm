package parseworker

import (
	"os"
	"runtime/debug"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/phar"
)

// slowedDown reports a build that splits several times slower than a release.
func slowedDown() bool {
	info, ok := debug.ReadBuildInfo()
	return testing.CoverMode() != "" || ok && slices.Contains(info.Settings, debug.BuildSetting{Key: "-race", Value: "true"})
}

// The worker is this program too, so both sides get more time.
func TestMain(m *testing.M) {
	if slowedDown() {
		phar.SplitTimeout *= 5
		pharTimeout *= 5
	}
	os.Exit(m.Run())
}

func TestPharTimeouts(t *testing.T) {
	t.Logf("slowed down: %v", slowedDown())
	split, call := 1500*time.Millisecond, 3*time.Second
	if slowedDown() {
		split, call = 7500*time.Millisecond, 15*time.Second
	}
	if phar.SplitTimeout != split || pharTimeout != call {
		t.Fatalf("split and call limits are %v and %v, want %v and %v", phar.SplitTimeout, pharTimeout, split, call)
	}
}
