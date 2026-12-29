package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/phpshield"
)

func TestApacheShieldRestoreRetainsRegisteredPlugins(t *testing.T) {
	cfg, ini, list, _ := shieldResponseFixture(t, "")
	ctx := context.Background()
	if report, err := PrepareShieldPin(ctx, cfg); err != nil || !slices.Equal(report.Kept, []string{ini}) {
		t.Fatalf("registration %+v, %v", report, err)
	}
	original := requireApacheShieldUnlocked
	t.Cleanup(func() { requireApacheShieldUnlocked = original })
	locked := errors.New("Apache lock still loaded")
	requireApacheShieldUnlocked = func() error { return locked }
	for _, state := range []string{cfg.StatePath, filepath.Join(t.TempDir(), "absent")} {
		if restored, err := RestoreAllShieldOverrides(ctx, state); restored != 0 || !errors.Is(err, locked) {
			t.Fatalf("restore while locked %d, %v", restored, err)
		}
		if got := phpshield.ReadPreludeList(list, os.Geteuid()); len(got) != 1 || got[0].Dir != filepath.Dir(ini) {
			t.Fatalf("live plugin lost: %+v", got)
		}
		if pins, err := readShieldPaths(cfg.StatePath, shieldPinRecordName); err != nil || !slices.Equal(pins, []string{ini}) {
			t.Fatalf("registrations %v, %v", pins, err)
		}
	}
	requireApacheShieldUnlocked = func() error { return nil }
	if restored, err := RestoreAllShieldOverrides(ctx, cfg.StatePath); restored != 0 || err != nil || ShieldOverridesRecorded(cfg.StatePath) {
		t.Fatalf("retry %d, %v", restored, err)
	}
	if _, err := os.Stat(list); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plugin list remains after unlock: %v", err)
	}
}
