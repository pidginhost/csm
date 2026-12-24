//go:build linux && bpf

package daemon

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSensitiveTargetsHookRegularFilesOnly(t *testing.T) {
	dir := t.TempDir()
	unit := filepath.Join(dir, "unit")
	if err := os.WriteFile(unit, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	enabled, masked := filepath.Join(dir, "enabled"), filepath.Join(dir, "masked")
	for link, target := range map[string]string{enabled: unit, masked: "/dev/null"} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	hooked, present := sensitiveTargets([]string{masked, enabled, filepath.Join(dir, "missing")})
	if want := []string{masked, enabled}; !slices.Equal(present, want) {
		t.Errorf("present = %v, want %v", present, want)
	}
	// A write to an enabled unit is reported for the unit, not for its link.
	for _, order := range [][]string{{unit, enabled}, {enabled, unit}} {
		if hooked, _ := sensitiveTargets(order); len(hooked) != 1 || !slices.Contains(slices.Collect(maps.Values(hooked)), unit) {
			t.Errorf("%v: hooked = %v, want only %s", order, hooked, unit)
		}
	}
	if len(hooked) != 1 || !slices.Contains(slices.Collect(maps.Values(hooked)), enabled) {
		t.Errorf("hooked = %v, want only %s", hooked, enabled)
	}
}
