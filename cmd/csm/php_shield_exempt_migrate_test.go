package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/integrity"
	"github.com/pidginhost/csm/internal/phpshield"
)

func setupShieldExemptMigration(t *testing.T, yaml string) (inst *Installer, home, list string) {
	t.Helper()
	t.Setenv("CSM_CONFIG_DIR", t.TempDir())
	home = filepath.Join(t.TempDir(), "home")
	list = filepath.Join(t.TempDir(), "shield", "exempt")
	cfgPath := filepath.Join(t.TempDir(), "csm.yaml")
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	prevGlob, prevList, prevResolve := phpShieldMarkerGlob, phpShieldExemptListPath, resolvePHPShieldExemptHome
	t.Cleanup(func() {
		phpShieldMarkerGlob, phpShieldExemptListPath, resolvePHPShieldExemptHome = prevGlob, prevList, prevResolve
	})
	phpShieldMarkerGlob = filepath.Join(home, "*", ".csm-shield-disable")
	phpShieldExemptListPath = list
	resolvePHPShieldExemptHome = func(name string) (string, error) {
		dir := filepath.Join(home, name)
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			return "", errors.New("no such account")
		}
		return dir, nil
	}
	return &Installer{ConfigPath: cfgPath}, home, list
}

func plantShieldMarker(t *testing.T, home, account string) string {
	t.Helper()
	dir := filepath.Join(home, account)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, ".csm-shield-disable")
	if err := os.WriteFile(marker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return marker
}

// Old Shields let an account opt itself out with a marker file. Installing a
// Shield that ignores markers moves those accounts into the root-owned list
// first, so no site starts failing on upgrade, and only then removes them.
func TestPHPShieldMarkersMoveIntoExemptAccounts(t *testing.T) {
	inst, home, list := setupShieldExemptMigration(t, `# operator comment
hostname: example.com
php_shield:
  enabled: true
  exempt_accounts:
    - carol
integrity:
  binary_hash: "sha256:existing"
  config_hash: ""
  confd_hash: ""
`)
	if err := os.MkdirAll(filepath.Join(home, "carol"), 0o755); err != nil {
		t.Fatal(err)
	}
	alice := plantShieldMarker(t, home, "alice")
	bob := plantShieldMarker(t, home, "bob")
	invalid := plantShieldMarker(t, home, "not an account")
	// An account whose real home is elsewhere was never exempted by a file here.
	moved := plantShieldMarker(t, home, "dave")
	resolveDefault := resolvePHPShieldExemptHome
	resolvePHPShieldExemptHome = func(name string) (string, error) {
		if name == "dave" {
			return "/home2/dave", nil
		}
		return resolveDefault(name)
	}

	markers, err := inst.preparePHPShieldExemptions()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(inst.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"carol", "alice", "bob"}; !slices.Equal(cfg.PHPShield.ExemptAccounts, want) {
		t.Fatalf("exempt_accounts = %v, want %v", cfg.PHPShield.ExemptAccounts, want)
	}
	if stable, err := integrity.HashConfigStable(inst.ConfigPath); err != nil || cfg.Integrity.ConfigHash != stable {
		t.Fatalf("config not re-signed: %q vs %q (%v)", cfg.Integrity.ConfigHash, stable, err)
	}
	data, _ := os.ReadFile(inst.ConfigPath)
	if !strings.Contains(string(data), "# operator comment") {
		t.Fatalf("operator comment lost:\n%s", data)
	}
	want := []string{filepath.Join(home, "alice"), filepath.Join(home, "bob"), filepath.Join(home, "carol")}
	if got := phpshield.ReadExemptList(list); !slices.Equal(got, want) {
		t.Fatalf("list = %v, want %v", got, want)
	}
	// Markers stay until the new Shield is in place.
	for _, m := range []string{alice, bob} {
		if _, err := os.Stat(m); err != nil {
			t.Fatalf("marker %s removed before the new Shield landed: %v", m, err)
		}
	}
	if !slices.Equal(markers, []string{alice, bob}) {
		t.Fatalf("markers to remove = %v, want %v", markers, []string{alice, bob})
	}

	removePHPShieldMarkers(markers)
	for _, m := range []string{alice, bob} {
		if _, err := os.Lstat(m); !os.IsNotExist(err) {
			t.Fatalf("marker %s still present: %v", m, err)
		}
	}
	for _, m := range []string{invalid, moved} {
		if _, err := os.Stat(m); err != nil {
			t.Fatalf("marker %s the old Shield never honoured was touched: %v", m, err)
		}
	}
}

// Without markers the config is left byte for byte, so an upgrade does not
// write a key an older release would refuse.
func TestPHPShieldExemptPrepareWithoutMarkersKeepsConfig(t *testing.T) {
	yaml := "hostname: example.com\nintegrity:\n  binary_hash: \"\"\n  config_hash: \"\"\n  confd_hash: \"\"\n"
	inst, _, list := setupShieldExemptMigration(t, yaml)
	markers, err := inst.preparePHPShieldExemptions()
	if err != nil || len(markers) != 0 {
		t.Fatalf("markers=%v err=%v", markers, err)
	}
	if data, _ := os.ReadFile(inst.ConfigPath); string(data) != yaml {
		t.Fatalf("config rewritten:\n%s", data)
	}
	if data, err := os.ReadFile(list); err != nil || len(data) != 0 {
		t.Fatalf("list = %q, %v; want an empty list", data, err)
	}
}

func TestPHPShieldMarkerMigrationAddsMissingSection(t *testing.T) {
	inst, home, _ := setupShieldExemptMigration(t, "hostname: example.com\nintegrity:\n  binary_hash: \"\"\n  config_hash: \"\"\n  confd_hash: \"\"\n")
	plantShieldMarker(t, home, "alice")
	if _, err := inst.preparePHPShieldExemptions(); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(inst.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.PHPShield.ExemptAccounts, []string{"alice"}) || cfg.PHPShield.Enabled {
		t.Fatalf("php_shield = %+v, want only alice exempt", cfg.PHPShield)
	}
}
