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
	prevScript := phpShieldPath
	t.Cleanup(func() { phpShieldPath = prevScript })
	phpShieldPath = filepath.Join(t.TempDir(), "php_shield.php")
	if err := os.WriteFile(phpShieldPath, []byte("<?php if (@file_exists('/home/' . $csm_m[1] . '/.csm-shield-disable')) return;"), 0644); err != nil {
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

func shieldMigrationConfig(t *testing.T, inst *Installer) *config.Config {
	t.Helper()
	cfg, err := inst.loadPHPShieldConfig()
	if err != nil {
		t.Fatal(err)
	}
	return cfg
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

	markers, err := inst.preparePHPShieldExemptions(shieldMigrationConfig(t, inst), false)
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
	if got := phpshield.ReadExemptList(list, os.Geteuid()); !slices.Equal(got, want) {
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
	markers, err := inst.preparePHPShieldExemptions(shieldMigrationConfig(t, inst), false)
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
	if _, err := inst.preparePHPShieldExemptions(shieldMigrationConfig(t, inst), false); err != nil {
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

func TestShieldMarkerRequiresInstalledLegacyShield(t *testing.T) {
	for _, installed := range []bool{false, true} {
		inst, home, list := setupShieldExemptMigration(t, "hostname: example.com\nintegrity:\n  binary_hash: ''\n  config_hash: ''\n  confd_hash: ''\n")
		if installed {
			if err := os.WriteFile(phpShieldPath, []byte(shieldContent), 0644); err != nil {
				t.Fatal(err)
			}
		} else {
			phpShieldPath += ".missing"
		}
		plantShieldMarker(t, home, "alice")
		markers, err := inst.preparePHPShieldExemptions(shieldMigrationConfig(t, inst), false)
		if err != nil || len(markers) != 0 || len(phpshield.ReadExemptList(list, os.Geteuid())) != 0 {
			t.Errorf("installed=%v: imported marker without a legacy Shield: markers=%v err=%v", installed, markers, err)
		}
	}
}

func TestShieldMigrationIgnoresDanglingMarker(t *testing.T) {
	inst, home, list := setupShieldExemptMigration(t, "hostname: example.com\nintegrity:\n  binary_hash: ''\n  config_hash: ''\n  confd_hash: ''\n")
	dir := filepath.Join(home, "alice")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", filepath.Join(dir, ".csm-shield-disable")); err != nil {
		t.Fatal(err)
	}
	loopDir := filepath.Join(home, "bob")
	if err := os.MkdirAll(loopDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".csm-shield-disable", filepath.Join(loopDir, ".csm-shield-disable")); err != nil {
		t.Fatal(err)
	}
	if markers, err := inst.preparePHPShieldExemptions(shieldMigrationConfig(t, inst), false); err != nil || len(markers) != 0 || len(phpshield.ReadExemptList(list, os.Geteuid())) != 0 {
		t.Fatalf("dangling marker migrated: %v, %v", markers, err)
	}
}

func TestShieldMigrationWithoutServiceEnvironment(t *testing.T) {
	t.Setenv("CSM_TEST_SHIELD_ENV", "")
	inst, home, list := setupShieldExemptMigration(t, "auto_response:\n  verdict_callback:\n    enabled: true\n    url: https://panel.example.com/verdict\n    hmac_secret_env: CSM_TEST_SHIELD_ENV\nintegrity:\n  binary_hash: ''\n  config_hash: ''\n  confd_hash: ''\n")
	plantShieldMarker(t, home, "alice")
	if _, err := inst.preparePHPShieldExemptions(shieldMigrationConfig(t, inst), false); err != nil {
		t.Fatal(err)
	}
	if got := phpshield.ReadExemptList(list, os.Geteuid()); !slices.Equal(got, []string{filepath.Join(home, "alice")}) {
		t.Fatalf("migrated homes = %v", got)
	}
}

func TestShieldRedeployBeforeRehashPreservesRollback(t *testing.T) {
	yaml := "hostname: example.com\nintegrity:\n  binary_hash: old\n  config_hash: ''\n  confd_hash: ''\n"
	inst, home, list := setupShieldExemptMigration(t, yaml)
	withPHPShieldRuntimePaths(t)
	withCageFSMountPoints(t, "")
	marker := plantShieldMarker(t, home, "alice")
	inst.BinaryPath = filepath.Join(t.TempDir(), "new-binary")
	if err := os.WriteFile(inst.BinaryPath, nil, 0700); err != nil {
		t.Fatal(err)
	}
	if err := inst.RedeployPHPShield(); err == nil || !strings.Contains(err.Error(), "rehash") {
		t.Fatalf("want pre-rehash redeploy refusal, got %v", err)
	}
	if data, err := os.ReadFile(inst.ConfigPath); err != nil || string(data) != yaml {
		t.Fatal("rollback config changed")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(list); !os.IsNotExist(err) {
		t.Fatalf("list changed: %v", err)
	}
	hash, err := integrity.HashFile(inst.BinaryPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := integrity.SignConfigFilePreserving(inst.ConfigPath, os.Getenv("CSM_CONFIG_DIR"), hash); err != nil {
		t.Fatal(err)
	}
	if err := inst.RedeployPHPShield(); err != nil {
		t.Fatal(err)
	}
	if got := phpshield.ReadExemptList(list, os.Geteuid()); !slices.Equal(got, []string{filepath.Join(home, "alice")}) {
		t.Fatalf("post-rehash list = %v", got)
	}
	if data, err := os.ReadFile(phpShieldPath); err != nil || string(data) != shieldContent {
		t.Fatal("new Shield missing")
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatalf("marker survived successful redeployment: %v", err)
	}

}

func TestShieldMigrationHonoursDropInOverride(t *testing.T) {
	yaml := "hostname: example.com\nintegrity:\n  binary_hash: ''\n  config_hash: ''\n  confd_hash: ''\n"
	inst, home, list := setupShieldExemptMigration(t, yaml)
	marker := plantShieldMarker(t, home, "alice")
	if err := os.WriteFile(filepath.Join(os.Getenv("CSM_CONFIG_DIR"), "10-policy.yaml"), []byte("php_shield:\n  exempt_accounts: null\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := inst.deployPHPShield(shieldMigrationConfig(t, inst), false); err == nil {
		t.Error("migrated an exemption overridden by a drop-in")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Error("removed unconverted marker")
	}
	if got := phpshield.ReadExemptList(list, os.Geteuid()); len(got) != 0 {
		t.Errorf("granted unconfigured exemptions: %v", got)
	}
	if data, err := os.ReadFile(inst.ConfigPath); err != nil || string(data) != yaml {
		t.Error("main config changed despite override")
	}
}

func TestShieldMigrationKeepsLegacyShieldIfHomeChanges(t *testing.T) {
	inst, home, list := setupShieldExemptMigration(t, "hostname: example.com\nintegrity:\n  binary_hash: ''\n  config_hash: ''\n  confd_hash: ''\n")
	marker := plantShieldMarker(t, home, "alice")
	original, err := os.ReadFile(phpShieldPath)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	resolvePHPShieldExemptHome = func(name string) (string, error) {
		calls++
		if calls == 1 {
			return filepath.Join(home, name), nil
		}
		return "", errors.New("home unavailable")
	}
	if err := inst.deployPHPShield(shieldMigrationConfig(t, inst), false); err == nil {
		t.Error("replaced Shield with incomplete migration")
	}
	if data, err := os.ReadFile(phpShieldPath); err != nil || string(data) != string(original) {
		t.Error("old Shield changed")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Error("legacy opt-out lost")
	}
	if _, err := os.Stat(list); !os.IsNotExist(err) {
		t.Errorf("published incomplete list: %v", err)
	}
}
