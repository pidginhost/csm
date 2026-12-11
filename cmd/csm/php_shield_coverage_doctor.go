package main

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/health"
	"github.com/pidginhost/csm/internal/phpshield"
)

// phpShieldCoverageDoctorChecks reports where PHP runs without the Shield:
// PHP versions that do not load it, and per-directory settings that still
// switch it off.
func phpShieldCoverageDoctorChecks(cfg *config.Config, snap *health.Snapshot) []DoctorCheck {
	if !cfg.PHPShield.Enabled {
		return nil
	}
	shield, err := readBoundedFile(phpShieldPath, 1<<20)
	if err != nil {
		return nil
	}
	const name = "php shield: coverage"
	if !strings.Contains(string(shield), "'"+phpshield.PreludeListPath+"'") {
		return []DoctorCheck{{
			Name:    name,
			Status:  "warn",
			Message: "the installed PHP Shield is older than this CSM: security plugins that load before WordPress stop loading when CSM switches their setting off",
			Fix:     "run `csm install --php-shield-only`",
		}}
	}
	var missing []string
	for _, dir := range discoverPHPShieldIniDirs() {
		if _, err := os.Lstat(filepath.Join(dir, "zzz_csm_shield.ini")); err != nil {
			missing = append(missing, dir)
		}
	}
	if len(missing) > 0 {
		return []DoctorCheck{{
			Name:    name,
			Status:  "warn",
			Message: "PHP runs without the Shield for the versions configured in " + strings.Join(missing, ", "),
			Fix:     "run `csm enable --php-shield`, then restart PHP",
		}}
	}
	if snap != nil && len(snap.PHPShieldOff) > 0 {
		return []DoctorCheck{{
			Name:    name,
			Status:  "warn",
			Message: "per-directory settings keep the Shield off: " + strings.Join(snap.PHPShieldOff, ", "),
			Fix:     "enable auto_response, or remove the auto_prepend_file lines from the listed files",
		}}
	}
	return []DoctorCheck{{Name: name, Status: "ok", Message: "every PHP version loads the Shield and no site setting switches it off"}}
}
