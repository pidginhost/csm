package main

import (
	"slices"
	"strings"
	"time"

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
	const name = "php shield: coverage"
	shield, err := readBoundedFile(phpShieldPath, 1<<20)
	if err != nil {
		return []DoctorCheck{{
			Name:    name,
			Status:  "warn",
			Message: "php_shield.enabled is set but the Shield script " + phpShieldPath + " is missing or unreadable, so it protects no PHP request",
			Fix:     "run `csm install --php-shield-only`",
		}}
	}
	if !strings.Contains(string(shield), "'"+phpshield.PreludeListPath+"'") {
		return []DoctorCheck{{
			Name:    name,
			Status:  "warn",
			Message: "the installed PHP Shield is older than this CSM: CSM leaves plugin prepend settings active",
			Fix:     "run `csm install --php-shield-only`",
		}}
	}
	written, missing := phpshield.IniCoverage(phpShieldIniDirGlobs, phpShieldPath)
	if len(written) == 0 {
		return []DoctorCheck{{Name: name, Status: "warn", Message: "no supported PHP ini directories were found", Fix: "verify the active PHP configuration"}}
	}
	if len(missing) > 0 {
		return []DoctorCheck{{
			Name:    name,
			Status:  "warn",
			Message: "PHP runs without the Shield for the versions configured in " + strings.Join(missing, ", "),
			Fix:     "run `csm enable --php-shield`, then restart PHP",
		}}
	}
	var warnings, fixes []string
	if warning, fix := fpmCoverageWarning(written); warning != "" {
		warnings = append(warnings, warning)
		fixes = append(fixes, fix)
	}
	if snap == nil {
		warnings = append(warnings, "site findings are unavailable")
		fixes = append(fixes, "check csm.service and run csm doctor again")
	} else if len(snap.PHPShieldOff) > 0 {
		warnings = append(warnings, "per-directory settings keep the Shield off: "+strings.Join(snap.PHPShieldOff, ", "))
		if cfg.AutoResponse.Enabled && cfg.AutoResponse.CleanHtaccess {
			fixes = append(fixes, "CSM keeps settings it cannot switch off safely; review the listed files and remove their auto_prepend_file lines")
		} else {
			fixes = append(fixes, "enable auto_response with clean_htaccess, or remove the auto_prepend_file lines from the listed files")
		}
	}
	if len(warnings) > 0 {
		return []DoctorCheck{{Name: name, Status: "warn", Message: strings.Join(warnings, ". "), Fix: strings.Join(fixes, "\n")}}
	}
	return []DoctorCheck{{Name: name, Status: "ok", Message: "every detected PHP version is configured to load the Shield and no site override has been reported"}}
}

func fpmCoverageWarning(written map[string]time.Time) (string, string) {
	masters, err := phpshield.FPMMasters(phpShieldProcRoot)
	if err != nil {
		return "PHP-FPM coverage could not be verified: " + err.Error(), "check access to /proc and run csm doctor again"
	}
	uncovered := phpshield.UncoveredFPM(masters, written)
	if len(uncovered) == 0 {
		return "", ""
	}
	var dirs, units []string
	manual := false
	for _, m := range uncovered {
		if !slices.Contains(dirs, m.IniDir) {
			dirs = append(dirs, m.IniDir)
		}
		if m.Unit == "" || written[m.IniDir].IsZero() || m.Started.IsZero() {
			manual = true
		} else if !slices.Contains(units, m.Unit) {
			units = append(units, m.Unit)
		}
	}
	fix := "verify PHP-FPM settings and process start times, then restart affected PHP-FPM services"
	if !manual {
		fix = "systemctl restart " + strings.Join(units, " ")
	}
	return "cannot confirm PHP-FPM started after the Shield setting was written for " + strings.Join(dirs, ", "), fix
}
