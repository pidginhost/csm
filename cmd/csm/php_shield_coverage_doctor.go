package main

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/health"
	"github.com/pidginhost/csm/internal/integration/webserver"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
)

var inspectApacheShield = webserver.InspectApacheShield
var apacheShieldPresent = webserver.ApacheShieldPresent
var phpShieldManualIniDirGlobs = phpshield.ManualIniDirGlobs

// A stale lock or a failed inspection can produce a check without Apache
// reporting a PHP module. Only the module identifies an installation.
func phpShieldApacheDoctorChecks(cfg *config.Config) ([]DoctorCheck, bool) {
	dirs := shieldPinDirs(cfg)
	st, err := inspectApacheShield(platform.Detect(), dirs)
	check := DoctorCheck{Name: "php shield: Apache module", Status: "warn", Fix: "run csm enable --php-shield and check the Apache configuration"}
	switch {
	case err != nil:
		check.Message = "cannot verify Apache PHP Shield settings"
		check.Fix = "check the Apache configuration test, service state and ownership of the PHP Shield includes"
	case st.Module == "" && !st.Installed:
		return nil, false
	case !checks.ShieldPinAllowed(cfg) && st.Installed:
		check.Message = "Apache PHP Shield settings remain while automatic cleaning is off"
	case st.Module == "":
		check.Message = "Apache does not report a supported PHP module for the installed lock"
	case !checks.ShieldPinAllowed(cfg):
		check.Message = "accounts can replace the Shield under the Apache PHP module while automatic cleaning is off"
		check.Fix = "to lock it, enable automatic .htaccess cleaning outside observe mode and run csm enable --php-shield"
	case !st.Loaded:
		check.Message = "accounts can still replace the Shield under the Apache PHP module. Cannot confirm a lock for " + strings.Join(dirs, ", ")
	case !st.Running:
		check.Message = "the Apache configuration includes the lock but the service is not running"
		check.Fix = "check the service and reload Apache if it runs outside systemd"
	default:
		check.Status = "ok"
		check.Message = "Apache configuration loads the " + st.Module + " lock under " + strings.Join(dirs, ", ") + ". Live workers and individual sites are unverified"
		check.Fix = ""
	}
	return []DoctorCheck{check}, st.Module != ""
}

// phpShieldCoverageDoctorChecks reports where PHP runs without the Shield:
// PHP versions that do not load it, and per-directory settings that still
// switch it off.
func phpShieldCoverageDoctorChecks(cfg *config.Config, snap *health.Snapshot) []DoctorCheck {
	if !cfg.PHPShield.Enabled {
		if apacheShieldPresent(platform.Detect()) {
			return []DoctorCheck{{
				Name: "php shield: Apache module", Status: "warn",
				Message: "the Apache PHP Shield lock remains while monitoring is disabled",
				Fix:     "run csm disable --php-shield and restart CSM",
			}}
		}
		return nil
	}
	const name = "php shield: coverage"
	shield, err := phpshield.ReadScript(phpShieldPath)
	if err != nil {
		return []DoctorCheck{{
			Name:    name,
			Status:  "warn",
			Message: "the Shield script is missing or unreadable: " + err.Error(),
			Fix:     "check PHP worker permissions on the script and its directory. If the script is missing, run `csm install --php-shield-only`",
		}}
	}
	if !shieldLoadsPreludes(shield) {
		return []DoctorCheck{{
			Name:    name,
			Status:  "warn",
			Message: "the installed PHP Shield is older than this CSM: CSM leaves plugin prepend settings active",
			Fix:     "run `csm install --php-shield-only`",
		}}
	}
	apache, apachePHP := phpShieldApacheDoctorChecks(cfg)
	written, missing, installed := phpshield.IniCoverage(phpShieldIniDirGlobs, phpShieldPath)
	manualWritten, manual, manualInstalled := phpshield.IniCoverage(phpShieldManualIniDirGlobs, phpShieldPath)
	maps.Copy(written, manualWritten)
	installed = installed || manualInstalled
	masters, scanErr := phpshield.FPMMasters(phpShieldProcRoot)
	poolsLoad := false
	poolDirs := make(map[string]bool)
	masters = slices.DeleteFunc(masters, func(m phpshield.FPMMaster) bool {
		if !m.LoadsShield(phpShieldProcRoot, shield, phpShieldPath) {
			return false
		}
		poolsLoad = true
		if m.IniDir != "" {
			poolDirs[m.IniDir] = true
		}
		return true
	})
	// All masters sharing a directory must load the Shield independently.
	for _, m := range masters {
		delete(poolDirs, m.IniDir)
	}
	coveredByPools := func(dir string) bool {
		return poolDirs[dir] && phpshield.PoolSettingsSuffice(dir, phpShieldPath)
	}
	manual = slices.DeleteFunc(manual, coveredByPools)
	var refused, refusing []string
	missing = slices.DeleteFunc(missing, func(dir string) bool {
		files := phpshield.RefusedBy(dir, phpShieldIniDirGlobs)
		if len(files) == 0 {
			return coveredByPools(dir)
		}
		refused = append(refused, dir)
		refusing = append(refusing, files...)
		return true
	})
	var warnings, fixes []string
	if len(refused) > 0 {
		warnings = append(warnings, "the Shield is off in "+strings.Join(refused, ", ")+", because PHP may be unable to open it. Check open_basedir and chroot in "+strings.Join(refusing, ", "))
		fixes = append(fixes, shieldRefusedFix)
	}
	if len(manual) > 0 {
		warnings = append(warnings, "CSM does not manage the PHP that reads "+strings.Join(manual, ", ")+", and it runs without the Shield")
		fixes = append(fixes, "check pool and site restrictions and overrides. Set `auto_prepend_file = "+phpShieldPath+"` in "+phpshield.IniName+" in each of these directories, then restart that PHP")
	}
	if !installed && !poolsLoad && len(apache) == 0 {
		warnings = append(warnings, "no supported PHP installation was found")
		fixes = append(fixes, "verify the active PHP configuration")
	} else if len(missing) > 0 {
		warnings = append(warnings, "cannot confirm PHP Shield coverage in "+strings.Join(missing, ", "))
		fixes = append(fixes, "check for auto_prepend_file overrides in PHP, pool and web server settings. Run `csm enable --php-shield`, then restart PHP")
	}
	if !installed && !apachePHP && poolsLoad {
		// The ini check still accounts for running masters of removed versions.
		globs := slices.Concat(phpShieldIniDirGlobs, phpShieldManualIniDirGlobs)
		var unknown []string
		for _, m := range masters {
			if m.IniDir != "" && !m.KnownIniDir(written, globs) {
				unknown = append(unknown, checks.DisplayField(m.Config))
			}
		}
		if len(unknown) > 0 {
			slices.Sort(unknown)
			warnings = append(warnings, "cannot confirm PHP Shield coverage for PHP-FPM configured in "+strings.Join(slices.Compact(unknown), ", "))
			fixes = append(fixes, "for pools serving sites, check open_basedir, chroot and existing prepend settings before setting `php_admin_value[auto_prepend_file] = "+phpShieldPath+"`. Restart PHP-FPM after changes")
		}
	}
	if warning, fix := fpmCoverageWarning(masters, scanErr, written, refused); warning != "" {
		warnings = append(warnings, warning)
		fixes = append(fixes, fix)
	}
	if snap == nil {
		warnings = append(warnings, "site findings are unavailable")
		fixes = append(fixes, "check csm.service and run csm doctor again")
	} else if len(snap.PHPShieldOff) > 0 {
		warnings = append(warnings, "per-directory settings may keep the Shield off: "+strings.Join(snap.PHPShieldOff, ", "))
		fix := "review active auto_prepend_file overrides in the listed files and preserve plugin and routing settings"
		if !cfg.AutoResponse.Enabled || !cfg.AutoResponse.CleanHtaccess {
			fix = "enable auto_response with clean_htaccess, or " + fix
		} else if cfg.AutoResponseDryRunEnabled() {
			fix = "set auto_response.dry_run: false, or " + fix
		}
		fixes = append(fixes, fix)
	}
	if len(warnings) > 0 {
		return append(apache, DoctorCheck{Name: name, Status: "warn", Message: strings.Join(warnings, ". "), Fix: strings.Join(fixes, "\n")})
	}
	if !installed && !poolsLoad {
		return apache
	}
	covered := "every detected PHP version with an ini directory"
	if !installed {
		covered = "every pool of a running PHP-FPM"
	}
	return append(apache, DoctorCheck{Name: name, Status: "ok", Message: covered + " is configured to load the Shield and no site override has been reported"})
}

func shieldLoadsPreludes(shield []byte) bool {
	return strings.Contains(string(shield), "'"+phpshield.PreludeListPath+"'")
}

func fpmCoverageWarning(masters []phpshield.FPMMaster, err error, written map[string]time.Time, refused []string) (string, string) {
	if err != nil {
		return "PHP-FPM coverage could not be verified: " + err.Error(), "check access to /proc and run csm doctor again"
	}
	masters = slices.DeleteFunc(masters, func(m phpshield.FPMMaster) bool { return slices.Contains(refused, m.IniDir) })
	uncovered := phpshield.UncoveredFPM(masters, written, slices.Concat(phpShieldIniDirGlobs, phpShieldManualIniDirGlobs))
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
