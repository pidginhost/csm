package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/daemon"
	"github.com/pidginhost/csm/internal/integration/webserver"
	"github.com/pidginhost/csm/internal/phpshield"
	"github.com/pidginhost/csm/internal/platform"
)

var (
	shieldPinDirs    = checks.ShieldPinDirs
	prepareShieldPin = checks.PrepareShieldPin
)

// shieldPinListMax bounds how many site files each list prints.
const shieldPinListMax = 20

// preparePin returns the directories to pin the Shield for, or none when the
// operator does not let CSM change site settings. A failure returns none too:
// pinning would stop the plugins it could not register.
func (inst *Installer) preparePin(cfg *config.Config) ([]string, error) {
	if !checks.ShieldPinAllowed(cfg) {
		return nil, nil
	}
	// .htaccess conditions are read for the web server in use.
	platform.SetOverrides(daemon.PlatformOverridesFrom(cfg))
	fmt.Println("  Checking site PHP settings...")
	report, err := prepareShieldPin(context.Background(), cfg)
	if err != nil {
		return nil, fmt.Errorf("cannot register site plugins for PHP Shield: %w", err)
	}
	fmt.Print(shieldPinSummary(report))
	return shieldPinDirs(cfg), nil
}

func installedShieldPins(dir string) ([]string, error) {
	path := filepath.Join(dir, phpshield.IniName)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	data, err := readBoundedFile(path, 64<<10)
	if err != nil {
		return nil, err
	}
	return phpshield.PinnedDirs(data, phpShieldPath), nil
}

const shieldRefusedFix = "add /opt/csm/ to open_basedir in these files, or remove chroot, then run csm enable --php-shield"

// shieldRefusal is a PHP version CSM left without the setting on purpose.
type shieldRefusal struct {
	iniDir string
	files  []string
}

func (r shieldRefusal) Error() string {
	return fmt.Sprintf("skipped %s: PHP may be unable to open the Shield. Check open_basedir and chroot in %s. To fix it, %s", r.iniDir, strings.Join(r.files, ", "), shieldRefusedFix)
}

// apacheCanLock reports whether err leaves the Apache lock safe to apply. The
// lock points Apache's PHP at the Shield, so that PHP must be able to open it.
func apacheCanLock(err error) bool {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		return !slices.ContainsFunc(joined.Unwrap(), func(e error) bool { return !apacheCanLock(e) })
	}
	var refusal shieldRefusal
	return err == nil || errors.As(err, &refusal) && !phpshield.LoadedByApache(refusal.iniDir)
}

// refusedShieldIni reports whether the PHP reading iniDir must not get a new
// Shield setting, because it may be unable to open the script. A removed version
// is skipped without an error.
func refusedShieldIni(iniDir string) (bool, error) {
	path := filepath.Join(iniDir, phpshield.IniName)
	info, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return true, err
	}
	if err == nil && info.IsDir() {
		return true, fmt.Errorf("%s is a directory", path)
	}
	files := phpshield.RefusedBy(iniDir, phpShieldIniDirGlobs)
	if len(files) == 0 || err == nil && info.Mode().IsRegular() && phpshield.IniDirLoadsShield(iniDir, phpShieldPath) {
		return false, nil
	}
	if _, _, installed := phpshield.IniCoverage([]string{iniDir}, phpShieldPath); !installed {
		return true, nil
	}
	return true, shieldRefusal{iniDir, files}
}

// installedShieldPinDirs returns the pins of every PHP version together. An
// error names a setting it could not read.
func installedShieldPinDirs() (dirs []string, err error) {
	for _, dir := range discoverPHPShieldIniDirs() {
		pins, readErr := installedShieldPins(dir)
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("%s: %w", dir, readErr))
		}
		dirs = append(dirs, pins...)
	}
	slices.Sort(dirs)
	return slices.Compact(dirs), err
}

// configureShieldPHP writes the Shield's PHP settings. Only a config that loads
// and forbids pinning may undo a pin. When CSM cannot decide, the pins in
// place stay and also apply to PHP versions added since: the plugins were
// registered for every site.
func (inst *Installer) configureShieldPHP(cfg *config.Config) (int, error) {
	// Deployment preserves existing permissions, even a root-only script.
	if _, err := phpshield.ReadScript(phpShieldPath); err != nil {
		return 0, err
	}
	dirs, pinErr := inst.preparePin(cfg)
	if pinErr != nil || cfg == nil {
		var err error
		if dirs, err = installedShieldPinDirs(); err != nil {
			return 0, errors.Join(pinErr, fmt.Errorf("kept PHP settings, cannot read the installed one: %w", err))
		}
	}
	deployed, changed, writeErr := writePHPShieldIniFiles(dirs)
	err := errors.Join(pinErr, writeErr)
	if cfg != nil && len(dirs) != 0 && apacheCanLock(err) {
		// The module lock also reaches PHP with no scan directory, or
		// where an existing setting did not need a new file.
		for _, dir := range phpshield.ActiveIniDirs(phpShieldIniDirGlobs, phpShieldProcRoot) {
			if !phpshield.LoadedByApache(dir) {
				continue
			}
			if files := phpshield.RefusedBy(dir, phpShieldIniDirGlobs); len(files) != 0 {
				err = errors.Join(err, shieldRefusal{dir, files})
			}
		}
	}
	var apache webserver.ApacheShieldStatus
	if cfg != nil && apacheCanLock(err) {
		var lockErr error
		apache, lockErr = inst.ops().apacheShield(dirs)
		if lockErr != nil {
			err = errors.Join(err, fmt.Errorf("configuring Apache PHP Shield: %w", lockErr))
		} else if apache.Loaded {
			deployed++
			fmt.Printf("  Apache PHP module lock configured for %s\n", strings.Join(dirs, ", "))
			if !apache.Running {
				fmt.Println("  Apache is not running as a service. Reload it manually if it runs outside systemd")
			}
		}
	}
	if apache.Reloaded && len(changed) > 0 && shieldWebServer(cfg) != platform.WSLiteSpeed {
		// The Apache lock reload already retired mod_lsapi sockets.
		err = errors.Join(err, inst.restartShieldFPM(changed))
	} else {
		err = errors.Join(err, inst.restartShieldPHP(changed))
	}
	if err == nil && cfg != nil && !checks.ShieldPinAllowed(cfg) {
		err = checks.ClearShieldPin(cfg.StatePath)
	}
	return deployed, err
}

func shieldPinSummary(r checks.ShieldPinReport) string {
	var b strings.Builder
	list := func(title string, paths []string) {
		if len(paths) == 0 {
			return
		}
		fmt.Fprintf(&b, "  %s\n", title)
		for _, path := range paths[:min(len(paths), shieldPinListMax)] {
			fmt.Fprintf(&b, "    %s\n", checks.EscapeSiteText(path))
		}
		if extra := len(paths) - shieldPinListMax; extra > 0 {
			fmt.Fprintf(&b, "    and %d more\n", extra)
		}
	}
	if len(r.Kept) > 0 {
		fmt.Fprintf(&b, "  Registered security plugins from %d site setting(s) for compatible PHP handlers\n", len(r.Kept))
	}
	list("Security plugins over the account limit stop loading until registered", r.Deferred)
	if len(r.Deferred) > 0 {
		b.WriteString("  With the Apache PHP module alone, raise auto_response.max_file_actions_per_account_per_hour or reduce the site settings. Then run csm enable --php-shield again.\n")
	}
	list("Settings that no longer apply. Their PHP file is not loaded any more:", r.Stopped)
	if r.Incomplete {
		b.WriteString("  Warning: CSM could not read every site. A missed security plugin stops loading. Fix site access and run csm enable --php-shield again.\n")
	}
	return b.String()
}

// phpShieldPinDoctorChecks reports whether accounts can replace the Shield on
// a host where the operator lets CSM prevent it.
func phpShieldPinDoctorChecks(cfg *config.Config) []DoctorCheck {
	if !cfg.PHPShield.Enabled {
		return nil
	}
	const name = "php shield: account overrides"
	const fix = "run `csm enable --php-shield`"
	allowed := checks.ShieldPinAllowed(cfg)
	var want, open, pinned []string
	if allowed {
		want = shieldPinDirs(cfg)
	}
	installed := false
	for _, dir := range phpshield.ActiveIniDirs(phpShieldIniDirGlobs, phpShieldProcRoot) {
		have, err := installedShieldPins(dir)
		if err == nil {
			installed = true
		}
		pinned = append(pinned, have...)
		for _, d := range want {
			if !slices.Contains(have, d) && !slices.Contains(open, d) {
				open = append(open, d)
			}
		}
	}
	switch {
	case !installed, !allowed && len(pinned) == 0:
		return nil
	case !allowed:
		return []DoctorCheck{{
			Name:    name,
			Status:  "warn",
			Message: "site prepend settings are ignored while automatic .htaccess cleaning is off, so security plugins added since then do not load",
			Fix:     fix + " to let sites use their own setting again",
		}}
	case len(open) > 0:
		return []DoctorCheck{{
			Name:    name,
			Status:  "warn",
			Message: "accounts can still replace the Shield in " + strings.Join(open, ", "),
			Fix:     fix,
		}}
	case cfg.AutoResponseDryRunEnabled() && len(pinned) > 0:
		return []DoctorCheck{{
			Name:    name,
			Status:  "warn",
			Message: "site prepend settings are ignored and automatic response is in dry run, so security plugins added since then do not load",
			Fix:     "set auto_response.dry_run: false, or " + fix + " again after adding a plugin",
		}}
	}
	return []DoctorCheck{{Name: name, Status: "ok", Message: "accounts cannot replace it under PHP-FPM, CGI or LiteSpeed PHP"}}
}
