package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/atomicio"
)

// SeccompDropInBaseName is the file name CSM writes inside each unit's
// /etc/systemd/system/<unit>.d/ override directory. Stable so the
// hardening audit can scan for it and the remove path can clean up
// without guessing.
const SeccompDropInBaseName = "csm-copy-fail-seccomp.conf"

// seccompDropInContent is the byte-exact body of every drop-in CSM
// writes. The marker comment lets a curious sysadmin understand who
// manages the file without consulting external docs.
const seccompDropInContent = `# CSM Copy Fail (CVE-2026-31431) seccomp mitigation - managed by CSM.
# Blocks socket(AF_ALG, ...) for processes spawned by this unit.
# Remove this file to disable.
[Service]
RestrictAddressFamilies=~AF_ALG
`

// afAlgSeccompCandidateUnits is the catalog of systemd units that, on
// shared-hosting servers, regularly spawn untrusted user-level code
// and therefore need the AF_ALG block. Units that do not exist on the
// running host are filtered out at apply time.
//
// The list is intentionally inclusive: a unit that does not exist
// adds zero overhead because we filter via systemctl list-unit-files
// before writing anything.
var afAlgSeccompCandidateUnits = []string{
	// Web servers
	"lshttpd.service", // LiteSpeed (cPanel default)
	"httpd.service",   // Apache (RHEL family, cPanel EA4 fallback)
	"apache2.service", // Apache (Debian/Ubuntu)
	"nginx.service",   // Nginx
	// PHP-FPM, cPanel EA4
	"ea-php72-php-fpm.service",
	"ea-php73-php-fpm.service",
	"ea-php74-php-fpm.service",
	"ea-php80-php-fpm.service",
	"ea-php81-php-fpm.service",
	"ea-php82-php-fpm.service",
	"ea-php83-php-fpm.service",
	"ea-php84-php-fpm.service",
	"cpanel_php_fpm.service",
	// PHP-FPM, generic distro versions
	"php-fpm.service",
	"php7.4-fpm.service",
	"php8.0-fpm.service",
	"php8.1-fpm.service",
	"php8.2-fpm.service",
	"php8.3-fpm.service",
	"php8.4-fpm.service",
	// Cron and mail (drop privileges to user before running content
	// filters or scheduled scripts)
	"crond.service",
	"cron.service",
	"exim.service",
	"dovecot.service",
}

// SeccompUnitState describes one unit's mitigation status in operator
// terms. Returned by ScanAFAlgSeccompState so both the CLI and the
// hardening audit can render the same view without re-deriving it.
type SeccompUnitState struct {
	Unit    string // e.g. "lshttpd.service"
	Exists  bool   // unit is registered with systemd on this host
	HasFile bool   // CSM-managed drop-in is present on disk
	Unknown bool   // systemd could not confirm whether the unit exists
}

// ScanAFAlgSeccompState walks the candidate unit list and returns one
// SeccompUnitState per candidate. Units missing from systemd are still
// reported (Exists=false) so the operator can confirm CSM did not
// silently skip something they expected.
func ScanAFAlgSeccompState() []SeccompUnitState {
	var out []SeccompUnitState
	for _, u := range afAlgSeccompCandidateUnits {
		s := SeccompUnitState{Unit: u}
		var err error
		s.Exists, err = systemdUnitExists(u)
		s.Unknown = err != nil
		s.HasFile = seccompDropInPresent(u)
		out = append(out, s)
	}
	return out
}

// SeccompCoverageSummary collapses the per-unit scan into what an
// operator cares about: which existing units have the CSM drop-in,
// which do not, and which could not be checked.
type SeccompCoverageSummary struct {
	Covered      []string // existing units with the CSM drop-in
	Uncovered    []string // existing units without the drop-in
	NotInstalled []string // candidate units not registered with systemd
	Unknown      []string // units without the drop-in that systemd did not answer for
}

// SummarizeAFAlgSeccompCoverage rolls up ScanAFAlgSeccompState into
// the summary above. Used by the hardening audit and the
// CLI status output.
func SummarizeAFAlgSeccompCoverage() SeccompCoverageSummary {
	var s SeccompCoverageSummary
	for _, u := range ScanAFAlgSeccompState() {
		switch {
		case u.Unknown && !u.HasFile:
			s.Unknown = append(s.Unknown, u.Unit)
		case !u.Exists && !u.Unknown:
			s.NotInstalled = append(s.NotInstalled, u.Unit)
		case u.HasFile:
			s.Covered = append(s.Covered, u.Unit)
		default:
			s.Uncovered = append(s.Uncovered, u.Unit)
		}
	}
	return s
}

// ApplyAFAlgSeccompDropIns writes the canonical drop-in file for every
// candidate unit that exists on this host AND does not already have
// the file. After all writes, runs systemctl daemon-reload and a
// reload-or-restart per touched unit so the seccomp filter takes
// effect immediately.
//
// Returns the list of units that received a new drop-in this call. An
// empty list with a nil error means everything was already covered
// (idempotent re-run).
func ApplyAFAlgSeccompDropIns() ([]string, error) {
	var missing, written []string
	for _, u := range afAlgSeccompCandidateUnits {
		if seccompDropInPresent(u) {
			continue
		}
		exists, err := systemdUnitExists(u)
		if err != nil {
			return nil, err
		}
		if exists {
			missing = append(missing, u)
		}
	}
	var writeErr error
	for _, u := range missing {
		if err := writeSeccompDropIn(u); err != nil {
			writeErr = fmt.Errorf("write drop-in for %s: %w", u, err)
			break
		}
		written = append(written, u)
	}

	if len(written) == 0 {
		return nil, writeErr
	}

	return written, errors.Join(writeErr, reloadSeccompUnits(written))
}

// reloadSeccompUnits makes changed drop-ins take effect. A unit that fails
// does not stop the rest, and the error says which services may still run with
// the old policy: a second run finds the files in place and does nothing.
//
// try-restart performs a full restart (re-exec the master process) only if
// the unit is currently active. A reload (e.g., SIGUSR2 to PHP-FPM) is NOT
// enough: systemd attaches seccomp filters at process spawn time, so the
// existing master has to be replaced for RestrictAddressFamilies to change
// for it and its workers. try-restart skips units that were intentionally
// stopped, so we don't surprise-start anything.
func reloadSeccompUnits(units []string) error {
	if _, err := cmdExec.RunContext(context.Background(), "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("drop-ins changed but may not be in effect, reload systemd and restart %s: systemctl daemon-reload: %w", strings.Join(units, " "), err)
	}
	var errs []error
	for _, u := range units {
		_, err := cmdExec.RunContext(context.Background(), "systemctl", "try-restart", u)
		switch {
		case err == nil:
		case !commandRefused(err):
			errs = append(errs, fmt.Errorf("drop-in changed but may not be in effect, restart the unit: systemctl try-restart %s: %w", u, err))
		case !systemdUnitNotRunnable(u):
			errs = append(errs, fmt.Errorf("the service did not restart after its drop-in changed and may be down, check and start it: systemctl try-restart %s: %w", u, err))
		}
	}
	return errors.Join(errs...)
}

// systemdUnitNotRunnable reports whether systemctl refused a restart because
// the unit is masked or gone and has no process to replace. Without an answer
// it is false, so that the refusal is reported.
func systemdUnitNotRunnable(unit string) bool {
	out, err := cmdExec.RunContextStdout(context.Background(), "systemctl", "show", "-p", "LoadState", "-p", "ActiveState", unit)
	if err != nil {
		return false
	}
	props := strings.Fields(string(out))
	return (slices.Contains(props, "LoadState=masked") || slices.Contains(props, "LoadState=not-found")) &&
		(slices.Contains(props, "ActiveState=inactive") || slices.Contains(props, "ActiveState=failed"))
}

// RemoveAFAlgSeccompDropIns deletes every CSM-managed seccomp drop-in
// found on disk and runs systemctl daemon-reload + reload-or-restart
// per touched unit so the seccomp filter is dropped from running
// processes. Idempotent: a unit without our drop-in is skipped.
//
// Returns the list of units whose drop-in was removed.
func RemoveAFAlgSeccompDropIns() ([]string, error) {
	var removed []string
	var removeErr error
	for _, u := range afAlgSeccompCandidateUnits {
		if !seccompDropInPresent(u) {
			continue
		}
		if err := osFS.Remove(seccompDropInPath(u)); err != nil && !os.IsNotExist(err) {
			removeErr = fmt.Errorf("remove drop-in for %s: %w", u, err)
			break
		}
		// Best-effort: clean up the now-empty .d directory if we created it.
		dir := seccompDropInDir(u)
		_ = osFS.Remove(dir) // succeeds only if empty; harmless otherwise
		removed = append(removed, u)
	}

	if len(removed) == 0 {
		return nil, removeErr
	}

	// Without an answer, let the restart try.
	restart := slices.DeleteFunc(slices.Clone(removed), func(u string) bool {
		exists, err := systemdUnitExists(u)
		return err == nil && !exists
	})
	return removed, errors.Join(removeErr, reloadSeccompUnits(restart))
}

// seccompDropInDir returns the override directory for the given unit:
// /etc/systemd/system/<unit>.d
func seccompDropInDir(unit string) string {
	return filepath.Join("/etc/systemd/system", unit+".d")
}

// seccompDropInPath returns the full path to the CSM-managed drop-in
// file for the given unit.
func seccompDropInPath(unit string) string {
	return filepath.Join(seccompDropInDir(unit), SeccompDropInBaseName)
}

// seccompDropInPresent reports whether the CSM-managed drop-in exists
// for the given unit. Content is not inspected here; the file's
// presence at the canonical path is the policy signal.
func seccompDropInPresent(unit string) bool {
	_, err := osFS.Stat(seccompDropInPath(unit))
	return err == nil
}

// writeSeccompDropIn creates the override directory and writes the
// canonical drop-in content. Errors propagate to the caller.
func writeSeccompDropIn(unit string) error {
	dir := seccompDropInDir(unit)
	if err := osFS.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// A short write at the final path would look covered on the next run.
	path := seccompDropInPath(unit)
	if _, onDisk := osFS.(realOS); onDisk {
		return atomicio.ReplaceConfig(path, nil, []byte(seccompDropInContent), 0o644)
	}
	return osFS.WriteFile(path, []byte(seccompDropInContent), 0o644)
}

// list-unit-files can exit 1 without diagnostics for an unmatched unit.
// A failed query with diagnostics is not evidence that the unit is absent.
func systemdUnitExists(unit string) (bool, error) {
	out, err := cmdExec.RunContextStdout(context.Background(),
		"systemctl", "list-unit-files", unit, "--no-legend", "--no-pager",
	)
	if err == nil {
		return len(strings.TrimSpace(string(out))) > 0, nil
	}
	var exit *exec.ExitError
	if commandAbsent(err) || errors.Is(err, os.ErrNotExist) ||
		errors.As(err, &exit) && exit.ExitCode() == 1 && len(out) == 0 && len(exit.Stderr) == 0 {
		return false, nil
	}
	return false, fmt.Errorf("systemctl list-unit-files %s: %w", unit, err)
}
