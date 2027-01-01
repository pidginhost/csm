package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/atomicio"
)

// pam-auth-update owns common-auth on Debian and Ubuntu. Package updates run
// it, and it resets every jump count to what its profiles need. A line added
// by hand stays, so the reset success jump then lands on pam_deny.so and a
// correct password is refused. A profile makes the tool count our line.
var (
	pamProfilePath    = "/usr/share/pam-configs/csm"
	pamAuthUpdatePath = "/usr/sbin/pam-auth-update"
	runPAMAuthUpdate  = func(args ...string) error {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		return execPAMAuthUpdate(ctx, args...)
	}
)

func execPAMAuthUpdate(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, pamAuthUpdatePath, args...) // #nosec G204 -- fixed path, literal arguments.
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	// Debconf may re-exec the updater as a child. Stop the whole group
	// before rollback so a surviving writer cannot undo the restore.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	// Diagnostics can quote private module arguments.
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("pam-auth-update: %w", errors.Join(err, ctx.Err()))
	}
	return nil
}

// Run after even priority-zero providers. Still check the actual order:
// another profile can have an equal or lower priority.
const pamProfile = `Name: CSM failed login reporting
Default: yes
Priority: -1
Auth-Type: Primary
Auth:
	optional	pam_csm.so authfail
`

var errPAMProfileNotApplied = errors.New("cannot verify a single failed-login hook directly before pam_deny.so with the original login policy")

// The marker still matters when the updater is temporarily unavailable:
// a direct edit would break on the next package update.
func pamProfileManaged(path string, data []byte) bool {
	return filepath.Base(path) == "common-auth" && bytes.Contains(data, []byte(pamPrimaryMarker))
}

const pamPrimaryMarker = `# here are the per-package modules (the "Primary" block)`

// An adjacent hook after the fallback comment is outside the block the
// updater counts. It will survive the next regeneration as an extra line.
func pamHookInPrimary(data []byte) bool {
	_, primary, ok := bytes.Cut(data, []byte(pamPrimaryMarker))
	if !ok {
		return false
	}
	primary, _, ok = bytes.Cut(primary, []byte("# here's the fallback if no module succeeds"))
	return ok && pamHasFailureHook(primary)
}

func pamReadProfile() ([]byte, error) {
	info, err := os.Lstat(pamProfilePath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", pamProfilePath)
	}
	data, err := os.ReadFile(pamProfilePath) // #nosec G304 -- fixed profile path.
	if err != nil {
		return nil, err
	}
	if string(data) != pamProfile && string(data) != strings.Replace(pamProfile, "Priority: -1", "Priority: 0", 1) {
		return nil, fmt.Errorf("refusing to change an unrecognized profile at %s", pamProfilePath)
	}
	return data, nil
}

func pamEnsureProfile(path string, data []byte, dryRun bool) (bool, error) {
	installed, err := pamReadProfile()
	if err != nil {
		return false, err
	}
	return pamChangeProfile(path, data, installed, true, dryRun)
}

func pamRemoveProfile(path string) (bool, error) {
	installed, err := pamReadProfile()
	if err != nil || installed == nil {
		return false, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, errPAMSymlinkedStack
	}
	data, err := os.ReadFile(path) // #nosec G304 -- path is one of pamSharedAuthStacks.
	if err != nil {
		return false, err
	}
	if !pamProfileManaged(path, data) {
		return false, fmt.Errorf("%s is not managed by pam-auth-update", path)
	}
	return pamChangeProfile(path, data, installed, false, false)
}

// Derive the only acceptable policy change independently of the updater.
// It can exit successfully without making any change, or regenerate more
// than the CSM line. Neither is evidence that the new stack is safe.
func pamChangeProfile(path string, data, installed []byte, enable, dryRun bool) (bool, error) {
	base, count, err := pamRemoveMatchingLines(data, func(raw string) bool {
		line, err := parsePAMLine(raw)
		return err == nil && line.isFailureHook() && line.control == "optional" &&
			line.module == "pam_csm.so" && len(line.args) == 1 && (installed != nil || pamManagedLine(raw))
	})
	if err != nil {
		return false, err
	}
	if pamHasFailureHook(base) {
		// An operator's hook is not ours to remove or replace.
		if pamHookRefusesLogins(data) {
			return false, errPAMHookRefusesLogins
		}
		if installed != nil || !pamHookBeforeDeny(data) {
			return false, errPAMProfileNotApplied
		}
		return false, nil
	}
	if count > 1 {
		return false, errPAMProfileNotApplied
	}
	expected := base
	if enable {
		expected, err = pamInsertFailureHook(base)
		if err != nil {
			return false, err
		}
		if string(installed) == pamProfile && pamHookInPrimary(data) && pamSamePolicy(data, expected) {
			return false, nil
		}
	}
	if _, err = os.Stat(pamAuthUpdatePath); err != nil {
		return false, err
	}
	if dryRun {
		return true, nil
	}

	err = pamUpdateProfile(path, data, base, expected, installed, enable)
	return err == nil, err
}

func pamUpdateProfile(path string, data, base, expected, installed []byte, enable bool) error {
	// The stack inode changes on each rename. Lock its directory across
	// the entire update, including any rollback, and reject stale reads.
	dir, err := os.Open(filepath.Dir(path)) // #nosec G304 -- fixed PAM directory.
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("locking the PAM directory: %w", err)
	}
	current, err := os.ReadFile(path) // #nosec G304 -- fixed shared auth stack.
	if err != nil {
		return err
	}
	if !bytes.Equal(current, data) {
		return fmt.Errorf("%s changed during update", path)
	}
	if err = pamCheckProfile(installed); err != nil {
		return err
	}

	// Do not roll back to a known lockout. Keep the original in the
	// timestamped backup, but recover to the stack without the broken hook.
	recovery := data
	if pamHookRefusesLogins(data) {
		recovery = base
	}
	rollback, err := pamPrepareRollback(path, data, recovery)
	if err != nil {
		return err
	}
	// Only keep the recovery copy if its rename fails.
	keepRollback := false
	defer func() {
		if !keepRollback {
			// #nosec G703 -- a fixed stack path with a timestamp suffix.
			_ = os.Remove(rollback)
		}
	}()

	changeProfile := enable && string(installed) != pamProfile
	if changeProfile {
		// #nosec G306 -- pam-configs profiles are public, like PAM stacks.
		err = atomicio.ReplaceConfig(pamProfilePath, installed, []byte(pamProfile), 0o644)
	}
	if err == nil && enable && !bytes.Equal(data, base) {
		// Strip the old hook and adjust the jumps in the same rename.
		// #nosec G306 -- preserve the existing PAM stack mode.
		err = atomicio.ReplaceConfig(path, data, base, 0o644)
	}
	// Only restore after starting the updater. A failed precondition
	// above can mean that an unrelated edit is already in place.
	if err == nil {
		err = pamApplyProfile(path, installed, expected, enable)
		if err == nil {
			return nil
		}
		// #nosec G703 -- a fixed stack path and its own recovery copy.
		if restoreErr := os.Rename(rollback, path); restoreErr != nil {
			keepRollback = true
			err = errors.Join(err, fmt.Errorf("restore %s from %s: %w", path, rollback, restoreErr))
		} else {
			err = errors.Join(err, dir.Sync())
		}
	}
	if changeProfile {
		err = errors.Join(err, pamRestoreProfile(installed))
	}
	return err
}

func pamRestoreProfile(installed []byte) error {
	current, err := pamReadProfile()
	if err != nil || bytes.Equal(current, installed) {
		return err
	}
	if string(current) != pamProfile {
		return fmt.Errorf("%s changed during update", pamProfilePath)
	}
	if installed == nil {
		return os.Remove(pamProfilePath)
	}
	// #nosec G306 -- restore the public profile with its original mode.
	return atomicio.ReplaceConfig(pamProfilePath, current, installed, 0o644)
}

func pamCheckProfile(expected []byte) error {
	current, err := pamReadProfile()
	if err != nil {
		return err
	}
	if !bytes.Equal(current, expected) {
		return fmt.Errorf("%s changed during update", pamProfilePath)
	}
	return nil
}

// Prepare an independent, synced copy before the updater can exhaust disk
// space or truncate the file. Recovery then needs only a rename.
func pamPrepareRollback(path string, original, recovery []byte) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	backup, err := writePAMBackup(path, original)
	if err != nil {
		return "", err
	}
	rollback := backup + ".rollback"
	if err := atomicio.ReplaceConfig(rollback, nil, recovery, info.Mode().Perm()); err != nil {
		return "", err
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		if err := os.Chown(rollback, int(stat.Uid), int(stat.Gid)); err != nil {
			_ = os.Remove(rollback)
			return "", err
		}
	}
	return rollback, nil
}

func pamApplyProfile(path string, installed, expected []byte, enable bool) error {
	action := "--remove"
	if enable {
		action = "--enable"
		installed = []byte(pamProfile)
	}
	if err := runPAMAuthUpdate("--package", action, "csm"); err != nil {
		return err
	}
	result, err := os.ReadFile(path) // #nosec G304 -- path is one of pamSharedAuthStacks.
	if err != nil {
		return err
	}
	if !pamProfileManaged(path, result) || (enable && !pamHookInPrimary(result)) || !pamSamePolicy(result, expected) {
		if !enable {
			return errors.New("pam-auth-update did not remove the hook while preserving the original login policy")
		}
		return errPAMProfileNotApplied
	}
	if err := pamCheckProfile(installed); err != nil {
		return err
	}
	if !enable {
		return os.Remove(pamProfilePath)
	}
	return nil
}

// Ignore comments and column spacing. Keep grouped arguments, controls,
// module order and the ownership markers of the plain hooks intact.
func pamSamePolicy(data, expected []byte) bool {
	got, err := parsePAMStack(data)
	if err != nil {
		return false
	}
	want, err := parsePAMStack(expected)
	if err != nil {
		return false
	}
	j := 0
	for i, line := range got.parsed {
		if line == nil {
			continue
		}
		for j < len(want.parsed) && want.parsed[j] == nil {
			j++
		}
		if j == len(want.parsed) {
			return false
		}
		other := want.parsed[j]
		marked := !other.isFailureHook() && pamManagedLine(want.raw[j])
		if pamManagedLine(got.raw[i]) != marked || line.kind != other.kind ||
			(line.ctlStart < 0) != (other.ctlStart < 0) || line.control != other.control ||
			line.module != other.module || !slices.Equal(line.args, other.args) {
			return false
		}
		j++
	}
	for _, line := range want.parsed[j:] {
		if line != nil {
			return false
		}
	}
	return true
}

// Never "fail": that would roll back the upgrade that brings the repair.
func pamHookDoctorChecks(stacks []string) []DoctorCheck {
	var checks []DoctorCheck
	for _, path := range stacks {
		data, err := os.ReadFile(path) // #nosec G304 -- path is one of pamSharedAuthStacks.
		if err != nil {
			continue
		}
		managed := pamProfileManaged(path, data)
		hasHook := pamHasFailureHook(data)
		if !hasHook {
			if !managed {
				continue
			}
			if _, err := os.Lstat(pamProfilePath); os.IsNotExist(err) {
				continue
			}
		}
		check := DoctorCheck{Name: "pam login hook", Status: "warn", Fix: "run `csm pam install`"}
		_, legacy, removeErr := pamRemoveManagedFailureHook(data)
		switch {
		case !hasHook:
			check.Message = "the CSM profile is present but its failed-login hook is missing from " + path
		case pamHookRefusesLogins(data):
			check.Message = "correct passwords may be refused through " + path + ", so cron jobs, su and other password logins can fail"
			if removeErr != nil {
				check.Fix = "check the success jumps in " + path + " before changing the failed-login hook"
			}
		case !pamHookBeforeDeny(data):
			check.Message = "cannot verify the failed-login hook placement in " + path + ", so successful logins may be reported as failures"
		case managed && (legacy > 0 || !pamHookInPrimary(data)):
			check.Message = "the CSM line in " + path + " is an older form. The next system update can make cron jobs and password logins fail"
		default:
			check.Status, check.Fix = "ok", ""
		}
		checks = append(checks, check)
	}
	return checks
}

func pamHookBeforeDeny(data []byte) bool {
	stack, err := parsePAMStack(data)
	if err != nil {
		return false
	}
	found := false
	for i, line := range stack.parsed {
		if line.isFailureHook() {
			if found || stack.denyAfter(i) < 0 {
				return false
			}
			found = true
		}
	}
	return found && !pamHookRefusesLogins(data)
}

// pamHookRefusesLogins reports a success jump that skips the failure hook but
// not the pam_deny.so after it. The installer never writes such a jump.
func pamHookRefusesLogins(data []byte) bool {
	stack, err := parsePAMStack(data)
	if err != nil {
		return false
	}
	for hook, line := range stack.parsed {
		if !line.isFailureHook() {
			continue
		}
		for i := 0; i < hook; i++ {
			from := stack.parsed[i]
			if from == nil || from.ctlStart < 0 || from.kind != line.kind {
				continue
			}
			for _, action := range pamJumpAction.FindAllStringSubmatch(from.control, -1) {
				if from.loginSuccess(action[1]) && stack.jumpLandsOnDeny(i, action[2], hook) {
					return true
				}
			}
		}
	}
	return false
}
