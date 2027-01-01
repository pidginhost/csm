package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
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
		cmd := exec.CommandContext(ctx, pamAuthUpdatePath, args...) // #nosec G204 -- fixed path, literal arguments.
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("pam-auth-update: %w: %s", err, bytes.TrimSpace(out))
		}
		return nil
	}
)

// The lowest priority puts the hook after every login module, directly
// before pam_deny.so.
const pamProfile = `Name: CSM failed login reporting
Default: yes
Priority: 0
Auth-Type: Primary
Auth:
	optional	pam_csm.so authfail
`

var errPAMProfileNotApplied = errors.New("pam-auth-update did not place the failed-login hook directly before pam_deny.so")

// pamProfileManaged reports whether pam-auth-update maintains this stack.
func pamProfileManaged(path string, data []byte) bool {
	if filepath.Base(path) != "common-auth" || !bytes.Contains(data, []byte(`(the "Primary" block)`)) {
		return false
	}
	_, err := os.Stat(pamAuthUpdatePath)
	return err == nil
}

// pamEnsureProfile adds the failure hook through pam-auth-update and replaces
// the line an older install wrote. On failure the stack is put back.
func pamEnsureProfile(path string, data []byte, dryRun bool) (bool, error) {
	installed, err := os.ReadFile(pamProfilePath)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	hadProfile := err == nil
	stripped, removed, err := pamRemoveManagedFailureHook(data)
	if err != nil {
		return false, err
	}
	if !hadProfile && pamHasFailureHook(stripped) {
		// An operator wrote this hook.
		if pamHookRefusesLogins(data) {
			return false, errPAMHookRefusesLogins
		}
		return false, nil
	}
	if removed == 0 && string(installed) == pamProfile && pamHookBeforeDeny(data) {
		return false, nil
	}
	if dryRun {
		return true, nil
	}
	backup, err := writePAMBackup(path, data)
	if err != nil {
		return false, err
	}
	err = pamApplyProfile(path, stripped, removed > 0)
	if err == nil {
		return true, nil
	}
	// #nosec G306 -- /etc/pam.d files are standard 0644; see pamEnsureLines.
	if restoreErr := writeFileAtomic(path, data, 0o644); restoreErr != nil {
		err = errors.Join(err, fmt.Errorf("restoring %s from %s: %w", path, backup, restoreErr))
	}
	if !hadProfile {
		err = errors.Join(err, os.Remove(pamProfilePath))
	}
	return false, err
}

func pamApplyProfile(path string, stripped []byte, rewrite bool) error {
	// #nosec G306 -- pam-configs profiles are public, like the PAM stacks.
	if err := writeFileAtomic(pamProfilePath, []byte(pamProfile), 0o644); err != nil {
		return err
	}
	if rewrite {
		// #nosec G306 -- /etc/pam.d files are standard 0644; see pamEnsureLines.
		if err := writeFileAtomic(path, stripped, 0o644); err != nil {
			return err
		}
	}
	if err := runPAMAuthUpdate("--package", "--enable", "csm"); err != nil {
		return err
	}
	data, err := os.ReadFile(path) // #nosec G304 -- path is one of pamSharedAuthStacks.
	if err != nil {
		return err
	}
	if !pamHookBeforeDeny(data) {
		return errPAMProfileNotApplied
	}
	return nil
}

// pamRemoveProfile takes the profile out of the stack and deletes it.
func pamRemoveProfile(path string) (bool, error) {
	if _, err := os.Stat(pamProfilePath); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	data, err := os.ReadFile(path) // #nosec G304 -- path is one of pamSharedAuthStacks.
	if err != nil {
		return false, err
	}
	if _, err := writePAMBackup(path, data); err != nil {
		return false, err
	}
	if err := runPAMAuthUpdate("--package", "--remove", "csm"); err != nil {
		return false, err
	}
	return true, os.Remove(pamProfilePath)
}

// pamHookDoctorChecks reports a hook that refuses correct passwords, or that
// the next system update would turn into one.
func pamHookDoctorChecks(stacks []string) []DoctorCheck {
	var checks []DoctorCheck
	for _, path := range stacks {
		data, err := os.ReadFile(path) // #nosec G304 -- path is one of pamSharedAuthStacks.
		if err != nil || !pamHasFailureHook(data) {
			continue
		}
		check := DoctorCheck{Name: "pam login hook", Status: "ok"}
		_, legacy, _ := pamRemoveManagedFailureHook(data)
		// Never "fail": that would roll back the upgrade that brings the repair.
		switch {
		case pamHookRefusesLogins(data):
			check.Status = "warn"
			check.Message = "correct passwords are refused through " + path + ", so cron jobs, su and other password logins fail"
			check.Fix = "run `csm pam install`"
		case legacy > 0 && pamProfileManaged(path, data):
			check.Status = "warn"
			check.Message = "the CSM line in " + path + " is an older form; the next system update can make cron jobs and password logins fail"
			check.Fix = "run `csm pam install`"
		}
		checks = append(checks, check)
	}
	return checks
}

// pamHookBeforeDeny reports a failure hook that only failed logins reach.
func pamHookBeforeDeny(data []byte) bool {
	stack, err := parsePAMStack(data)
	if err != nil {
		return false
	}
	for i, line := range stack.parsed {
		if line.isFailureHook() {
			return stack.denyAfter(i) >= 0 && !pamHookRefusesLogins(data)
		}
	}
	return false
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
				name, _, _ := strings.Cut(action[1], "=")
				if strings.TrimSpace(name) == "success" && stack.jumpLandsOnDeny(i, action[2], hook) {
					return true
				}
			}
		}
	}
	return false
}
