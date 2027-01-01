package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const profiledHook = "auth\toptional\tpam_csm.so authfail\n"

func TestPamRemoveHookPreservesDenialBranches(t *testing.T) {
	for _, action := range []string{"default", "auth_err", "user_unknown", "success"} {
		t.Run(action, func(t *testing.T) {
			module := "pam_unix.so"
			if action == "success" {
				module = "pam_succeed_if.so quiet"
			}
			before := "auth [" + action + "=1] " + module + "\n" +
				pamTestFailureHook + "\nauth requisite pam_deny.so\nauth required pam_permit.so\n"
			want := "auth [" + action + "=ignore] " + module + "\n" +
				"auth requisite pam_deny.so\nauth required pam_permit.so\n"
			got, n, err := pamRemoveManagedLines([]byte(before))
			if err != nil || n != 1 || string(got) != want {
				t.Fatalf("denial changed on removal: removed=%d err=%v\n%s", n, err, got)
			}
		})
	}
}

func TestPamProfileRejectsChangedPolicy(t *testing.T) {
	for name, result := range map[string]string{
		"missing permit":  strings.Split(pamTestUbuntuProfiled, "auth\trequired")[0],
		"missing primary": strings.Replace(pamTestUbuntuProfiled, "auth\t[success=2 default=ignore]\tpam_unix.so nullok\n", "", 1),
		"overshoot":       strings.Replace(pamTestUbuntuProfiled, "success=2", "success=3", 1),
		"changed default": strings.Replace(pamTestUbuntuProfiled, "default=ignore", "default=2", 1),
		"duplicate":       pamTestUbuntuProfiled + profiledHook,
		"wrong control":   strings.Replace(pamTestUbuntuProfiled, "optional", "required", 1),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "common-auth")
			writePAMFile(t, path, pamTestUbuntuStack)
			fakePAMAuthUpdate(t, path, result)
			if changed, err := pamEnsureFailureHook(path, false); err == nil || changed {
				t.Fatalf("changed=%v err=%v", changed, err)
			}
			if got := readPAMTestFile(t, path); got != pamTestUbuntuStack {
				t.Fatalf("stack not restored:\n%s", got)
			}
		})
	}
}

func TestPamProfileRemovalRollback(t *testing.T) {
	for name, result := range map[string]string{
		"timeout":            "",
		"unchanged":          pamTestUbuntuProfiled,
		"truncated":          pamTestPrimaryHeader,
		"jump still widened": strings.Replace(pamTestUbuntuStack, "success=1", "success=2", 1),
		"lost denial":        strings.Replace(pamTestUbuntuStack, "auth\trequisite\t\t\tpam_deny.so\n", "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "common-auth")
			fakePAMAuthUpdate(t, path, "")
			writePAMFile(t, pamProfilePath, pamProfile)
			writePAMFile(t, path, pamTestUbuntuProfiled)
			runPAMAuthUpdate = func(args ...string) error {
				if strings.Join(args, " ") != "--package --remove csm" {
					t.Fatalf("unexpected arguments: %v", args)
				}
				writePAMFile(t, path, result)
				if result == "" {
					return context.DeadlineExceeded
				}
				return nil
			}
			removed, err := pamRemoveProfile(path)
			if err == nil || removed || (result == "" && !errors.Is(err, context.DeadlineExceeded)) {
				t.Fatalf("removed=%v err=%v", removed, err)
			}
			if got := readPAMTestFile(t, path); got != pamTestUbuntuProfiled {
				t.Fatalf("stack not restored:\n%s", got)
			}
			if got := readPAMTestFile(t, pamProfilePath); got != pamProfile {
				t.Fatal("profile not restored")
			}
		})
	}
}

func TestPamFailedMigrationDoesNotRestoreLockout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	fakePAMAuthUpdate(t, path, "")
	writePAMFile(t, path, pamTestUbuntuReset)
	runPAMAuthUpdate = func(...string) error {
		if got := readPAMTestFile(t, path); got != pamTestUbuntuStack {
			t.Fatalf("unsafe input to updater:\n%s", got)
		}
		writePAMFile(t, path, pamTestPrimaryHeader)
		return context.DeadlineExceeded
	}
	if changed, err := pamEnsureFailureHook(path, false); changed || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if got := readPAMTestFile(t, path); got != pamTestUbuntuStack {
		t.Fatalf("failed repair restored a broken stack:\n%s", got)
	}
	if _, err := os.Stat(pamProfilePath); !os.IsNotExist(err) {
		t.Fatalf("profile left behind: %v", err)
	}
}

func TestPamProfileOrdering(t *testing.T) {
	if !strings.Contains(pamProfile, "Priority: -") {
		t.Error("profile must follow priority zero providers")
	}
	path := filepath.Join(t.TempDir(), "common-auth")
	other := "auth\t[success=1 default=ignore]\tpam_sss.so use_first_pass\n"
	misplaced := strings.Replace(pamTestUbuntuProfiled, "success=2", "success=3", 1)
	misplaced = strings.Replace(misplaced, profiledHook, profiledHook+other, 1)
	ordered := strings.Replace(misplaced, profiledHook+other, strings.Replace(other, "success=1", "success=2", 1)+profiledHook, 1)
	calls := fakePAMAuthUpdate(t, path, ordered)
	writePAMFile(t, path, misplaced)
	writePAMFile(t, pamProfilePath, pamProfile)
	if checks := pamHookDoctorChecks([]string{path}); len(checks) != 1 || checks[0].Status != "warn" {
		t.Errorf("misplaced hook: %+v", checks)
	}
	if got := pamFailureHookState(path); got == "reported" {
		t.Error("misplaced hook reported healthy")
	}
	if changed, err := pamEnsureFailureHook(path, false); err != nil || !changed || len(*calls) != 1 {
		t.Fatalf("changed=%v err=%v calls=%v", changed, err, *calls)
	}
	if got := readPAMTestFile(t, path); got != ordered {
		t.Fatalf("unexpected stack:\n%s", got)
	}
}

func TestPamProfileRefusesForeignFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	calls := fakePAMAuthUpdate(t, path, pamTestUbuntuProfiled)
	writePAMFile(t, path, pamTestUbuntuStack)
	const foreign = "Name: Local policy\n"
	writePAMFile(t, pamProfilePath, foreign)
	if changed, err := pamEnsureFailureHook(path, false); err == nil || changed {
		t.Errorf("install: changed=%v err=%v", changed, err)
	}
	if removed, err := pamRemoveProfile(path); err == nil || removed {
		t.Errorf("uninstall: removed=%v err=%v", removed, err)
	}
	if len(*calls) != 0 || readPAMTestFile(t, pamProfilePath) != foreign {
		t.Fatal("changed a foreign profile")
	}
}

func TestPamManagedStackWithoutUpdater(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	fakePAMAuthUpdate(t, path, pamTestUbuntuProfiled)
	pamAuthUpdatePath += ".missing"
	writePAMFile(t, path, pamTestUbuntuStack)
	if changed, err := pamEnsureFailureHook(path, false); err == nil || changed || readPAMTestFile(t, path) != pamTestUbuntuStack {
		t.Fatalf("fell back to a hand edit: changed=%v err=%v", changed, err)
	}
}

func TestPamProfileRevertsFailedUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	fakePAMAuthUpdate(t, path, "")
	old := strings.Replace(pamProfile, "Priority: -1", "Priority: 0", 1)
	writePAMFile(t, path, pamTestUbuntuProfiled)
	writePAMFile(t, pamProfilePath, old)
	if changed, err := pamEnsureFailureHook(path, false); changed || err == nil {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if readPAMTestFile(t, path) != pamTestUbuntuProfiled || readPAMTestFile(t, pamProfilePath) != old {
		t.Fatal("failed upgrade changed the stack or profile")
	}
}

func TestPamUpdaterDoesNotExposeOutput(t *testing.T) {
	old := pamAuthUpdatePath
	t.Cleanup(func() { pamAuthUpdatePath = old })
	pamAuthUpdatePath = filepath.Join(t.TempDir(), "pam-auth-update")
	writePAMFile(t, pamAuthUpdatePath, "#!/bin/sh\necho module-options >&2\nexit 1\n")
	if err := os.Chmod(pamAuthUpdatePath, 0o700); err != nil {
		t.Fatal(err)
	}
	var exit *exec.ExitError
	err := runPAMAuthUpdate("--package", "--enable", "csm")
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || strings.Contains(err.Error(), "module-options") {
		t.Fatalf("updater error = %v", err)
	}
}

func TestPamUninstallRefusesSymlinkedProfileStack(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "common-auth")
	calls := fakePAMAuthUpdate(t, path, "")
	writePAMFile(t, pamProfilePath, pamProfile)
	target := filepath.Join(dir, "local-auth")
	writePAMFile(t, target, pamTestUbuntuProfiled)
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if removed, err := pamRemoveProfile(path); removed || !errors.Is(err, errPAMSymlinkedStack) || len(*calls) != 0 {
		t.Fatalf("removed=%v err=%v calls=%v", removed, err, *calls)
	}
}

func TestPamProfileMissingHookDoctor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	fakePAMAuthUpdate(t, path, "")
	writePAMFile(t, pamProfilePath, pamProfile)
	writePAMFile(t, path, pamTestUbuntuStack)
	if checks := pamHookDoctorChecks([]string{path}); len(checks) != 1 || checks[0].Status != "warn" {
		t.Fatalf("missing hook: %+v", checks)
	}
}

func TestPamProfileDoesNotClobberConcurrentEdits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	calls := fakePAMAuthUpdate(t, path, pamTestUbuntuProfiled)
	updated := pamTestUbuntuStack + "auth required pam_localuser.so\n"
	writePAMFile(t, path, updated)
	if changed, err := pamEnsureProfile(path, []byte(pamTestUbuntuReset), false); changed || err == nil {
		t.Errorf("changed=%v err=%v", changed, err)
	}
	if len(*calls) != 0 || readPAMTestFile(t, path) != updated {
		t.Fatal("rolled back an unrelated change")
	}
	if _, err := os.Stat(pamProfilePath); !os.IsNotExist(err) {
		t.Fatalf("profile left behind: %v", err)
	}
}

func TestPamProfileKeepsConcurrentProfileEdit(t *testing.T) {
	for _, enable := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "common-auth")
		fakePAMAuthUpdate(t, path, "")
		const local = "Name: Local policy\n"
		runPAMAuthUpdate = func(...string) error {
			writePAMFile(t, pamProfilePath, local)
			writePAMFile(t, path, pamTestUbuntuStack)
			return nil
		}
		if enable {
			writePAMFile(t, path, pamTestUbuntuStack)
			if _, err := pamEnsureFailureHook(path, false); err == nil {
				t.Fatal("accepted failed installation")
			}
		} else {
			writePAMFile(t, path, pamTestUbuntuProfiled)
			writePAMFile(t, pamProfilePath, pamProfile)
			if _, err := pamRemoveProfile(path); err == nil {
				t.Error("reported removal of replaced profile")
			}
		}
		if readPAMTestFile(t, pamProfilePath) != local {
			t.Fatal("overwrote a concurrent edit")
		}
	}
}

func TestPamProfileRejectsAmbiguousHook(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	calls := fakePAMAuthUpdate(t, path, pamTestUbuntuProfiled)
	writePAMFile(t, pamProfilePath, pamProfile)
	custom := strings.Replace(pamTestUbuntuProfiled, "optional", "required", 1)
	writePAMFile(t, path, custom)
	if changed, err := pamEnsureFailureHook(path, false); err == nil || changed || len(*calls) != 0 {
		t.Fatalf("removed an operator hook: changed=%v err=%v calls=%v", changed, err, *calls)
	}
	if got := readPAMTestFile(t, path); got != custom {
		t.Fatal("overwrote custom hook")
	}
}

func TestPamProfileRollbackPreservesRecoveryOnRenameError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	fakePAMAuthUpdate(t, path, "")
	writePAMFile(t, path, pamTestUbuntuReset)
	runPAMAuthUpdate = func(...string) error {
		if err := os.Rename(path, path+".moved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		return context.DeadlineExceeded
	}
	_, err := pamEnsureFailureHook(path, false)
	files, _ := filepath.Glob(path + ".csm-backup-*.rollback")
	if !errors.Is(err, context.DeadlineExceeded) || len(files) != 1 || !strings.Contains(err.Error(), files[0]) {
		t.Fatalf("no recovery instructions: %v files=%v", err, files)
	}
	if readPAMTestFile(t, files[0]) != pamTestUbuntuStack {
		t.Fatal("recovery file contains the lockout")
	}
	if _, err := os.Stat(pamProfilePath); !os.IsNotExist(err) {
		t.Fatalf("profile left behind: %v", err)
	}
}

func TestPamProfileSerializesUpdates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "common-auth")
	calls := fakePAMAuthUpdate(t, path, pamTestUbuntuProfiled)
	writePAMFile(t, path, pamTestUbuntuStack)
	lock, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if changed, err := pamEnsureFailureHook(path, false); changed || !errors.Is(err, syscall.EWOULDBLOCK) || len(*calls) != 0 {
		t.Fatalf("concurrent update: changed=%v err=%v calls=%v", changed, err, *calls)
	}
}

func TestPamProfileMustBeInPrimaryBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	fallback := "# here's the fallback if no module succeeds\n"
	outside := strings.Replace(pamTestUbuntuProfiled, profiledHook+fallback, fallback+profiledHook, 1)
	calls := fakePAMAuthUpdate(t, path, outside)
	writePAMFile(t, path, pamTestUbuntuStack)
	if changed, err := pamEnsureFailureHook(path, false); changed || err == nil || len(*calls) != 1 {
		t.Fatalf("accepted hand edit outside the primary block: changed=%v err=%v calls=%v", changed, err, *calls)
	}
	writePAMFile(t, path, outside)
	writePAMFile(t, pamProfilePath, pamProfile)
	if checks := pamHookDoctorChecks([]string{path}); len(checks) != 1 || checks[0].Status != "warn" {
		t.Errorf("hook outside the primary block: %+v", checks)
	}
}

func TestPamProfileRecoveryWithMultipleProviders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	reset := strings.Replace(pamTestUbuntuReset, "success=1", "success=2", 1)
	reset = strings.Replace(reset, pamTestFailureHook, "auth [success=1 default=ignore] pam_sss.so use_first_pass\n"+pamTestFailureHook, 1)
	want := strings.Replace(reset, pamTestFailureHook+"\n", "", 1)
	fakePAMAuthUpdate(t, path, "")
	writePAMFile(t, path, reset)
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if changed, err := pamEnsureFailureHook(path, false); err == nil || changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if got := readPAMTestFile(t, path); got != want {
		t.Fatalf("provider jumps not restored:\n%s", got)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("changed permissions: info=%v err=%v", info, err)
	}
}

func TestPamProfileResetWithInterveningProvider(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	other := "auth [success=1 default=ignore] pam_sss.so use_first_pass\n"
	broken := strings.Replace(pamTestUbuntuProfiled, profiledHook, profiledHook+other, 1)
	want := strings.Replace(broken, profiledHook, "", 1)
	fakePAMAuthUpdate(t, path, "")
	writePAMFile(t, path, broken)
	writePAMFile(t, pamProfilePath, pamProfile)
	if checks := pamHookDoctorChecks([]string{path}); len(checks) != 1 || checks[0].Status != "warn" || !strings.Contains(checks[0].Message, "refused") {
		t.Errorf("missed jump to denial: %+v", checks)
	}
	if changed, err := pamEnsureFailureHook(path, false); changed || err == nil {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if got := readPAMTestFile(t, path); got != want {
		t.Fatalf("unrepaired provider jump:\n%s", got)
	}
}

func TestPamProfileRefusesUnknownSuccessTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "common-auth")
	stack := strings.Replace(pamTestUbuntuReset, "pam_unix.so", "pam_example.so", 1)
	calls := fakePAMAuthUpdate(t, path, "")
	writePAMFile(t, path, stack)
	if checks := pamHookDoctorChecks([]string{path}); len(checks) != 1 || checks[0].Status != "warn" || !strings.Contains(checks[0].Message, "refused") {
		t.Errorf("missed jump to denial: %+v", checks)
	}
	if _, err := pamEnsureFailureHook(path, false); !errors.Is(err, errPAMHookRefusesLogins) || len(*calls) != 0 {
		t.Errorf("uncertain repair: err=%v calls=%v", err, *calls)
	}
	if _, err := pamRemoveLines(path); !errors.Is(err, errPAMHookRefusesLogins) || readPAMTestFile(t, path) != stack {
		t.Fatalf("uncertain removal: %v", err)
	}
}
