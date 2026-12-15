package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func uninstallWithExecutable(t *testing.T, events *[]string) *Installer {
	t.Helper()
	inst := uninstallRecorder(events, func() error { return nil })
	inst.BinaryPath = filepath.Join(t.TempDir(), "csm")
	inst.CommandPath = ""
	if err := os.WriteFile(inst.BinaryPath, []byte("bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	return inst
}

func TestUninstallRestartHintRequiresStoppedServiceAndExecutable(t *testing.T) {
	for _, tc := range []struct {
		name    string
		stopErr error
		mode    os.FileMode
		want    string
	}{
		{name: "stop failed", stopErr: errors.New("unit not loaded"), mode: 0o700, want: "unit not loaded"},
		{name: "missing executable", want: "executable"},
		{name: "execute bit missing", mode: 0o600, want: "executable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []string
			inst := uninstallWithExecutable(t, &events)
			if tc.mode == 0 {
				inst.BinaryPath += ".missing"
			} else if err := os.Chmod(inst.BinaryPath, tc.mode); err != nil {
				t.Fatal(err)
			}
			inst.operations.runCommand = func(name string, args ...string) error {
				if name != "systemctl" || !slices.Equal(args, []string{"stop", "csm.service"}) {
					t.Fatalf("unexpected command %s %v", name, args)
				}
				return tc.stopErr
			}
			blocker := errors.New("held mail")
			inst.operations.preflightMailPurge = func() error { return blocker }
			err := inst.Uninstall(true)
			if !errors.Is(err, blocker) || len(events) != 0 {
				t.Fatalf("err=%v events=%v", err, events)
			}
			if !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "still installed") || strings.Contains(err.Error(), "systemctl start") {
				t.Fatalf("misleading restart advice: %v", err)
			}
		})
	}
}

func TestUninstallRestartHintEndsAtServiceRemoval(t *testing.T) {
	for _, target := range []string{"csm.service", "csm.timer"} {
		t.Run(target, func(t *testing.T) {
			var events []string
			inst := uninstallWithExecutable(t, &events)
			inst.operations.remove = func(path string) error {
				events = append(events, path)
				if path == "/etc/systemd/system/"+target {
					return os.ErrPermission
				}
				return nil
			}
			err := inst.Uninstall(false)
			if !errors.Is(err, os.ErrPermission) || !slices.Contains(events, "/etc/systemd/system/csm.service") {
				t.Fatalf("err=%v events=%v", err, events)
			}
			if got, want := strings.Contains(err.Error(), "systemctl start csm"), target == "csm.service"; got != want {
				t.Fatalf("restart hint = %t, want %t: %v", got, want, err)
			}
		})
	}
}
