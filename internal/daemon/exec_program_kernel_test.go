//go:build linux && bpf && kernelintegration

package daemon

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The event names the file that ran, so a path rule still applies after the
// program exits and never applies to a file mounted over that path.
func TestKernelExecEventNamesTheFileThatRan(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("the exec monitor kernel test runs as root")
	}
	shell, err := os.ReadFile("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, path := range []string{filepath.Dir(dir), dir} {
		if err = os.Chmod(path, 0o711); err != nil {
			t.Fatal(err)
		}
	}
	program, evil, script := filepath.Join(dir, "gs-netcat"), filepath.Join(dir, "evil"), filepath.Join(dir, "gsocket.sh")
	for path, body := range map[string][]byte{program: shell, evil: shell, script: []byte("#!/bin/sh\n")} {
		if err = os.WriteFile(path, body, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	events, _ := execEventsUnder(t, dir)
	const drop = `exec setpriv --reuid 1001 --regid 1001 --clear-groups `
	for _, tc := range []struct{ name, command, path, want string }{
		{"exited", drop + `"$1" -c :`, program, program},
		{"mounted over", `mount --bind "$2" "$1" && ` + drop + `"$1" -c :`, program, ""},
		{"script", drop + `"$1"`, script, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("sh", "-c", tc.command, "sh", tc.path, evil)
			// The mount stays in a namespace of the command's own.
			cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			select {
			case ev := <-events:
				findings := evaluateExecEvent(ev)
				if ev.Filename != tc.path || ev.UID != 1001 || len(findings) == 0 {
					t.Fatalf("event %+v gives %+v", ev, findings)
				}
				if got := findings[0].Program; got != tc.want {
					t.Errorf("program = %q, want %q", got, tc.want)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("no exec event")
			}
		})
	}
}
