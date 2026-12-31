package systemdrun

import (
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A confined program such as Apache may not use a file labelled for CSM.
// SELinux then hands it /dev/null, and its output is lost with exit code 0.
func TestUnitStdioCarriesALabelEveryDomainMayUse(t *testing.T) {
	previous := setLabel
	t.Cleanup(func() { setLabel = previous })
	for name, refusal := range map[string]error{"labelled": nil, "no such label": unix.EINVAL, "not allowed": unix.EPERM} {
		t.Run(name, func(t *testing.T) {
			var got []string
			setLabel = func(_ int, attr string, label []byte, _ int) error {
				got = append(got, attr+"="+string(label))
				return refusal
			}
			cmd := fakeSystemdRun(t, "cat; echo reason >&2")
			cmd.Stdin = strings.NewReader("input ")
			out, err := CombinedOutput(cmd)
			if err != nil || string(out) != "input reason\n" {
				t.Fatalf("output = %q, %v", out, err)
			}
			const want = "security.selinux=system_u:object_r:afs_cache_t:s0\x00"
			if len(got) != 2 || got[0] != want || got[1] != want {
				t.Fatalf("labels = %q, want %q on the output and the input", got, want)
			}
		})
	}
	setLabel = func(int, string, []byte, int) error {
		t.Error("labelled a file for a command that is not systemd-run")
		return nil
	}
	if out, err := CombinedOutput(exec.Command("/bin/echo", "x")); err != nil || string(out) != "x\n" {
		t.Fatalf("output = %q, %v", out, err)
	}
}
