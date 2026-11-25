package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeRollbackTools installs phctl and ssh stand-ins. ssh answers the
// readiness probe from the pre-rollback system for the first FAKE_OLD_POLLS
// calls (a long uptime), then from the restored one (a short uptime), and runs
// the licence refresh with FAKE_LICENCE_RC as its exit code.
func fakeRollbackTools(t *testing.T) (bin, log string) {
	t.Helper()
	bin = t.TempDir()
	log = filepath.Join(bin, "calls.log")
	phctl := `#!/usr/bin/env bash
echo "phctl $*" >> "` + log + `"
[ "${FAKE_PHCTL_FAIL:-}" != 1 ] || exit 1
`
	ssh := `#!/usr/bin/env bash
state="` + bin + `/polls"
args="$*"
if [[ "$args" == *"/proc/uptime"* ]]; then
    n=$(( $(cat "$state" 2>/dev/null || echo 0) + 1 ))
    echo "$n" > "$state"
    echo "ssh probe $n" >> "` + log + `"
    if [ "$n" -le "${FAKE_OLD_POLLS:-0}" ]; then echo 864000; exit 0; fi
    [ "${FAKE_SERVICES_DOWN:-}" != 1 ] || exit 3
    echo 0
    exit 0
fi
script=$(cat)
if [[ "$script" == *cpkeyclt* ]]; then
    echo "ssh licence" >> "` + log + `"
    exit "${FAKE_LICENCE_RC:-0}"
fi
echo "unexpected ssh call: $args" >&2
exit 99
`
	for name, body := range map[string]string{"phctl": phctl, "ssh": ssh} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return bin, log
}

func TestCPanelRollback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		args  []string
		env   []string
		valid bool
		// want lists call-log lines in order; absent lists lines that must not appear.
		want, absent []string
	}{
		{
			name:  "restores and waits for the snapshot boot",
			args:  []string{"91", "csm-gate-base", "192.0.2.10"},
			env:   []string{"FAKE_OLD_POLLS=2"},
			valid: true,
			want:  []string{"phctl -f compute server snapshot rollback 91 csm-gate-base", "ssh probe 1", "ssh probe 2", "ssh probe 3", "ssh licence"},
		},
		{
			// The queued rollback leaves the old system answering; its uptime
			// predates the request, so it is never taken for the restored one.
			name:   "old system is never accepted",
			args:   []string{"91", "csm-gate-base", "192.0.2.10"},
			env:    []string{"FAKE_OLD_POLLS=100000"},
			absent: []string{"ssh licence"},
		},
		{
			name:   "services must be up",
			args:   []string{"91", "csm-gate-base", "192.0.2.10"},
			env:    []string{"FAKE_SERVICES_DOWN=1"},
			absent: []string{"ssh licence"},
		},
		{
			name:   "failed rollback request",
			args:   []string{"91", "csm-gate-base", "192.0.2.10"},
			env:    []string{"FAKE_PHCTL_FAIL=1"},
			absent: []string{"ssh probe 1"},
		},
		{
			// A snapshot carries the licence file of the day it was taken.
			name: "licence must refresh",
			args: []string{"91", "csm-gate-base", "192.0.2.10"},
			env:  []string{"FAKE_LICENCE_RC=1"},
			want: []string{"ssh licence"},
		},
		{
			name:   "usage",
			args:   []string{"91", "csm-gate-base"},
			absent: []string{"phctl"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin, log := fakeRollbackTools(t)
			cmd := exec.Command("bash", append([]string{"ci-cpanel-rollback.sh"}, tc.args...)...)
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"CPANEL_ROLLBACK_TIMEOUT=3", "CPANEL_ROLLBACK_INTERVAL=0.1")
			cmd.Env = append(cmd.Env, tc.env...)
			output, err := cmd.CombinedOutput()
			if (err == nil) != tc.valid {
				t.Fatalf("error=%v output=%s", err, output)
			}
			if !tc.valid && !strings.Contains(string(output), "ERROR:") && tc.name != "failed rollback request" {
				t.Fatalf("missing diagnosis: %s", output)
			}
			calls, _ := os.ReadFile(log)
			lines := strings.Split(strings.TrimSpace(string(calls)), "\n")
			next := 0
			for _, line := range lines {
				if next < len(tc.want) && line == tc.want[next] {
					next++
				}
			}
			if next != len(tc.want) {
				t.Fatalf("calls %q do not contain %q in order", lines, tc.want)
			}
			for _, a := range tc.absent {
				for _, line := range lines {
					if strings.HasPrefix(line, a) {
						t.Fatalf("unexpected call %q in %q", line, lines)
					}
				}
			}
		})
	}
}
