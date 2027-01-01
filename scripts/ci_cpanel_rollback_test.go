package scripts

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakeRollbackTools installs phctl and ssh stand-ins. ssh answers the
// readiness probe from the pre-rollback system for the first FAKE_OLD_POLLS
// calls (a long uptime), then from the restored one (a short uptime), and runs
// the licence refresh with FAKE_LICENCE_RC as its exit code. Use a file for
// the reply so malformed output can include bytes that cannot go in an env var.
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
remote="${!#}"
if [[ "$remote" == *"/proc/uptime"* ]]; then
    n=$(( $(cat "$state" 2>/dev/null || echo 0) + 1 ))
    echo "$n" > "$state"
    echo "ssh probe $n" >> "` + log + `"
    uptime=0.83
    if [ "$n" -le "${FAKE_OLD_POLLS:-0}" ]; then uptime=864000.00; fi
    if [[ "${FAKE_SLOW_OLD:-}" == 1 ]]; then
        # The sample is older than the request at send time, but the reply
        # arrives late enough to fool a comparison made after ssh returns.
        if [[ "$n" == 1 ]]; then echo 1 > "$state.clock"; else uptime=864000.00; fi
    fi
    if [[ "${FAKE_EQUAL:-}" == 1 ]]; then uptime="$(cat "$state.clock" 2>/dev/null || echo 0).00"; fi
    printf '%s 0.00\n' "$uptime" > "$state.uptime"
    exec bash -c "${remote//\/proc\/uptime/$state.uptime}"
fi
[[ "$remote" == "sudo /usr/local/cpanel/bin/whmapi1 --output=json run_cpkeyclt" ]] || exit 99
echo "ssh licence" >> "` + log + `"
printf '%s' "${FAKE_LICENCE_STDERR:-}" >&2
if [[ -n "${FAKE_LICENCE_FILE:-}" ]]; then
    cat "$FAKE_LICENCE_FILE" || exit 99
else
    printf '{"metadata":{"command":"run_cpkeyclt","result":%s}}\n' "${FAKE_LICENCE_RESULT:-1}"
fi
exit "${FAKE_LICENCE_RC:-0}"
`
	// systemctl is-active succeeds when ANY of the requested units is active.
	systemctl := `#!/usr/bin/env bash
[[ "$1 $2" == "is-active --quiet" ]] || exit 99
shift 2
for unit do
    [[ "${FAKE_SERVICES_DOWN:-}" != 1 && "$unit" != "${FAKE_DOWN_UNIT:-}" ]] && exit 0
done
exit 3
`
	// Advance runner time at poll boundaries without depending on host load.
	cut := `#!/usr/bin/env bash
if [[ "${!#}" == /proc/uptime ]]; then
    printf '%s.00\n' "$(cat "` + bin + `/polls.clock" 2>/dev/null || echo 0)"
    exit 0
fi
exec /usr/bin/cut "$@"
`
	sleep := `#!/usr/bin/env bash
clock="` + bin + `/polls.clock"
echo "$(( $(cat "$clock" 2>/dev/null || echo 0) + 1 ))" > "$clock"
`
	timeout := `#!/usr/bin/env bash
[[ "$1" =~ ^[1-9][0-9]*$ && "$2" == ssh ]] || exit 99
shift
exec "$@"
`
	// A child forked while a tool is open for writing inherits that descriptor,
	// and running the tool then fails with "Text file busy" (golang/go#22315).
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	for name, body := range map[string]string{
		"phctl": phctl, "ssh": ssh, "systemctl": systemctl,
		"cut": cut, "sleep": sleep, "timeout": timeout,
	} {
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
			args:  []string{"91", "fixture-base", "192.0.2.10"},
			env:   []string{"FAKE_OLD_POLLS=2"},
			valid: true,
			want:  []string{"phctl -f compute server snapshot rollback 91 fixture-base", "ssh probe 1", "ssh probe 2", "ssh probe 3", "ssh licence"},
		},
		{
			// The queued rollback leaves the old system answering; its uptime
			// predates the request, so it is never taken for the restored one.
			name:   "old system is never accepted",
			args:   []string{"91", "fixture-base", "192.0.2.10"},
			env:    []string{"FAKE_OLD_POLLS=100000"},
			want:   []string{"ssh probe 1", "ssh probe 2"},
			absent: []string{"ssh licence"},
		},
		{
			name:   "delayed old system reply",
			args:   []string{"91", "fixture-base", "192.0.2.10"},
			env:    []string{"FAKE_SLOW_OLD=1"},
			want:   []string{"ssh probe 1", "ssh probe 2"},
			absent: []string{"ssh licence"},
		},
		{
			name:   "uptime equal to elapsed time is not a fresh boot",
			args:   []string{"91", "fixture-base", "192.0.2.10"},
			env:    []string{"FAKE_EQUAL=1"},
			want:   []string{"ssh probe 3"},
			absent: []string{"ssh licence"},
		},
		{
			name:   "services must be up",
			args:   []string{"91", "fixture-base", "192.0.2.10"},
			env:    []string{"FAKE_SERVICES_DOWN=1"},
			absent: []string{"ssh licence"},
		},
		{
			name:   "one inactive service",
			args:   []string{"91", "fixture-base", "192.0.2.10"},
			env:    []string{"FAKE_DOWN_UNIT=dovecot"},
			want:   []string{"ssh probe 1"},
			absent: []string{"ssh licence"},
		},
		{
			name: "WHM rejects the licence despite a successful SSH call",
			args: []string{"91", "fixture-base", "192.0.2.10"},
			env:  []string{"FAKE_LICENCE_RESULT=0"},
			want: []string{"ssh licence"},
		},
		{
			name:   "failed rollback request",
			args:   []string{"91", "fixture-base", "192.0.2.10"},
			env:    []string{"FAKE_PHCTL_FAIL=1"},
			absent: []string{"ssh probe 1"},
		},
		{
			// A snapshot carries the licence file of the day it was taken.
			name: "licence must refresh",
			args: []string{"91", "fixture-base", "192.0.2.10"},
			env:  []string{"FAKE_LICENCE_RC=1"},
			want: []string{"ssh licence"},
		},
		{
			name:  "zero-padded decimal timeout",
			args:  []string{"91", "fixture-base", "192.0.2.10"},
			env:   []string{"CPANEL_ROLLBACK_TIMEOUT=008"},
			valid: true,
			want:  []string{"ssh probe 1", "ssh licence"},
		},
		{
			name:   "timeout expression",
			args:   []string{"91", "fixture-base", "192.0.2.10"},
			env:    []string{"CPANEL_ROLLBACK_TIMEOUT=1+2"},
			absent: []string{"phctl", "ssh"},
		},
		{
			name:   "timeout exceeds integer range",
			args:   []string{"91", "fixture-base", "192.0.2.10"},
			env:    []string{"CPANEL_ROLLBACK_TIMEOUT=18446744073709551616"},
			absent: []string{"phctl", "ssh"},
		},
		{
			name:   "usage",
			args:   []string{"91", "fixture-base"},
			absent: []string{"phctl"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			bin, log := fakeRollbackTools(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "bash", append([]string{"ci-cpanel-rollback.sh"}, tc.args...)...)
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

func TestCPanelRollbackLicenceReason(t *testing.T) {
	const noReason = "cPanel gave no reason"
	for _, tc := range []struct {
		name, reply, stderr string
		rc                  int
		want                string // empty for a successful refresh
	}{
		{
			name:   "successful refresh is silent",
			reply:  `{"metadata":{"result":1,"reason":"private"},"data":"private"}`,
			stderr: "command warning\n",
		},
		{
			name:  "cPanel gives a reason",
			reply: `{"metadata":{"result":0,"reason":"The license has been activated too many times on different machines."},"data":{"licence":"private"}}`,
			want:  "The license has been activated too many times on different machines.",
		},
		{
			name:   "refusal despite a nonzero command exit",
			reply:  `{"metadata":{"result":0,"reason":"Locked","details":"private"}}`,
			stderr: "command warning\n",
			rc:     1,
			want:   "Locked",
		},
		{
			// A line of its own could pass for job output or a log section.
			name:  "reason stays on one line",
			reply: `{"metadata":{"result":0,"reason":"first\r\nsecond\u001b[0Kthird\u2028fourth\u2029fifth"}}`,
			want:  "first second [0Kthird fourth fifth",
		},
		{
			name:  "backslashes are literal",
			reply: `{"metadata":{"result":0,"reason":"first\\nsecond\\c"}}`,
			want:  `first\nsecond\c`,
		},
		{
			name:  "long reason is cut",
			reply: `{"metadata":{"result":0,"reason":"` + strings.Repeat("a", 600) + `"}}`,
			want:  strings.Repeat("a", 500),
		},
		{name: "no reason", reply: `{"metadata":{"result":0}}`, want: noReason},
		{name: "blank reason", reply: `{"metadata":{"result":0,"reason":" \r\n\t "}}`, want: noReason},
		{name: "object reason", reply: `{"metadata":{"result":0,"reason":{"licence":"private"}}}`, want: noReason},
		{name: "array reason", reply: `{"metadata":{"result":0,"reason":["private"]}}`, want: noReason},
		{name: "numeric reason", reply: `{"metadata":{"result":0,"reason":1}}`, want: noReason},
		{name: "missing result", reply: `{"metadata":{"reason":"private"}}`, want: noReason},
		{name: "unknown result", reply: `{"metadata":{"result":2,"reason":"private"}}`, want: noReason},
		{name: "string result", reply: `{"metadata":{"result":"0","reason":"private"}}`, want: noReason},
		{name: "string success", reply: `{"metadata":{"result":"1"}}`, want: noReason},
		{name: "multiple replies", reply: `{"metadata":{"result":0,"reason":"private"}} {"metadata":{"result":1}}`, want: noReason},
		{name: "multiple successes", reply: `{"metadata":{"result":1}} {"metadata":{"result":1}}`, want: noReason},
		{name: "NUL in result key", reply: `{"metadata":{"resu` + "\x00" + `lt":1}}`, want: noReason},
		{name: "reply is not JSON", reply: "private text", want: noReason},
		{name: "empty reply", want: noReason},
		{name: "failed connection", stderr: "connection refused\n", rc: 255, want: noReason},
		{
			name:  "success message on a failed call",
			reply: `{"metadata":{"result":1,"reason":"OK"}}`,
			rc:    1,
			want:  noReason,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			bin, log := fakeRollbackTools(t)
			reply := filepath.Join(bin, "licence.json")
			if err := os.WriteFile(reply, []byte(tc.reply), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			// With xpg_echo, echo would expand escapes even without -e.
			cmd := exec.CommandContext(ctx, "bash", "-O", "xpg_echo", "ci-cpanel-rollback.sh", "91", "fixture-base", "192.0.2.10")
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"CPANEL_ROLLBACK_TIMEOUT=3", "CPANEL_ROLLBACK_INTERVAL=0.1",
				"FAKE_LICENCE_FILE="+reply, "FAKE_LICENCE_STDERR="+tc.stderr, fmt.Sprintf("FAKE_LICENCE_RC=%d", tc.rc))
			var diagnostics strings.Builder
			cmd.Stderr = &diagnostics
			output, err := cmd.Output()
			if (err == nil) != (tc.want == "") {
				t.Fatalf("error=%v stdout=%q stderr=%q", err, output, diagnostics.String())
			}
			if string(output) != "cPanel test server restored from fixture-base after 1s\n" {
				t.Errorf("unexpected stdout %q", output)
			}
			want := tc.stderr
			if tc.want != "" {
				want += fmt.Sprintf("ERROR: cPanel licence on test server 91 did not refresh: %s (exit status %d)\n", tc.want, tc.rc)
			}
			if got := diagnostics.String(); got != want {
				t.Errorf("stderr %q, want %q", got, want)
			}
			calls, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Count(string(calls), "ssh licence\n") != 1 {
				t.Fatalf("want exactly one licence refresh, got calls %q", calls)
			}
		})
	}
}
