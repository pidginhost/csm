package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/control"
)

// runCLI captures successful command output and rejects unexpected diagnostics.
func runCLI(t *testing.T, args []string, fn func()) string {
	t.Helper()
	out, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = out.Close() }()
	errOut, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = errOut.Close() }()
	savedArgs, savedOut, savedErr := os.Args, os.Stdout, os.Stderr
	os.Args, os.Stdout, os.Stderr = args, out, errOut
	defer func() { os.Args, os.Stdout, os.Stderr = savedArgs, savedOut, savedErr }()
	fn()
	diagnostics, err := os.ReadFile(errOut.Name())
	if err != nil {
		t.Fatal(err)
	}
	if len(diagnostics) != 0 {
		t.Errorf("unexpected stderr: %q", diagnostics)
	}
	data, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestFirewallIPCommandsSendTheirRequest(t *testing.T) {
	cases := []struct {
		args []string
		cmd  string
		want control.FirewallIPArgs
	}{
		{[]string{"deny", "192.0.2.10"}, control.CmdFirewallBlock, control.FirewallIPArgs{IP: "192.0.2.10", Reason: "Blocked via CLI"}},
		{[]string{"deny", "192.0.2.10", "--config", "/etc/csm/csm.yaml", "bad", "actor"}, control.CmdFirewallBlock, control.FirewallIPArgs{IP: "192.0.2.10", Reason: "bad actor"}},
		{[]string{"allow", "2001:db8::1"}, control.CmdFirewallAllow, control.FirewallIPArgs{IP: "2001:db8::1", Reason: "Allowed via CLI"}},
		{[]string{"allow", "198.51.100.7", "office"}, control.CmdFirewallAllow, control.FirewallIPArgs{IP: "198.51.100.7", Reason: "office"}},
		{[]string{"tempban", "192.0.2.11", "7d", "spam", "run"}, control.CmdFirewallTempBan, control.FirewallIPArgs{IP: "192.0.2.11", Reason: "spam run", Timeout: "168h0m0s"}},
		{[]string{"tempban", "192.0.2.11", "1h30m"}, control.CmdFirewallTempBan, control.FirewallIPArgs{IP: "192.0.2.11", Reason: "Tempban via CLI", Timeout: "1h30m0s"}},
		{[]string{"tempallow", "203.0.113.5", "30m"}, control.CmdFirewallTempAllow, control.FirewallIPArgs{IP: "203.0.113.5", Reason: "Temp allow via CLI", Timeout: "30m0s"}},
		{[]string{"tempallow", "203.0.113.5", "1d", "vendor"}, control.CmdFirewallTempAllow, control.FirewallIPArgs{IP: "203.0.113.5", Reason: "vendor", Timeout: "24h0m0s"}},
		{[]string{"deny", "--config", "unused.yaml", "192.0.2.10", "-"}, control.CmdFirewallBlock, control.FirewallIPArgs{IP: "192.0.2.10", Reason: "-"}},
		{[]string{"allow", "198.51.100.7", "office", "--config", "unused.yaml", "help"}, control.CmdFirewallAllow, control.FirewallIPArgs{IP: "198.51.100.7", Reason: "office help"}},
		{[]string{"tempban", "192.0.2.11", "--config", "unused.yaml", "1h", ""}, control.CmdFirewallTempBan, control.FirewallIPArgs{IP: "192.0.2.11", Reason: "", Timeout: "1h0m0s"}},
		{[]string{"tempallow", "--config", "unused.yaml", "203.0.113.5", "30m", "vendor", "--config", "other.yaml", "access"}, control.CmdFirewallTempAllow, control.FirewallIPArgs{IP: "203.0.113.5", Reason: "vendor access", Timeout: "30m0s"}},
	}
	for _, tc := range cases {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			var calls int
			cleanup := fakeDaemon(t, func(req control.Request) control.Response {
				calls++
				var got control.FirewallIPArgs
				if err := json.Unmarshal(req.Args, &got); err != nil || req.Cmd != tc.cmd || got != tc.want {
					t.Errorf("request %s %+v (%v), want %s %+v", req.Cmd, got, err, tc.cmd, tc.want)
				}
				return control.Response{OK: true, Result: json.RawMessage(`{"message":"done ` + req.Cmd + `"}`)}
			})
			defer cleanup()
			out := runCLI(t, append([]string{"csm", "firewall"}, tc.args...), runFirewall)
			if want := "done " + tc.cmd + "\n"; out != want || calls != 1 {
				t.Fatalf("output %q after %d calls, want %q after 1", out, calls, want)
			}
		})
	}
}

func TestFirewallFileCommandsSendBatches(t *testing.T) {
	const warning = " (warning: " + blockop.BatchAuditPendingWarning + ")"
	var list strings.Builder
	list.WriteString("# blocklist\n\n")
	var ips []string
	for i := 0; i < 2001; i++ {
		ip := fmt.Sprintf("2001:db8::%x", i+1)
		if i == 500 || i == 999 {
			ip = "invalid"
		}
		ips = append(ips, ip)
		fmt.Fprintf(&list, " %s # entry %d\n", ip, i)
	}
	path := filepath.Join(t.TempDir(), "ips.txt")
	if err := os.WriteFile(path, []byte(list.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, verb, cmd, reason, want string
		replies                       []string
	}{
		{"deny", "deny-file", control.CmdFirewallDenyFile, "Bulk block via CLI", "Blocked 1999, skipped 2 invalid\n", []string{"Blocked 998, skipped 2 invalid", "Blocked 1000, skipped 0 invalid", "Blocked 1, skipped 0 invalid"}},
		{"deny failures", "deny-file", control.CmdFirewallDenyFile, "Bulk block via CLI", "Blocked 1996, failed 3, skipped 2 invalid\n", []string{"Blocked 997, failed 1, skipped 2 invalid", "Blocked 998, failed 2, skipped 0 invalid", "Blocked 1, skipped 0 invalid"}},
		{"allow", "allow-file", control.CmdFirewallAllowFile, "Bulk allow via CLI", "Allowed 1999, skipped 2 invalid\n", []string{"Allowed 998, skipped 2 invalid", "Allowed 1000, skipped 0 invalid", "Allowed 1, skipped 0 invalid"}},
		{"allow failures", "allow-file", control.CmdFirewallAllowFile, "Bulk allow via CLI", "Allowed 1996, failed 3, skipped 2 invalid\n", []string{"Allowed 997, failed 1, skipped 2 invalid", "Allowed 998, failed 2, skipped 0 invalid", "Allowed 1, skipped 0 invalid"}},
		{"deny pending", "deny-file", control.CmdFirewallDenyFile, "Bulk block via CLI", "Blocked 1999, skipped 2 invalid" + warning + "\n", []string{"Blocked 998, skipped 2 invalid" + warning, "Blocked 1000, skipped 0 invalid" + warning, "Blocked 1, skipped 0 invalid"}},
		{"allow pending with failure", "allow-file", control.CmdFirewallAllowFile, "Bulk allow via CLI", "Allowed 1998, failed 1, skipped 2 invalid" + warning + "\n", []string{"Allowed 998, skipped 2 invalid", "Allowed 999, failed 1, skipped 0 invalid" + warning, "Allowed 1, skipped 0 invalid"}},
	}
	wantBatches := [][]string{ips[:1000], ips[1000:2000], ips[2000:]}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var sizes []int
			cleanup := fakeDaemon(t, func(req control.Request) control.Response {
				mu.Lock()
				defer mu.Unlock()
				batch := len(sizes)
				if batch >= len(wantBatches) {
					t.Errorf("unexpected extra batch %d", batch)
					return control.Response{OK: true, Result: json.RawMessage(`{"message":""}`)}
				}
				var got control.FirewallFileArgs
				if err := json.Unmarshal(req.Args, &got); err != nil || req.Cmd != tc.cmd || got.Reason != tc.reason || !slices.Equal(got.IPs, wantBatches[batch]) {
					t.Errorf("batch %d: request %s reason %q (%v), IPs match: %v", batch, req.Cmd, got.Reason, err, slices.Equal(got.IPs, wantBatches[batch]))
				}
				sizes = append(sizes, len(got.IPs))
				msg, _ := json.Marshal(control.FirewallAckResult{Message: tc.replies[batch]})
				return control.Response{OK: true, Result: msg}
			})
			defer cleanup()
			code, out, stderr := runCLIProcess(t, "firewall", tc.verb, "--config", "unused.yaml", path)
			wantCode := 0
			if strings.Contains(tc.want, "failed") {
				wantCode = 1
			}
			if code != wantCode || stderr != "" {
				t.Errorf("exit %d, stderr %q, want exit %d", code, stderr, wantCode)
			}
			mu.Lock()
			defer mu.Unlock()
			if out != tc.want || !slices.Equal(sizes, []int{1000, 1000, 1}) {
				t.Fatalf("output %q with batches %v, want %q with [1000 1000 1]", out, sizes, tc.want)
			}
		})
	}
}

func TestFirewallFileKeepsConfirmedChangesOnLaterError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ips.txt")
	if err := os.WriteFile(path, []byte(strings.Repeat("192.0.2.1\n", 1001)), 0o600); err != nil {
		t.Fatal(err)
	}
	const first = "Blocked 1000, skipped 0 invalid (warning: " + blockop.BatchAuditPendingWarning + ")"
	var batches atomic.Int32
	defer fakeDaemon(t, func(req control.Request) control.Response {
		if batches.Add(1) == 1 {
			raw, _ := json.Marshal(control.FirewallAckResult{Message: first})
			return control.Response{OK: true, Result: raw}
		}
		return control.Response{Error: "firewall unavailable"}
	})()
	code, out, stderr := runCLIProcess(t, "firewall", "deny-file", path)
	if code != 1 || batches.Load() != 2 || out != first+"\n" || stderr != "csm: daemon: firewall unavailable\n" {
		t.Fatalf("exit %d after %d requests, stdout %q, stderr %q", code, batches.Load(), out, stderr)
	}
}

func TestFirewallFileCommandsEmptyList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.txt")
	if err := os.WriteFile(path, []byte("# no entries\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanup := fakeDaemon(t, func(req control.Request) control.Response {
		t.Errorf("empty list sent a daemon request: %s", req.Cmd)
		return control.Response{OK: true, Result: json.RawMessage(`{"message":""}`)}
	})
	defer cleanup()
	for _, tc := range []struct{ verb, want string }{
		{"deny-file", "Blocked 0, skipped 0 invalid\n"},
		{"allow-file", "Allowed 0, skipped 0 invalid\n"},
	} {
		t.Run(tc.verb, func(t *testing.T) {
			if out := runCLI(t, []string{"csm", "firewall", tc.verb, path}, runFirewall); out != tc.want {
				t.Fatalf("output %q, want %q", out, tc.want)
			}
		})
	}
}

func TestPHPShieldSwitchAppliesInstaller(t *testing.T) {
	path := filepath.Join(t.TempDir(), "csm.yaml")
	for _, verb := range []string{"enable", "disable"} {
		t.Run(verb, func(t *testing.T) {
			calls := 0
			out := runCLI(t, []string{"csm", verb, "--config", path, "--php-shield"}, func() {
				runPHPShieldSwitch(verb, func(inst *Installer) error {
					calls++
					want := Installer{BinaryPath: binaryPath, ConfigPath: path, StatePath: defaultStatePath, LogPath: defaultLogPath, ConfigExplicit: true}
					if *inst != want {
						t.Errorf("installer %+v, want %+v", *inst, want)
					}
					fmt.Println("applied " + verb)
					return nil
				})
			})
			if want := "applied " + verb + "\n"; out != want || calls != 1 {
				t.Fatalf("output %q after %d calls, want %q after 1", out, calls, want)
			}
		})
	}
}

// TestFirewallIPCommandErrors runs each case in a child process because the
// commands exit on bad input. Nothing reaches a daemon.
// runCLIProcess runs a command in a child process, for commands that exit. The
// child talks to the control socket of this process, so fakeDaemon answers it.
func runCLIProcess(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	raw, err := json.Marshal(append([]string{"csm"}, args...))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestFirewallIPCommandErrors$")
	cmd.Env = append(os.Environ(), "CSM_TEST_CLI_ARGS="+string(raw), "CSM_TEST_CONTROL_SOCKET="+controlSocketPath)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	var exitErr *exec.ExitError
	if err := cmd.Run(); err != nil && !errors.As(err, &exitErr) {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), out.String(), errOut.String()
}

func TestFirewallIPCommandErrors(t *testing.T) {
	if raw := os.Getenv("CSM_TEST_CLI_ARGS"); raw != "" {
		var args []string
		if err := json.Unmarshal([]byte(raw), &args); err != nil {
			t.Fatal(err)
		}
		os.Args = args
		if socket := os.Getenv("CSM_TEST_CONTROL_SOCKET"); socket != "" {
			controlSocketPath = socket
		}
		switch args[1] {
		case "enable", "disable":
			runPHPShieldSwitch(args[1], func(*Installer) error { return errors.New("apply failed") })
		default:
			runFirewall()
		}
		os.Exit(0)
	}
	missing := filepath.Join(t.TempDir(), "missing.txt")
	cases := []struct {
		args           []string
		exit           int
		stdout, stderr string
	}{
		{[]string{"firewall", "deny"}, 1, "", "Usage: csm firewall deny <ip> [reason]\n"},
		{[]string{"firewall", "deny", "--help"}, 0, "Usage: csm firewall deny <ip> [reason]\n", ""},
		{[]string{"firewall", "deny", "192.0.2.1", "--force"}, 1, "", "reason argument looks like a flag: --force\n"},
		{[]string{"firewall", "allow", "not-an-ip"}, 1, "", "Invalid IP address: not-an-ip\n"},
		{[]string{"firewall", "allow", "help"}, 0, "Usage: csm firewall allow <ip> [reason]\n", ""},
		{[]string{"firewall", "tempban", "192.0.2.1"}, 1, "", "Usage: csm firewall tempban <ip> <duration> [reason]\n  Duration examples: 1h, 24h, 7d, 1h30m\n"},
		{[]string{"firewall", "tempban", "192.0.2.1", "0d"}, 1, "", "Invalid duration '0d': invalid day count\n"},
		{[]string{"firewall", "tempban", "192.0.2.1", "200000d"}, 1, "", "Invalid duration '200000d': invalid day count\n"},
		{[]string{"firewall", "tempban", "192.0.2.1", "-24h"}, 1, "", "Invalid duration '-24h': must be longer than zero\n"},
		{[]string{"firewall", "tempallow", "192.0.2.1", "0h"}, 1, "", "Invalid duration '0h': must be longer than zero\n"},
		{[]string{"firewall", "tempban", "-h"}, 0, "Usage: csm firewall tempban <ip> <duration> [reason]\n", ""},
		{[]string{"firewall", "tempallow", "192.0.2.1"}, 1, "", "Usage: csm firewall tempallow <ip> <duration> [reason]\n  Duration examples: 4h, 1d, 30m\n"},
		{[]string{"firewall", "tempallow", "bad", "1h"}, 1, "", "Invalid IP address: bad\n"},
		{[]string{"firewall", "deny-file"}, 1, "", "Usage: csm firewall deny-file <path>\n  File format: one IP per line, optional # comment\n"},
		{[]string{"firewall", "allow-file"}, 1, "", "Usage: csm firewall allow-file <path>\n  File format: one IP per line, optional # comment\n"},
		{[]string{"firewall", "allow-file", missing}, 1, "", "opening file: open " + missing + ": no such file or directory\n"},
		{[]string{"enable", "--php-shield-overrides"}, 1, "", "Usage: csm enable --php-shield [--config <path>]\n"},
		{[]string{"enable", "--config", missing}, 1, "", "Usage: csm enable --php-shield [--config <path>]\n"},
		{[]string{"disable", "--config", missing}, 1, "", "Usage: csm disable --php-shield [--config <path>]\n"},
		{[]string{"enable", "--php-shield", "--config", missing}, 1, "", "Enable failed: apply failed\n"},
		{[]string{"disable", "--php-shield", "--config", missing}, 1, "", "Disable failed: apply failed\n"},
		{[]string{"firewall", "deny", "--config", missing, "-h"}, 0, "Usage: csm firewall deny <ip> [reason]\n", ""},
		{[]string{"firewall", "allow", "--config", missing}, 1, "", "Usage: csm firewall allow <ip> [reason]\n"},
		{[]string{"firewall", "tempban", "192.0.2.1", "--config", missing}, 1, "", "Usage: csm firewall tempban <ip> <duration> [reason]\n  Duration examples: 1h, 24h, 7d, 1h30m\n"},
		{[]string{"firewall", "tempallow", "--config", missing, "--help"}, 0, "Usage: csm firewall tempallow <ip> <duration> [reason]\n", ""},
		{[]string{"firewall", "tempallow", "192.0.2.1", "1h", "--help"}, 1, "", "reason argument looks like a flag: --help\n"},
		{[]string{"firewall", "deny-file", "--help"}, 1, "", "opening file: open --help: no such file or directory\n"},
		{[]string{"firewall", "allow-file", "--help"}, 1, "", "opening file: open --help: no such file or directory\n"},
	}
	for _, tc := range cases {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			code, stdout, stderr := runCLIProcess(t, tc.args...)
			if code != tc.exit || stdout != tc.stdout || stderr != tc.stderr {
				t.Fatalf("exit %d, stdout %q, stderr %q; want exit %d, stdout %q, stderr %q",
					code, stdout, stderr, tc.exit, tc.stdout, tc.stderr)
			}
		})
	}
}

func TestShieldRestoreSwitchUsesConfiguredState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "csm.yaml")
	state := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(path, []byte("state_path: "+state+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runCLI(t, []string{"csm", "disable", "--php-shield-overrides", "--config", path}, func() {
		runPHPShieldSwitch("disable", func(inst *Installer) error {
			if inst.StatePath != state {
				t.Fatalf("restore state path %q, want %q", inst.StatePath, state)
			}
			return nil
		})
	})
}

// writeFirewallState saves a firewall state under dir and returns the path of
// a config that uses it.
func writeFirewallState(t *testing.T, dir, state string) string {
	t.Helper()
	cfg := filepath.Join(dir, "csm.yaml")
	if err := os.WriteFile(cfg, []byte("hostname: host.example\nstate_path: "+dir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "firewall"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "firewall", "state.json"), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestFirewallLookupReportsUnreadableState(t *testing.T) {
	dir := t.TempDir()
	cfg := writeFirewallState(t, dir, `{"blocked":[`)
	code, stdout, stderr := runCLIProcess(t, "firewall", "lookup", "192.0.2.1", "--config", cfg)
	if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "csm: cannot read the firewall state: ") || strings.Contains(stderr, "goroutine") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestFirewallLookupMatchesAnyAddressSpelling(t *testing.T) {
	cfg := writeFirewallState(t, t.TempDir(), `{"blocked":[{"ip":"2001:db8::1","reason":"blocked entry"},{"ip":"192.0.2.1","reason":"blocked v4"}],`+
		`"allowed":[{"ip":"2001:db8::2","reason":"allowed entry"}]}`)
	for _, tc := range []struct{ ip, want string }{
		{"2001:db8::1", "blocked entry"},
		{"2001:DB8:0::1", "blocked entry"},
		{"2001:0db8:0:0:0:0:0:2", "ALLOWED  allowed entry"},
		{"::ffff:192.0.2.1", "blocked v4"},
	} {
		code, stdout, stderr := runCLIProcess(t, "firewall", "lookup", tc.ip, "--config", cfg)
		if code != 0 || !strings.Contains(stdout, tc.want) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, want %q", tc.ip, code, stdout, stderr, tc.want)
		}
	}
	if _, stdout, _ := runCLIProcess(t, "firewall", "lookup", "2001:db8::3", "--config", cfg); strings.Contains(stdout, "entry") {
		t.Errorf("another address matched: %q", stdout)
	}
}

func TestFirewallRemoveReportsEachFailure(t *testing.T) {
	const removed, unblocked = "Removed 192.0.2.1 from allow list", "Unblocked 192.0.2.1"
	for _, tc := range []struct {
		name, unblockErr, allowErr string
		exit                       int
		stdout, stderr             string
	}{
		{"both work", "", "", 0, unblocked + "\n" + removed + "\n", ""},
		{"unblock fails", "kernel refused", "", 1, removed + "\n", "csm: unblock: daemon: kernel refused\n"},
		{"remove-allow fails", "", "kernel refused", 1, unblocked + "\n", "csm: remove-allow: daemon: kernel refused\n"},
		{"both fail", "first", "second", 1, "", "csm: unblock: daemon: first\ncsm: remove-allow: daemon: second\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer fakeDaemon(t, func(req control.Request) control.Response {
				message, failure := unblocked, tc.unblockErr
				if req.Cmd == control.CmdFirewallRemoveAllow {
					message, failure = removed, tc.allowErr
				}
				if failure != "" {
					return control.Response{Error: failure}
				}
				raw, _ := json.Marshal(control.FirewallAckResult{Message: message})
				return control.Response{OK: true, Result: raw}
			})()
			code, stdout, stderr := runCLIProcess(t, "firewall", "remove", "192.0.2.1")
			if code != tc.exit || stdout != tc.stdout || stderr != tc.stderr {
				t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
		})
	}
}

func TestFirewallRemoveCombinesPendingAudits(t *testing.T) {
	const ip = "192.0.2.1"
	subnet := blockop.SubnetWarning("192.0.2.0/24")
	defer fakeDaemon(t, func(req control.Request) control.Response {
		message := "Unblocked " + ip + " (" + blockop.AuditPendingWarning + "; " + subnet + ")"
		if req.Cmd == control.CmdFirewallRemoveAllow {
			message = "Removed " + ip + " from allow list (warning: " + blockop.AuditPendingWarning + ")"
		}
		raw, _ := json.Marshal(control.FirewallAckResult{Message: message})
		return control.Response{OK: true, Result: raw}
	})()
	code, stdout, stderr := runCLIProcess(t, "firewall", "remove", ip)
	if code != 0 || stderr != "" || !strings.Contains(stdout, "Unblocked "+ip) || !strings.Contains(stdout, "Removed "+ip) ||
		!strings.Contains(stdout, subnet) || strings.Count(stdout, "audit record") != 1 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestFirewallRemoveKeepsUnblockOnBadAllowReply(t *testing.T) {
	const message = "Unblocked 192.0.2.1 (" + blockop.AuditPendingWarning + ")"
	defer fakeDaemon(t, func(req control.Request) control.Response {
		if req.Cmd == control.CmdFirewallRemoveAllow {
			return control.Response{OK: true, Result: json.RawMessage(`[]`)}
		}
		raw, _ := json.Marshal(control.FirewallAckResult{Message: message})
		return control.Response{OK: true, Result: raw}
	})()
	code, stdout, stderr := runCLIProcess(t, "firewall", "remove", "192.0.2.1")
	if code != 1 || stdout != message+"\n" || !strings.Contains(stderr, "remove-allow: decoding result") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestFirewallApplyConfirmedMinutes(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want int // 0: refused before the daemon is asked
	}{
		{nil, 3}, {[]string{"1"}, 1}, {[]string{"60"}, 60},
		{[]string{"0"}, 0}, {[]string{"-5"}, 0}, {[]string{"61"}, 0}, {[]string{"90"}, 0}, {[]string{"5m"}, 0}, {[]string{"--help"}, 0},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			got := make(chan int, 1)
			defer fakeDaemon(t, func(req control.Request) control.Response {
				var args control.FirewallApplyConfirmedArgs
				_ = json.Unmarshal(req.Args, &args)
				got <- args.Minutes
				return control.Response{OK: true, Result: json.RawMessage(`{"message":"applied"}`)}
			})()
			code, stdout, stderr := runCLIProcess(t, append([]string{"firewall", "apply-confirmed"}, tc.args...)...)
			sent := 0
			select {
			case sent = <-got:
			default:
			}
			if sent != tc.want || (code == 0) != (tc.want > 0) || (tc.want == 0 && !strings.Contains(stderr, "1 to 60")) {
				t.Errorf("sent %d minutes, exit %d, stdout %q, stderr %q", sent, code, stdout, stderr)
			}
		})
	}
}

// These commands act on the whole firewall. A word they do not take is a
// request for something else, so none of it may reach the daemon.
func TestFirewallCommandsWithoutArgumentsRefuseThem(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		exit  int
		usage string // empty when the command runs
	}{
		{[]string{"flush", "--help"}, 0, "flush"},
		{[]string{"flush", "--config", "unused.yaml", "-h"}, 0, "flush"},
		{[]string{"flush", "192.0.2.10"}, 1, "flush"},
		{[]string{"flush", "192.0.2.10", "--help"}, 1, "flush"},
		{[]string{"flush", "--dry-run"}, 1, "flush"},
		{[]string{"flush", "--config", "-h"}, 1, "flush"},
		{[]string{"restart", "--config-dir="}, 1, "restart"},
		{[]string{"restart", "--help"}, 0, "restart"},
		{[]string{"restart", "now"}, 1, "restart"},
		{[]string{"confirm", "--help"}, 0, "confirm"},
		{[]string{"confirm", "5"}, 1, "confirm"},
		{[]string{"rollback", "--help"}, 0, "rollback {status|confirm|revert}"},
		{[]string{"rollback", "status", "help"}, 0, "rollback status"},
		{[]string{"rollback", "confirm", "--help"}, 0, "rollback confirm"},
		{[]string{"rollback", "confirm", "5"}, 1, "rollback confirm"},
		{[]string{"rollback", "revert", "--help"}, 0, "rollback revert"},
		{[]string{"rollback", "revert", "now"}, 1, "rollback revert"},
		{[]string{"rollback", "revert", "--config", "--help"}, 1, "rollback {status|confirm|revert}"},
		{[]string{"rollback", "confirm", "--config"}, 1, "rollback {status|confirm|revert}"},
		{[]string{"rollback", "--config-dir", "unused", "confirm"}, 0, ""},
		{[]string{"rollback", "--config=unused.yaml", "revert"}, 0, ""},
		{[]string{"flush"}, 0, ""},
		{[]string{"flush", "--config", "unused.yaml"}, 0, ""},
		{[]string{"restart", "--config=unused.yaml"}, 0, ""},
		{[]string{"confirm"}, 0, ""},
		{[]string{"rollback", "confirm"}, 0, ""},
		{[]string{"rollback", "--config", "unused.yaml", "revert"}, 0, ""},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			var sent atomic.Int32
			cleanup := fakeDaemon(t, func(control.Request) control.Response {
				sent.Add(1)
				return control.Response{OK: true, Result: json.RawMessage(`{"message":"done"}`)}
			})
			defer cleanup()
			code, stdout, stderr := runCLIProcess(t, append([]string{"firewall"}, tc.args...)...)
			wantSent, wantOut, wantErr := int32(1), "done\n", ""
			if tc.usage != "" {
				wantSent, wantOut = 0, "Usage: csm firewall "+tc.usage+"\n"
				if tc.exit != 0 {
					wantOut, wantErr = "", wantOut
				}
			}
			if got := sent.Load(); got != wantSent {
				t.Errorf("sent %d requests to the daemon, want %d", got, wantSent)
			}
			if code != tc.exit || stdout != wantOut || !strings.HasSuffix(stderr, wantErr) {
				t.Errorf("exit %d, stdout %q, stderr %q; want %d, %q, %q", code, stdout, stderr, tc.exit, wantOut, wantErr)
			}
		})
	}
}
