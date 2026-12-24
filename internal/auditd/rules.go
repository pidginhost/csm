package auditd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

type commandRunner func(name string, args ...string) error

func runCommand(name string, args ...string) error {
	// #nosec G204 -- production callers supply the fixed augenrules command or
	// the absolute executable returned by exec.LookPath, never user input.
	return exec.Command(name, args...).Run()
}

const rulesPath = "/etc/audit/rules.d/csm.rules"

// DeployCommand is the csm subcommand that runs Deploy for the daemon, whose
// own sandbox cannot write /etc/audit.
const DeployCommand = "audit-rules-deploy"

const rules = `## Continuous Security Monitor - auditd rules

# Password/auth file changes
-w /etc/shadow -p wa -k csm_shadow_change
-w /etc/passwd -p wa -k csm_passwd_change
-w /etc/group -p wa -k csm_group_change

# SSH config and keys
-w /etc/ssh/sshd_config -p wa -k csm_sshd_change
-w /root/.ssh/authorized_keys -p wa -k csm_root_ssh_keys

# WHM API tokens
-w /var/cpanel/authn/api_tokens_v2/ -p wa -k csm_whm_api_tokens

# Crontab modifications
-w /var/spool/cron/ -p wa -k csm_crontab_change
-w /etc/cron.d/ -p wa -k csm_crond_change

# Files that run code as root at boot, at a login, on a schedule or in every
# process
-w /etc/crontab -p wa -k csm_system_crontab_change
-w /etc/anacrontab -p wa -k csm_anacrontab_change
-w /etc/ld.so.preload -p wa -k csm_ld_preload_change
-w /etc/systemd/system/ -p wa -k csm_systemd_change
-w /etc/pam.d/ -p wa -k csm_pam_change
-w /etc/rc.local -p wa -k csm_rc_local_change
-w /etc/profile.d/ -p wa -k csm_profile_change
-w /root/.bashrc -p wa -k csm_root_shell_change
-w /root/.bash_profile -p wa -k csm_root_shell_change
-w /root/.bash_login -p wa -k csm_root_shell_change
-w /root/.bash_logout -p wa -k csm_root_shell_change
-w /root/.profile -p wa -k csm_root_shell_change
-w /root/.zshrc -p wa -k csm_root_shell_change
-w /root/.zshenv -p wa -k csm_root_shell_change
-w /root/.zprofile -p wa -k csm_root_shell_change
-w /root/.zlogin -p wa -k csm_root_shell_change
-w /root/.zlogout -p wa -k csm_root_shell_change

# CSM binary self-protection
-w /opt/csm/csm -p wa -k csm_binary_tamper
-w /etc/csm/csm.yaml -p wa -k csm_config_tamper
-w /opt/csm/csm.yaml -p wa -k csm_config_tamper

# AF_ALG socket creation — CVE-2026-31431 "Copy Fail" exploit signature.
# AF_ALG (numeric family 38) is essentially never used by cPanel/PHP
# workloads, so any non-system UID hitting socket(AF_ALG, ...) is suspicious.
# Filter on uid, not auid: service-launched PHP/cPanel workers commonly have
# unset audit login UID while still running as the account user.
# Two rules — b64 covers native 64-bit binaries, b32 closes the i386
# emulation evasion path on x86_64 hosts with 32-bit compat enabled.
-a always,exit -F arch=b64 -S socket -F a0=38 -F uid>=1000 -k csm_af_alg_socket
-a always,exit -F arch=b32 -S socket -F a0=38 -F uid>=1000 -k csm_af_alg_socket
`

// Rules returns the rules CSM deploys on a host that has every watched
// directory.
func Rules() string { return rules }

// RuleKeys returns the key of every rule CSM deploys, once each.
func RuleKeys() []string {
	var keys []string
	for _, line := range strings.Split(rules, "\n") {
		if _, key, ok := strings.Cut(line, " -k "); ok && !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	return keys
}

// renderRules drops each watch whose parent directory is missing, such as
// cPanel paths on a host without cPanel: auditctl rejects that watch and
// stops loading, which would leave every later rule inactive.
func renderRules(dirExists func(string) bool) string {
	var out strings.Builder
	for _, line := range strings.SplitAfter(rules, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "-w" &&
			!dirExists(filepath.Dir(strings.TrimSuffix(fields[1], "/"))) {
			continue
		}
		out.WriteString(line)
	}
	return out.String()
}

func hostDirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func hostRules() string {
	return renderRules(hostDirExists)
}

func Deploy() error {
	return deployRules(rulesPath, hostRules(), runCommand)
}

func deployRules(path, content string, run commandRunner) error {
	// #nosec G306 -- /etc/audit/rules.d/csm.rules is read by the auditd
	// tooling (augenrules) on reload; 0640 keeps world-read off.
	if err := os.WriteFile(path, []byte(content), 0640); err != nil {
		return err
	}
	return run("augenrules", "--load")
}

// EnsureDeployed compares the on-disk rules file to the rules for this host
// and calls deploy if they differ. Used by the daemon at
// startup so a CSM upgrade that ships new auditd rules does not silently
// remain inactive when the package postinstall did not invoke Deploy.
//
// Returns (redeployed, err): redeployed=true when the file was updated,
// false when it already matched. err is non-nil only when an unexpected
// I/O failure occurred; a missing rules file is treated as "drift" and
// triggers deploy.
func EnsureDeployed(deploy func() error) (bool, error) {
	return ensureDeployed(rulesPath, hostRules(), deploy)
}

func ensureDeployed(path, want string, deploy func() error) (bool, error) {
	// #nosec G304 -- production passes the fixed rulesPath.
	current, err := os.ReadFile(path)
	if err == nil && string(current) == want {
		return false, nil
	}
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if err := deploy(); err != nil {
		return false, err
	}
	return true, nil
}

func Remove() error {
	return removeRules(rulesPath, exec.LookPath, runCommand)
}

func removeRules(path string, lookPath func(string) (string, error), run commandRunner) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing audit rules: %w", err)
	}
	command, err := lookPath("augenrules")
	if errors.Is(err, exec.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("locating augenrules: %w", err)
	}
	if err := run(command, "--load"); err != nil {
		return fmt.Errorf("reloading audit rules: %w", err)
	}
	return nil
}
