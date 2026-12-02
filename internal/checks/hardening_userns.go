package checks

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/pidginhost/csm/internal/store"
)

const (
	usernsLimitKey    = "user.max_user_namespaces"
	usernsCloneKey    = "kernel.unprivileged_userns_clone"
	usernsAppArmorKey = "kernel.apparmor_restrict_unprivileged_userns"
	usernsCheckFirst  = "Run lsns -t user and check that nothing on this host needs user namespaces (rootless containers, browser sandboxes, flatpak), then: "
)

func auditUserNamespaces() store.AuditResult {
	r := store.AuditResult{Category: "os", Name: "os_unprivileged_userns_blocked", Title: "Unprivileged User Namespaces Blocked", Status: "warn"}
	// The kernel creates this entry only when built with CONFIG_USER_NS. The
	// limit sysctl exists either way, so it cannot answer this.
	if _, err := osFS.Stat("/proc/self/ns/user"); errors.Is(err, os.ErrNotExist) {
		r.Status, r.Message = "pass", "Kernel has no user namespace support."
		return r
	}
	limit, limitOK := readUsernsSysctl(usernsLimitKey)
	clone, cloneOK := readUsernsSysctl(usernsCloneKey)
	restrict, restrictOK := readUsernsSysctl(usernsAppArmorKey)
	switch {
	case limit == "0":
		r.Status, r.Message = "pass", usernsLimitKey+" = 0, so no process can create a user namespace."
	case clone == "0":
		r.Status, r.Message = "pass", usernsCloneKey+" = 0, so only root can create user namespaces."
	case !limitOK:
		r.Message = "Cannot read " + usernsLimitKey + "."
	case !cloneOK:
		r.Message = "Cannot read " + usernsCloneKey + "."
	case limit == "" && clone == "":
		r.Message = "This kernel has no user namespace setting, so CSM cannot tell whether unprivileged users can create user namespaces."
	case !restrictOK:
		r.Message = "Cannot read " + usernsAppArmorKey + "."
	default:
		knob, value := usernsLimitKey, limit
		r.Fix = "This setting also blocks root, including systemd units with PrivateUsers=. " + usernsCheckFirst
		if clone != "" {
			knob, value = usernsCloneKey, clone
			r.Fix = usernsCheckFirst
		}
		r.Fix += fmt.Sprintf("sysctl -w %s=0 && echo '%s = 0' >> %s", knob, knob, hardeningSysctlConfPath)
		// The AppArmor setting is inert unless AppArmor is an active LSM.
		enabled, err := osFS.ReadFile("/sys/module/apparmor/parameters/enabled")
		if restrict == "1" && err == nil && strings.TrimSpace(string(enabled)) == "Y" {
			r.Message = "Only AppArmor restricts unprivileged user namespaces. Programs whose profile allows them are exempt, and published bypasses use such programs."
		} else {
			r.Status, r.Message = "fail", fmt.Sprintf("Any local user can create user namespaces (%s = %s).", knob, value)
		}
	}
	return r
}

// readUsernsSysctl returns ("", true) when the kernel lacks the setting and
// ("", false) when it exists but cannot be read.
func readUsernsSysctl(key string) (string, bool) {
	data, err := osFS.ReadFile("/proc/sys/" + strings.ReplaceAll(key, ".", "/"))
	if errors.Is(err, os.ErrNotExist) {
		return "", true
	}
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(data)), true
}
