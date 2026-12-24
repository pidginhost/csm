package checks

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/pidginhost/csm/internal/store"
)

const (
	usernsLimitKey    = "user.max_user_namespaces"
	usernsCloneKey    = "kernel.unprivileged_userns_clone"
	usernsAppArmorKey = "kernel.apparmor_restrict_unprivileged_userns"
	usernsComplainKey = usernsAppArmorKey + "_complain"
	usernsCheckFirst  = "Run lsns -t user --noheadings and check scheduled jobs, rootless containers and application sandboxes before changing this setting. "
)

func auditUserNamespaces() store.AuditResult {
	r := store.AuditResult{Category: "os", Name: "os_unprivileged_userns_blocked", Title: "Unprivileged User Namespaces Blocked", Status: "warn"}
	// The mount namespace entry exists even on kernels built without CONFIG_USER_NS.
	// Its presence distinguishes a missing user entry from an unavailable procfs.
	_, nsErr := osFS.Lstat("/proc/self/ns/user")
	if errors.Is(nsErr, os.ErrNotExist) {
		if _, err := osFS.Lstat("/proc/self/ns/mnt"); err == nil {
			r.Status, r.Message = "pass", "Kernel has no user namespace support."
			return r
		}
	}
	limit, limitOK := readUsernsSysctl(usernsLimitKey)
	clone, cloneOK := readUsernsSysctl(usernsCloneKey)
	switch {
	case limit == "0":
		r.Status, r.Message = "pass", usernsLimitKey+" = 0, so no process can create a user namespace."
	case clone == "0":
		r.Status, r.Message = "pass", usernsCloneKey+" = 0, so unprivileged processes cannot create user namespaces."
	case nsErr != nil:
		r.NotChecked, r.Message = true, "Cannot determine kernel user namespace support from /proc/self/ns."
	case !limitOK:
		r.NotChecked, r.Message = true, "Cannot read "+usernsLimitKey+"."
	case !cloneOK:
		r.NotChecked, r.Message = true, "Cannot read "+usernsCloneKey+"."
	case limit == "" && clone == "":
		r.NotChecked, r.Message = true, "No global user namespace settings are visible, so CSM cannot determine whether creation is blocked."
	default:
		return auditUsernsPolicy(r, limit, clone)
	}
	return r
}

// The global switches allow creation here. AppArmor may still mediate it.
func auditUsernsPolicy(r store.AuditResult, limit, clone string) store.AuditResult {
	knob, value := usernsLimitKey, limit
	caution := "A zero limit can break root services, including systemd units with PrivateUsers= and containers that map users. "
	if clone != "" {
		knob, value = usernsCloneKey, clone
		caution = ""
	}

	// AppArmor registers this sysctl during initialization. A successful read
	// is sufficient even when sysfs is hidden from the daemon.
	restrict, ok := readUsernsSysctl(usernsAppArmorKey)
	if !ok {
		r.NotChecked, r.Message = true, "Cannot read "+usernsAppArmorKey+"."
		return r
	}
	r.Status, r.Message = "fail", fmt.Sprintf("The kernel settings allow unprivileged user namespaces (%s = %s).", knob, value)
	if restrict != "" && restrict != "0" {
		complain, ok := readUsernsSysctl(usernsComplainKey)
		switch {
		case !ok:
			r.Status, r.NotChecked, r.Message = "warn", true, "Cannot read "+usernsComplainKey+"."
			return r
		case complain == "" || complain == "0":
			r.Status, r.Message = "warn", "AppArmor restricts unprivileged user namespaces by profile. Permitted applications can still use them."
		default:
			r.Message = "AppArmor user namespace mediation is in complain mode for unconfined processes."
		}
	}

	r.Fix = caution + usernsCheckFirst + fmt.Sprintf("sysctl -w %s=0 && echo '%s = 0' >> %s", knob, knob, hardeningSysctlConfPath)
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
	value, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return "", false
	}
	return strconv.FormatInt(value, 10), true
}
