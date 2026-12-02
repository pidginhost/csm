package checks

import (
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestAuditUserNamespaces(t *testing.T) {
	const (
		limit    = "/proc/sys/user/max_user_namespaces"
		clone    = "/proc/sys/kernel/unprivileged_userns_clone"
		restrict = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
		complain = restrict + "_complain"
		enabled  = "/sys/module/apparmor/parameters/enabled"
	)
	// files maps a path to its contents (string) or read error; a missing
	// path does not exist. The namespace entry exists unless nsErr is set.
	for _, tc := range []struct {
		name          string
		nsErr, mntErr error
		files         map[string]any
		want, message string
		fix           []string
		notFix        string
	}{
		{name: "no user namespace support", nsErr: os.ErrNotExist, files: map[string]any{limit: "15000\n"}, want: "pass", message: "no user namespace support"},
		{name: "ns entry unreadable is not absence", nsErr: os.ErrPermission, files: map[string]any{limit: "15000\n"}, want: "warn", message: "/proc/self/ns"},
		{name: "procfs unavailable", nsErr: os.ErrNotExist, mntErr: os.ErrNotExist, want: "warn", message: "/proc/self/ns"},
		{name: "limit zero", files: map[string]any{limit: "0\n", clone: "1\n"}, want: "pass", message: "max_user_namespaces = 0"},
		{name: "limit zero beats unreadable clone", files: map[string]any{limit: "0\n", clone: os.ErrPermission}, want: "pass", message: "max_user_namespaces = 0"},
		{name: "Debian clone off", files: map[string]any{limit: "15000\n", clone: "0\n"}, want: "pass", message: "unprivileged_userns_clone = 0"},
		{name: "clone off beats unreadable limit", files: map[string]any{limit: os.ErrPermission, clone: "0\n"}, want: "pass", message: "unprivileged_userns_clone = 0"},
		{name: "limit zero beats unreadable AppArmor", files: map[string]any{limit: "0\n", restrict: os.ErrPermission}, want: "pass", message: "max_user_namespaces = 0"},
		{name: "clone off beats unreadable AppArmor", files: map[string]any{clone: "0\n", restrict: os.ErrPermission}, want: "pass", message: "unprivileged_userns_clone = 0"},
		{name: "empty clone setting", files: map[string]any{limit: "15000\n", clone: ""}, want: "warn", message: "Cannot read kernel.unprivileged_userns_clone"},
		{name: "unreadable limit", files: map[string]any{limit: os.ErrPermission}, want: "warn", message: "Cannot read user.max_user_namespaces"},
		{name: "unreadable clone", files: map[string]any{limit: "15000\n", clone: os.ErrPermission}, want: "warn", message: "Cannot read kernel.unprivileged_userns_clone"},
		{name: "no settings", want: "warn", message: "global user namespace settings"},
		{name: "only AppArmor setting visible", files: map[string]any{restrict: "1\n"}, want: "warn", message: "global user namespace settings"},
		{name: "RHEL open", files: map[string]any{limit: "15000\n"}, want: "fail", message: "user.max_user_namespaces = 15000",
			fix: []string{"user.max_user_namespaces=0", "PrivateUsers=", "lsns -t user"}},
		{name: "Debian open", files: map[string]any{limit: "15000\n", clone: "1\n"}, want: "fail", message: "kernel.unprivileged_userns_clone = 1",
			fix: []string{"kernel.unprivileged_userns_clone=0", "lsns -t user"}, notFix: "PrivateUsers="},
		{name: "Ubuntu AppArmor", files: map[string]any{limit: "15000\n", clone: "1\n", restrict: "1\n", enabled: "Y\n"}, want: "warn", message: "AppArmor",
			fix: []string{"kernel.unprivileged_userns_clone=0"}},
		{name: "AppArmor without Debian switch", files: map[string]any{limit: "15000\n", restrict: "1\n", enabled: "Y\n"}, want: "warn", message: "AppArmor",
			fix: []string{"user.max_user_namespaces=0"}},
		{name: "AppArmor restriction off", files: map[string]any{limit: "15000\n", clone: "1\n", restrict: "0\n", enabled: "Y\n"}, want: "fail", message: "kernel.unprivileged_userns_clone = 1",
			fix: []string{"kernel.unprivileged_userns_clone=0"}},
		{name: "restricted with unreadable sysfs", files: map[string]any{limit: "15000\n", restrict: "1\n", enabled: os.ErrPermission}, want: "warn", message: "AppArmor",
			fix: []string{"user.max_user_namespaces=0"}},
		{name: "nonzero AppArmor setting", files: map[string]any{limit: "15000\n", restrict: "2\n"}, want: "warn", message: "AppArmor",
			fix: []string{"user.max_user_namespaces=0"}},
		{name: "unreadable complain mode", files: map[string]any{limit: "15000\n", restrict: "1\n", complain: os.ErrPermission}, want: "warn", message: "Cannot read kernel.apparmor_restrict_unprivileged_userns_complain"},
		{name: "AppArmor complain mode", files: map[string]any{limit: "15000\n", restrict: "1\n", complain: "1\n"}, want: "fail", message: "complain mode",
			fix: []string{"user.max_user_namespaces=0"}},
		{name: "AppArmor disabled at boot", files: map[string]any{limit: "15000\n", enabled: syscall.EINVAL}, want: "fail", message: "user.max_user_namespaces = 15000",
			fix: []string{"user.max_user_namespaces=0"}},
		{name: "unreadable AppArmor setting", files: map[string]any{limit: "15000\n", restrict: os.ErrPermission}, want: "warn", message: "Cannot read kernel.apparmor_restrict_unprivileged_userns"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stat := func(path string) (os.FileInfo, error) {
				if path == "/proc/self/ns/mnt" {
					return fakeFileInfo{name: "mnt"}, tc.mntErr
				}
				if path == "/proc/self/ns/user" {
					return fakeFileInfo{name: "user"}, tc.nsErr
				}
				return nil, os.ErrNotExist
			}
			withMockOS(t, &mockOS{
				stat: stat, lstat: stat,
				readFile: func(path string) ([]byte, error) {
					switch v := tc.files[path].(type) {
					case string:
						return []byte(v), nil
					case error:
						return nil, v
					}
					return nil, os.ErrNotExist
				},
			})
			r := auditUserNamespaces()
			if r.Name != "os_unprivileged_userns_blocked" || r.Title != "Unprivileged User Namespaces Blocked" || r.Category != "os" {
				t.Fatalf("wrong identity: %+v", r)
			}
			if r.Status != tc.want || !strings.Contains(r.Message, tc.message) {
				t.Fatalf("got %s %q, want %s containing %q", r.Status, r.Message, tc.want, tc.message)
			}
			if len(tc.fix) == 0 && r.Fix != "" {
				t.Errorf("unexpected fix %q", r.Fix)
			}
			if len(tc.fix) > 0 && !strings.HasSuffix(r.Fix, " >> "+hardeningSysctlConfPath) {
				t.Errorf("fix %q does not end with the drop-in command", r.Fix)
			}
			for _, want := range tc.fix {
				if !strings.Contains(r.Fix, want) {
					t.Errorf("fix %q missing %q", r.Fix, want)
				}
			}
			if tc.notFix != "" && strings.Contains(r.Fix, tc.notFix) {
				t.Errorf("fix %q contains %q", r.Fix, tc.notFix)
			}
			if before, _, global := strings.Cut(r.Fix, "sysctl -w user.max_user_namespaces=0"); global {
				if !strings.Contains(before, "root services") || !strings.Contains(before, "PrivateUsers=") {
					t.Errorf("global limit command lacks a preceding root service warning: %q", r.Fix)
				}
			}
			if d := autoFixDescription(r, nil); d != "" {
				t.Errorf("must stay manual, got auto-fix %q", d)
			}
		})
	}
}

func TestAuditUserNamespaces_AppearsInOSAuditResults(t *testing.T) {
	for _, r := range auditOS() {
		if r.Name == "os_unprivileged_userns_blocked" {
			return
		}
	}
	t.Error("auditOS() did not include the user namespace check")
}
