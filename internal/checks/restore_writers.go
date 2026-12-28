package checks

import (
	"context"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/maillog"
	"github.com/pidginhost/csm/internal/platform"
)

// maxRestoreChainDepth bounds the full ancestry walk, including parents
// that are not termination targets. Incomplete ancestry refuses the response.
const maxRestoreChainDepth = 16

// RestoreWriterChain names the processes to stop after pid wrote back a file
// CSM had removed: the writer and its parents of the same account that keep it
// running, writer first. It returns nil unless the chain was started by the
// web server or runs detached under init. A process with a terminal, or one an
// SSH, cPanel or cron session started, belongs to a person or a scheduled job:
// CSM still removes the file but leaves the process to the operator.
func RestoreWriterChain(pid int, writtenAt time.Time) []int {
	return restoreWriterChain(context.Background(), pid, writtenAt, true)
}

// Only the detached process scan supplies a coverage collector. Event capture
// and signal verification refuse an unreadable chain without changing coverage.
func restoreWriterChain(ctx context.Context, pid int, writtenAt time.Time, directWriter bool) []int {
	uid := getProcessUID(strconv.Itoa(pid))
	if uid == "" || uid == "0" {
		return nil
	}
	var chain []int
	collecting := true
	for p, depth := pid, 0; depth < maxRestoreChainDepth; depth++ {
		id := strconv.Itoa(p)
		parent, tty, ok := procParentAndTTY(id)
		exe := getProcessExe(id)
		owner := getProcessUID(id)
		if !ok || parent < 1 || tty != 0 || exe == "" || owner == "" || !processStartedBefore(id, writtenAt) {
			return nil
		}
		if p == pid && owner != uid {
			return nil
		}
		if isSessionExe(exe) {
			return nil
		}
		if isWebServerExe(exe) {
			// A web worker ends the set of targets, not the safety walk:
			// PHP can itself have been launched from SSH or cron.
			if p == pid && directWriter && isServerPHPExe(exe) {
				chain = append(chain, p)
			}
			collecting = false
		} else {
			if collecting && owner != uid {
				return nil
			}
			if isControlPlaneExe(exe) {
				// Above a web worker Python started the server, not the request.
				if !collecting || !isPlatformPython(exe) || !accountPythonProcess(ctx, id, owner) {
					return nil
				}
			}
			if collecting {
				chain = append(chain, p)
			}
		}
		if parent == 1 {
			return chain
		}
		p = parent
	}
	return nil
}

// RestoreWriterOrigin names, for the operator, how the process that wrote
// back a removed file came to run: an SSH, cPanel, cron or FTP session, a web
// request, a terminal, or a process detached under init.
func RestoreWriterOrigin(pid int) string {
	terminal, web := false, false
	for p, depth := pid, 0; depth < maxRestoreChainDepth; depth++ {
		id := strconv.Itoa(p)
		parent, tty, ok := procParentAndTTY(id)
		exe := strings.TrimSuffix(getProcessExe(id), " (deleted)")
		if !ok || exe == "" {
			break
		}
		switch base := filepath.Base(exe); {
		case base == "sshd" || base == "sshd-session" || base == "sshd-auth":
			return "an SSH session"
		case base == "cpsrvd" || base == "cpsrvd-dormant" || strings.HasPrefix(exe, "/usr/local/cpanel/"):
			return "cPanel"
		case base == "cron" || base == "crond" || base == "anacron":
			return "cron"
		case base == "pure-ftpd" || base == "proftpd" || base == "vsftpd":
			return "an FTP session"
		case isWebServerExe(exe):
			// PHP can run scripts for a session farther up the chain.
			// Do not call it a request before that ancestry is known.
			web = true
		}
		terminal = terminal || tty != 0
		if parent == 1 {
			if terminal {
				return "a terminal session"
			}
			if web {
				return "a web request"
			}
			return "a process detached under init"
		}
		if parent < 1 {
			break
		}
		p = parent
	}
	return "a process CSM could not trace"
}

// isSessionExe identifies administrative origins even when they run as the
// account or PHP appears between the session and the writer.
func isSessionExe(exe string) bool {
	exe = strings.TrimSuffix(exe, " (deleted)")
	if strings.HasPrefix(exe, "/usr/local/cpanel/") {
		return true
	}
	switch filepath.Base(exe) {
	case "sshd", "sshd-session", "sshd-auth", "cron", "crond", "anacron", "cpsrvd", "cpsrvd-dormant":
		return true
	}
	return false
}

// isServerPHPExe matches the PHP binaries a web server runs requests in.
// The PHP command-line binary is not one: a script it runs is stoppable.
func isServerPHPExe(exe string) bool {
	base := filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
	return strings.HasPrefix(base, "lsphp") || strings.HasPrefix(base, "php-fpm") || strings.HasPrefix(base, "php-cgi")
}

func isWebServerExe(exe string) bool {
	return isServerPHPExe(exe) || isWebServerName(filepath.Base(strings.TrimSuffix(exe, " (deleted)")))
}

func isWebServerName(name string) bool {
	switch name {
	case "httpd", "apache2", "lshttpd", "litespeed", "openlitespeed", "lscgid", "nginx":
		return true
	}
	return false
}

// EL8 installs the general-purpose interpreter under libexec. Other service
// binaries can share its prefix, and panel directories can contain a copy.
var platformPython = regexp.MustCompile(`^/usr/libexec/platform-python(?:[0-9]+(?:\.[0-9]+)?m?)?$`)

func isPlatformPython(exe string) bool {
	return platformPython.MatchString(strings.TrimSuffix(exe, " (deleted)"))
}

// accountPythonProcess tells an account's script from a system service, which
// can run as the account too. Only this interpreter needs the service: other
// loops are stopped wherever they were started, cron included.
func accountPythonProcess(ctx context.Context, id, owner string) bool {
	minUID, err := platform.FirstRegularUID()
	if err != nil {
		return false
	}
	uid, err := strconv.ParseUint(owner, 10, 32)
	return err == nil && accountID(uint32(uid), 0, minUID) && inWebServiceOrNone(ctx, id)
}

// DirectAdmin puts the version after fpm. Other packages put it after php.
var phpFPMService = regexp.MustCompile(`^(?:php-fpm[0-9]{2}|php(?:[0-9](?:\.?[0-9])?)?-fpm|` +
	`(?:ea-|alt-)?php[0-9]{2}-php-fpm|(?:alt-|plesk-)php[0-9]{2}-fpm)\.service$`)

// A process outside a service is eligible only if we can read its systemd
// hierarchy. On hybrid hosts a web unit must not mask another service.
func inWebServiceOrNone(ctx context.Context, id string) bool {
	data, ok := readProcessFile(ctx, detachedWebProcessOwner, id, "cgroup")
	if !ok {
		return false
	}
	unit, known := maillog.CgroupService(data)
	return known && (unit == "" || unit == "lsws.service" || phpFPMService.MatchString(unit) ||
		isWebServerName(strings.TrimSuffix(unit, ".service")))
}

// isControlPlaneExe matches panel, web server and system service binaries,
// including the per-user processes cPanel and SSH run as the account.
func isControlPlaneExe(exe string) bool {
	exe = strings.TrimSuffix(exe, " (deleted)")
	if isSessionExe(exe) || isWebServerExe(exe) {
		return true
	}
	switch filepath.Base(exe) {
	case "systemd", "init", "dbus-daemon", "dbus-broker", "dbus-broker-launch",
		"mysqld", "mariadbd", "postgres", "redis-server", "valkey-server", "memcached":
		return true
	}
	// The PHP command-line binary ships under /opt/cpanel but runs account
	// scripts; its ancestry decides, not its install path.
	if isPHPCLIExe(exe) {
		return false
	}
	for _, prefix := range []string{
		"/usr/local/cpanel/", "/opt/cpanel/", "/usr/local/lsws/",
		"/sbin/", "/usr/sbin/", "/usr/local/sbin/", "/usr/libexec/", "/usr/lib/", "/lib/",
		"/opt/cloudlinux/", "/opt/imunify360/",
	} {
		if strings.HasPrefix(exe, prefix) {
			return true
		}
	}
	return false
}

// isPHPCLIExe matches php, php81 or php8.1, not the server binaries.
func isPHPCLIExe(exe string) bool {
	base := filepath.Base(exe)
	return strings.HasPrefix(base, "php") && strings.Trim(base[len("php"):], "0123456789.") == ""
}

// procParentAndTTY reads the parent PID and controlling terminal of pid.
func procParentAndTTY(pid string) (parent, tty int, ok bool) {
	fields, ok := procStatFields(pid)
	// After the command name: state, ppid, pgrp, session, tty_nr.
	if !ok || len(fields) < 5 {
		return 0, 0, false
	}
	parent, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, 0, false
	}
	tty, err = strconv.Atoi(fields[4])
	if err != nil {
		return 0, 0, false
	}
	return parent, tty, true
}
