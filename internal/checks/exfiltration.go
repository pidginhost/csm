package checks

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

// uidStringToUser converts a string-form uid (as read from /proc/<pid>/status)
// to a username via the cached LookupUser. Falls back to the raw uid string
// when it is not parseable as a uint32.
func uidStringToUser(uid string) string {
	u64, err := strconv.ParseUint(uid, 10, 32)
	if err != nil {
		return uid
	}
	return LookupUser(uint32(u64))
}

// CheckDatabaseDumps detects mysqldump/pg_dump processes running under
// non-root users - potential data exfiltration.
func CheckDatabaseDumps(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
	var findings []alert.Finding

	dumpTools := []string{"mysqldump", "pg_dump", "mongodump"}

	for _, pid := range processIDs(ctx, "database_dumps") {
		// Read UID
		statusData, _ := readProcessFile(ctx, "database_dumps", pid, "status")
		var uid string
		for _, line := range strings.Split(string(statusData), "\n") {
			if strings.HasPrefix(line, "Uid:\t") {
				fields := strings.Fields(strings.TrimPrefix(line, "Uid:\t"))
				if len(fields) > 0 {
					uid = fields[0]
				}
			}
		}
		// Skip root - root may run legitimate backups
		if uid == "0" || uid == "" {
			continue
		}

		id, _ := strconv.Atoi(pid)
		program := observeProgram(id)
		cmdline, ok := readProcessFile(ctx, "database_dumps", pid, "cmdline")
		if !ok {
			continue
		}
		cmdStr := strings.ReplaceAll(string(cmdline), "\x00", " ")
		safeCmdStr := redactProcCommandLine(cmdline)

		for _, tool := range dumpTools {
			if strings.Contains(cmdStr, tool) {
				link, _ := osFS.Readlink(procExePath(id))
				user := uidStringToUser(uid)
				findings = append(findings, alert.Finding{
					Severity: alert.Critical,
					Check:    "database_dump",
					Message:  fmt.Sprintf("Database dump by non-root user: %s (%s)", user, tool),
					Details:  fmt.Sprintf("PID: %s, UID: %s, cmdline: %s", pid, uid, safeCmdStr),
					Program:  program.linkedProgram(link),
				})
				break
			}
		}
	}

	return findings
}

// CheckOutboundPasteSites detects connections to known paste/exfiltration sites.
func CheckOutboundPasteSites(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
	var findings []alert.Finding

	// Check running processes for connections to paste sites
	pasteSites := []string{
		"pastebin.com", "hastebin.com", "ghostbin.co",
		"paste.ee", "dpaste.org", "gist.githubusercontent.com",
		"raw.githubusercontent.com", "transfer.sh",
		"file.io", "0x0.st", "ix.io",
	}

	for _, pid := range processIDs(ctx, "exfiltration_paste") {
		// Without a UID the process is still judged, so only the command
		// line decides whether this check has looked at it.
		statusData, _ := osFS.ReadFile(filepath.Join("/proc", pid, "status"))
		var uid string
		for _, line := range strings.Split(string(statusData), "\n") {
			if strings.HasPrefix(line, "Uid:\t") {
				fields := strings.Fields(strings.TrimPrefix(line, "Uid:\t"))
				if len(fields) > 0 {
					uid = fields[0]
				}
			}
		}
		if uid == "0" {
			continue
		}

		id, _ := strconv.Atoi(pid)
		program := observeProgram(id)
		cmdline, ok := readProcessFile(ctx, "exfiltration_paste", pid, "cmdline")
		if !ok {
			continue
		}
		cmdStr := strings.ToLower(strings.ReplaceAll(string(cmdline), "\x00", " "))
		safeCmdStr := redactProcCommandLine(cmdline)

		// Check if process is connecting to paste sites
		for _, site := range pasteSites {
			if strings.Contains(cmdStr, site) {
				link, _ := osFS.Readlink(procExePath(id))
				user := uidStringToUser(uid)
				findings = append(findings, alert.Finding{
					Severity: alert.Critical,
					Check:    "exfiltration_paste_site",
					Message:  fmt.Sprintf("Process connecting to paste/exfiltration site: %s (user: %s)", site, user),
					Details:  fmt.Sprintf("PID: %s, cmdline: %s", pid, safeCmdStr),
					TenantID: HostingAccountForUser(user),
					Program:  program.linkedProgram(link),
				})
				break
			}
		}
	}

	return findings
}
