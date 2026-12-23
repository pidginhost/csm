//go:build linux

package daemon

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
)

// hashRemovedFile lets tests change the file after its hash.
var hashRemovedFile = hashEventFD

// checkRemovedFileRestored reports a write that puts back, byte for byte, the
// content CSM quarantined or cleaned at the same path. A process doing that is
// undoing a response, typically a loop that rewrites a webshell whenever it
// goes missing, so the report does not depend on what the content detectors
// make of the bytes.
func (fm *FileMonitor) checkRemovedFileRestored(event fileEvent, procInfo string) bool {
	removed, ok := removedFileAt(event.path)
	if !ok || int(event.pid) == os.Getpid() {
		return false
	}
	var st unix.Stat_t
	if err := unix.Fstat(event.fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size != removed.Size {
		return false
	}
	// A removal too large to hash and a failed read both leave no digest.
	if digest := hashRemovedFile(event.fd, nil, st.Size); digest == "" || digest != removed.SHA256 {
		return false
	}
	after := scannedIdentity(event.fd)
	current, err := os.Lstat(event.path)
	if err != nil || !sameFileAndSize(after, current) || after.Size() != removed.Size {
		return false
	}
	// Check for a concurrent cleanup before the last ledger read. A
	// cleanup that has already finished will have updated the ledger.
	var dedupKey string
	var auditDirectives bool
	if removed.Action == "clean" && filepath.Base(event.path) == ".htaccess" {
		version, stable := checks.HtaccessRestoreVersion(event.path, after)
		auditDirectives = !stable
		dedupKey = removed.RestoreKey() + "\x00" + version
	}
	// An operator restore or another response may have invalidated the
	// ledger entry while this descriptor was being hashed.
	latest, ok := removedFileAt(event.path)
	if !ok || latest != removed {
		return false
	}
	f := removedFileRestoredFinding(event.path, removed, procInfo, event.pid, event.writerOrigin)
	f.WriterChain, f.WriterObservedAt = event.writerChain, event.at
	if dedupKey != "" {
		// Keep one alert identity per removal, but each new write needs
		// its own chance at cleaning even if an earlier one was refused.
		fm.sendFileFindingWithDedup(f, dedupKey)
		if auditDirectives {
			// Keep the writer evidence even if the removal key expires.
			fm.checkHtaccess(event.fd, event.path, procInfo)
		}
		return true
	}
	fm.sendFileFinding(f)
	return true
}

// sameFileAndSize ignores the times: the digest decides on the content.
func sameFileAndSize(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Size() == b.Size()
}

// Capture before analyzer queuing: the writer may exit during content analysis,
// but its still-running parents must remain eligible for the response.
func captureRestoreWriterChain(event *fileEvent) {
	if event.pid <= 1 || int(event.pid) == os.Getpid() {
		return
	}
	if _, ok := removedFileAt(event.path); ok {
		event.writerChain = restoreWriterChain(int(event.pid), event.at)
		event.writerOrigin = restoreWriterOrigin(int(event.pid))
	}
}

// restoreWriterChain and restoreWriterOrigin let tests observe what the
// detector captures.
var (
	restoreWriterChain  = checks.RestoreWriterChain
	restoreWriterOrigin = checks.RestoreWriterOrigin
)

// removedFileRestoredFinding says how the bytes came back (origin) and how
// to keep the file while the removal is remembered.
func removedFileRestoredFinding(path string, removed checks.RemovedFile, procInfo string, pid int32, origin string) alert.Finding {
	policy := "With automatic file quarantine enabled, CSM removes these bytes again when they reappear at this path."
	if removed.Action == "clean" && filepath.Base(path) == ".htaccess" {
		policy = "With automatic .htaccess cleaning enabled, CSM removes eligible directives again when they reappear at this path."
	}
	return alert.Finding{
		Severity: alert.Critical,
		Check:    checks.RemovedFileRestoredCheck,
		Message:  fmt.Sprintf("File CSM removed was written back: %s", path),
		Details: fmt.Sprintf("CSM %s this content at %s; the same bytes were written back through %s.\nSHA-256: %s\n%s "+
			"The current removal is remembered until %s; each successful removal starts a new seven-day window. "+
			"To keep the file, restore it from CSM's Quarantine page instead.",
			removedActionPast(removed.Action), removed.At.UTC().Format(time.RFC3339), cmp.Or(origin, "a process"), removed.SHA256,
			policy, removed.ForgetAt().UTC().Format(time.RFC3339)),
		FilePath:    path,
		ProcessInfo: procInfo,
		PID:         int(pid),
		// One report per removal: a file written back after CSM removed it
		// again is a new event, not a repeat of the first. The removal time,
		// unlike its sequence, stays unique across daemon restarts.
		DedupKey: removed.RestoreKey(),
	}
}

func removedActionPast(action string) string {
	if action == "clean" {
		return "cleaned"
	}
	return "quarantined"
}
