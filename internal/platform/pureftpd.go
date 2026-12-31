package platform

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/bootclock"
	"github.com/pidginhost/csm/internal/processctx"
)

// pure-ftpd reads cPanel's or the packaged configuration file; Debian's
// wrapper reads one file per option from pureFTPDOptionDir instead.
// Variables for tests.
var (
	pureFTPDConfigFiles = []string{"/etc/pure-ftpd.conf", "/etc/pure-ftpd/pure-ftpd.conf"}
	pureFTPDOptionDir   = "/etc/pure-ftpd/conf"
)

// Sample wall time first so a slow clock read can only date a start earlier.
var pureFTPDBootTime = func() (time.Time, error) {
	wall := time.Now()
	since, err := bootclock.SinceBoot()
	return wall.Add(-since), err
}

// PureFTPDDontResolve returns the pure-ftpd configuration sources present on
// the host and those that do not turn DontResolve on. Without it pure-ftpd
// logs a client's reverse DNS name, which the client's owner controls and
// can make read as another address. A source that cannot be read counts as
// missing the setting, and an installed server with no source CSM knows
// reports its configuration as a whole.
func PureFTPDDontResolve() (configs, missing []string) {
	for _, path := range pureFTPDConfigFiles {
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		configs = append(configs, path)
		if _, enabled := pureFTPDSource(path); !enabled {
			missing = append(missing, path)
		}
	}
	if _, err := os.Lstat(pureFTPDOptionDir); !errors.Is(err, fs.ErrNotExist) {
		path := filepath.Join(pureFTPDOptionDir, "DontResolve")
		configs = append(configs, path)
		if _, enabled := pureFTPDSource(path); !enabled {
			missing = append(missing, path)
		}
	}
	if len(configs) == 0 && PureFTPDInstalled() {
		missing = []string{"pure-ftpd's configuration"}
	}
	return configs, missing
}

// Check the same bytes we hash. A scan can overlap a configuration edit.
func pureFTPDSource(path string) ([]byte, bool) {
	data, err := os.ReadFile(path) // #nosec G304 -- fixed pure-ftpd configuration paths
	if err != nil {
		return nil, false
	}
	if path == filepath.Join(pureFTPDOptionDir, "DontResolve") {
		return data, pureFTPDOptionEnabled(string(data))
	}
	return data, pureFTPDConfEnables(string(data), "DontResolve")
}

// PureFTPDConfigChanged returns when the newest configuration source last
// changed: the latest status change of each path and, for a link, of its
// target. pure-ftpd reads its configuration only when it starts, and a file
// copied or moved into place keeps an older modification time but not an
// older status change. ok is false with no source or one that cannot be read.
func PureFTPDConfigChanged(configs []string) (changed time.Time, ok bool) {
	if len(configs) == 0 {
		return time.Time{}, false
	}
	for _, path := range configs {
		for _, stat := range []func(string) (fs.FileInfo, error){os.Lstat, os.Stat} {
			fi, err := stat(path)
			if err != nil {
				return time.Time{}, false
			}
			if at := FileChanged(fi); at.After(changed) {
				changed = at
			}
		}
	}
	return changed, true
}

// PureFTPDRecord is the configuration a running pure-ftpd server is known to
// have read: it started after every source last changed. The server never
// reads it again, so the record holds for the life of that process.
type PureFTPDRecord struct {
	PID    int    `json:"pid"`
	BootID string `json:"boot_id"`
	// Host-relative so different time namespaces can compare the same PID.
	StartOffset time.Duration `json:"start_offset_ns"`
	SHA256      string        `json:"config_sha256"`
}

// PureFTPDRecordPath is where the daemon keeps the record, so that its next
// run and csm doctor can use it.
func PureFTPDRecordPath(statePath string) string {
	if statePath == "" {
		return ""
	}
	return filepath.Join(statePath, "pureftpd_config.json")
}

// LoadPureFTPDRecord reads the record at path. One that is missing or
// damaged proves nothing and reads as empty.
func LoadPureFTPDRecord(path string) PureFTPDRecord {
	var rec PureFTPDRecord
	data, err := os.ReadFile(path) // #nosec G304 -- state directory from CSM's own configuration
	if err != nil || json.Unmarshal(data, &rec) != nil {
		return PureFTPDRecord{}
	}
	return rec
}

// PureFTPDReadConfig reports whether the server pid, started at started, read
// what configs hold now. Either they have not changed since it started, or rec
// shows that it read the same content: cPanel's update writes the file again
// without restarting the server. It returns the record to keep.
func PureFTPDReadConfig(rec PureFTPDRecord, proc *processctx.ProcReader, pid int, started time.Time, configs []string) (PureFTPDRecord, bool) {
	// Content first: a change after this read then shows in the change time.
	sum, ok := pureFTPDConfigSum(configs)
	if !ok {
		return rec, false
	}
	changed, ok := PureFTPDConfigChanged(configs)
	if !ok {
		return rec, false
	}
	origin, local := proc.StartIdentity(started)
	offset, err := origin.Uptime(local)
	if err != nil {
		return rec, false
	}
	bootID := origin.TimeID()
	if rec.PID == pid && rec.BootID != "" {
		// The daemon and doctor can see different boot IDs in a container.
		// That alone cannot prove a replacement: removing a source can
		// leave only old files that would pass the timestamp test.
		if rec.BootID == bootID && rec.StartOffset == offset {
			return rec, rec.SHA256 == sum
		}
		if rec.SHA256 != sum && (bootID == "" || processctx.StartOffsetsOverlap(rec.StartOffset, offset)) {
			return rec, false
		}
	}
	if !started.After(changed) {
		return rec, false
	}
	// A container can give /proc/stat its own boot time while process
	// ticks still count from the host's boot. Require the start derived
	// from those ticks and CLOCK_BOOTTIME to agree on freshness.
	boot, err := pureFTPDBootTime()
	if err != nil || !boot.Add(local).After(changed) {
		return rec, false
	}
	if bootID == "" {
		return rec, true
	}
	return PureFTPDRecord{PID: pid, BootID: bootID, StartOffset: offset, SHA256: sum}, true
}

// pureFTPDConfigSum hashes every source with its path. ok is false with no
// source or one that does not confirm DontResolve.
func pureFTPDConfigSum(configs []string) (sum string, ok bool) {
	h := sha256.New()
	for _, path := range configs {
		data, enabled := pureFTPDSource(path)
		if !enabled {
			return "", false
		}
		fmt.Fprintf(h, "%q %d\n", path, len(data))
		h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil)), len(configs) > 0
}

// pureFTPDConfEnables reports whether a pure-ftpd.conf line turns key on.
// Like pure-ftpd, it matches the key without case, takes '=', ':' or
// whitespace after it, and counts any enabled line: no later line undoes it.
func pureFTPDConfEnables(conf, key string) bool {
	for _, line := range strings.Split(conf, "\n") {
		line = strings.Trim(line, " \t\r\v\f")
		if len(line) <= len(key) || !strings.EqualFold(line[:len(key)], key) {
			continue
		}
		rest := line[len(key):]
		if rest[0] != '=' && rest[0] != ':' && !strings.ContainsAny(rest[:1], " \t\r\v\f") {
			continue
		}
		rest = strings.TrimLeft(rest, " \t\r\v\f")
		if len(rest) > 0 && (rest[0] == '=' || rest[0] == ':') {
			rest = rest[1:]
		}
		switch strings.ToLower(strings.Trim(rest, " \t\r\v\f")) {
		case "yes", "on", "true", "1":
			return true
		}
	}
	return false
}

// pureFTPDOptionEnabled reads a Debian option file the way pure-ftpd-wrapper
// does: trimmed lines, '#' comments skipped, yes, 1 or on without case.
func pureFTPDOptionEnabled(body string) bool {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		switch strings.ToLower(line) {
		case "yes", "1", "on":
			return true
		}
	}
	return false
}
