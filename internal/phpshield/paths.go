package phpshield

import (
	"fmt"
	"os"
	"path/filepath"
)

// SyncCommand is the daemon's helper that adds the Shield to PHP versions
// installed since it was enabled.
const SyncCommand = "php-shield-sync"

const (
	ScriptPath      = "/opt/csm/php_shield.php"
	ConfPath        = "/opt/csm/shield.conf.php"
	EventDir        = "/var/log/csm-php-shield"
	EventSocketPath = EventDir + "/events.sock"
	EventLogPath    = EventDir + "/events.log"
	// ExemptDir is under /opt/csm because PHP pools with open_basedir
	// already have to allow /opt/csm/ for the Shield itself.
	ExemptDir      = "/opt/csm/shield"
	ExemptListPath = ExemptDir + "/exempt"
	// PreludeListPath lists plugin preludes the Shield loads after itself.
	PreludeListPath = ExemptDir + "/preludes.json"
)

// ReadScript checks the permissions PHP workers need. A successful read by
// the root daemon alone says nothing about whether a site can load it.
func ReadScript(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !workerReadableScript(info) {
		return nil, fmt.Errorf("PHP workers need a regular, world-readable script at %s", path)
	}
	dir := filepath.Dir(path)
	parent, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if parent.Mode().Perm()&0o111 != 0o111 {
		return nil, fmt.Errorf("PHP workers need search permission on the directory %s", dir)
	}
	return readConfigFile(path, 1<<20)
}

func workerReadableScript(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o444 == 0o444
}
