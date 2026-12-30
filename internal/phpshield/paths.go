package phpshield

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
