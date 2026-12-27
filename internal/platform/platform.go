// Package platform detects the host OS, control panel, and web server so
// CSM checks can pick the right config/log paths instead of hardcoding
// cPanel+Apache layouts.
package platform

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type OSFamily string

const (
	OSUnknown    OSFamily = ""
	OSUbuntu     OSFamily = "ubuntu"
	OSDebian     OSFamily = "debian"
	OSAlma       OSFamily = "almalinux"
	OSRocky      OSFamily = "rocky"
	OSCentOS     OSFamily = "centos"
	OSRHEL       OSFamily = "rhel"
	OSCloudLinux OSFamily = "cloudlinux"
)

type Panel string

const (
	PanelNone   Panel = ""
	PanelCPanel Panel = "cpanel"
	PanelPlesk  Panel = "plesk"
	PanelDA     Panel = "directadmin"
)

type WebServer string

const (
	WSNone      WebServer = ""
	WSApache    WebServer = "apache"
	WSNginx     WebServer = "nginx"
	WSLiteSpeed WebServer = "litespeed"
)

// ServiceState is the service manager's answer for a web server family. The
// zero value is ServiceUnknown, so an unprobed Info never reads as stopped.
type ServiceState int

const (
	ServiceUnknown ServiceState = iota
	ServiceInactive
	ServiceActive
	// ServiceFailed is a server that did not start or crashed. It serves
	// nothing now, but its configuration still names the sites it owns.
	ServiceFailed
)

// Info holds everything a check needs to locate web server resources.
type Info struct {
	OS        OSFamily
	OSVersion string
	Panel     Panel
	WebServer WebServer
	// FrontProxied marks a cPanel host with nginx, which cPanel runs in
	// front of Apache or LiteSpeed: every request reaches them from here.
	FrontProxied bool
	// ServerRunsSiteCode marks a LiteSpeed host that runs PHP as the web
	// server's own user (PHP suEXEC off): site code can write what the
	// server writes.
	ServerRunsSiteCode bool
	// ApacheState and NginxState come from the service units alone: neither
	// the primary WebServer nor a binary on disk proves a server is running.
	ApacheState ServiceState
	NginxState  ServiceState

	// Config locations for the detected web server.
	ApacheConfigDir string // e.g. /etc/apache2 or /etc/httpd
	NginxConfigDir  string // e.g. /etc/nginx

	// Candidate log files. Populated based on detected web server + OS.
	AccessLogPaths      []string
	ErrorLogPaths       []string
	ModSecAuditLogPaths []string

	// DomlogGlobs is the list of glob patterns used to enumerate
	// per-vhost access logs. Populated per panel + OS in populatePaths.
	DomlogGlobs []string
	// CPanelDomlogNames applies cPanel's filename convention to its default glob.
	CPanelDomlogNames bool

	// Binary paths useful for reload/control.
	ApacheBinary    string
	NginxBinary     string
	LiteSpeedBinary string

	// Detected family roots, kept when a config dir override replaced the
	// fields above; nil when no override applied.
	platformApacheDir, platformNginxDir *string
}

// SiteConfigSource is the main configuration file site discovery reads for
// one web server family. Err records a coverage gap: an unknown main path or
// a selected file that is missing or not a regular file. Callers act on it
// only when State is not ServiceInactive.
type SiteConfigSource struct {
	Family   WebServer
	State    ServiceState
	MainFile string
	Err      error
}

// SiteConfigSources returns the Apache and Nginx main files for discovery.
// A config dir override applies only to the primary family, which a
// web_server.type pin selects; the other family keeps its detected root.
// Unlike the hardening audit there is no fallback search: a selected file
// that is absent stays a gap instead of being replaced by another tree.
func (i Info) SiteConfigSources() []SiteConfigSource {
	apache := SiteConfigSource{Family: WSApache, State: i.ApacheState}
	if root := familyRoot(i.WebServer, WSApache, i.ApacheConfigDir, i.platformApacheDir); root != "" {
		switch {
		case i.IsCPanel() && filepath.Base(filepath.Clean(root)) == "conf":
			apache.MainFile = filepath.Join(root, "httpd.conf")
		case i.IsCPanel(), i.IsRHELFamily():
			apache.MainFile = filepath.Join(root, "conf", "httpd.conf")
		case i.IsDebianFamily():
			apache.MainFile = filepath.Join(root, "apache2.conf")
		}
	}
	nginx := SiteConfigSource{Family: WSNginx, State: i.NginxState}
	if root := familyRoot(i.WebServer, WSNginx, i.NginxConfigDir, i.platformNginxDir); root != "" {
		nginx.MainFile = filepath.Join(root, "nginx.conf")
	}
	srcs := []SiteConfigSource{apache, nginx}
	for k := range srcs {
		srcs[k].Err = mainFileGap(srcs[k])
	}
	return srcs
}

func familyRoot(primary, family WebServer, current string, detected *string) string {
	if primary != family && detected != nil {
		current = *detected
	}
	// Joining a relative path depends on the daemon's working directory.
	// Cleaning ".." across a symlink can select a different tree.
	if _, ok := siteRootComponents(current); !ok {
		return ""
	}
	return current
}

func mainFileGap(src SiteConfigSource) error {
	if src.MainFile == "" {
		return fmt.Errorf("%s main configuration path is unknown on this platform", src.Family)
	}
	fi, err := os.Stat(src.MainFile)
	if err != nil {
		return fmt.Errorf("%s main configuration: %w", src.Family, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s main configuration %s is not a regular file", src.Family, src.MainFile)
	}
	return nil
}

// IsCPanel is a convenience for checks that still need to gate cPanel-only
// behavior (WHM API calls, /home/*/public_html enumeration, exim log
// tailing, etc.) without re-detecting each time.
func (i Info) IsCPanel() bool { return i.Panel == PanelCPanel }

// LiteSpeedConfigPath is LiteSpeed's own server configuration.
const LiteSpeedConfigPath = "/usr/local/lsws/conf/httpd_config.xml"

// LiteSpeedPHPRestartMarker requests a graceful restart of detached PHP workers.
const LiteSpeedPHPRestartMarker = "/usr/local/lsws/admin/tmp/.lsphp_restart.txt"

// NginxConfigRoot returns the nginx configuration root: the detected or
// configured NginxConfigDir, else the packaged default.
func (i Info) NginxConfigRoot() string {
	if i.NginxConfigDir != "" {
		return i.NginxConfigDir
	}
	return "/etc/nginx"
}

// ApacheCompatibleConfigDir returns the Apache-style config root consumed by
// the active web server. cPanel LiteSpeed reads the EA4 Apache tree even when
// Apache itself is not the detected server, and older detection snapshots may
// therefore have no ApacheConfigDir populated.
func (i Info) ApacheCompatibleConfigDir() string {
	if i.ApacheConfigDir != "" {
		return i.ApacheConfigDir
	}
	if i.IsCPanel() {
		return "/etc/apache2"
	}
	return ""
}

// IsRHELFamily reports whether the OS uses rpm/dnf and /etc/httpd style paths.
func (i Info) IsRHELFamily() bool {
	switch i.OS {
	case OSAlma, OSRocky, OSCentOS, OSRHEL, OSCloudLinux:
		return true
	}
	return false
}

// IsDebianFamily reports whether the OS uses dpkg/apt and /etc/apache2 style paths.
func (i Info) IsDebianFamily() bool {
	return i.OS == OSUbuntu || i.OS == OSDebian
}

// CronSpoolDir returns the directory holding per-user crontabs: cronie
// (RHEL family, cPanel) writes them directly under /var/spool/cron, while
// Debian's cron keeps them in /var/spool/cron/crontabs.
func (i Info) CronSpoolDir() string {
	if i.IsDebianFamily() {
		return "/var/spool/cron/crontabs"
	}
	return "/var/spool/cron"
}

// AccountHomeRoots returns the directories whose children are hosting
// accounts: /home on cPanel, DirectAdmin and plain hosts, /var/www/vhosts
// on Plesk. Every account-scoped check, remediation and re-check resolves
// "<root>/<account>" through this instead of assuming /home.
func (i Info) AccountHomeRoots() []string {
	if i.Panel == PanelPlesk {
		return []string{"/var/www/vhosts"}
	}
	return []string{"/home"}
}

// JailMountRoots returns the directories under which the panel builds
// jailed-shell trees. cPanel's VirtFS bind-mounts the host's /usr, /opt,
// /etc and the user's home under /home/virtfs/<user>, so everything below
// is the host's own filesystem reached through a second path, never account
// content. Scanners and file responses must not enter it: acting on such a
// path moves or changes a system file.
func (i Info) JailMountRoots() []string {
	if i.Panel == PanelCPanel {
		return []string{"/home/virtfs"}
	}
	return nil
}

// PanelToolRoots returns the directories holding the control panel's own
// root-run tooling. cPanel keeps its maintenance scripts and binaries under
// /usr/local/cpanel; a panel-less host has no such tree. Provenance checks
// use this to tell the panel's own nightly work from a process that merely
// named itself after it, so the path has to come from detection rather than
// being written into the detector.
func (i Info) PanelToolRoots() []string {
	if i.Panel == PanelCPanel {
		return []string{"/usr/local/cpanel"}
	}
	return nil
}

// WebServerUsers returns the account(s) the web server serves requests as
// on this platform: cPanel's nobody, DirectAdmin's apache (plus nobody for
// its suEXEC fallback), Plesk's distribution web user, and for a panel-less
// host the distribution user of the detected server. Checks that audit
// "the web server's" crontab or group ownership must use this instead of
// assuming cPanel's nobody.
func (i Info) WebServerUsers() []string {
	switch i.Panel {
	case PanelCPanel:
		return []string{"nobody"}
	case PanelDA:
		return []string{"apache", "nobody"}
	}
	if i.WebServer == WSLiteSpeed {
		return []string{"nobody"}
	}
	if i.IsDebianFamily() {
		return []string{"www-data"}
	}
	if i.WebServer == WSNginx {
		return []string{"nginx"}
	}
	return []string{"apache"}
}

// MailLogPath returns the platform-default mail log file. Empty string
// means "no file source available" (operator must use journal).
func (i Info) MailLogPath() string {
	if i.IsDebianFamily() {
		return "/var/log/mail.log"
	}
	return "/var/log/maillog"
}

// AuthLogPath returns the platform-default SSH/PAM auth log file.
// Debian-family uses /var/log/auth.log; RHEL-family uses /var/log/secure.
func (i Info) AuthLogPath() string {
	if i.IsDebianFamily() {
		return "/var/log/auth.log"
	}
	return "/var/log/secure"
}

// Overrides lets the operator override auto-detected values from csm.yaml.
// Any field left blank or nil falls back to the auto-detected value.
//
// Panel and WebServer use pointer types so callers can distinguish "leave
// auto-detected" (nil) from "explicitly override to none" (pointer to
// PanelNone / WSNone). The non-pointer string/slice fields use the
// zero-value-means-unset convention since they have no legitimate "none"
// value to override to.
type Overrides struct {
	Panel               *Panel
	WebServer           *WebServer
	AccessLogPaths      []string
	ErrorLogPaths       []string
	ModSecAuditLogPaths []string
	DomlogGlobs         []string
	ApacheConfigDir     string
	NginxConfigDir      string
}

var (
	// detectedPtr caches the merged Detect() result. Stored behind an atomic
	// pointer (not a sync.Once + plain field) so Refresh can replace it after
	// the daemon has already probed once -- a host that mis-detected its web
	// server at boot (lsws not yet running) self-heals on a later refresh.
	detectedPtr atomic.Pointer[Info]
	detectMu    sync.Mutex // serialises first Detect/Refresh with SetOverrides

	overrideMu      sync.Mutex
	pendingOverride *Overrides
)

// SetOverrides installs config-supplied overrides to be merged into the next
// (and all subsequent) Detect() result. Call this once from daemon startup,
// BEFORE the first Detect() call, so the merged info is what every check
// sees. Subsequent SetOverrides calls before Detect() replace the previous
// override; calls after Detect() are no-ops and log a warning via the
// returned bool.
//
// Returns true if the override was installed, false if Detect() had already
// cached an un-overridden result.
func SetOverrides(o Overrides) bool {
	detectMu.Lock()
	defer detectMu.Unlock()

	overrideMu.Lock()
	defer overrideMu.Unlock()
	// sync.Once has no public "was called" query, so detectedFlag is the
	// guard that makes late override attempts a true no-op for both Detect
	// and fresh re-probes. Re-installing the overrides that are already in
	// force is not late: several startup paths install and then detect, and
	// the daemon's own call must not read "already detected" as "lost".
	if isDetected() {
		return pendingOverride != nil && overridesEqual(*pendingOverride, o)
	}
	pendingOverride = &o
	return true
}

func overridesEqual(a, b Overrides) bool {
	return optionalEqual(a.Panel, b.Panel) &&
		optionalEqual(a.WebServer, b.WebServer) &&
		slices.Equal(a.AccessLogPaths, b.AccessLogPaths) &&
		slices.Equal(a.ErrorLogPaths, b.ErrorLogPaths) &&
		slices.Equal(a.ModSecAuditLogPaths, b.ModSecAuditLogPaths) &&
		slices.Equal(a.DomlogGlobs, b.DomlogGlobs) &&
		a.ApacheConfigDir == b.ApacheConfigDir &&
		a.NginxConfigDir == b.NginxConfigDir
}

func optionalEqual[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// isDetected returns true if Detect() has already cached a result.
// Internal helper — uses a separate flag because sync.Once has no query API.
var detectedFlag atomic.Bool

func isDetected() bool { return detectedFlag.Load() }

// Detect inspects the host and returns platform info. The result is cached
// until the next Refresh — callers that need a fresh probe without touching
// the cache should use DetectFresh instead.
func Detect() Info {
	if p := detectedPtr.Load(); p != nil {
		return *p
	}
	detectMu.Lock()
	defer detectMu.Unlock()
	// Double-check: another goroutine may have populated the cache while we
	// waited for the lock.
	if p := detectedPtr.Load(); p != nil {
		return *p
	}
	i := DetectFreshWithOverrides()
	detectedPtr.Store(&i)
	detectedFlag.Store(true)
	return i
}

// Detected returns the cached Detect result without probing the host. It
// reports false while detection has not run, so a caller that must not start
// it (an offline replay of another host's recording) can ask safely.
func Detected() (Info, bool) {
	if p := detectedPtr.Load(); p != nil {
		return *p, true
	}
	return Info{}, false
}

// Refresh re-runs detection (applying any operator overrides) and replaces the
// cached Detect() result. Intended for a periodic caller so a detection that
// was wrong at boot -- for example a cPanel+LiteSpeed host probed before lsws
// finished starting, which pins Apache for everything -- self-heals instead of
// staying wrong for the daemon's lifetime. An operator web_server.type pin
// still wins, exactly as it does through Detect(), because
// DetectFreshWithOverrides re-applies the pending override.
func Refresh() Info {
	detectMu.Lock()
	defer detectMu.Unlock()

	i := DetectFreshWithOverrides()
	detectedPtr.Store(&i)
	detectedFlag.Store(true)
	return i
}

// DetectFresh always re-runs detection, ignoring any cached result.
// Intended for tests and for operator-triggered rescan. Does not apply
// config overrides — use Detect() for the operator-visible view.
func DetectFresh() Info {
	i := Info{}
	detectOS(&i)
	detectPanel(&i)
	detectWebServer(&i)
	populatePaths(&i)
	return i
}

// DetectFreshWithOverrides re-runs detection (ignoring the one-shot Detect()
// cache) and merges in any operator-supplied overrides, returning the same
// view Detect() would produce but without the process-lifetime cache.
//
// Periodic re-probes (the ModSec rule-action registry refresh) use this so a
// detection that was wrong at boot -- for example a LiteSpeed host probed
// before lsws finished starting, which resolves to the wrong rule
// directories and yields an empty registry -- self-heals on the next refresh
// instead of staying wrong for the daemon's lifetime. A configured
// web_server.type override still wins, exactly as it does through Detect().
func DetectFreshWithOverrides() Info {
	i := DetectFresh()
	var o Overrides
	hasOverride := false
	overrideMu.Lock()
	if pendingOverride != nil {
		o = *pendingOverride
		hasOverride = true
	}
	overrideMu.Unlock()
	if hasOverride {
		i = applyOverrides(i, o)
	}
	return i
}

// applyOverrides merges non-empty override fields into info. Always returns
// a new Info — never mutates the input. Paths are replaced, not appended:
// if the operator configured an explicit access-log list, the auto-detected
// list is discarded so operators have full control.
func applyOverrides(info Info, o Overrides) Info {
	// Panel override must happen before path rebuild so populatePaths
	// picks up the cPanel overlay (or drops it) correctly. Nil means
	// "leave auto-detected"; a non-nil pointer always wins, even when it
	// points at PanelNone, so operators can explicitly force a host to
	// look panel-less.
	panelChanged := o.Panel != nil && info.Panel != *o.Panel
	if o.Panel != nil {
		info.Panel = *o.Panel
	}
	if o.WebServer != nil {
		// Web server type changed -- rebuild paths from scratch unless the
		// operator also supplied path overrides below. Same nil-vs-pointer
		// semantics as Panel: a pointer at WSNone forces "no web server"
		// instead of being silently ignored.
		info.WebServer = *o.WebServer
		info.ServerRunsSiteCode = ServerRunsSiteCode(info.WebServer)
		info.AccessLogPaths = nil
		info.ErrorLogPaths = nil
		info.ModSecAuditLogPaths = nil
		// The config directories depend on the platform, not the primary
		// server. Keep both from the same probe when only the type is pinned.
		if panelChanged {
			populateConfigDirs(&info)
		}
		populateLogPaths(&info)
	}
	// When Panel or WebServer changed, recompute DomlogGlobs so the globs
	// stay consistent with the new panel/web-server combination. Explicit
	// DomlogGlobs override below wins over this recompute.
	if o.Panel != nil || o.WebServer != nil {
		info.DomlogGlobs = nil
		populateDomlogGlobs(&info)
	}
	if len(o.AccessLogPaths) > 0 {
		info.AccessLogPaths = append([]string(nil), o.AccessLogPaths...)
	}
	if len(o.ErrorLogPaths) > 0 {
		info.ErrorLogPaths = append([]string(nil), o.ErrorLogPaths...)
	}
	if len(o.ModSecAuditLogPaths) > 0 {
		info.ModSecAuditLogPaths = append([]string(nil), o.ModSecAuditLogPaths...)
	}
	if len(o.DomlogGlobs) > 0 {
		info.CPanelDomlogNames = false
		info.DomlogGlobs = append([]string(nil), o.DomlogGlobs...)
	}
	if o.ApacheConfigDir != "" {
		detected := info.ApacheConfigDir
		info.platformApacheDir = &detected
		info.ApacheConfigDir = o.ApacheConfigDir
	}
	if o.NginxConfigDir != "" {
		detected := info.NginxConfigDir
		info.platformNginxDir = &detected
		info.NginxConfigDir = o.NginxConfigDir
	}
	return info
}

// ResetForTest clears the cached Detect() result so tests can re-run with
// different fixtures. Never call from production code.
func ResetForTest() {
	detectMu.Lock()
	detectedPtr.Store(nil)
	detectedFlag.Store(false)
	detectMu.Unlock()
	overrideMu.Lock()
	pendingOverride = nil
	overrideMu.Unlock()
}

func detectOS(i *Info) {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	var id, versionID string
	for scanner.Scan() {
		line := scanner.Text()
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		val = strings.Trim(val, `"'`)
		switch key {
		case "ID":
			id = strings.ToLower(val)
		case "VERSION_ID":
			versionID = val
		}
	}
	i.OSVersion = versionID
	switch id {
	case "ubuntu":
		i.OS = OSUbuntu
	case "debian":
		i.OS = OSDebian
	case "almalinux":
		i.OS = OSAlma
	case "rocky":
		i.OS = OSRocky
	case "centos":
		i.OS = OSCentOS
	case "rhel":
		i.OS = OSRHEL
	case "cloudlinux":
		i.OS = OSCloudLinux
	}
}

func detectPanel(i *Info) {
	if _, err := os.Stat("/usr/local/cpanel/version"); err == nil {
		i.Panel = PanelCPanel
		return
	}
	if _, err := os.Stat("/usr/local/psa/version"); err == nil {
		i.Panel = PanelPlesk
		return
	}
	if _, err := os.Stat("/usr/local/directadmin/directadmin"); err == nil {
		i.Panel = PanelDA
		return
	}
}

func detectWebServer(i *Info) {
	// Prefer the process that's actually running. Fall back to installed
	// binaries if nothing is running yet (first boot, non-systemd env).
	states, running := webServerUnitStates()
	i.ApacheState = familyState(states, "apache2", "httpd")
	i.NginxState = familyState(states, "nginx")

	// Always record binary paths for reload/control, even if not primary.
	if bin, err := exec.LookPath("nginx"); err == nil {
		i.NginxBinary = bin
	}
	if bin, err := exec.LookPath("apache2"); err == nil {
		i.ApacheBinary = bin
	} else if bin, err := exec.LookPath("httpd"); err == nil {
		i.ApacheBinary = bin
	}
	// cPanel compiles its own httpd under /usr/local/apache/bin/httpd,
	// which isn't always in PATH for root under the CSM service unit.
	if i.ApacheBinary == "" {
		const cpHttpd = "/usr/local/apache/bin/httpd"
		if _, err := os.Stat(cpHttpd); err == nil {
			i.ApacheBinary = cpHttpd
		}
	}

	// LiteSpeed ships lshttpd/litespeed under /usr/local/lsws/bin and is not
	// in PATH under the service unit. A host that serves via LiteSpeed has
	// this binary on disk even before the lsws service is up, so probing for
	// it lets detection correct the boot-order misdetect below.
	for _, p := range []string{"/usr/local/lsws/bin/lshttpd", "/usr/local/lsws/bin/litespeed"} {
		if _, err := os.Stat(p); err == nil {
			i.LiteSpeedBinary = p
			break
		}
	}
	if i.LiteSpeedBinary == "" {
		if bin, err := exec.LookPath("lshttpd"); err == nil {
			i.LiteSpeedBinary = bin
		} else if bin, err := exec.LookPath("litespeed"); err == nil {
			i.LiteSpeedBinary = bin
		}
	}

	i.WebServer = selectWebServer(i.Panel, running, i.ApacheBinary != "", i.NginxBinary != "")
	i.WebServer = liteSpeedBinaryFallback(i.WebServer, running, i.LiteSpeedBinary != "")
	i.FrontProxied = frontProxied(i.Panel, running, i.NginxBinary != "")
	i.ServerRunsSiteCode = ServerRunsSiteCode(i.WebServer)
}

// frontProxied reports a cPanel host with nginx running or installed: CSM
// may start at boot before nginx does.
func frontProxied(panel Panel, running map[string]bool, hasNginxBinary bool) bool {
	return panel == PanelCPanel && (running["nginx"] || hasNginxBinary)
}

// liteSpeedBinaryFallback corrects the historical boot-order misdetect: when
// no web server process is running yet, selectWebServer falls back to a
// binary-only guess and (on cPanel, which always keeps an httpd binary) picks
// Apache. A LiteSpeed binary present on disk is the strongest signal that this
// host serves through LiteSpeed, so it outranks that binary-only fallback.
//
// It only overrides when nothing is actually running: a live Apache/Nginx
// process is trusted over an installed-but-idle lsws binary.
func liteSpeedBinaryFallback(ws WebServer, running map[string]bool, hasLiteSpeedBinary bool) WebServer {
	if !hasLiteSpeedBinary || anyWebServerRunning(running) {
		return ws
	}
	switch ws {
	case WSApache, WSNginx, WSNone:
		return WSLiteSpeed
	default:
		return ws
	}
}

// anyWebServerRunning reports whether any known web server unit is active, so
// the binary-only fallbacks only fire when nothing is genuinely serving.
func anyWebServerRunning(running map[string]bool) bool {
	for _, up := range running {
		if up {
			return true
		}
	}
	return false
}

// unitProbeTimeout bounds one web server unit probe. var for tests.
var unitProbeTimeout = 2 * time.Second

// webServerUnitStates asks systemd about each web server unit. running keeps
// the exit-code answer primary selection has always used. The state reads
// the printed state name: active or reloading with exit 0 is active,
// inactive or failed with exit 3 is just that, and exit 4 (no such unit) is
// inactive whatever it prints. A unit still starting or stopping, any other
// answer, or a probe that cannot run or times out is unknown, so a server
// caught mid-start is a gap, never a stopped server.
func webServerUnitStates() (map[string]ServiceState, map[string]bool) {
	states, running := map[string]ServiceState{}, map[string]bool{}
	for _, unit := range []string{"nginx", "apache2", "httpd", "litespeed", "lshttpd", "lsws"} {
		ctx, cancel := context.WithTimeout(context.Background(), unitProbeTimeout)
		// #nosec G204 -- systemctl hardcoded; unit iterates a literal slice.
		cmd := exec.CommandContext(ctx, "systemctl", "is-active", unit)
		// A child holding the pipe open must not outlast the kill.
		cmd.WaitDelay = time.Second
		out, err := cmd.Output()
		cancel()
		answer := strings.TrimSpace(string(out))
		var exit *exec.ExitError
		switch {
		case err == nil:
			running[unit] = true
			if answer == "active" || answer == "reloading" {
				states[unit] = ServiceActive
			}
		case errors.As(err, &exit) && exit.ExitCode() == 4:
			// No such unit. Older systemd prints "unknown" or nothing here.
			states[unit] = ServiceInactive
		case errors.As(err, &exit) && exit.ExitCode() == 3:
			switch answer {
			case "inactive":
				states[unit] = ServiceInactive
			case "failed":
				states[unit] = ServiceFailed
			}
		}
	}
	return states, running
}

// familyState folds a family's unit aliases: one active alias wins, then an
// unknown one, then a failed one. Only aliases that are all confirmed
// inactive or absent make the family inactive.
func familyState(states map[string]ServiceState, units ...string) ServiceState {
	state := ServiceInactive
	for _, unit := range units {
		switch states[unit] {
		case ServiceActive:
			return ServiceActive
		case ServiceUnknown:
			state = ServiceUnknown
		case ServiceFailed:
			if state != ServiceUnknown {
				state = ServiceFailed
			}
		}
	}
	return state
}

func selectWebServer(panel Panel, running map[string]bool, hasApacheBinary, hasNginxBinary bool) WebServer {
	apacheRunning := running["apache2"] || running["httpd"]
	litespeedRunning := running["litespeed"] || running["lshttpd"] || running["lsws"]
	nginxRunning := running["nginx"]

	// cPanel commonly runs Nginx as a reverse proxy in front of Apache.
	// Prefer the origin server logs when Apache is active so real-time
	// access and ModSecurity watchers tail the paths cPanel actually writes.
	if panel == PanelCPanel {
		switch {
		case litespeedRunning:
			return WSLiteSpeed
		case apacheRunning:
			return WSApache
		case nginxRunning:
			return WSNginx
		case hasApacheBinary:
			return WSApache
		case hasNginxBinary:
			return WSNginx
		default:
			return WSNone
		}
	}

	switch {
	case nginxRunning:
		return WSNginx
	case apacheRunning:
		return WSApache
	case litespeedRunning:
		return WSLiteSpeed
	case hasApacheBinary:
		return WSApache
	case hasNginxBinary:
		return WSNginx
	default:
		return WSNone
	}
}

func populatePaths(i *Info) {
	populateConfigDirs(i)
	populateLogPaths(i)
	populateDomlogGlobs(i)
}

func populateConfigDirs(i *Info) {
	i.ApacheConfigDir = ""
	i.NginxConfigDir = ""
	// Apache config dir. cPanel compiles Apache from source and installs
	// under /usr/local/apache, separate from the OS package tree; that
	// override wins over the distro default when cPanel is present.
	switch {
	case i.Panel == PanelCPanel:
		i.ApacheConfigDir = "/etc/apache2"
		if dirExists("/usr/local/apache/conf") {
			i.ApacheConfigDir = "/usr/local/apache/conf"
		}
	case i.IsDebianFamily():
		if dirExists("/etc/apache2") {
			i.ApacheConfigDir = "/etc/apache2"
		}
	case i.IsRHELFamily():
		if dirExists("/etc/httpd") {
			i.ApacheConfigDir = "/etc/httpd"
		}
	}
	if dirExists("/etc/nginx") {
		i.NginxConfigDir = "/etc/nginx"
	}
}

func populateLogPaths(i *Info) {
	// Log paths: pick candidates based on detected web server and OS layout.
	// We include ALL plausible locations so log watchers can try each;
	// missing paths are handled upstream by the retry logic.
	switch i.WebServer {
	case WSApache:
		if i.IsDebianFamily() {
			i.AccessLogPaths = []string{"/var/log/apache2/access.log", "/var/log/apache2/other_vhosts_access.log"}
			i.ErrorLogPaths = []string{"/var/log/apache2/error.log"}
			i.ModSecAuditLogPaths = []string{"/var/log/apache2/modsec_audit.log"}
		} else {
			i.AccessLogPaths = []string{"/var/log/httpd/access_log"}
			i.ErrorLogPaths = []string{"/var/log/httpd/error_log"}
			i.ModSecAuditLogPaths = []string{"/var/log/httpd/modsec_audit.log"}
		}
	case WSNginx:
		i.AccessLogPaths = []string{"/var/log/nginx/access.log"}
		i.ErrorLogPaths = []string{"/var/log/nginx/error.log"}
		i.ModSecAuditLogPaths = []string{"/var/log/nginx/modsec_audit.log"}
	case WSLiteSpeed:
		i.AccessLogPaths = []string{"/usr/local/lsws/logs/access.log"}
		i.ErrorLogPaths = []string{"/usr/local/lsws/logs/error.log"}
		i.ModSecAuditLogPaths = []string{"/usr/local/lsws/logs/auditmodsec.log"}
	}

	// cPanel overlays its own access/error logs on top of the OS defaults.
	// The access logs are where EasyApache writes, and LiteSpeed on cPanel
	// writes the same file. cpsrvd's /usr/local/cpanel/logs/access_log is not
	// a web access log: panel and webmail traffic parsed as web traffic turns
	// a customer's own session into attack findings against their address.
	if i.Panel == PanelCPanel {
		i.AccessLogPaths = append([]string{
			"/usr/local/apache/logs/access_log",
			"/var/log/apache2/access_log",
			"/etc/apache2/logs/access_log",
		}, i.AccessLogPaths...)
		i.ErrorLogPaths = append([]string{
			"/usr/local/apache/logs/error_log",
		}, i.ErrorLogPaths...)
		i.ModSecAuditLogPaths = append([]string{
			"/usr/local/apache/logs/modsec_audit.log",
			"/var/log/modsec_audit.log",
		}, i.ModSecAuditLogPaths...)
	}
}

// populateDomlogGlobs sets DomlogGlobs based on panel type and, for
// bare-metal installs, the web server + OS family. Panel takes
// precedence over web server because panel-specific layouts write
// per-vhost logs to panel-owned directories regardless of what web
// server is running underneath.
func populateDomlogGlobs(i *Info) {
	i.CPanelDomlogNames = i.IsCPanel()
	switch i.Panel {
	case PanelCPanel:
		// The server's own <account>/<log> tree. ~/access-logs links to it,
		// but the account can replace that link with logs of its own. A
		// site's plain-HTTP log is named after the bare domain, its HTTPS
		// log adds -ssl_log.
		i.DomlogGlobs = []string{"/usr/local/apache/domlogs/*/*"}
	case PanelPlesk:
		i.DomlogGlobs = []string{
			"/var/www/vhosts/*/logs/access_ssl_log",
			"/var/www/vhosts/*/logs/access_log",
			"/var/www/vhosts/*/logs/proxy_access_ssl_log",
		}
	case PanelDA:
		i.DomlogGlobs = []string{"/var/log/httpd/domains/*.log"}
	default:
		switch i.WebServer {
		case WSApache:
			if i.IsDebianFamily() {
				i.DomlogGlobs = []string{
					"/var/log/apache2/*-access.log",
					"/var/log/apache2/*_access.log",
				}
			} else if i.IsRHELFamily() {
				i.DomlogGlobs = []string{
					"/var/log/httpd/*-access_log",
					"/var/log/httpd/*_access_log",
				}
			}
		case WSNginx:
			i.DomlogGlobs = []string{
				"/var/log/nginx/*.access.log",
				"/var/log/nginx/*-access.log",
			}
		}
	}
}

func dirExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}
