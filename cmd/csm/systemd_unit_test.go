package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestPackagedSystemdUnitMatchesInstallerUnit(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "build", "packaging", "systemd", "csm.service"))
	if err != nil {
		t.Fatalf("read packaged unit: %v", err)
	}
	if got, want := string(body), systemdServiceUnit("/opt/csm/csm"); got != want {
		t.Fatalf("packaged systemd unit diverged from installer unit\npackaged:\n%s\ninstaller:\n%s", got, want)
	}
}

// A daemon started before the web server sees it as still starting, and its
// first site discovery stays incomplete. The order must not pull one in.
func TestSystemdServiceUnitStartsAfterWebServers(t *testing.T) {
	unit := systemdServiceUnit("/opt/csm/csm")
	if want := "\nAfter=network.target time-sync.target apache2.service httpd.service nginx.service lsws.service lshttpd.service litespeed.service\n"; !strings.Contains(unit, want) {
		t.Errorf("systemd unit missing %q", want)
	}
	for _, bad := range []string{"Wants=", "Requires="} {
		if strings.Contains(unit, bad) {
			t.Errorf("systemd unit must not contain %q", bad)
		}
	}
}

func TestSystemdServiceUnitKeepsDaemonRuntimeAccess(t *testing.T) {
	unit := systemdServiceUnit("/opt/csm/csm")

	for _, want := range []string{
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		"ProtectHome=no",
		"PrivateDevices=no",
		"ProtectKernelTunables=yes",
		"ProtectKernelLogs=no",
		"PrivateTmp=no",
		"ProtectControlGroups=no",
		"SystemCallErrorNumber=EPERM",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("systemd unit missing %q", want)
		}
	}

	for _, bad := range []string{
		"PrivateDevices=yes",
		"ProtectKernelTunables=no",
		"ProtectKernelLogs=yes",
		"AF_PACKET",
		"~@debug",
		// The read-only home mode is not overridable by the writable /home
		// grant. It breaks quarantine and error-log truncation, so the
		// generated unit must not set that mode.
		"ProtectHome=read-only",
	} {
		if strings.Contains(unit, bad) {
			t.Errorf("systemd unit still contains %q", bad)
		}
	}

	rwPaths := unitDirectiveFields(unit, "ReadWritePaths")
	// Config saves go through csm config-write in a transient unit; the
	// daemon itself cannot write its config directory.
	if rwPaths["/etc/csm"] || rwPaths["-/etc/csm"] {
		t.Error("the daemon unit grants write access to /etc/csm")
	}
	// ConfigurationDirectory= binds its directory writable even under
	// ProtectSystem=strict (seen on systemd 239), so it would undo that.
	if strings.Contains(unit, "ConfigurationDirectory") {
		t.Error("the daemon unit declares ConfigurationDirectory, which makes /etc/csm writable")
	}
	for _, want := range []string{
		"/var/lib/csm",
		// Tolerate-absent: FHS installs never create /opt/csm/state, and an
		// unprefixed grant fails systemd's namespace setup.
		"-/opt/csm/state",
		"-/etc/modprobe.d",
		"/var/log/csm",
		"-/var/log/csm-php-shield",
		// The web server writes the peer log; the daemon empties it.
		"-/var/log/csm-web",
		"/opt/csm/quarantine",
		"/opt/csm/rules",
		"-/home",
		"/tmp",
		"/var/tmp",
		"-/dev/shm",
		"-/usr/local/apache/conf",
		"-/usr/local/cpanel/whostmgr/docroot/cgi",
		"-/var/cpanel",
		"-/var/spool/cron",
		"-/var/spool/exim/input",
		"-/var/spool/exim4/input",
		// KernelCare cache dir: the af_alg Copy Fail probe runs
		// "kcarectl --patch-info", which writes its feature-flags cache
		// here. Without the grant kcarectl floods the journal with EROFS
		// failures on every daemon start.
		"-/var/cache/kcare",
	} {
		if !rwPaths[want] {
			t.Errorf("ReadWritePaths missing %s", want)
		}
	}
	// Exim log grants must stay out. systemd 239 (EL8/CloudLinux 8) silently
	// ignores file-scoped ReadWritePaths entries, so these read as coverage
	// while granting nothing -- every "exim -bpc" still failed with "Cannot
	// open main log file". Exim queries now run through systemd-run, outside
	// this sandbox, so the grant is neither effective nor needed.
	for _, banned := range []string{
		"-/var/log/exim_mainlog",
		"-/var/log/exim_paniclog",
		"-/var/log/exim_rejectlog",
		"-/var/log/exim4",
	} {
		if rwPaths[banned] {
			t.Errorf("ReadWritePaths must not carry the ineffective exim log grant %s", banned)
		}
	}

	for path := range rwPaths {
		cleanPath := strings.TrimPrefix(path, "-")
		// The daemon only loads policy files; package installation owns them.
		if cleanPath == "/opt/csm/policies" || strings.HasPrefix(cleanPath, "/opt/csm/policies/") {
			t.Errorf("ReadWritePaths must not make read-only mail policies writable: %s", path)
		}
		if cleanPath == "/root" || strings.HasPrefix(cleanPath, "/root/") {
			t.Errorf("ReadWritePaths must not make root home writable: %s", path)
		}
		if cleanPath == "/run/user" || strings.HasPrefix(cleanPath, "/run/user/") {
			t.Errorf("ReadWritePaths must not make user runtime homes writable: %s", path)
		}
	}

	allowedVarLogWritePaths := map[string]bool{
		"/var/log/csm":             true,
		"-/var/log/csm-php-shield": true,
		"-/var/log/csm-web":        true,
	}
	for path := range rwPaths {
		cleanPath := strings.TrimPrefix(path, "-")
		if cleanPath != "/var/log" && !strings.HasPrefix(cleanPath, "/var/log/") {
			continue
		}
		if !allowedVarLogWritePaths[path] {
			t.Errorf("ReadWritePaths grants unexpected /var/log path %s", path)
		}
		if strings.Contains(cleanPath, "*") {
			t.Errorf("ReadWritePaths must not rely on unsupported glob %s", path)
		}
	}

	families := unitDirectiveFields(unit, "RestrictAddressFamilies")
	for _, want := range []string{"AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"} {
		if !families[want] {
			t.Errorf("RestrictAddressFamilies missing %s", want)
		}
	}
	if families["AF_PACKET"] {
		t.Error("RestrictAddressFamilies includes unused AF_PACKET")
	}

	syscalls := unitDirectiveFields(unit, "SystemCallFilter")
	for _, want := range []string{
		"clone",
		"clone3",
		"execve",
		"execveat",
		"mmap",
		"bpf",
		"perf_event_open",
		"fanotify_init",
		"fanotify_mark",
		// The fanotify placement backend resolves directory handles.
		"open_by_handle_at",
		"inotify_init",
		"inotify_init1",
		"inotify_add_watch",
		"inotify_rm_watch",
	} {
		if !syscalls[want] {
			t.Errorf("SystemCallFilter missing %s", want)
		}
	}
}

func TestSystemdServiceUnitKeepsKcareGrantNarrow(t *testing.T) {
	unit := systemdServiceUnit("/opt/csm/csm")
	rwPaths := unitDirectiveFields(unit, "ReadWritePaths")

	if !rwPaths["-/var/cache/kcare"] {
		t.Fatal("ReadWritePaths must tolerate an absent KernelCare cache dir")
	}
	if rwPaths["/var/cache/kcare"] {
		t.Error("ReadWritePaths must not require the KernelCare cache dir to exist")
	}

	for path := range rwPaths {
		cleanPath := strings.TrimPrefix(path, "-")
		if cleanPath == "/proc" || strings.HasPrefix(cleanPath, "/proc/") ||
			cleanPath == "/sys" || strings.HasPrefix(cleanPath, "/sys/") {
			t.Errorf("ReadWritePaths must not reopen kernel tunables: %s", path)
		}
		if cleanPath == "/var/cache" || strings.HasPrefix(cleanPath, "/var/cache/") {
			if path != "-/var/cache/kcare" {
				t.Errorf("ReadWritePaths grants unexpected cache path %s", path)
			}
		}
	}
}

func TestSystemdServiceUnitRequiresOnlyPackagedWritablePaths(t *testing.T) {
	unit := systemdServiceUnit("/opt/csm/csm")
	rwPaths := unitDirectiveFields(unit, "ReadWritePaths")
	packagedPaths := packagedContentPaths(t)
	hostProvidedPaths := map[string]bool{
		"/tmp":     true,
		"/var/tmp": true,
	}
	systemdCreatedPaths := map[string]bool{
		"/etc/csm":     true,
		"/var/lib/csm": true,
		"/var/log/csm": true,
	}

	for path := range rwPaths {
		if strings.HasPrefix(path, "-") {
			continue
		}
		if _, ok := hostProvidedPaths[path]; ok {
			continue
		}
		if _, ok := systemdCreatedPaths[path]; ok {
			continue
		}
		if packageProvidesPath(packagedPaths, path) {
			continue
		}
		t.Errorf("unprefixed ReadWritePaths entry %s is not guaranteed to exist before sandbox setup", path)
	}
}

func TestSystemdServiceUnitToleratesAbsentLegacyStateDir(t *testing.T) {
	// The legacy /opt/csm/state grant must be tolerate-absent ("-" prefix).
	// FHS installs default state_path to /var/lib/csm/state and never create
	// /opt/csm/state; the package ships every other /opt/csm grant as a dir
	// but not this one. An unprefixed grant makes systemd fail the mount
	// namespace setup (status=226/NAMESPACE) when the dir is missing, so the
	// daemon cannot start. Regression test for issue #28.
	unit := systemdServiceUnit("/opt/csm/csm")
	rwPaths := unitDirectiveFields(unit, "ReadWritePaths")

	if !rwPaths["-/opt/csm/state"] {
		t.Error("ReadWritePaths must tolerate an absent legacy /opt/csm/state dir")
	}
	if rwPaths["/opt/csm/state"] {
		t.Error("ReadWritePaths must not require the legacy /opt/csm/state dir to exist")
	}
}

func TestPackageInstallsCLIPathSymlink(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "build", "nfpm.yaml"))
	if err != nil {
		t.Fatalf("read nfpm package manifest: %v", err)
	}
	var manifest struct {
		Contents []struct {
			Src  string `yaml:"src"`
			Dst  string `yaml:"dst"`
			Type string `yaml:"type"`
		} `yaml:"contents"`
	}
	if err := yaml.Unmarshal(body, &manifest); err != nil {
		t.Fatalf("parse nfpm package manifest: %v", err)
	}
	for _, entry := range manifest.Contents {
		if entry.Dst == "/usr/sbin/csm" {
			if entry.Type != "symlink" || entry.Src != "/opt/csm/csm" {
				t.Fatalf("/usr/sbin/csm entry = src %q type %q, want /opt/csm/csm symlink", entry.Src, entry.Type)
			}
			return
		}
	}
	t.Fatal("package manifest must install /usr/sbin/csm")
}

func packagedContentPaths(t *testing.T) []string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "build", "nfpm.yaml"))
	if err != nil {
		t.Fatalf("read nfpm package manifest: %v", err)
	}
	var manifest struct {
		Contents []struct {
			Dst string `yaml:"dst"`
		} `yaml:"contents"`
	}
	if err := yaml.Unmarshal(body, &manifest); err != nil {
		t.Fatalf("parse nfpm package manifest: %v", err)
	}
	paths := make([]string, 0, len(manifest.Contents))
	for _, entry := range manifest.Contents {
		if entry.Dst != "" {
			paths = append(paths, strings.TrimRight(entry.Dst, "/"))
		}
	}
	return paths
}

func packageProvidesPath(packagedPaths []string, path string) bool {
	for _, packagedPath := range packagedPaths {
		if packagedPath == path || strings.HasPrefix(packagedPath, path+"/") {
			return true
		}
	}
	return false
}

func unitDirectiveFields(unit, key string) map[string]bool {
	prefix := key + "="
	out := make(map[string]bool)
	for _, line := range strings.Split(unit, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		for _, field := range strings.Fields(strings.TrimPrefix(line, prefix)) {
			out[field] = true
		}
	}
	return out
}
