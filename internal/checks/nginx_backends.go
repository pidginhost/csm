package checks

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/maillog"
	"github.com/pidginhost/csm/internal/platform"
)

// nginxUnit is the systemd unit every packaged nginx runs in.
const nginxUnit = "nginx.service"

// One read of the configuration, includes and all, stops at these limits.
const (
	nginxConfigMaxLookups = 8192
	nginxConfigMaxBytes   = 16 << 20
)

var (
	errNginxPending = errors.New("nginx configuration changed after its workers started")
	errNginxLimit   = errors.New("nginx configuration too large")

	nginxBackends proxyBackends
	// nginxRunning is guarded by nginxBackends.refresh.
	nginxRunning nginxConfigRead
)

// nginxConfigRead is the configuration a set of nginx workers runs. nginx
// starts new workers on every reload, so the same workers mean the same
// configuration, whatever the files say by now.
type nginxConfigRead struct {
	workers  map[int]time.Duration
	backends []config.ProxyBackend
	err      error
	retry    time.Time
}

// nginxBackend reports whether the packaged nginx is configured to connect
// to ip on port and uid is its workers' account. A hosting account never is.
func nginxBackend(uid uint32, ip net.IP, port uint16) bool {
	return uid < 1000 && nginxBackends.has(uid, ip, port, nginxRunning.dials)
}

func (r *nginxConfigRead) dials() (proxyDials, bool) {
	masters, workers, uids := findNginx()
	if len(masters) == 0 || len(workers) == 0 {
		return proxyDials{}, true
	}
	now := haproxyClock()
	if !maps.Equal(r.workers, workers) || r.err != nil && !now.Before(r.retry) {
		r.backends, r.err = readNginxBackends(masters, workers)
		r.workers, r.retry = workers, now.Add(time.Minute)
	}
	return proxyDials{backends: r.backends, uids: uids}, !errors.Is(r.err, errNginxPending)
}

// findNginx returns the command line of every root process of the packaged
// nginx, and the start time and account of its workers.
func findNginx() (masters []string, workers map[int]time.Duration, uids map[uint32]bool) {
	workers, uids = make(map[int]time.Duration), make(map[uint32]bool)
	procs, _ := filepath.Glob(filepath.Join(haproxyProcPath, "[0-9]*"))
	for _, proc := range procs {
		exe, err := os.Readlink(filepath.Join(proc, "exe"))
		if err != nil || filepath.Base(strings.TrimSuffix(exe, " (deleted)")) != "nginx" {
			continue
		}
		if unit, unitErr := maillog.ProcessUnit(proc); unitErr != nil || unit != nginxUnit {
			continue
		}
		ids, err := maillog.ProcessUIDs(proc)
		if err != nil {
			continue
		}
		if ids[0] == "0" && ids[1] == "0" {
			// #nosec G304 -- procfs command line of a numeric process directory.
			if cmdline, readErr := os.ReadFile(filepath.Join(proc, "cmdline")); readErr == nil {
				masters = append(masters, string(cmdline))
			}
			continue
		}
		pid, pidErr := strconv.Atoi(filepath.Base(proc))
		uid, uidErr := strconv.ParseUint(ids[1], 10, 32)
		started, ok := haproxyStart(pid)
		if pidErr == nil && uidErr == nil && ok {
			workers[pid], uids[uint32(uid)] = started, true
		}
	}
	return masters, workers, uids
}

// readNginxBackends reads the configuration the workers run. A file that is
// missing, malformed or open to anyone but root leaves the whole answer
// unknown: what it says could change what the rest means.
func readNginxBackends(masters []string, workers map[int]time.Duration) ([]config.ProxyBackend, error) {
	var main platform.SiteConfigSource
	for _, src := range siteRootsPlatform().SiteConfigSources() {
		if src.Family == platform.WSNginx {
			main = src
		}
	}
	if main.Err != nil {
		return nil, main.Err
	}
	for _, cmdline := range masters {
		if !nginxLoads(cmdline, main.MainFile) {
			return nil, fmt.Errorf("nginx was not started with %s", main.MainFile)
		}
	}
	boot := haproxyBootTime()
	if boot.IsZero() {
		return nil, errors.New("boot time unknown")
	}
	in := &nginxBackendInput{webConfigInput: siteConfigInput(), lookups: nginxConfigMaxLookups, bytes: nginxConfigMaxBytes}
	directives, issues := nginxDirectivesFrom(in, main.MainFile)
	current := false
	for _, started := range workers {
		current = current || boot.Add(started).After(in.changed)
	}
	switch {
	case !current:
		return nil, errNginxPending
	case len(issues) != 0:
		return nil, errors.New(issues[0].Reason)
	}
	return nginxConfigBackends(directives), nil
}

// nginxLoads reports whether a master with this command line reads the main
// file CSM knows. nginx rewrites its command line into one title with the
// arguments separated by spaces.
func nginxLoads(cmdline, main string) bool {
	args := strings.FieldsFunc(cmdline, func(r rune) bool { return r == 0 || unicode.IsSpace(r) })
	for i, arg := range args {
		path, ok := strings.CutPrefix(arg, "-c")
		if !ok {
			continue
		}
		if path == "" && i+1 < len(args) {
			path = args[i+1]
		}
		return filepath.Clean(path) == filepath.Clean(main)
	}
	return true
}

// nginxBackendInput bounds one configuration read and records when anything
// it used last changed.
type nginxBackendInput struct {
	webConfigInput
	lookups int
	bytes   int64
	changed time.Time
}

func (in *nginxBackendInput) Stat(path string) (os.FileInfo, error) {
	if in.lookups--; in.lookups < 0 {
		return nil, errNginxLimit
	}
	info, err := in.webConfigInput.Stat(path)
	if err == nil && info.ModTime().After(in.changed) {
		in.changed = info.ModTime()
	}
	return info, err
}

func (in *nginxBackendInput) ReadFile(path string) ([]byte, error) {
	info, err := in.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > in.bytes {
		return nil, errNginxLimit
	}
	data, err := in.webConfigInput.ReadFile(path)
	if err != nil {
		return nil, err
	}
	in.bytes -= int64(len(data))
	// An edit during the read must show in the time of the last change.
	_, err = in.Stat(path)
	return data, err
}

// Glob also records the directories the pattern lists: a file added to one
// or removed from it is an edit no matching file shows.
func (in *nginxBackendInput) Glob(pattern string, syntax pathGlobSyntax) ([]string, error) {
	matches, err := in.webConfigInput.Glob(pattern, syntax)
	if err != nil {
		return matches, err
	}
	for dir, wild := filepath.Dir(pattern), true; wild; dir = filepath.Dir(dir) {
		listed := []string{dir}
		if wild = syntax.hasMeta(dir); wild {
			if listed, err = in.webConfigInput.Glob(dir, syntax); err != nil {
				return matches, err
			}
		}
		for _, d := range listed {
			if _, err = in.Stat(d); err != nil && !webRootAbsent(err) {
				return matches, err
			}
		}
	}
	return matches, nil
}

// nginxConfigBackends lists the servers of every upstream block and the
// addresses proxy_pass names itself, for http and stream alike. An address
// without a port is an upstream's name or a default web port, which is never
// reported, and one with a variable is known only per request.
func nginxConfigBackends(directives []nginxDirective) []config.ProxyBackend {
	upstreams := make(map[int]bool)
	for _, d := range directives {
		if d.Block && d.Name == "upstream" && d.Module != "" {
			upstreams[d.BlockID] = true
		}
	}
	var backends []config.ProxyBackend
	for _, d := range directives {
		if d.Block || d.Module == "" || len(d.Args) == 0 {
			continue
		}
		address := d.Args[0]
		switch {
		case d.Name == "server" && upstreams[d.ParentID]:
			if slices.Contains(d.Args[1:], "down") {
				continue
			}
		case d.Name == "proxy_pass" && d.Module == "http":
			address = nginxProxyAuthority(address)
		case d.Name == "proxy_pass":
		default:
			continue
		}
		if backend, ok := nginxAddress(address); ok {
			backends = append(backends, backend)
		}
	}
	return backends
}

func nginxProxyAuthority(url string) string {
	scheme, rest, _ := strings.Cut(url, "://")
	if !strings.EqualFold(scheme, "http") && !strings.EqualFold(scheme, "https") {
		return ""
	}
	if end := strings.IndexAny(rest, "/?"); end >= 0 {
		rest = rest[:end]
	}
	// This variable always starts with a slash, so it cannot extend the
	// port before it.
	return strings.TrimSuffix(rest, "$request_uri")
}

func nginxAddress(raw string) (config.ProxyBackend, bool) {
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return config.ProxyBackend{}, false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return config.ProxyBackend{}, false
	}
	if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
		return config.ProxyBackend{Host: ip.Unmap().String(), Port: int(n)}, ip.Zone() == ""
	}
	name, ok := config.ProxyHostname(host)
	return config.ProxyBackend{Host: name, Port: int(n)}, ok
}
