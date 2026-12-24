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
	nginxConfigMaxTokens  = 256 << 10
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
	master   string
	uids     map[uint32]bool
	workers  map[int]time.Duration
	backends []config.ProxyBackend
	paths    nginxConfigPaths
	err      error
	retry    time.Time
}

// nginxBackend reports whether the packaged nginx is configured to connect
// to ip on port and uid is its workers' account. A hosting account never is.
func (mode connectionMode) nginxBackend(uid uint32, ip net.IP, port uint16) bool {
	return uid > 0 && uid < 1000 && nginxBackends.has(uid, ip, port, nginxRunning.dials, bool(mode))
}

func (r *nginxConfigRead) dials() (proxyDials, bool) {
	masters, workers, uids := findNginx()
	if len(masters) != 1 || len(workers) == 0 || len(uids) != 1 {
		*r = nginxConfigRead{}
		return proxyDials{}, true
	}
	if r.master != masters[0] || !maps.Equal(r.uids, uids) {
		*r = nginxConfigRead{master: masters[0], uids: uids}
	}
	now := haproxyClock()
	in := &nginxBackendInput{webConfigInput: siteConfigInput(), lookups: nginxConfigMaxLookups, bytes: nginxConfigMaxBytes}
	if !maps.Equal(r.workers, workers) || r.err != nil && !now.Before(r.retry) {
		r.backends, r.err = readNginxBackends(in, masters, workers)
		r.paths = in.paths
		r.workers, r.retry = workers, now.Add(time.Minute)
	} else if (r.err == nil || errors.Is(r.err, errNginxPending)) && !r.paths.trusted(in) {
		return proxyDials{}, true
	}
	return proxyDials{backends: r.backends, uids: uids, workers: workers, master: r.master}, !errors.Is(r.err, errNginxPending)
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
		// #nosec G304 -- procfs command line of a numeric process directory.
		raw, err := os.ReadFile(filepath.Join(proc, "cmdline"))
		if err != nil {
			continue
		}
		title := strings.TrimRight(string(raw), "\x00 ")
		if ids[0] == "0" && ids[1] == "0" {
			masters = append(masters, title)
			continue
		}
		// Cache helpers and draining workers did not load the current
		// upstreams. Never take a configuration path from a worker.
		if title != "nginx: worker process" || ids[0] != ids[1] {
			continue
		}
		pid, pidErr := strconv.Atoi(filepath.Base(proc))
		uid, uidErr := strconv.ParseUint(ids[1], 10, 32)
		started, ok := haproxyStart(pid)
		if pidErr == nil && uidErr == nil && uid > 0 && uid < 1000 && ok {
			workers[pid], uids[uint32(uid)] = started, true
		}
	}
	return masters, workers, uids
}

// readNginxBackends reads the configuration the workers run. A file that is
// missing, malformed or open to anyone but root leaves the whole answer
// unknown: what it says could change what the rest means.
func readNginxBackends(in *nginxBackendInput, masters []string, workers map[int]time.Duration) ([]config.ProxyBackend, error) {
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
	tokens := nginxConfigMaxTokens
	directives, issues := readNginxDirectives(in, main.MainFile, &tokens)
	if len(issues) != 0 {
		return nil, errors.New(issues[0].Reason)
	}
	// A single replacement worker can start after an edit without a reload.
	for _, started := range workers {
		if !boot.Add(started).After(in.changed) {
			return nil, errNginxPending
		}
	}
	return nginxConfigBackends(directives), nil
}

// nginxLoads reports whether a master with this command line reads the main
// file CSM knows. nginx rewrites its command line into one title with the
// arguments separated by spaces.
func nginxLoads(cmdline, main string) bool {
	args := strings.FieldsFunc(cmdline, func(r rune) bool { return r == 0 || unicode.IsSpace(r) })
	if len(args) >= 3 && args[0] == "nginx:" && args[1] == "master" && args[2] == "process" {
		args = args[3:]
	}
	if len(args) == 0 || filepath.Base(args[0]) != "nginx" {
		return false
	}
	configured := false
	for i := 1; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-q":
		case strings.HasPrefix(arg, "-c"):
			path := arg[2:]
			if path == "" && i+1 < len(args) {
				i++
				path = args[i]
			}
			// Cleaning a path across a symlink can select another file.
			if configured || path != main {
				return false
			}
			configured = true
		case arg == "-g":
			// Packaged units commonly pass these global directives. A
			// command-line include would add unverified configuration.
			for i+2 < len(args) && (args[i+1] == "daemon" || args[i+1] == "master_process") && (args[i+2] == "on;" || args[i+2] == "off;") {
				i += 2
			}
		default:
			return false
		}
	}
	return true
}

// The same workers keep their parsed destinations, but permissions can
// change without a reload. Repeat the trusted path walks, including empty
// globs, before renewing exemptions or accepting new DNS answers.
type nginxConfigPaths struct {
	files, globs []string
}

func (p nginxConfigPaths) trusted(in *nginxBackendInput) bool {
	for _, path := range p.files {
		if info, err := in.Stat(path); err != nil || !info.Mode().IsRegular() {
			return false
		}
	}
	for _, pattern := range p.globs {
		matches, err := in.Glob(pattern, nginxIncludeGlob)
		if err != nil {
			return false
		}
		for _, path := range matches {
			if info, err := in.Stat(path); err != nil || !info.Mode().IsRegular() {
				return false
			}
		}
	}
	return true
}

// nginxBackendInput bounds one configuration read and records when anything
// it used last changed.
type nginxBackendInput struct {
	webConfigInput
	paths   nginxConfigPaths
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
	after, err := in.Stat(path)
	if err != nil {
		return nil, err
	}
	if in.bytes < 0 || int64(len(data)) != info.Size() || !sameFileSnapshot(info, after) {
		return nil, errors.New("nginx configuration changed during read")
	}
	in.paths.files = append(in.paths.files, path)
	return data, nil
}

// nginxConfigBackends lists the servers of every upstream block and the
// addresses proxy_pass names itself, for http and stream alike. An address
// without a port is an upstream's name or a default web port, which is never
// reported, and one with a variable is known only per request.
func nginxConfigBackends(directives []nginxDirective) []config.ProxyBackend {
	upstreams := make(map[int]bool)
	for _, d := range directives {
		if d.Block && d.Name == "upstream" && d.Module != "" && d.Module == d.Context {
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
		case d.Name == "proxy_pass" && len(d.Args) == 1 && d.Module == "http" && (d.Context == "location" || d.Context == "if" || d.Context == "limit_except"):
			address = nginxProxyAuthority(address)
		case d.Name == "proxy_pass" && len(d.Args) == 1 && d.Module == "stream" && d.Context == "server":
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
