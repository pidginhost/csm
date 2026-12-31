package phpshield

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/processctx"
)

// FPMMaster is a running PHP-FPM supervisor and the ini scan directory
// next to its configuration. A zero start time means coverage is unknown.
// IniDir and Unit are empty for one in a container. Its directory and service
// do not belong to this host, whatever their names.
type FPMMaster struct {
	PID     int
	Config  string
	IniDir  string
	Unit    string
	Started time.Time

	procDir, rootDir os.FileInfo
	observed         time.Time // when we saw the PHP-FPM master title
}

var (
	reFPMMaster = regexp.MustCompile(`^php[0-9.]*-fpm[0-9.]*: master process `)
	reFPMExe    = regexp.MustCompile(`^php[0-9.]*-fpm[0-9.]*$`)
	reFPMUnit   = regexp.MustCompile(`^/system\.slice/((?:ea-|alt-)?php[0-9.]*(?:-php)?-fpm\.service)$`)
)

// FPMMasters returns verified supervisors. An incomplete scan may still
// identify services to restart, but cannot establish full coverage.
func FPMMasters(procRoot string) ([]FPMMaster, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	boot := fpmBootTime(procRoot)
	hostRoot, _ := os.Stat(filepath.Join(procRoot, "1/root"))
	var out []FPMMaster
	var scanErr error
	if boot.IsZero() {
		scanErr = errors.New("cannot establish boot time from procfs")
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || !e.IsDir() {
			continue
		}
		// Keep the process identity fixed even if the kernel reuses the PID.
		proc, err := os.OpenRoot(filepath.Join(procRoot, e.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil {
			var master FPMMaster
			master, err = readFPMMaster(proc, pid, boot, hostRoot)
			if errors.Is(err, os.ErrNotExist) {
				// A missing file on a live process leaves coverage unknown.
				if _, statErr := proc.Stat("stat"); errors.Is(statErr, os.ErrNotExist) {
					err = nil
				}
			}
			_ = proc.Close()
			if master.PID != 0 {
				out = append(out, master)
			}
		}
		if err != nil && !errors.Is(err, syscall.ESRCH) && scanErr == nil {
			scanErr = fmt.Errorf("inspect process %d: %w", pid, err)
		}
	}
	return out, scanErr
}

// Sample wall time first and round uptime up by one centisecond. This gives
// a lower bound on start time even for a restart just after an ini write.
func fpmBootTime(root string) time.Time {
	now := time.Now()
	data, err := os.ReadFile(filepath.Join(root, "uptime")) // #nosec G304 -- fixed file under the proc root.
	if err != nil {
		return time.Time{}
	}
	seconds, _, _ := strings.Cut(string(data), " ")
	uptime, err := time.ParseDuration(seconds + "s")
	if err != nil || uptime < 0 {
		return time.Time{}
	}
	return now.Add(-uptime - 10*time.Millisecond)
}

func readFPMMaster(proc *os.Root, pid int, boot time.Time, hostRoot os.FileInfo) (FPMMaster, error) {
	// A tenant can choose argv, including a real service's configuration.
	// Check credentials before accessing process-controlled memory.
	status, err := proc.ReadFile("status")
	if err != nil {
		return FPMMaster{}, err
	}
	var ids []string
	for line := range strings.SplitSeq(string(status), "\n") {
		if raw, ok := strings.CutPrefix(line, "Uid:"); ok {
			ids = strings.Fields(raw)
			break
		}
	}
	if len(ids) != 4 {
		return FPMMaster{}, errors.New("missing process credentials")
	}
	for _, uid := range ids {
		if uid != "0" {
			return FPMMaster{}, nil
		}
	}
	f, err := proc.Open("cmdline")
	if err != nil {
		return FPMMaster{}, err
	}
	observed := time.Now()
	cmdline, err := io.ReadAll(io.LimitReader(f, 4096))
	_ = f.Close()
	if err != nil {
		return FPMMaster{}, err
	}
	title := bytes.TrimRight(cmdline, "\x00 ")
	prefix := reFPMMaster.Find(title)
	if prefix == nil {
		return FPMMaster{}, nil
	}
	exe, err := proc.Readlink("exe")
	if err != nil {
		return FPMMaster{}, err
	}
	if !reFPMExe.MatchString(filepath.Base(strings.TrimSuffix(exe, " (deleted)"))) {
		return FPMMaster{}, nil
	}
	if hostRoot == nil {
		return FPMMaster{}, errors.New("cannot establish the root directory of init")
	}
	dir, err := proc.Stat(".")
	if err != nil {
		return FPMMaster{}, err
	}
	// The root link points outside the pinned proc directory. Verify the
	// process identity after following the link by name.
	root, err := os.Stat(filepath.Join(proc.Name(), "root"))
	if err != nil {
		return FPMMaster{}, err
	}
	current, err := os.Stat(proc.Name())
	if err != nil {
		return FPMMaster{}, err
	}
	if !os.SameFile(dir, current) {
		return FPMMaster{}, errors.New("PHP-FPM process changed during discovery")
	}
	container := !os.SameFile(hostRoot, root)
	path, left := strings.CutPrefix(string(title[len(prefix):]), "(")
	config, right := strings.CutSuffix(path, ")")
	if !left || !right || !filepath.IsAbs(config) || filepath.Clean(config) != config || strings.ContainsAny(config, "\x00\r\n") {
		if container {
			return FPMMaster{}, nil
		}
		return FPMMaster{}, errors.New("ambiguous PHP-FPM configuration path")
	}
	m := FPMMaster{PID: pid, Config: config, procDir: dir, rootDir: root, observed: observed}
	if !container {
		m.IniDir = fpmIniDir(filepath.Dir(config))
		if data, err := proc.ReadFile("cgroup"); err == nil {
			m.Unit = procUnit(data)
		}
	}
	if stat, err := proc.ReadFile("stat"); err == nil && !boot.IsZero() {
		if offset, ok := processctx.ProcStartOffset(stat); ok {
			m.Started = boot.Add(offset)
		}
	}
	return m, nil
}

// fpmIniDir returns the scan directory of the PHP-FPM configured in dir.
func fpmIniDir(dir string) string {
	if debian := filepath.Join(dir, "conf.d"); debianIniDir.MatchString(debian) {
		return debian
	}
	if root := filepath.Dir(dir); directAdminPHP.MatchString(root) {
		return filepath.Join(root, "lib/php.conf.d")
	}
	return filepath.Join(dir, "php.d")
}

// KnownIniDir reports whether the host ini checks account for this master.
// A running master can outlive the entire installation, including the scan
// directory. Never probe a filesystem path supplied by a process title.
func (m FPMMaster) KnownIniDir(written map[string]time.Time, globs []string) bool {
	if m.IniDir == "" {
		return false
	}
	if _, ok := written[m.IniDir]; ok {
		return true
	}
	for _, pattern := range globs {
		if ok, _ := filepath.Match(pattern, m.IniDir); ok {
			return true
		}
	}
	return false
}

// UncoveredFPM compares only against known scan directories, excluding
// unrelated services such as WHM.
func UncoveredFPM(masters []FPMMaster, written map[string]time.Time, globs []string) []FPMMaster {
	var out []FPMMaster
	for _, m := range masters {
		if !m.KnownIniDir(written, globs) {
			continue
		}
		if ini := written[m.IniDir]; ini.IsZero() || !m.Started.After(ini) {
			out = append(out, m)
		}
	}
	return out
}

func procUnit(cgroup []byte) string {
	var unified, pids string
	for line := range strings.SplitSeq(string(cgroup), "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) != 3 {
			continue
		}
		// On hybrid hosts only the systemd hierarchy identifies the unit.
		// Some older hosts expose the service path only through pids.
		switch {
		case fields[1] == "name=systemd":
			return fpmUnitName(fields[2])
		case fields[0] == "0" && fields[1] == "":
			unified = fields[2]
		case fields[1] == "pids":
			pids = fields[2]
		}
	}
	if unified != "" {
		return fpmUnitName(unified)
	}
	return fpmUnitName(pids)
}

func fpmUnitName(path string) string {
	if m := reFPMUnit.FindStringSubmatch(path); m != nil {
		return m[1]
	}
	return ""
}
