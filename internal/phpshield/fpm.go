package phpshield

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/processctx"
)

// FPMMaster is a running PHP-FPM master process and the ini scan directory
// next to its configuration.
type FPMMaster struct {
	PID     int
	IniDir  string
	Unit    string // systemd unit, empty when unknown
	Started time.Time
}

var reFPMMaster = regexp.MustCompile(`^php-fpm[^:]*: master process \((/[^)]+)\)`)

// FPMMasters lists the PHP-FPM masters under procRoot.
func FPMMasters(procRoot string) []FPMMaster {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	reader := processctx.NewProcReader(procRoot, 200*time.Millisecond)
	var out []FPMMaster
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		cmdline := readProcFile(filepath.Join(procRoot, e.Name(), "cmdline"))
		m := reFPMMaster.FindSubmatch(bytes.TrimRight(cmdline, "\x00 "))
		if m == nil {
			continue
		}
		started, ok := reader.ReadStartedAt(pid)
		if !ok {
			continue
		}
		out = append(out, FPMMaster{
			PID:     pid,
			IniDir:  filepath.Join(filepath.Dir(string(m[1])), "php.d"),
			Unit:    procUnit(readProcFile(filepath.Join(procRoot, e.Name(), "cgroup"))),
			Started: started,
		})
	}
	return out
}

// fpmStartSlack covers /proc's whole-second boot time.
const fpmStartSlack = 2 * time.Second

// StaleFPM returns the masters that started before the Shield ini in their
// directory was last written: they have not loaded it.
func StaleFPM(masters []FPMMaster) []FPMMaster {
	var out []FPMMaster
	for _, m := range masters {
		info, err := os.Stat(filepath.Join(m.IniDir, IniName))
		if err == nil && info.ModTime().After(m.Started.Add(fpmStartSlack)) {
			out = append(out, m)
		}
	}
	return out
}

func readProcFile(path string) []byte {
	f, err := os.Open(path) // #nosec G304 -- a fixed file under the proc root.
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	data, _ := io.ReadAll(io.LimitReader(f, 4096))
	return data
}

// procUnit returns the systemd service named in a /proc/<pid>/cgroup file.
func procUnit(cgroup []byte) string {
	for _, line := range strings.Split(string(cgroup), "\n") {
		path := line[strings.LastIndexByte(line, ':')+1:]
		if unit := filepath.Base(path); strings.HasSuffix(unit, ".service") {
			return unit
		}
	}
	return ""
}
