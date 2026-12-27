//go:build linux

package daemon

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/processctx"
)

// procRootDir is the procfs mount used by the ancestry walker. A var so
// tests can point it at a synthetic tree.
var procRootDir = "/proc"

// maxAncestryDepth bounds the PPid walk. Real package-manager chains are
// short (cpio <- weak-modules <- dnf <- systemd); a cap keeps a hostile or
// corrupt PPid chain from turning event handling into an unbounded scan.
const maxAncestryDepth = 16

// Injection points for tests; defaults are the real implementations.
var (
	tmpExecPkgWindow = checks.PkgManagerRecentlyActive
	tmpExecAncestry  = ancestryEvidenceFor
	tmpExecDemote    = demoteTmpExec
)

// ancestryEvidence is what one walk of a process chain proved. Only processes
// with nothing but root between them and the writer count. The signals are kept
// apart because they are corroborated differently: a comm can be set by the
// process itself, so a package manager's needs a package transaction in the
// same window and an initramfs builder's needs live credentials, while an exe
// under a panel root cannot be faked and stands on its own.
type ancestryEvidence struct {
	packageManager   bool
	panelTool        bool
	initramfsBuilder bool
	// vanished reports that the walk stopped at a process that had already
	// exited, with no non-root or unknown credentials encountered first.
	// Read errors alone do not establish exit: see procGone.
	vanished bool
	// A cache miss says nothing about an exited writer. An observed
	// credential or identity mismatch rules out borrowing prior proof.
	cacheRejected bool
}

// procGone reports whether a procfs read failed because the process no longer
// exists. Opening a file of a process that has been reaped fails with ENOENT;
// a process that exits between the open and the read fails the read with
// ESRCH. Any other error says nothing about the process.
func procGone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

func (e ancestryEvidence) none() bool {
	return !e.packageManager && !e.panelTool && !e.initramfsBuilder
}

// procAncestryEvidence walks pid's PPid chain through procfs and reports what
// the chain proves. Any read or parse failure ends the walk with what was
// collected so far: a vanished process cannot prove provenance, so a chain
// that proved nothing leaves the alert at its original severity.
func procAncestryEvidence(pid int32, panelRoots []string) ancestryEvidence {
	return readProcAncestry(pid, panelRoots, maxAncestryDepth)
}

func readProcAncestry(pid int32, panelRoots []string, limit int) ancestryEvidence {
	var ev ancestryEvidence
	for depth := 0; depth < limit && pid > 1; depth++ {
		p, err := readProcStatus(pid, panelRoots)
		if err != nil {
			ev.vanished = procGone(err)
			return ev
		}
		// A privileged ancestor does not vouch for descendants that dropped
		// privileges: one of them may have become root on its own.
		if !p.root {
			return ev
		}
		if p.panelTool {
			ev.panelTool = true
			panelRoots = nil
		}
		ev.packageManager = ev.packageManager || isPackageManagerComm(p.comm)
		ev.initramfsBuilder = ev.initramfsBuilder || isInitramfsBuilderComm(p.comm)
		if ev.packageManager && ev.panelTool {
			return ev
		}
		// The kernel prints parent 0 for a task it is releasing while the
		// status is read. Only init and the kernel thread parent, PIDs 1
		// and 2, really have no parent.
		if p.ppid == 0 && pid > 2 {
			ev.vanished = true
			return ev
		}
		pid = p.ppid
	}
	return ev
}

type procStatus struct {
	comm, exe       string
	ppid            int32
	root, panelTool bool
}

func readProcStatus(pid int32, panelRoots []string) (p procStatus, err error) {
	dir := fmt.Sprintf("%s/%d", procRootDir, pid)
	var data []byte
	if len(panelRoots) == 0 {
		// #nosec G304 -- procfs pseudo-file under a fixed root and a numeric PID.
		data, err = os.ReadFile(dir + "/status")
	} else {
		// Pin both lookups to the same process even if the PID changes
		// hands while checking the executable.
		proc, openErr := os.OpenRoot(dir)
		if openErr != nil {
			return procStatus{}, openErr
		}
		defer func() { _ = proc.Close() }()
		p.exe, _ = proc.Readlink("exe")
		p.panelTool = trustedPanelExe(p.exe, panelRoots)
		data, err = proc.ReadFile("status")
	}
	if err != nil {
		return procStatus{}, err
	}
	status := string(data)
	p.ppid = -1
	for line := range strings.SplitSeq(status, "\n") {
		switch {
		case strings.HasPrefix(line, "Name:"):
			p.comm = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
		case strings.HasPrefix(line, "PPid:"):
			n, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "PPid:")), 10, 32)
			if err != nil {
				return procStatus{}, err
			}
			p.ppid = int32(n)
		}
	}
	p.root = processctx.StatusUIDIsRoot(status)
	return p, nil
}

// Check the path before stat because an ancestor's exe can point anywhere.
func trustedPanelExe(exe string, roots []string) bool {
	if !exeInPanelRoot(exe, roots) {
		return false
	}
	mode, uid, err := exeStat(exe)
	return err == nil && panelToolExeTrusted(exe, roots, mode, uid)
}

// panelToolRoots returns the detected panel's own tool directories. Detection
// is cached, so this is cheap enough to call per event. A var so tests can
// describe a cPanel host without one.
var panelToolRoots = func() []string { return platform.Detect().PanelToolRoots() }

// wireAncestryProvenance installs the ancestry hook the checks package uses to
// rescore sensitive-file findings. The /proc walk needs no BPF, so this runs
// on every Linux host; wireAncestryCache only adds a cache that survives
// process exit.
func wireAncestryProvenance() { checks.AncestryProvenance = ancestryProvenanceReason }

// ancestryEvidenceFor preserves cached panel and package evidence after
// process exit. Initramfs evidence requires a live root process chain;
// missing credentials leave that arm at the original severity.
func ancestryEvidenceFor(pid int32) ancestryEvidence {
	if pid <= 0 {
		return ancestryEvidence{}
	}
	roots := panelToolRoots()
	var cached ancestryEvidence
	if probe := cachedAncestryEvidence; probe != nil {
		cached = probe(uint32(pid), roots)
		if cached.panelTool {
			return cached
		}
	}
	// The cache has neither both current credentials nor a pinned parent
	// chain. Only live procfs evidence can authorize initramfs demotion.
	live := procAncestryEvidence(pid, roots)
	live.packageManager = live.packageManager || cached.packageManager
	live.vanished = live.vanished && !cached.cacheRejected
	return live
}

// cachedAncestryEvidence reads the same evidence out of the BPF processctx
// cache. Nil on hosts built or running without BPF.
var cachedAncestryEvidence func(pid uint32, panelRoots []string) ancestryEvidence

const (
	pkgAncestryReason       = "ancestor is package manager"
	panelToolAncestryReason = "ancestor is control panel maintenance"
)

// ancestryProvenanceReason names the trusted component behind pid, or "" when
// the chain proves nothing. Panel tooling is reported first: its evidence is
// an executable an unprivileged user cannot place, while a package-manager
// comm is only a name.
func ancestryProvenanceReason(pid uint32) (string, bool) {
	if pid == 0 || pid > math.MaxInt32 {
		return "", false
	}
	ev := ancestryEvidenceFor(int32(pid))
	switch {
	case ev.panelTool:
		return panelToolAncestryReason, false
	case ev.packageManager:
		return pkgAncestryReason, false
	default:
		return "", ev.vanished
	}
}

// demoteTmpExec decides whether an executable_in_tmp_realtime finding is
// demoted from Critical to Warning on what its writer's ancestry proved. The
// file must be root-owned in every case -- a non-root attacker can never
// qualify -- and then one of three provenance arms has to hold:
//
//   - the writer descends from the control panel's own tooling, proven by an
//     ancestor's executable path,
//   - or it descends from a package manager AND a package-manager log was
//     touched within the provenance window. The comm behind that arm is
//     attacker-settable, so it is never the sole gate,
//   - or its live ancestry through an initramfs builder runs entirely as root.
//
// The finding is rescored, never dropped by this decision, so the evidence
// trail survives even if the heuristic is wrong.
func demoteTmpExec(uid uint32, ev ancestryEvidence, now time.Time) (bool, string) {
	if uid != 0 {
		return false, ""
	}
	window := tmpExecPkgWindow(now)
	panelRooted := len(panelToolRoots()) > 0
	switch {
	case panelRooted && ev.panelTool:
		return true, "control panel maintenance ancestry"
	case window && ev.packageManager:
		return true, "package manager ancestry during active package window"
	case ev.initramfsBuilder:
		return true, "initramfs build ancestry"
	}
	return false, ""
}
