//go:build linux

package daemon

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/contenttype"
	"github.com/pidginhost/csm/internal/metrics"
	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/phar"
	"github.com/pidginhost/csm/internal/queuehealth"
	"github.com/pidginhost/csm/internal/safepath"
	"github.com/pidginhost/csm/internal/signatures"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/wpcheck"
	"github.com/pidginhost/csm/internal/yara"
)

// fanotify constants (not all in Go stdlib)
const (
	FAN_MARK_ADD = 0x00000001
	// FAN_MARK_MOUNT covers a single vfsmount. FAN_MARK_FILESYSTEM marks the
	// whole superblock, so a write that reaches the same inode through a bind
	// mount is reported too. EL8 backported the flag into 4.18, which is what
	// CloudLinux 8 runs, so cages are reachable on production kernels.
	FAN_MARK_MOUNT      = 0x00000010
	FAN_MARK_FILESYSTEM = 0x00000100
	FAN_CLOSE_WRITE     = 0x00000008
	FAN_CLASS_NOTIF     = 0x00000000
	FAN_CLOEXEC         = 0x00000001
	FAN_NONBLOCK        = 0x00000002
)

// markFunc is the fanotify_mark syscall, passed in so the ladder can be
// exercised without a kernel and without a mutable package-level seam that
// concurrent tests would race on.
type markFunc func(fd int, flags uint, mask uint64, dirFd int, path string) error

// markScope records how widely a watch root ended up being marked.
type markScope int

const (
	markScopeNone markScope = iota
	markScopeFilesystem
	markScopeMount
)

func (s markScope) String() string {
	switch s {
	case markScopeFilesystem:
		return "filesystem"
	case markScopeMount:
		return "mount"
	default:
		return "none"
	}
}

// markWatchRoot watches path, preferring a filesystem-scoped mark.
//
// A mount-scoped mark sees only the vfsmount it was added to. Every CloudLinux
// CageFS account reaches its files through a bind mount of the same superblock,
// so writes inside a cage produced no event at all and the realtime scanner was
// blind for precisely the accounts most likely to be compromised. Marking the
// superblock covers every mount of it.
//
// Kernels without FAN_MARK_FILESYSTEM fall back to the mount mark. Close
// after write is the only event: FAN_CREATE needs an FID-reporting group,
// which this one is not, so a mask carrying it is always rejected.
func markWatchRoot(fd int, path string, mark markFunc) (markScope, error) {
	var lastErr error
	for _, attempt := range []struct {
		scope markScope
		flags uint
	}{
		{markScopeFilesystem, FAN_MARK_ADD | FAN_MARK_FILESYSTEM},
		{markScopeMount, FAN_MARK_ADD | FAN_MARK_MOUNT},
	} {
		if err := mark(fd, attempt.flags, FAN_CLOSE_WRITE, -1, path); err != nil {
			lastErr = err
			continue
		}
		return attempt.scope, nil
	}
	return markScopeNone, lastErr
}

// watchRootMark records what a watch root ended up being watched by. coveredBy
// names the root whose filesystem-scoped mark covers this one. A later
// filesystem mark can also cover an earlier mount mark.
type watchRootMark struct {
	path      string
	scope     markScope
	device    uint64
	coveredBy string
	// rootFS records that this root sits on the same filesystem as /, so a
	// filesystem-scoped mark on it raises an event for every write on the
	// machine. That is device identity, not an inference about containment.
	rootFS     bool
	discovered bool
}

// devStatFunc reports the device a path lives on. Injected so the mark ladder
// can be exercised without a filesystem laid out like a production host.
type devStatFunc func(path string) (uint64, error)

func statDevice(path string) (uint64, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Dev), nil // #nosec G115 -- device ids are non-negative on Linux
}

// markWatchRoots skips roots covered by a successful filesystem mark, never
// by a mount mark. The returned error includes partial failures so startup can
// report unwatched roots while continuing with the marks that succeeded.
func markWatchRoots(fd int, roots []string, mark markFunc, statDev devStatFunc) ([]watchRootMark, error) {
	return markMonitorRoots(fd, roots, mark, statDev, nil)
}

func markMonitorRoots(fd int, roots []string, mark markFunc, statDev devStatFunc, sites map[string]checks.SiteRoot) ([]watchRootMark, error) {
	var marks []watchRootMark
	covering := make(map[uint64]string)
	var failures []error
	rootDevice, rootErr := statDev("/")
	for _, path := range roots {
		site, discovered := sites[path]
		m := watchRootMark{path: path, discovered: discovered}
		var err error
		if discovered {
			m.device = site.Dev
			m.coveredBy = covering[m.device]
			m.scope, err = markDiscoveredSite(fd, site, mark, m.coveredBy != "")
		} else {
			m.device, err = statDev(path)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					failures = append(failures, fmt.Errorf("cannot inspect watch root %s: %w", path, err))
				}
				continue
			}
			m.coveredBy = covering[m.device]
			if m.coveredBy != "" {
				m.scope = markScopeFilesystem
			} else {
				m.scope, err = markWatchRoot(fd, path, mark)
			}
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("cannot watch %s: %w", path, err))
			continue
		}
		if m.scope == markScopeFilesystem && m.coveredBy == "" {
			covering[m.device] = path
		}
		m.rootFS = rootErr == nil && m.device == rootDevice
		marks = append(marks, m)
	}
	// A later filesystem mark makes an earlier mount-only warning obsolete.
	for i := range marks {
		if owner, covered := covering[marks[i].device]; covered && owner != marks[i].path {
			marks[i].scope = markScopeFilesystem
			marks[i].coveredBy = owner
		}
	}
	if len(marks) == 0 && len(failures) == 0 {
		failures = append(failures, fmt.Errorf("no watch root exists"))
	}
	return marks, errors.Join(failures...)
}

// EventStats reports completed admission decisions for delivered file events.
type EventStats struct {
	Received int64
	Admitted int64
	Dropped  int64
	// PlacementUnverified counts placement reports dropped because the path
	// never opened as the reported file or directory. They reach no
	// admission decision.
	PlacementUnverified int64
	// PlacementSkipped counts placed files not analysed again because the
	// same version was analysed recently under the same conditions.
	PlacementSkipped int64
}

// Filtered counts events rejected before queue admission, including events
// whose file descriptor could not be resolved to a path.
func (s EventStats) Filtered() int64 { return s.Received - s.Admitted - s.Dropped }

// EventStats returns a coherent snapshot. In-progress admission decisions are
// published with their outcome so they cannot appear as filtered events.
func (fm *FileMonitor) EventStats() EventStats {
	fm.eventStatsMu.Lock()
	defer fm.eventStatsMu.Unlock()
	stats := fm.eventStats
	stats.PlacementUnverified = fm.placementUnverified.Load()
	stats.PlacementSkipped = fm.placementSkipped.Load()
	return stats
}

func (fm *FileMonitor) recordEvent(admitted, dropped bool) {
	fm.eventStatsMu.Lock()
	defer fm.eventStatsMu.Unlock()
	fm.eventStats.Received++
	if fanotifyEventsTotal != nil {
		fanotifyEventsTotal.Inc()
	}
	if admitted {
		fm.eventStats.Admitted++
		if fanotifyEventsAdmittedTotal != nil {
			fanotifyEventsAdmittedTotal.Inc()
		}
	}
	if dropped {
		fm.eventStats.Dropped++
		if fanotifyDroppedTotal != nil {
			fanotifyDroppedTotal.Inc()
		}
	}
}

// watchScopeShown bounds the watch roots the startup line spells out.
const watchScopeShown = 5

// WatchScopeSummary describes what the monitor actually watches.
func (fm *FileMonitor) WatchScopeSummary() string {
	if hidden := len(fm.watchRoots) - watchScopeShown; hidden > 0 {
		return fmt.Sprintf("%s and %d more (%d roots in total)", watchScopeSummary(fm.watchRoots[:watchScopeShown]), hidden, len(fm.watchRoots))
	}
	return watchScopeSummary(fm.watchRoots)
}

// A mount point does not establish filesystem containment: symlinks and bind
// mounts can name a subtree of the same superblock. Describe the scope itself
// instead of inferring a boundary by comparing a root's device to its parent's.
func watchScopeSummary(marks []watchRootMark) string {
	parts := make([]string, 0, len(marks))
	for _, m := range marks {
		if m.coveredBy != "" {
			parts = append(parts, fmt.Sprintf("%s (covered by %s)", siteLogText(checks.EscapeSiteText(m.path)), siteLogText(checks.EscapeSiteText(m.coveredBy))))
			continue
		}
		coverage := "whole filesystem, including all bind mounts"
		if m.scope == markScopeMount {
			coverage = "whole containing mount, excluding other bind mounts"
		}
		if m.rootFS {
			coverage += ", same filesystem as /"
		}
		parts = append(parts, fmt.Sprintf("%s (%s scope, device %d: %s)", siteLogText(checks.EscapeSiteText(m.path)), m.scope, m.device, coverage))
	}
	return strings.Join(parts, ", ")
}

// fanotifyEventMetadata is the header for each fanotify event.
type fanotifyEventMetadata struct {
	EventLen    uint32
	Vers        uint8
	Reserved    uint8
	MetadataLen uint16
	Mask        uint64
	Fd          int32
	Pid         int32
}

const metadataSize = int(unsafe.Sizeof(fanotifyEventMetadata{}))

const htaccessRealtimeMaxBytes = 1 << 20

// M1 - webshells map at package level (avoid per-call allocation)
var knownWebshells = map[string]bool{
	"h4x0r.php": true, "c99.php": true, "r57.php": true,
	"wso.php": true, "alfa.php": true, "b374k.php": true,
	"shell.php": true, "cmd.php": true, "backdoor.php": true,
	"webshell.php": true,
}

// M3 - WordPress path stat cache with TTL
type wpPathCacheEntry struct {
	exists bool
	ts     time.Time
}

var wpPathStatCache sync.Map // key: path string → value: wpPathCacheEntry

const wpPathCacheTTL = 5 * time.Minute

// alertDedupTTL is the cooldown period for duplicate alerts on the same
// check+filepath combination. Prevents alert storms from rapid writes.
const alertDedupTTL = 30 * time.Second

// FileMonitor watches mount points for file creation/modification using fanotify.
type FileMonitor struct {
	fd      int
	cfg     *config.Config
	alertCh chan<- alert.Finding

	// panicMu / lastPanicAt rate-limit the realtime_scanner_panic finding
	// raised when an analyzer panics on one event (see analyzeFileSafe).
	panicMu           sync.Mutex
	lastPanicAt       time.Time
	analyzerCh        chan fileEvent
	queueHealthOnce   sync.Once
	analyzerHealth    *queuehealth.Tracker
	reconcileHealth   *queuehealth.Tracker
	kernelQueueHealth *queuehealth.Tracker
	kernelQueue       *notificationQueue

	// siteRoots names the site of a finding's file, as evidence only.
	siteRoots checks.MonitorRoots

	// Publish each completed decision atomically with its lifetime totals.
	// The minute overflow alert drains droppedEvents independently.
	eventStatsMu  sync.Mutex
	eventStats    EventStats
	droppedEvents int64
	droppedAlerts int64
	// placementUnverified and placementSkipped are published through
	// EventStats; the process-wide metrics count the same events.
	placementUnverified atomic.Int64
	placementSkipped    atomic.Int64
	// recent is nil unless a placement backend runs: nothing else reads it,
	// and keeping it costs a read and hash per analysis.
	recent *recentAnalyses
	// placementCreates holds the running fanotify placement backend's
	// creates until their own close-write settles them; nil otherwise.
	placementCreates atomic.Pointer[createSettler]

	// queueOverflows counts FAN_Q_OVERFLOW events: the kernel notification
	// queue filled and events were dropped before userspace ever saw them.
	// Distinct from droppedEvents (analyzer-queue backpressure in userspace)
	// because a kernel overflow carries no fd, so the affected files are
	// unknown and cannot be reconciled by path.
	queueOverflows int64

	// overflowReportMu rate-limits the operator-facing kernel-overflow finding
	// so a sustained storm does not flood the alert channel.
	overflowReportMu   sync.Mutex
	lastOverflowReport time.Time
	yaraErrorReportMu  sync.Mutex
	lastYARAError      time.Time

	// C4 - pipe for epoll stop signaling
	pipeFds    [2]int // [0]=read, [1]=write
	pipeClosed int32  // atomic flag: 1 = pipe fds closed by drainAndClose

	// drainDeadline is the unix-nano instant after which analyzer workers
	// stop scanning queued events and only release them. Zero until the
	// shutdown drain arms it.
	drainDeadline atomic.Int64

	// C2 - sync.Once for safe Stop
	stopOnce  sync.Once
	drainOnce sync.Once
	stopCh    chan struct{} // internal stop channel
	wg        sync.WaitGroup

	// Delivered alerts use "check:filepath". Pending alerts reserve the
	// same key at their own severity until delivery finishes.
	alertDedup sync.Map
	muted      mutedFiles

	// tmpVouches holds the temp work directories a proven writer wrote into.
	tmpVouches tmpVouches

	// accountRootPatterns and docRootPatterns describe where accounts and their
	// document roots live on this platform. The realtime detectors used to
	// hardcode /home and /public_html, which made every one of them dead on
	// Plesk and DirectAdmin and on cPanel accounts outside /home.
	accountRootPatterns []string
	docRootPatterns     webRootSet
	legacyPublicHTML    bool
	// webRootPatterns is the immutable PHP configuration root set captured at
	// startup from account_roots and platform discovery.
	webRootPatterns webRootSet

	// watchRoots records what each watch root ended up watching, including
	// roots an earlier filesystem-scoped mark already covers.
	watchRoots []watchRootMark

	// WordPress checksum verifier: skips detection on unmodified core and
	// plugin files and judges staged update packages file by file.
	wpCache wpVerifier
	// wpPending holds staged package files whose checksums are still being
	// fetched; stagedPackageLoop resolves them once a second.
	wpPending     *stagedPackageQueue
	wpPendingInit sync.Once

	// Drop-recovery reconcile: directories that had fanotify events dropped
	// because the analyzer queue was full. The overflow reporter schedules
	// bounded passes over interesting files within the original recovery
	// window so bulk filesystem operations (unzip, backup restore)
	// do not blind detection to actual threats landing in the storm.
	reconcileMu   sync.Mutex
	reconcileDirs map[string]reconcileDirectory

	// reconcileSig is a buffered cap-1 channel that lets sendEvent's drop
	// branch nudge overflowReporter to run reconcileDrops out of cycle
	// when sustained drops cross eagerReconcileDropThreshold. The cap-1
	// shape collapses multiple triggers in the same window into one and
	// keeps sendEvent non-blocking on the event-loop hot path.
	reconcileSig chan struct{}

	// reconcileRunning is set while a recovery pass is in flight, and
	// reconcileLastPass is the unix-nano instant the last one ended. Passes
	// are single-flight and rate-limited: recovery that keeps up with a
	// storm's trigger rate feeds the storm.
	reconcileRunning  atomic.Bool
	reconcileLastPass atomic.Int64

	// Directories renamed or linked into a watched tree wait here for the
	// bounded walk that checks the files inside them. placedDirSig wakes
	// the walk worker; placedDirWG lets shutdown join it before closing the
	// analyzer queue it feeds.
	placedDirMu     sync.Mutex
	placedDirs      []placedDir
	placedDirSig    chan struct{}
	placedDirWG     sync.WaitGroup
	placedDirHealth *queuehealth.Tracker

	// placementWG joins the placement backend, whose workers admit into
	// analyzerCh, before shutdown closes that channel.
	placementWG sync.WaitGroup

	// metricsOnce guards one-time registration of the fanotify-scoped
	// Prometheus metrics. Each FileMonitor registers its own hooks when
	// it first starts; subsequent calls are a no-op.
	metricsOnce sync.Once

	// dropper drives the self-deleting-dropper detector: candidates are
	// admitted from the analyzer path and probed for deletion after a TTL by
	// dropperProbeLoop. nil when thresholds.dropper_detection is off.
	dropper *dropperEngine
	// dropperDocroots indexes the web document roots the admission gate
	// matches paths against, refreshed on the probe loop's cadence so
	// account add/remove is picked up without a restart.
	dropperDocroots atomic.Pointer[checks.DocrootIndex]
	// dropperQuarantines records exact snapshots of files CSM moved out of
	// their original paths, so the later absence probe does not misclassify
	// CSM's own remediation as attacker self-deletion.
	dropperQuarantines *dropperQuarantineLedger
	// dropperOverflowReported is the last cumulative tracker-overflow count
	// surfaced to the operator. Only the probe goroutine accesses it.
	dropperOverflowReported   uint64
	lastDropperOverflowReport time.Time
	// dropperHandlerCache shares immutable inherited .htaccess PHP mappings
	// across analyzer events. The generation changes as soon as a .htaccess
	// event reaches the reader, invalidating every inherited snapshot.
	dropperHandlerMu         sync.Mutex
	dropperHandlerCache      map[string]dropperPHPHandlerCacheEntry
	dropperHandlerGeneration uint64
}

const (
	// reconcileDirCap bounds the dirty-region tracker fed by sendEvent's
	// drop branch. A 2026-04-28 cpanel package restore overflowed the
	// previous 64-entry cap inside seconds (every wp-content subdir was
	// a distinct parent), evicting older dirs before reconcileDrops ran.
	// 1024 entries fits typical cpanel restore bursts while bounding the
	// retained paths, scan cursors and queue tickets.
	reconcileDirCap = 1024

	// reconcileWindow scopes which files reconcileDrops will rescan: only
	// files changed within this window of the first pass. The cutoff stays
	// fixed across retries. Sized just over
	// the minute tick so a drop near the start of a tick is still picked
	// up by the reconcile that runs at tick end.
	reconcileWindow = 70 * time.Second

	// reconcileBudget bounds one recovery pass. The pass reads whole
	// directories and scans their recent files inline, outside the analyzer
	// pool's backpressure, so an unbounded pass competes with the very
	// workers whose backlog caused the drops.
	reconcileBudget = 10 * time.Second

	// reconcileMinInterval is the shortest gap between recovery passes. The
	// eager trigger fires once per few hundred drops, which during a
	// sustained storm meant a pass every few seconds: recovery rescanned
	// files that were still being written, spent CPU the analyzers needed,
	// and produced the next round of drops.
	reconcileMinInterval = 30 * time.Second

	// analyzerChBufferSize sizes the channel feeding the analyzer pool.
	// A cpanel package restore in production observed ~4189 events in a
	// few seconds; a 16 KiB buffer absorbs that burst plus headroom
	// without ever overflowing. Memory cost is bounded (fileEvent is a
	// path string + fd + pid, ~40 bytes each, so <1 MiB at full buffer).
	analyzerChBufferSize = 16384

	// analyzerDrainBudget bounds how long the analyzer pool keeps scanning
	// queued events after shutdown starts. The queue is deep on purpose, so
	// a host that is saturated at SIGTERM has thousands of events left; the
	// unit gives the daemon 90 seconds in total, and draining that backlog
	// to completion spent all of it and ended in SIGKILL.
	analyzerDrainBudget = 15 * time.Second

	// eagerReconcileDropThreshold triggers an out-of-cycle reconcile
	// when sustained drops cross this count within a single minute tick.
	// Without this, drops happening just after a tick wait the full
	// interval before reconcileDrops walks them - long enough for the
	// reconcileWindow to expire on the earliest dropped files.
	eagerReconcileDropThreshold = 500
)

// Package-level Prometheus metrics for fanotify. Instantiated once per
// process; one FileMonitor per daemon instance reuses them.
var (
	fanotifyEventsTotal         *metrics.Counter
	fanotifyEventsAdmittedTotal *metrics.Counter
	fanotifyDroppedTotal        *metrics.Counter
	fanotifyKernelOverflowTotal *metrics.Counter
	fanotifyPlacementUnverified *metrics.Counter
	fanotifyPlacementSkipped    *metrics.Counter
	fanotifyReconcileDur        *metrics.Histogram
	contentScanTruncated        *metrics.CounterVec
)

// registerFanotifyMetrics is called once per FileMonitor via
// fm.metricsOnce. Safe to call multiple times at the FileMonitor
// layer; the package-level sync.Once guards the actual registrations.
var fanotifyMetricsInit sync.Once

func (fm *FileMonitor) registerMetrics() {
	fm.metricsOnce.Do(func() {
		fanotifyMetricsInit.Do(func() {
			fanotifyEventsTotal = metrics.NewCounter(
				"csm_fanotify_events_total",
				"Delivered fanotify file events with completed admission decisions, including events rejected before analysis. Excludes kernel queue overflow notifications, which have their own counter.",
			)
			metrics.MustRegister("csm_fanotify_events_total", fanotifyEventsTotal)

			fanotifyEventsAdmittedTotal = metrics.NewCounter(
				"csm_fanotify_events_admitted_total",
				"Fanotify file events queued for analysis, including dropper tracking. Subtract this and csm_fanotify_events_dropped_total from csm_fanotify_events_total to count events rejected before queue admission.",
			)
			metrics.MustRegister("csm_fanotify_events_admitted_total", fanotifyEventsAdmittedTotal)

			fanotifyDroppedTotal = metrics.NewCounter(
				"csm_fanotify_events_dropped_total",
				"Fanotify events dropped because the analyzer queue was full. Sustained growth indicates an event storm (bulk unzip, backup restore) or an attack producing more file activity than the scanner can analyse; the reconcile pass still rescans affected directories, so dropped events do not vanish from detection, they arrive delayed.",
			)
			metrics.MustRegister("csm_fanotify_events_dropped_total", fanotifyDroppedTotal)

			fanotifyKernelOverflowTotal = metrics.NewCounter(
				"csm_fanotify_kernel_queue_overflow_total",
				"FAN_Q_OVERFLOW events: the kernel fanotify notification queue filled and dropped events before userspace read them. Unlike analyzer-queue drops these carry no fd, so the affected files are unknown; the next scheduled deep scan is the backstop. Sustained growth means a storm (bulk unzip, backup restore) or an attack producing more file activity than the reader can drain.",
			)
			metrics.MustRegister("csm_fanotify_kernel_queue_overflow_total", fanotifyKernelOverflowTotal)

			fanotifyPlacementUnverified = metrics.NewCounter(
				"csm_fanotify_placement_unverified_total",
				"Files and directories renamed, hard-linked or created into watched trees that did not open as the file the placement backend reported, so they reached no admission decision. A file replaced again right after it was placed lands here; sustained growth means placements are being raced.",
			)
			metrics.MustRegister("csm_fanotify_placement_unverified_total", fanotifyPlacementUnverified)

			fanotifyPlacementSkipped = metrics.NewCounter(
				"csm_fanotify_placement_skipped_total",
				"Files placed into watched trees and not analysed again because the same version was analysed recently under the same conditions, such as an atomic save renamed to its final name.",
			)
			metrics.MustRegister("csm_fanotify_placement_skipped_total", fanotifyPlacementSkipped)

			fanotifyReconcileDur = metrics.NewHistogram(
				"csm_fanotify_reconcile_latency_seconds",
				"How long the post-overflow reconcile pass takes to walk drop-affected directories and rescan recent files. Buckets sized for the observed range; alert if p99 crosses tens of seconds (reconcile is stealing CPU from real-time analysis).",
				[]float64{0.01, 0.05, 0.1, 0.5, 1, 5, 10, 30, 60},
			)
			metrics.MustRegister("csm_fanotify_reconcile_latency_seconds", fanotifyReconcileDur)

			metrics.RegisterGaugeFunc(
				"csm_fanotify_queue_depth",
				"Current number of queued fanotify events waiting for the analyzer pool. Capacity is 4000; queue approaching that cap means drops are imminent.",
				func() float64 {
					if fm == nil || fm.analyzerCh == nil {
						return 0
					}
					return float64(len(fm.analyzerCh))
				},
			)

			contentScanTruncated = metrics.NewCounterVec(
				"csm_realtime_content_scan_truncated_total",
				"Real-time fanotify content checks whose file was larger than the main read window, so the full-rule pass saw only the leading window. Labels: check (php_check, crontab, htaccess, user_ini, html_phishing, cgi_backdoor).",
				[]string{"check"},
			)
			metrics.MustRegister("csm_realtime_content_scan_truncated_total", contentScanTruncated)
		})
	})
}

// recordReadTruncation increments csm_realtime_content_scan_truncated_total
// when the file behind fd is larger than maxBytes. Cheap fstat per scan.
// No-op if the counter has not been registered (test setups that skip
// registerMetrics).
func recordReadTruncation(fd int, maxBytes int, check string) {
	if contentScanTruncated == nil {
		return
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return
	}
	if st.Size > int64(maxBytes) {
		contentScanTruncated.With(check).Inc()
	}
}

type fileEvent struct {
	queueTicket   queuehealth.Ticket
	path          string
	fd            int
	pid           int32
	mask          uint64
	dropperOnly   bool
	dropperRoots  *checks.DocrootIndex
	phpExecutable bool
	// at is when the event was read, the latest moment the writer is known
	// to have existed under its PID.
	at          time.Time
	writerChain []int
	// writerOrigin names how the writer came to run, read with writerChain.
	writerOrigin string
	// tmpAncestry is what the writer's process chain proved when the event
	// was admitted, for a root-owned file under a temp root. Nil when no
	// capture ran.
	tmpAncestry *ancestryEvidence
	// Remember rejected captures too: later ownership changes must not trigger a new walk.
	tmpCaptured bool
	tmpStat     *unix.Stat_t
	// cacheable is set only by a completed clean content scan. Other
	// detector paths may depend on state outside the placement cache key.
	cacheable *bool
}

func (fm *FileMonitor) currentCfg() *config.Config {
	if cfg := config.Active(); cfg != nil {
		return cfg
	}
	if fm == nil {
		return nil
	}
	return fm.cfg
}

// NewFileMonitor creates a fanotify-based file monitor.
// Returns error if the kernel doesn't support the required features.
func NewFileMonitor(cfg *config.Config, alertCh chan<- alert.Finding) (*FileMonitor, error) {
	// H1 - use golang.org/x/sys/unix for fanotify_init
	fd, err := unix.FanotifyInit(FAN_CLASS_NOTIF|FAN_CLOEXEC|FAN_NONBLOCK, unix.O_RDONLY)
	if err != nil {
		return nil, fmt.Errorf("fanotify_init: %w (kernel may not support fanotify)", err)
	}

	// Mark mount points; M2 - track successful mounts. One discovery
	// supplies both pattern sets and the marks.
	roots := checks.CaptureMonitorRoots(cfg)
	mountPaths := fanotifyMountPaths(roots.PHP)
	marks, markErr := markMonitorRoots(fd, mountPaths, unix.FanotifyMark, statDevice, roots.Sites)
	if len(marks) == 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("no mount points could be watched (tried %v): %w", mountPaths, markErr)
	}
	if markErr != nil {
		fmt.Fprintf(os.Stderr, "[%s] Warning: %v\n", ts(), markErr)
	}
	var mountScoped []string
	for _, m := range marks {
		if m.coveredBy == "" && m.scope == markScopeMount {
			mountScoped = append(mountScoped, m.path)
		}
	}
	if len(mountScoped) > 0 {
		// Worth saying out loud: on these roots a write that arrives through a
		// bind mount (a CageFS cage) raises no event, and only the rolling
		// content scan will meet it.
		fmt.Fprintf(os.Stderr, "[%s] Warning: watching %v per-mount only; writes through bind mounts on them are not seen in real time\n",
			ts(), mountScoped)
	}

	// Directory-scoped watch on /var/spool/cron so any user crontab write
	// reaches analyzeFile in real time. Best-effort: cron may live under a
	// different path on non-cPanel hosts (the platform layer normalises),
	// and we'd rather lose the realtime crontab signal than fail daemon
	// startup. The polled CheckCrontabs run still covers this case via
	// the next scheduled scan. Mask matches spoolwatch.go (the proven
	// production pattern for directory-scoped marks): FAN_CLOSE_WRITE
	// alone catches both new and modified crontabs, since the close
	// after O_CREAT|O_WRONLY|... fires the close-write event.
	if _, statErr := os.Stat(cronSpoolDir()); statErr == nil {
		if err := unix.FanotifyMark(fd, FAN_MARK_ADD,
			FAN_CLOSE_WRITE|FAN_EVENT_ON_CHILD, -1, cronSpoolDir()); err != nil {
			fmt.Fprintf(os.Stderr, "[%s] Warning: cannot watch %s: %v\n", ts(), cronSpoolDir(), err)
		}
	}

	// C4 - create pipe for epoll stop signaling
	var pipeFds [2]int
	if err := unix.Pipe2(pipeFds[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("pipe2: %w", err)
	}

	// Admission must match the roots the marks were placed from.
	fm := newFileMonitorCoreWithRoots(cfg, alertCh, roots)
	fm.fd = fd
	fm.watchRoots = marks
	fm.pipeFds = pipeFds
	return fm, nil
}

// newFileMonitorCore builds the monitor state the analyzer needs, without the
// fanotify descriptor, its watch roots or the stop pipe.
func newFileMonitorCore(cfg *config.Config, alertCh chan<- alert.Finding) *FileMonitor {
	roots := checks.CaptureMonitorRoots(cfg)
	return newFileMonitorCoreWithRoots(cfg, alertCh, roots)
}

// newFileMonitorCoreWithRoots takes the root patterns captured for the marks.
func newFileMonitorCoreWithRoots(cfg *config.Config, alertCh chan<- alert.Finding, roots checks.MonitorRoots) *FileMonitor {
	fm := &FileMonitor{
		// -1, not 0: a monitor built without fanotify must never close fd 0.
		fd:                  -1,
		pipeFds:             [2]int{-1, -1},
		cfg:                 cfg,
		alertCh:             alertCh,
		analyzerCh:          make(chan fileEvent, analyzerChBufferSize),
		stopCh:              make(chan struct{}),
		reconcileDirs:       make(map[string]reconcileDirectory),
		reconcileSig:        make(chan struct{}, 1),
		placedDirSig:        make(chan struct{}, 1),
		webRootPatterns:     newWebRootSet(roots.PHP),
		accountRootPatterns: checks.AccountHomePatterns(),
		docRootPatterns:     newWebRootSet(roots.Documents),
		legacyPublicHTML:    roots.LegacyPublicHTML,
	}

	wpCache := wpcheck.NewCache(cfg.StatePath)
	wpCache.SetStopCh(fm.stopCh)
	fm.wpCache = wpCache
	// File responses tell a planted file from a shipped one by these lists.
	checks.SetPackageListing(wpCache.PackageListing)
	checks.SetStockFileVerdict(wpCache.VerifyScanned)
	fm.wpPending = newStagedPackageQueue(stagedPackageQueueMax)

	fm.siteRoots = roots
	fm.dropperDocroots.Store(roots.Dropper)
	fm.initDropperDetector(cfg)

	return fm
}

func fanotifyMountPaths(webRootPatterns []string) []string {
	paths := []string{"/home", "/tmp", "/dev/shm", "/var/tmp"}
	seen := make(map[string]struct{}, len(paths)+len(webRootPatterns))
	for _, path := range paths {
		seen[path] = struct{}{}
	}
	for _, pattern := range webRootPatterns {
		anchor := fanotifyMountAnchor(pattern)
		if anchor == "" {
			continue
		}
		if _, exists := seen[anchor]; exists {
			continue
		}
		seen[anchor] = struct{}{}
		paths = append(paths, anchor)
	}
	return paths
}

func fanotifyMountAnchor(pattern string) string {
	if strings.TrimSpace(pattern) == "" {
		return ""
	}
	clean := filepath.Clean(pattern)
	if !filepath.IsAbs(clean) {
		return ""
	}
	// An escaped glob character in a site name stays part of its path.
	prefix, meta := globPrefix(clean)
	if !meta {
		return prefix
	}
	if strings.HasSuffix(prefix, string(filepath.Separator)) {
		return filepath.Clean(prefix)
	}
	return filepath.Dir(prefix)
}

const (
	// minAnalyzerWorkers keeps one write from stalling every other event
	// while it is scanned, without putting four content scans on a host that
	// has two cores to serve requests with.
	minAnalyzerWorkers = 2

	// maxAnalyzerWorkers caps the pool on large hosts: past this the workers
	// contend on disk rather than finishing sooner.
	maxAnalyzerWorkers = 16
)

// analyzerWorkerCount sizes the analyzer pool from the host's core count.
func analyzerWorkerCount(cpus int) int {
	if cpus < minAnalyzerWorkers {
		return minAnalyzerWorkers
	}
	if cpus > maxAnalyzerWorkers {
		return maxAnalyzerWorkers
	}
	return cpus
}

// Run starts the file monitor event loop and analyzer workers.
func (fm *FileMonitor) Run(stopCh <-chan struct{}) {
	numWorkers := analyzerWorkerCount(runtime.NumCPU())

	for i := 0; i < numWorkers; i++ {
		fm.wg.Add(1)
		obs.Go("fanotify-analyzer", fm.analyzerWorker)
	}

	// Start overflow reporter
	fm.wg.Add(1)
	obs.Go("fanotify-overflow", fm.overflowReporter)

	fm.wg.Add(1)
	obs.Go("fanotify-rewrites", fm.mutedFileLoop)

	// Resolve staged WordPress package files once their checksums land.
	fm.wg.Add(1)
	obs.Go("fanotify-wp-package", fm.stagedPackageLoop)

	// Walk directories placed into watched trees.
	fm.placedDirWG.Add(1)
	obs.Go("placement-dir-walk", fm.placedDirLoop)

	// Start the self-deleting-dropper probe loop when the detector is enabled.
	if fm.dropper != nil {
		fm.wg.Add(2)
		obs.Go("fanotify-dropper", fm.dropperProbeLoop)
		obs.Go("fanotify-dropper-roots", func() {
			defer fm.wg.Done()
			refreshDocrootsUntil(fm.stopCh, fm.refreshDropperDocroots)
		})
	}

	// C4 - create epoll instance, watch fanotify fd + pipe read end
	epfd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] epoll_create1 failed: %v, falling back to poll loop\n", ts(), err)
		fm.runPollFallback(stopCh)
		return
	}
	defer func() { _ = unix.Close(epfd) }()

	// Add fanotify fd to epoll
	if err := unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, fm.fd, &unix.EpollEvent{
		Events: unix.EPOLLIN,
		// #nosec G115 -- POSIX fd fits in int32 (rlimit caps fds at ~1024).
		Fd: int32(fm.fd),
	}); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] epoll_ctl(fanotify): %v\n", ts(), err)
		fm.runPollFallback(stopCh)
		return
	}

	// Add pipe read end to epoll (for stop signaling)
	if err := unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, fm.pipeFds[0], &unix.EpollEvent{
		Events: unix.EPOLLIN,
		// #nosec G115 -- POSIX fd fits in int32.
		Fd: int32(fm.pipeFds[0]),
	}); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] epoll_ctl(pipe): %v\n", ts(), err)
		fm.runPollFallback(stopCh)
		return
	}

	// Forward external stopCh to our internal mechanism
	obs.SafeGo("fanotify-stop-forward", func() {
		select {
		case <-stopCh:
			fm.Stop()
		case <-fm.stopCh:
		}
	})

	buf := make([]byte, 4096*24) // Large buffer for event batches
	events := make([]unix.EpollEvent, 4)

	for {
		n, err := unix.EpollWait(epfd, events, 500) // 500ms timeout
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			// Check if we've been stopped
			select {
			case <-fm.stopCh:
				fm.drainAndClose()
				return
			default:
			}
			fmt.Fprintf(os.Stderr, "[%s] epoll_wait error: %v\n", ts(), err)
			time.Sleep(1 * time.Second)
			continue
		}

		// Check for stop first
		select {
		case <-fm.stopCh:
			fm.drainAndClose()
			return
		default:
		}

		for i := 0; i < n; i++ {
			// #nosec G115 -- POSIX fd fits in int32; comparing against epoll event fd.
			if events[i].Fd == int32(fm.pipeFds[0]) {
				// Stop signal received via pipe
				fm.drainAndClose()
				return
			}

			// #nosec G115 -- POSIX fd fits in int32.
			if events[i].Fd == int32(fm.fd) {
				// fanotify events ready — single read per epoll wake
				fm.initQueueHealth()
				_, readErr := fm.kernelQueue.read(buf, fm.processEvents)
				if readErr != nil {
					if readErr != unix.EAGAIN && readErr != unix.EINTR {
						fmt.Fprintf(os.Stderr, "[%s] fanotify read error: %v\n", ts(), readErr)
					}
				}
			}
		}
	}
}

// runPollFallback is used when epoll setup fails; falls back to sleep-based polling.
func (fm *FileMonitor) runPollFallback(stopCh <-chan struct{}) {
	// Forward external stopCh to our internal mechanism
	obs.SafeGo("fanotify-stop-forward", func() {
		select {
		case <-stopCh:
			fm.Stop()
		case <-fm.stopCh:
		}
	})

	buf := make([]byte, 4096*24)

	for {
		select {
		case <-fm.stopCh:
			fm.drainAndClose()
			return
		default:
		}

		fm.initQueueHealth()
		_, err := fm.kernelQueue.read(buf, fm.processEvents)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EINTR {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			fmt.Fprintf(os.Stderr, "[%s] fanotify read error: %v\n", ts(), err)
			time.Sleep(1 * time.Second)
			continue
		}

	}
}

// processEvents parses a buffer of fanotify event metadata and dispatches each event.
func (fm *FileMonitor) processEvents(buf []byte) {
	readAt := time.Now()
	offset := 0
	for offset+metadataSize <= len(buf) {
		// #nosec G103 -- fanotify delivers a packed binary stream on the
		// fd; we must reinterpret the byte buffer as the kernel struct.
		// The metadataSize bounds check above guarantees we have enough
		// bytes for the struct.
		event := (*fanotifyEventMetadata)(unsafe.Pointer(&buf[offset]))
		eventLen := int(event.EventLen)
		if eventLen < metadataSize || offset+eventLen > len(buf) {
			break
		}

		if event.Mask&unix.FAN_Q_OVERFLOW != 0 {
			fm.handleQueueOverflow()
		} else if event.Fd >= 0 {
			fm.handleEventAt(int(event.Fd), event.Pid, event.Mask, readAt)
		}

		offset += eventLen
	}
}

// handleQueueOverflow reacts to a FAN_Q_OVERFLOW record. The kernel dropped
// events we will never see and gave us no fd, so we cannot reconcile the exact
// files. Count it, emit a rate-limited Warning so operators learn coverage was
// lost, and nudge the reconcile pass to rescan directories that also saw
// analyzer-queue drops during the same storm.
func (fm *FileMonitor) handleQueueOverflow() {
	fm.initQueueHealth()
	fm.kernelQueueHealth.Lose(time.Now(), 1)
	atomic.AddInt64(&fm.queueOverflows, 1)
	// Dropped writes name no inode, so any recorded analysis may be stale.
	fm.recent.Purge()
	// The lost event may have changed an inherited PHP handler.
	atomic.AddUint64(&fm.dropperHandlerGeneration, 1)
	if fanotifyKernelOverflowTotal != nil {
		fanotifyKernelOverflowTotal.Inc()
	}
	fm.reportQueueOverflow()
	if fm.reconcileSig != nil {
		select {
		case fm.reconcileSig <- struct{}{}:
		default:
		}
	}
}

// reportQueueOverflow emits the kernel-overflow finding at most once per minute.
func (fm *FileMonitor) reportQueueOverflow() {
	fm.overflowReportMu.Lock()
	defer fm.overflowReportMu.Unlock()
	if !fm.lastOverflowReport.IsZero() && time.Since(fm.lastOverflowReport) < time.Minute {
		return
	}
	if fm.sendAlert(alert.Warning, "fanotify_kernel_overflow",
		"fanotify kernel event queue overflowed; file events were dropped by the kernel and cannot be recovered by path",
		"The kernel notification queue filled during a storm (bulk unzip, backup restore, or high-volume attack) and dropped events before the reader could drain them. Files touched during the overflow that are not written again are only covered by the next scheduled deep scan. A reconcile of directories that also saw analyzer-queue drops has been triggered.") {
		fm.lastOverflowReport = time.Now()
	}
}

// drainAndClose drains the analyzerCh and waits for workers to finish.
// C1 - ensures no fd leak on shutdown.
func (fm *FileMonitor) drainAndClose() {
	fm.drainOnce.Do(func() {
		fm.drainDeadline.Store(time.Now().Add(analyzerDrainBudget).UnixNano())
		// The placement backend admits into analyzerCh and queues walks
		// until it sees stopCh; the walk worker then admits until it does.
		fm.placementWG.Wait()
		fm.placedDirWG.Wait()
		close(fm.analyzerCh)
		fm.wg.Wait()
		fm.tmpVouches.close()
		fm.discardReconcilePending()
		fm.discardPlacedDirs()
		fm.stagedPackages().discardPending(time.Now())
		if fm.dropper != nil {
			fm.dropper.tr.discardPending(time.Now())
			clear(fm.dropper.attempts)
		}
		// Mark pipe as closed before actually closing, so Stop() won't
		// write to an already-closed fd (H2 fix).
		atomic.StoreInt32(&fm.pipeClosed, 1)
		_ = unix.Close(fm.pipeFds[0])
		_ = unix.Close(fm.pipeFds[1])
	})
}

// Stop signals the monitor to shut down.
// C2 - sync.Once ensures safe concurrent calls; does not close analyzerCh directly.
func (fm *FileMonitor) Stop() {
	fm.stopOnce.Do(func() {
		close(fm.stopCh)
		// Wake epoll so Run() exits and calls drainAndClose.
		// Only write if pipe hasn't been closed by drainAndClose yet.
		if atomic.LoadInt32(&fm.pipeClosed) == 0 {
			_, _ = unix.Write(fm.pipeFds[1], []byte{0})
		}
		// Close fanotify fd - causes any pending Read/EpollWait to return
		fm.initQueueHealth()
		_ = fm.kernelQueue.close()
	})
}

func (fm *FileMonitor) handleEvent(fd int, pid int32, mask uint64) {
	fm.handleEventAt(fd, pid, mask, time.Now())
}

func (fm *FileMonitor) handleEventAt(fd int, pid int32, mask uint64, readAt time.Time) {
	path, unlinked, ok := eventFDPath(fd)
	if !ok {
		fm.rejectUnresolved(fd)
		return
	}
	// Before admission: a write under a name admission ignores still changes
	// what a later rename back would place.
	var st unix.Stat_t
	var closedWrite bool
	if mask&FAN_CLOSE_WRITE != 0 {
		if unix.Fstat(fd, &st) == nil {
			fm.recent.Invalidate(uint64(st.Dev), st.Ino)
			// A descriptor whose name is gone (O_TMPFILE, an unlinked link
			// source) is analysed under that name, not the one the inode
			// was linked to, so it cannot stand in for the create.
			closedWrite = !unlinked
		}
	}
	event, admit := fm.classifyEvent(path, fd)
	admit = admit && !ownTreeMove(path, pid)
	if fm.admitEvent(fd, event, admit, pid, mask, readAt) && closedWrite {
		// A dropped close-write cannot replace the placement scan: its
		// age-based recovery may exclude an old inode linked into place.
		fm.noteClosedWrite(uint64(st.Dev), st.Ino, path)
	}
}

// ownTreeMove reports a write or rename by this daemon in the private directory
// of a quarantine move or restore. A response to it would take files out of
// the unfinished tree. Restored files are checked once the directory appears
// at its destination. The name alone proves nothing: accounts can choose it.
func ownTreeMove(path string, pid int32) bool {
	return int(pid) == os.Getpid() && strings.Contains(path+"/", "/"+safepath.StagedTree+"/")
}

// eventFDPath resolves the path an event descriptor was opened at. unlinked
// reports that the name no longer exists.
func eventFDPath(fd int) (path string, unlinked, ok bool) {
	raw, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return "", false, false
	}
	path = normalizeFanotifyEventPath(raw)
	return path, path != raw, true
}

// rejectUnresolved closes an event descriptor whose path could not be read.
// It still counts as received and filtered.
func (fm *FileMonitor) rejectUnresolved(fd int) {
	_ = unix.Close(fd)
	fm.recordEvent(false, false)
}

// admitEvent queues the event classifyEvent built for fd and takes
// ownership of fd. It returns whether the analyzer queue accepted it.
func (fm *FileMonitor) admitEvent(fd int, event fileEvent, admit bool, pid int32, mask uint64, readAt time.Time) bool {
	var admitted, dropped bool
	defer func() { fm.recordEvent(admitted, dropped) }()
	if !admit {
		_ = unix.Close(fd)
		return false
	}

	// Send to analyzer pool (with backpressure)
	fm.initQueueHealth()
	ticket := fm.analyzerHealth.Begin(time.Now())
	event.queueTicket, event.pid, event.mask, event.at = ticket, pid, mask, readAt
	captureRestoreWriterChain(&event)
	captureTmpExecAncestry(&event)
	select {
	case fm.analyzerCh <- event:
		admitted = true
	default:
		// Queue full - drop event, count, and record the parent dir so the
		// reconcile pass in overflowReporter can rescan it. Without this
		// every file in a bulk burst past buffer capacity is invisible to
		// detection forever.
		ticket.Reject(time.Now())
		dropped = true
		n := atomic.AddInt64(&fm.droppedEvents, 1)
		if n%100 == 0 {
			fmt.Fprintf(os.Stderr, "[%s] fanotify: %d events dropped (analyzer queue full)\n", ts(), n)
		}
		fm.recordDroppedEvent(event)
		fm.maybeTriggerEagerReconcile(n)
		_ = unix.Close(fd)
	}
	return admitted
}

// classifyEvent decides whether a write at path is queued for analysis and
// builds the event the analyzer receives. The caller keeps ownership of fd.
func (fm *FileMonitor) classifyEvent(path string, fd int) (ev fileEvent, admit bool) {
	// M5 - skip directory events
	if strings.HasSuffix(path, "/") {
		return fileEvent{}, false
	}
	// Recovery copies keep their original names. Re-scanning them repeats
	// detections CSM already acted on and spends automatic responses.
	if checks.InQuarantine(path) {
		return fileEvent{}, false
	}

	// The dropper tracker also needs arbitrary executable names that have
	// no path-only content signal.
	fm.invalidateDropperPHPHandlerCache(path)
	_, removed := removedFileAt(path)
	contentInteresting := removed || fm.isInteresting(path)
	// Filtering must not reroute writes retained for dropper tracking.
	// Keep the name-based decision separate from the temporary file filter.
	contentNeedsAnalysis := contentInteresting
	if contentInteresting && !removed && underTempRoot(path) {
		contentNeedsAnalysis = fm.tempRootEventNeedsAnalysis(path, fd)
	}
	roots := fm.dropperDocroots.Load()
	dropperInteresting, phpExecutable := fm.dropperInterestingAt(roots.Lookup(path), path, fd)
	if !contentNeedsAnalysis && !dropperInteresting {
		return fileEvent{}, false
	}
	return fileEvent{
		path: path, fd: fd,
		dropperRoots: roots, dropperOnly: !contentInteresting, phpExecutable: phpExecutable,
	}, true
}

// normalizeFanotifyEventPath removes procfs's synthetic " (deleted)" suffix
// when the event fd's directory entry was already unlinked. Linux does not
// disambiguate that marker from a literal filename suffix. Treat it as the
// kernel marker: otherwise an attacker can create a same-inode hardlink with
// the literal suffix and make an immediate self-delete miss the PHP path gate.
func normalizeFanotifyEventPath(path string) string {
	const deletedSuffix = " (deleted)"
	return strings.TrimSuffix(path, deletedSuffix)
}

// maybeTriggerEagerReconcile nudges overflowReporter to run reconcileDrops
// immediately when sustained drops cross eagerReconcileDropThreshold within
// a single minute window. Delegates to the free function so the trigger
// logic stays testable from a cross-platform test file.
func (fm *FileMonitor) maybeTriggerEagerReconcile(droppedSoFar int64) {
	signalEagerReconcile(fm.reconcileSig, droppedSoFar, eagerReconcileDropThreshold)
}

// isInteresting is the fast filter - zero I/O, pure string matching.
func (fm *FileMonitor) isInteresting(path string) bool {
	path = atomicWriteContentPath(path)

	lower := strings.ToLower(path)

	// PHP source files. This is intentionally broader than the executable-PHP
	// predicate used by the location and dropper checks: .phps is inert under a
	// stock handler, but still needs signature/YARA analysis while staged.
	if isPHPSourceExtension(filepath.Base(lower)) {
		return true
	}

	// Webshell extensions
	if strings.HasSuffix(lower, ".haxor") || strings.HasSuffix(lower, ".cgix") {
		return true
	}

	// CGI scripts in hosted trees - detect Perl/Python/Bash backdoors.
	// An explicit document root may live outside the platform's account homes.
	if isCGIExtension(lower) && fm.underAccountOrConfiguredDocRoot(path) {
		return true
	}

	// .htaccess and .user.ini files (any location), and php.ini under a
	// configured or detected web root. An attacker plants php.ini files there
	// to weaken disable_functions.
	if strings.HasSuffix(lower, ".htaccess") || strings.HasSuffix(lower, ".user.ini") {
		return true
	}
	if filepath.Base(lower) == "php.ini" && fm.webRootPatterns.matches(path) {
		return true
	}

	// HTML files in an account or explicitly configured document tree.
	if isHTMLPage(lower) && fm.underAccountOrConfiguredDocRoot(path) {
		return true
	}

	// Images in an account or explicitly configured document tree. A real
	// image container is a working payload store: PHP appended to a valid
	// PNG still opens as a picture, and a one-line include elsewhere in the
	// site executes it. Admitting the write is what lets checkImagePayload
	// look at the bytes; the extension only routes the event, and the
	// verdict comes from the container magic, so a renamed payload is still
	// caught by the other branches.
	if fm.underAccountOrConfiguredDocRoot(path) && contenttype.IsImageExt(filepath.Ext(lower)) {
		return true
	}

	// Credential log files - known phishing harvest filenames
	base := filepath.Base(lower)
	if credentialLogNames[base] || checks.IsCredentialLogName(base) && fm.underDocRoot(path) {
		return true
	}

	// ZIP archives in an account or explicitly configured document tree.
	if fm.underAccountOrConfiguredDocRoot(path) && strings.HasSuffix(lower, ".zip") {
		return true
	}

	// Anything in .config directories
	if strings.Contains(path, "/.config/") {
		return true
	}

	// User crontabs surfaced via the directory-scoped fanotify mark in
	// NewFileMonitor. Each write to /var/spool/cron/<user> dispatches to
	// checkCrontab in real time.
	if strings.HasPrefix(path, cronSpoolDir()+"/") {
		return true
	}

	// Writes in the shared temporary trees. The path alone cannot say whether
	// one carries signal; the reader decides that from the event descriptor in
	// tempRootEventNeedsAnalysis.
	if underTempRoot(path) {
		return true
	}

	// PHP in sensitive directories that should never contain PHP
	if isPHPExtension(strings.ToLower(filepath.Base(path))) && fm.sensitivePHPDir(path) != "" {
		return true
	}

	return false
}

// underAccountRoot reports whether path sits inside a hosting account's tree.
// Falls back to the historical /home spelling when the platform offers no
// patterns, so an unconfigured plain-Linux host keeps the behaviour it had.
func (fm *FileMonitor) underAccountRoot(path string) bool {
	if len(fm.accountRootPatterns) == 0 {
		return strings.HasPrefix(path, "/home/")
	}
	return pathMatchesWebRootPatterns(path, fm.accountRootPatterns)
}

// underDocRoot reports whether path sits inside a served document root. The
// conventional public_html rule applies when no pattern exists, and beside
// the discovered sites of a host without a panel or account_roots.
func (fm *FileMonitor) underDocRoot(path string) bool {
	return fm.docRootPatterns.matches(path) ||
		(len(fm.docRootPatterns.patterns) == 0 || fm.legacyPublicHTML) && strings.Contains(path, "/public_html/")
}

func (fm *FileMonitor) underAccountOrConfiguredDocRoot(path string) bool {
	return fm.underAccountRoot(path) ||
		fm.docRootPatterns.matches(path)
}

// tempRootPrefixes are the shared temporary trees. Anything may be written
// there by anyone, so they are watched, but most of what lands there carries no
// signal any detector acts on.
var tempRootPrefixes = []string{"/tmp/", "/dev/shm/", "/var/tmp/"}

// underTempRoot reports whether path is inside one of those trees.
func underTempRoot(path string) bool {
	for _, prefix := range tempRootPrefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// tmpWorkDir names the directory directly under a temp root that holds path,
// with a trailing slash so it can never equal a file's own path. A file placed
// directly in a temp root has no such directory and is returned unchanged.
func tmpWorkDir(path string) string {
	for _, prefix := range tempRootPrefixes {
		if rest, ok := strings.CutPrefix(path, prefix); ok {
			if i := strings.IndexByte(rest, '/'); i >= 0 {
				return path[:len(prefix)+i+1]
			}
			return path
		}
	}
	return path
}

// sensitivePHPDirs are directories that should never contain PHP, so a PHP
// file in one is reported wherever the directory itself lives.
var sensitivePHPDirs = []string{"/.ssh/", "/.cpanel/", "/.gnupg/", "/.cagefs/"}

// accountMailDir is an account's mail store. Applications ship ordinary
// directories named mail, so only the one directly in an account home counts.
const accountMailDir = "/mail/"

// cageTempDir is where CageFS keeps the directory an account sees as /tmp.
// Applications cache compiled PHP there, so its content decides, as in /tmp.
const cageTempDir = "/.cagefs/tmp/"

// sensitivePHPDir returns the directory that makes PHP at path Critical on
// location alone, or "" when there is none.
func (fm *FileMonitor) sensitivePHPDir(path string) string {
	dir, _ := fm.phpLocation(path)
	return dir
}

// Only the account's own CageFS temp component loses its location signal.
// Sensitive directories on either side still take precedence.
func (fm *FileMonitor) phpLocation(path string) (sensitive string, cageTemp bool) {
	path = filepath.Clean(path)
	judged := path
	if home, rest, ok := strings.Cut(path, cageTempDir); ok && fm.isAccountHome(home) {
		judged = home + "/" + rest
		cageTemp = true
	}
	for _, dir := range sensitivePHPDirs {
		if strings.Contains(judged, dir) {
			return dir, false
		}
	}
	// A mail directory inside the cache is not the account's mail store.
	for i := 0; ; {
		idx := strings.Index(path[i:], accountMailDir)
		if idx < 0 {
			return "", cageTemp
		}
		if fm.isAccountHome(path[:i+idx]) {
			return accountMailDir, false
		}
		i += idx + 1
	}
}

// isAccountHome reports whether dir is an account home itself. cPanel also
// places accounts on further partitions named /home2, /home3 that platform
// detection does not list, so those count wherever /home does.
func (fm *FileMonitor) isAccountHome(dir string) bool {
	patterns := fm.accountRootPatterns
	if len(patterns) == 0 {
		patterns = []string{"/home/*"}
	}
	for _, pattern := range patterns {
		if matched, err := filepath.Match(pattern, dir); err == nil && matched {
			return true
		}
		if pattern != "/home/*" {
			continue
		}
		if rest, ok := strings.CutPrefix(dir, "/home"); ok {
			partition, account, ok := strings.Cut(rest, "/")
			if ok && partition != "" && strings.Trim(partition, "0123456789") == "" &&
				account != "" && !strings.Contains(account, "/") {
				return true
			}
		}
	}
	return false
}

func isHTMLPage(lower string) bool {
	return strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, ".htm")
}

// Every temporary path passes isInteresting. Apply the same account
// boundary as other HTML pages before using the public_html fallback.
func (fm *FileMonitor) hostedHTMLPage(path, nameLower string) bool {
	return isHTMLPage(nameLower) && fm.underAccountOrConfiguredDocRoot(path) && fm.underDocRoot(path)
}

// tempRootEventNeedsAnalysis decides from the descriptor the reader already
// holds whether a write under a temp root can produce a finding. The analyzer
// reaches the same verdict, but only after the event has taken a queue slot, a
// descriptor and a worker wake-up. Every branch here mirrors a check the
// analyzer runs before or inside its own temp-root branch; an event this
// rejects is one the analyzer would have returned on without reporting.
//
// A descriptor it cannot stat is admitted: losing the mode is not a reason to
// stop looking at a file.
func (fm *FileMonitor) tempRootEventNeedsAnalysis(path string, fd int) bool {
	// Judge the file the write is producing, not the staging name it is being
	// written under: an editor saving .htaccess writes .temp.1..htaccess first,
	// and both isInteresting and the analyzer resolve that before deciding.
	content := atomicWriteContentPath(path)
	lower := strings.ToLower(content)
	name := filepath.Base(lower)
	switch {
	case strings.HasPrefix(path, cronSpoolDir()+"/"),
		isPHPSourceExtension(name),
		name == ".htaccess", name == ".user.ini", name == "php.ini",
		knownWebshells[name],
		strings.HasSuffix(lower, ".haxor"), strings.HasSuffix(lower, ".cgix"),
		strings.Contains(content, "/.config/"),
		isPHPExtension(name) && fm.sensitivePHPDir(content) != "",
		fm.hostedHTMLPage(content, name),
		(contenttype.IsImageExt(filepath.Ext(lower)) || isCGIExtension(name)) && fm.underAccountOrConfiguredDocRoot(content):
		return true
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return true
	}
	return st.Mode&unix.S_IFMT != unix.S_IFDIR && st.Mode&0o111 != 0
}

// credentialLogNames are the names phishing kits commonly use, admitted
// anywhere. Inside a document root checks.IsCredentialLogName adds others.
var credentialLogNames = map[string]bool{
	"results.txt": true, "result.txt": true, "log.txt": true,
	"logs.txt": true, "emails.txt": true, "data.txt": true,
	"passwords.txt": true, "creds.txt": true, "credentials.txt": true,
	"victims.txt": true, "output.txt": true, "harvested.txt": true,
	"results.log": true, "emails.log": true, "data.log": true,
	"results.csv": true, "emails.csv": true, "data.csv": true,
}

// analyzerWorker processes file events from the bounded channel.
// C1 - on channel close, drains remaining events and closes their fds.
// Past the shutdown drain budget the remaining events are released without
// being scanned: their files are still covered by the next scheduled deep
// scan, while a backlog scanned to completion costs the daemon its whole
// stop timeout and ends in SIGKILL.
func (fm *FileMonitor) analyzerWorker() {
	defer fm.wg.Done()
	for event := range fm.analyzerCh {
		if fm.drainBudgetSpent(time.Now()) {
			event.queueTicket.Reject(time.Now())
			_ = unix.Close(event.fd)
			continue
		}
		fm.analyzeFileSafe(event)
		_ = unix.Close(event.fd)
	}
}

// drainBudgetSpent reports whether the shutdown drain has run out of time.
func (fm *FileMonitor) drainBudgetSpent(now time.Time) bool {
	deadline := fm.drainDeadline.Load()
	return deadline != 0 && now.UnixNano() >= deadline
}

// fileAnalyzer analyzes one queued event. Var so tests can substitute a
// panicking analyzer.
var fileAnalyzer = (*FileMonitor).analyzeFile

// analyzeFileSafe runs one event and contains a panic: one crafted file
// must not restart the daemon and reopen the detection gap for every other
// write in flight. The caller still closes the event fd.
func (fm *FileMonitor) analyzeFileSafe(event fileEvent) {
	defer func() {
		if r := recover(); r != nil {
			fm.reportScannerPanic(event.path, r)
		}
	}()
	work := queuehealth.Work[fileEvent]{Value: event, Ticket: event.queueTicket}
	work.Process(func(queued fileEvent) {
		begun := fm.recent.Begin()
		var snapshot analysisSnapshot
		var keyed bool
		if fm.recent != nil {
			snapshot, keyed = snapshotForAnalysis(queued.fd, fm.eventClass(queued))
		}
		var cacheable bool
		queued.cacheable = &cacheable
		fileAnalyzer(fm, queued)
		// A writer can restore mtime or keep its descriptor open past the
		// rename. Only an unchanged scan of the keyed bytes is reusable.
		if keyed && cacheable && snapshot.unchanged(queued.fd) {
			fm.recent.Record(snapshot.key, begun, time.Now())
		}
	})
}

// eventClass is everything besides the file version that decides how an
// admitted event is analysed. The content path carries the location and name
// rules, so the class only matches when those are unchanged: a cPanel
// .temp.<n>.<name> write renamed to <name>. The generations retire it on any
// config publication or rule load. Hashed so each remembered analysis costs a
// fixed size whatever the path length.
func (fm *FileMonitor) eventClass(ev fileEvent) string {
	if ev.dropperOnly || !isPHPSourceExtension(strings.ToLower(filepath.Base(atomicWriteContentPath(ev.path)))) {
		return ""
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%t\x00%t\x00%t\x00%d\x00%d\x00%d",
		atomicWriteContentPath(ev.path), ev.dropperOnly, ev.phpExecutable, fm.suppressedPath(ev.path),
		config.ActiveGeneration(), signatures.CacheGeneration(), yara.CacheGeneration()))
	return string(sum[:])
}

// reportScannerPanic logs the panic with its stack, forwards it to
// observability and raises a critical finding at most once per ten minutes.
func (fm *FileMonitor) reportScannerPanic(path string, r interface{}) {
	obs.CaptureMsg("fanotify-analyzer", fmt.Sprintf("panic analyzing %s: %v", path, r))
	fmt.Fprintf(os.Stderr, "[%s] file monitor: recovered panic analyzing %s: %v\n%s", ts(), path, r, debug.Stack())
	fm.panicMu.Lock()
	defer fm.panicMu.Unlock()
	if !fm.lastPanicAt.IsZero() && time.Since(fm.lastPanicAt) < 10*time.Minute {
		return
	}
	if fm.sendAlertWithPath(alert.Critical, "realtime_scanner_panic",
		fmt.Sprintf("Realtime scanner panicked on %s and skipped it: %v", path, r), "", path, "") {
		fm.lastPanicAt = time.Now()
	}
}

// readFromFd reads up to maxBytes from a file descriptor at position 0.
// C3 - avoids TOCTOU by reading from the original fanotify event fd.
// readFromFd reads up to maxBytes from the fanotify event fd using pread
// at offset 0. Uses unix.Pread directly to avoid os.NewFile's GC finalizer
// which would close the fd out-of-band, racing with the worker's explicit close.
func readFromFd(fd int, maxBytes int) []byte {
	buf := make([]byte, maxBytes)
	n, err := unix.Pread(fd, buf, 0)
	if n <= 0 || (err != nil && n == 0) {
		return nil
	}
	return buf[:n]
}

func readVersionedFromFd(fd, maxBytes int, stat func(int) os.FileInfo) ([]byte, os.FileInfo) {
	before := stat(fd)
	data := readFromFd(fd, maxBytes)
	if data == nil {
		return nil, nil
	}
	after := stat(fd)
	if checks.SameFileVersion(before, after) {
		return data, after
	}
	// The same bytes in a second read are still the file that was scanned.
	if !sameFileAndSize(before, after) || !bytes.Equal(data, readFromFd(fd, maxBytes)) {
		return data, nil
	}
	return data, after
}

func readVersionedFileFromFd(fd, maxBytes int) ([]byte, os.FileInfo) {
	return readVersionedFromFd(fd, maxBytes, scannedIdentity)
}

const readCompleteMaxInterrupts = 8

// readExactSize reads exactly the snapshotted size. Its buffer is fixed before
// the first read, so a concurrently growing source cannot extend the loop; a
// bounded EINTR retry count also prevents a pathological signal storm from
// pinning an analyzer worker.
func readExactSize(size int64, maxBytes int, pread func([]byte, int64) (int, error)) []byte {
	if size <= 0 || maxBytes <= 0 || size > int64(maxBytes) {
		return nil
	}
	buf := make([]byte, int(size))
	interrupts := 0
	for off := 0; off < len(buf); {
		n, err := pread(buf[off:], int64(off))
		if n < 0 || n > len(buf)-off {
			return nil
		}
		if n > 0 {
			off += n
			interrupts = 0
		}
		if err != nil && !errors.Is(err, unix.EINTR) {
			return nil
		}
		if n > 0 {
			continue
		}
		if !errors.Is(err, unix.EINTR) {
			return nil
		}
		interrupts++
		if interrupts > readCompleteMaxInterrupts {
			return nil
		}
	}
	return buf
}

func sameReadSnapshot(before, after unix.Stat_t) bool {
	return before.Dev == after.Dev && before.Ino == after.Ino && before.Size == after.Size &&
		before.Mtim == after.Mtim && before.Ctim == after.Ctim
}

// readCompleteFromFd returns a stable snapshot of the entire file behind fd
// when it fits within maxBytes. A short read, concurrent size/content change,
// or excessive interruption fails closed so whole-file recognizers never
// accept a stale prefix.
func readCompleteFromFd(fd, maxBytes int) []byte {
	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil {
		return nil
	}
	buf := readExactSize(before.Size, maxBytes, func(p []byte, off int64) (int, error) {
		return unix.Pread(fd, p, off)
	})
	if buf == nil {
		return nil
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil || !sameReadSnapshot(before, after) {
		return nil
	}
	return buf
}

func isBenignPHPStubData(fd int, data []byte) bool {
	if len(data) == 0 {
		return false
	}
	complete := false
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err == nil {
		complete = st.Size <= int64(len(data))
	}
	return checks.IsBenignPHPStubBytesComplete(data, complete)
}

func isWPTranslationCacheData(fd int, data []byte) bool {
	if len(data) == 0 {
		return false
	}
	complete := false
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err == nil {
		complete = st.Size <= int64(len(data))
	}
	return checks.IsWPTranslationCacheBytesComplete(data, complete)
}

// readTailFromFd reads the last maxBytes of a file via its fd using pread.
// Returns nil if the file is smaller than maxBytes (head scan already covers it).
func readTailFromFd(fd int, maxBytes int) []byte {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil
	}
	size := stat.Size
	if size <= int64(maxBytes) {
		return nil // head read already covers the entire file
	}
	offset := size - int64(maxBytes)
	buf := make([]byte, maxBytes)
	n, err := unix.Pread(fd, buf, offset)
	if n <= 0 || (err != nil && n == 0) {
		return nil
	}
	return buf[:n]
}

// resolveProcessInfo reads /proc/<pid>/comm and /proc/<pid>/status
// to build a "pid=N cmd=name uid=N" string for alert enrichment.
// Returns empty string on any error (process may have exited).
func resolveProcessInfo(pid int32) string {
	if pid <= 0 {
		return ""
	}
	procDir := fmt.Sprintf("/proc/%d", pid)

	// Read process name
	// #nosec G304 -- /proc/<pid>/comm; kernel pseudo-FS, pid is int32 from fanotify event.
	comm, err := os.ReadFile(procDir + "/comm")
	if err != nil {
		return ""
	}
	name := strings.TrimSpace(string(comm))

	info := fmt.Sprintf("pid=%d cmd=%s", pid, name)

	// Read UID from status to map to cPanel username
	// #nosec G304 -- /proc/<pid>/status; kernel pseudo-FS.
	statusData, err := os.ReadFile(procDir + "/status")
	if err != nil {
		return info
	}
	for _, line := range strings.Split(string(statusData), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				info += fmt.Sprintf(" uid=%s", fields[1])
			}
			break
		}
	}

	return info
}

func (fm *FileMonitor) analyzeFile(event fileEvent) {
	path := event.path
	contentPath := atomicWriteContentPath(path)
	name := filepath.Base(contentPath)
	nameLower := strings.ToLower(name)
	hostedCGI := isCGIExtension(nameLower) && fm.underAccountOrConfiguredDocRoot(contentPath)
	imageInHostedTree := contenttype.IsImageExt(filepath.Ext(nameLower)) && fm.underAccountOrConfiguredDocRoot(contentPath)

	// Resolve process info from PID (best-effort - process may have exited)
	procInfo := resolveProcessInfo(event.pid)

	// Snapshot this write as a possible self-deleting dropper before the
	// per-type checks below can early-return. Reads are positional (Pread/
	// Fstat/Statx) so they do not disturb the fd for later content checks.
	cand := fm.observeDropperCandidate(event, procInfo)
	markDropperContentSuspicious := func() {
		if cand == nil {
			return
		}
		cand.ContentSuspicious = true
		if !fm.dropper.tr.Refresh(*cand) {
			fm.dropper.admit(*cand)
		}
	}

	// Only arbitrary executables are tracking-only. A file mapped to PHP
	// also needs the normal suppression and checksum decisions below.
	if event.dropperOnly && !event.phpExecutable {
		if cand != nil && looksLikePHPWebshell(cand.Head) {
			markDropperContentSuspicious()
		}
		return
	}

	// H2 - suppression path matching using filepath.Match. Read the live config
	// (config.Active via currentCfg) so a SIGHUP change to suppressions.ignore_paths
	// takes effect without a restart, matching the rest of this analyzer.
	if fm.suppressedPath(path) {
		return
	}

	// Skip unmodified WordPress core and plugin files: the hash matches the
	// official wordpress.org checksums for the version the install or
	// package declares. Stops signature/YARA FPs on stock code, installed or
	// staged: a realtime Critical feeds inline quarantine, and a byte-for-byte
	// copy of the official release is not what that is for. A cache miss
	// triggers a background fetch and falls through to rule evaluation; the
	// description is kept for the update-staging branch below, which judges
	// a staged package by these verdicts. For atomic writes, the intended
	// basename only selects the checksum entry. Trust requires hashing the
	// complete original event descriptor.
	var wpVerdict wpcheck.Verification
	if fm.wpCache != nil {
		wpVerdict = fm.wpCache.VerifyFile(event.fd, contentPath)
		if wpVerdict.Verdict == wpcheck.VerdictVerified {
			// Earlier files may still be waiting for this tree's header.
			// Keep the identity even when this file needs no content scan.
			if wpVerdict.Staged && wpVerdict.Kind == wpcheck.KindPlugin {
				fm.handleStagedPackageFile(path, wpVerdict, procInfo)
			}
			return
		}
	}

	// Checked after the checksum skip: official release bytes coming back
	// are never a response being undone.
	if fm.checkRemovedFileRestored(event, procInfo) {
		markDropperContentSuspicious()
		return
	}

	// User crontab written under /var/spool/cron/<user>. Scan content
	// from the event fd via the shared deep matcher and emit Critical on
	// any hit. The polled CheckCrontabs run still tracks root crontab
	// hash drift, so we skip root here to avoid duplicate signal.
	if strings.HasPrefix(path, cronSpoolDir()+"/") {
		fm.checkCrontab(event.fd, path, procInfo)
		return
	}

	// Location-based severity escalation: PHP in dirs that should NEVER have PHP
	var cageTemp bool
	if isPHPExtension(nameLower) {
		var sensitive string
		sensitive, cageTemp = fm.phpLocation(path)
		if sensitive != "" {
			fm.sendScannedAlert(alert.Critical, "php_in_sensitive_dir_realtime",
				fmt.Sprintf("PHP file in critical directory: %s", path),
				fmt.Sprintf("PHP should never exist in %s - likely webshell or backdoor", sensitive), path, procInfo, scannedIdentity(event.fd))
			// The location has no file response of its own.
			if fm.checkPHPContent(event.fd, path, procInfo) {
				markDropperContentSuspicious()
			}
			return
		}
	}

	// Known webshell filenames (M1 - package-level var). Filename alone is
	// too weak: WordPress core ships wp-includes/Text/Diff/Engine/shell.php
	// (the Pear Text_Diff library using shell_exec to call Unix `diff`).
	// The name and the location only choose how a webshell is reported.
	webshell := webshellContentAlert
	inUploads := strings.Contains(path, "/wp-content/uploads/") && isPHPExtension(nameLower)
	if knownWebshells[nameLower] {
		webshell = phpWebshellAlert{"webshell_realtime", "Webshell file created"}
	} else if inUploads {
		webshell = phpWebshellAlert{"php_in_uploads_realtime", "PHP file created in uploads"}
	}

	// A mapping adds PHP analysis to the checks the name already gets.
	// In shared temporary trees the tracker can also retain private files
	// outside the content monitor's document roots.
	mapped := event.phpExecutable && (!underTempRoot(path) || fm.underDocRoot(path) || imageInHostedTree)
	if mapped && !isPHPSourceExtension(nameLower) && fm.checkMappedPHP(event, nameLower, procInfo) {
		markDropperContentSuspicious()
	}

	// Webshell extensions
	if strings.HasSuffix(nameLower, ".haxor") || strings.HasSuffix(nameLower, ".cgix") {
		fm.sendScannedAlert(alert.Critical, "webshell_realtime",
			fmt.Sprintf("Suspicious CGI file created: %s", path), "", path, procInfo, scannedIdentity(event.fd))
		return
	}

	// .htaccess modification - check for injection (C3 - read from fd).
	// Checked before the /tmp early-return so a malicious .htaccess anywhere
	// (including /tmp) is still analyzed for dangerous directives.
	if nameLower == ".htaccess" {
		fm.checkTmpExecutable(event, procInfo)
		fm.checkHtaccess(event.fd, path, procInfo)
		return
	}

	// .user.ini modification - check for dangerous PHP settings (C3 - read from fd).
	// Also checked before /tmp so malicious .user.ini is detected anywhere.
	if nameLower == ".user.ini" || nameLower == "php.ini" {
		fm.checkTmpExecutable(event, procInfo)
		fm.checkUserINI(event.fd, path, procInfo)
		return
	}

	// Executables in .config - checked before the /tmp block so a miner
	// dropped at /tmp/.config/* is flagged as executable_in_config_realtime
	// (more specific) rather than executable_in_tmp_realtime.
	// Uses unix.Fstat on the event fd (not os.Stat by path) for TOCTOU
	// safety: an attacker cannot chmod -x or swap the file after the event.
	inConfigDir := strings.Contains(path, "/.config/")
	if inConfigDir {
		var cfgStat unix.Stat_t
		if err := unix.Fstat(event.fd, &cfgStat); err == nil {
			isDir := cfgStat.Mode&unix.S_IFMT == unix.S_IFDIR
			if !isDir && cfgStat.Mode&0111 != 0 {
				fm.sendScannedAlert(alert.Critical, "executable_in_config_realtime",
					fmt.Sprintf("Executable created in .config: %s", path),
					fmt.Sprintf("Size: %d", cfgStat.Size), path, procInfo, scannedIdentity(event.fd))
			}
		}
	}

	// Executables in /tmp or /dev/shm - detect dropped malware/miners
	// Uses unix.Fstat on event fd for TOCTOU safety (attacker can't chmod -x after event)
	if underTempRoot(path) {
		if !inConfigDir {
			fm.checkTmpExecutable(event, procInfo)
		}
		// A temporary document root can serve pages, images, CGI and mapped PHP.
		// PHP source files need analysis anywhere.
		if !isPHPSourceExtension(nameLower) && !imageInHostedTree && !hostedCGI && !mapped &&
			!fm.hostedHTMLPage(contentPath, nameLower) {
			return
		}
	}

	// PHP in uploads directories.
	// Any PHP file here is anomalous: /wp-content/uploads/ is meant for
	// media, not code. Plugin-update temp dirs are recognised structurally
	// via looksLikePluginUpdate only after content checks have had first
	// refusal, so a decoy update directory cannot downgrade a webshell.
	// Operators suppress legitimate caching daemons through the path-scoped
	// suppressions_api, not an implicit substring allowlist in the daemon.
	if inUploads {
		// PHP in uploads is anomalous but not always malicious (TinyMCE
		// smile_fonts/charmap.php is glyph data shipped by WP's bundled
		// editor), so clean PHP gets a Warning.
		if fm.inspectPHPContent(event.fd, path, procInfo, webshell).matched {
			markDropperContentSuspicious()
			return
		}
		data := readFromFd(event.fd, phpRealtimeHeadBytes)
		// A cache can mirror the site's layout without serving uploads.
		if cageTemp {
			return
		}
		// Content-shape gate: file whose reachable code is
		// whitespace+comments, or that terminates with
		// die/exit/__halt_compiler before any statement,
		// cannot execute attacker-controlled code via web
		// request. BackWPup writes its working-job and
		// folder-cache state files this way. The earlier
		// signature/YARA pass and the path-only warning
		// below are the layers that fire on real droppers;
		// a structurally inert stub adds no signal.
		if isBenignPHPStubData(event.fd, data) {
			return
		}
		if looksLikePluginUpdate(path) {
			// Verified plugin update - emit one low-severity alert per temp directory.
			uploadsIdx := strings.Index(path, "/wp-content/uploads/")
			afterUploads := path[uploadsIdx+len("/wp-content/uploads/"):]
			tempDir := afterUploads
			if slashIdx := strings.Index(afterUploads, "/"); slashIdx > 0 {
				tempDir = afterUploads[:slashIdx]
			}
			updateDir := path[:uploadsIdx] + "/wp-content/uploads/" + tempDir
			fm.sendAlertWithPath(alert.Warning, "php_in_uploads_realtime",
				fmt.Sprintf("Plugin update in uploads: %s", updateDir),
				"Verified: matching plugin exists in plugins/", updateDir, procInfo)
			return
		}
		// Suppress the path-only "anomalous location" warning
		// when the file is structurally a duplicate (cPanel
		// restore staging) or a known plugin probe shape that
		// never carries executable input. Signature/YARA scans
		// already ran above, so any real malicious content is
		// reported through its own pipeline.
		if looksLikeCpanelRestoreStaging(path) {
			return
		}
		if looksLikeWPOptimizeProbe(path, data) {
			return
		}
		fm.sendScannedAlert(alert.Warning, "php_in_uploads_realtime",
			fmt.Sprintf("PHP file in uploads (no webshell markers): %s", path),
			"Anomalous location for PHP, but content is clean",
			path, procInfo, scannedIdentity(event.fd))
		return
	}

	// PHP in languages/upgrade directories.
	// Path-only Critical buried real alerts under location noise (WPML
	// translation queues, WP auto-update staging). Run content analysis
	// on every file -- a real rule fires Critical, clean real code gets a
	// Warning, and inert stubs stay quiet. No filename allowlist: an attacker
	// must not be able to hide a backdoor by naming it like a translation or
	// index file.
	if (strings.Contains(path, "/wp-content/languages/") || strings.Contains(path, "/wp-content/upgrade/")) &&
		isPHPExtension(nameLower) {
		if fm.inspectPHPContent(event.fd, path, procInfo, webshell).matched {
			markDropperContentSuspicious()
		} else {
			// Keep package verification even when a loose cache file
			// would not warrant a location warning.
			if fm.handleStagedPackageFile(path, wpVerdict, procInfo) || cageTemp {
				return
			}
			// Translation caches and comment-only stubs require a stable,
			// complete body. A no-argument PHP terminator is safe from a
			// prefix because all following bytes are unreachable, so retain
			// the old bounded-head fallback for oversized files.
			data := readCompleteFromFd(event.fd, checks.MaxInertPHPScanBytes)
			if data != nil && checks.IsBenignPHPStubBytesComplete(data, true) {
				return
			}
			if data == nil && checks.IsBenignPHPStubBytesComplete(readFromFd(event.fd, 65536), false) {
				return
			}
			// WordPress 6.5+ writes *.l10n.php translation caches here as pure
			// data return arrays. Suppress by content structure, not filename.
			if isWPTranslationCacheData(event.fd, data) {
				return
			}
			// A core update copies the new version file here to read the
			// release requirements. Literal assignments to the version
			// variables cannot run code; the whole body must be seen.
			if data != nil && checks.IsWPVersionDataBytesComplete(data, true) {
				return
			}
			fm.sendScannedAlert(alert.Warning, "php_in_sensitive_dir_realtime",
				fmt.Sprintf("PHP file created in sensitive WP directory (content clean): %s", path), "", path, procInfo, scannedIdentity(event.fd))
		}
		return
	}

	// PHP content analysis (C3 - read from fd).
	// .htaccess, .user.ini, and .config executable checks are handled
	// earlier in this function (before the /tmp early-return) so specific
	// file types take precedence over the /tmp generic block.
	if isPHPSourceExtension(nameLower) {
		result := fm.inspectPHPContent(event.fd, path, procInfo, webshell)
		if result.matched {
			markDropperContentSuspicious()
		} else if event.cacheable != nil {
			*event.cacheable = result.complete
		}
		return
	}

	// Credential log files (content read from the event fd). The name says
	// nothing else about the file, so the checks below still run.
	if checks.IsCredentialLogName(nameLower) && !strings.HasSuffix(nameLower, ".zip") {
		fm.checkCredentialLog(event.fd, path, procInfo)
	}

	// HTML phishing page detection (uses event fd for content, unix.Fstat for size)
	if isHTMLPage(nameLower) {
		fm.checkHTMLPhishing(event.fd, path, procInfo)
		return
	}

	// PHP carried inside an image file (uses event fd for content).
	if contenttype.IsImageExt(filepath.Ext(nameLower)) {
		if fm.checkImagePayload(event.fd, path, procInfo) {
			markDropperContentSuspicious()
		}
		return
	}

	// Phishing kit ZIP archives (path-based)
	if strings.HasSuffix(nameLower, ".zip") {
		fm.checkPhishingZip(path, nameLower, procInfo, event.fd)
		return
	}

	// CGI scripts in web-accessible directories (Perl, Python, Bash, Ruby)
	// Detect backdoor toolkits like LEVIATHAN that use non-PHP scripts.
	if hostedCGI {
		fm.checkCGIBackdoor(event.fd, path, procInfo)
		return
	}

	// Every .config file and credential log name is admitted for content,
	// which takes it out of the dropper-only route that would have judged an
	// executable.
	if !event.phpExecutable && cand != nil && looksLikePHPWebshell(cand.Head) {
		markDropperContentSuspicious()
	}
}

// checkTmpExecutable is independent of configuration syntax: a shell can
// execute a file even when its basename routes it to a configuration scanner.
func (fm *FileMonitor) checkTmpExecutable(event fileEvent, procInfo string) {
	path := event.path
	if !underTempRoot(path) {
		return
	}
	var tmpStat unix.Stat_t
	if err := unix.Fstat(event.fd, &tmpStat); err == nil {
		isDir := tmpStat.Mode&unix.S_IFMT == unix.S_IFDIR
		isExec := tmpStat.Mode&0111 != 0
		if !isDir && isExec {
			// A directory name proves nothing about the writer, so no
			// path is exempt. Root-owned drops from panel maintenance
			// or a live package transaction (an initramfs rebuild
			// after a kernel update) are rescored to Warning, never
			// suppressed. See demoteTmpExec for the gates.
			finding := alert.Finding{
				Severity:    alert.Critical,
				Check:       "executable_in_tmp_realtime",
				Message:     fmt.Sprintf("Executable created in %s: %s", filepath.Dir(path), path),
				Details:     fmt.Sprintf("Size: %d, Mode: %04o, UID: %d", tmpStat.Size, tmpStat.Mode&0777, tmpStat.Uid),
				FilePath:    path,
				ProcessInfo: procInfo,
			}
			dedupPath := path
			now := time.Now()
			work := tmpWorkDir(path)
			ev := tmpExecEvidence(event, tmpStat.Uid)
			ok, reason := tmpExecDemote(tmpStat.Uid, ev, now)
			switch {
			case ok:
				fm.tmpVouches.grant(event, reason, now)
			case tmpStat.Uid == 0 && ev.vanished:
				// The writer exited before its ancestry could be read. It
				// is judged by a writer already proven in the same
				// root-private work directory, or by a maintenance
				// process working inside it; a writer that is still
				// running and proved nothing never is.
				vouched, covered := fm.tmpVouches.covers(event, now)
				if !covered {
					vouched, covered = fm.tmpVouches.occupied(event, now)
				}
				if covered {
					ok, reason = true, vouched+" in this work directory, writer exited"
				} else {
					finding.Details += " [writer exited before its ancestry was read]"
				}
			}
			if ok {
				// Maintenance writes hundreds of executables into one work
				// directory. One finding stands for the directory per
				// cooldown so the burst cannot crowd other findings out of
				// the queue. Only demoted findings share a key: anything
				// else in the same directory keeps its own.
				finding.Severity = alert.Warning
				finding.Details += " [demoted: " + reason + "; one finding per work directory]"
				// NUL cannot occur in a file path. Separate warning cooldowns
				// even when a top-level file has no directory group.
				dedupPath = work + "\x00maintenance"
			}
			if dedupPath == path {
				fm.sendScannedFinding(&finding, scannedIdentity(event.fd), nil, path)
			} else {
				fm.sendFileFindingWithDedup(finding, dedupPath)
			}
		}
	}
}

// checkCrontab scans a freshly-written /var/spool/cron/<user> file for the
// known persistence-marker patterns (literal + base64-decoded). Reads from
// the event fd, not the path, so an attacker swapping the file post-event
// cannot redirect us. Root crontab drift is tracked separately via
// hash-baseline by the polled CheckCrontabs.
func (fm *FileMonitor) checkCrontab(fd int, path, procInfo string) {
	user := filepath.Base(path)
	if user == "" || user == "root" || user == filepath.Base(cronSpoolDir()) {
		return
	}
	const limit = 65536
	recordReadTruncation(fd, limit, "crontab")
	data, scanned := readVersionedFileFromFd(fd, limit+1)
	if data == nil {
		return
	}
	matched := checks.MatchCrontabPatternsDeep(string(data[:min(len(data), limit)]), fm.currentCfg())
	if len(matched) == 0 {
		if len(data) > limit {
			// A size warning must not claim the cooldown for a confirmed match.
			fm.sendScannedFinding(&alert.Finding{
				Severity:    alert.High,
				Check:       "suspicious_crontab",
				Message:     fmt.Sprintf("Crontab too large to inspect in real time: %s", path),
				Details:     "Only the start of the crontab was checked. Review the full file.",
				FilePath:    path,
				ProcessInfo: procInfo,
			}, scanned, nil, path+"\x00oversized")
		}
		return
	}
	fm.sendScannedAlert(alert.Critical, "suspicious_crontab",
		fmt.Sprintf("Suspicious crontab written for user %s: %v", user, matched),
		fmt.Sprintf("File: %s\nPatterns matched: %v", path, matched),
		path, procInfo, scanned)
}

// checkHtaccess reads .htaccess content from the event fd and checks for injection.
// C3 - reads from fd, not path.
func (fm *FileMonitor) checkHtaccess(fd int, path, procInfo string) {
	recordReadTruncation(fd, htaccessRealtimeMaxBytes, "htaccess")
	data, scanned := readVersionedFileFromFd(fd, htaccessRealtimeMaxBytes+1)
	if data == nil {
		return
	}
	if len(data) > htaccessRealtimeMaxBytes {
		// A size warning must not claim the cooldown for a confirmed match.
		fm.sendScannedFinding(&alert.Finding{
			Severity:    alert.High,
			Check:       "htaccess_injection_realtime",
			Message:     fmt.Sprintf(".htaccess too large to inspect in real time: %s", path),
			Details:     "The file exceeds the real-time .htaccess scan limit and may hide malicious directives.",
			FilePath:    path,
			ProcessInfo: procInfo,
		}, scanned, nil, path+"\x00oversized")
		return
	}

	findings, _ := checks.AuditHtaccessContent(path, data)
	// Each matching line can produce a finding. Share the file digest
	// across checks and submit only the first match for each check.
	var version string
	seen := make(map[string]bool)
	for _, f := range findings {
		if seen[f.Check] {
			continue
		}
		seen[f.Check] = true
		if f.Check == "htaccess_injection" {
			fm.sendScannedAlert(f.Severity, "htaccess_injection_realtime", f.Message, f.Details, path, procInfo, scanned)
			continue
		}
		// Automatic cleaning acts on these checks. A cooldown on the path
		// alone would hide directives put back right after a cleaning.
		finding := alert.Finding{
			Severity: f.Severity, Check: f.Check, Message: f.Message, Details: f.Details,
			FilePath: path, ProcessInfo: procInfo,
		}
		if version == "" {
			version = fileVersionDedupPath(path, data, scanned)
		}
		fm.sendFileFindingWithDedup(finding, version)
	}

	fm.sendShieldOverrideAlerts(path, data, procInfo, scanned)

	// Run signature/YARA scanning on .htaccess content
	fm.scanSignatures(data, int64(len(data)), path, ".htaccess", procInfo, fd, scanned, nil)
}

// sendShieldOverrideAlerts reports settings that switch PHP Shield off, only
// while the Shield is in use.
func (fm *FileMonitor) sendShieldOverrideAlerts(path string, data []byte, procInfo string, scanned os.FileInfo) {
	if fm.cfg == nil || !fm.cfg.PHPShield.Enabled {
		return
	}
	for _, f := range checks.ShieldOverrideFindings(path, data) {
		fm.sendScannedAlert(f.Severity, f.Check, f.Message, f.Details, path, procInfo, scanned)
	}
}

// checkUserINI reads the event fd so a path replacement cannot change the
// content being analyzed.
func (fm *FileMonitor) checkUserINI(fd int, path, procInfo string) {
	recordReadTruncation(fd, checks.PHPConfigMaxBytes, "user_ini")
	data, scanned := readVersionedFileFromFd(fd, checks.PHPConfigMaxBytes+1)
	if data == nil {
		return
	}
	if len(data) > checks.PHPConfigMaxBytes {
		fm.sendScannedAlert(alert.High, "php_config_realtime",
			fmt.Sprintf("PHP configuration too large to inspect: %s", path),
			"The file exceeds the PHP configuration scan limit and may hide dangerous directives.",
			path, procInfo, scanned)
		return
	}
	fm.sendShieldOverrideAlerts(path, data, procInfo, scanned)
	if dangerous := checks.PHPConfigSecurityBypasses(string(data)); len(dangerous) > 0 {
		fm.sendScannedAlert(alert.Critical, "php_config_realtime",
			fmt.Sprintf("PHP security configuration weakened: %s", path),
			fmt.Sprintf("Dangerous settings:\n- %s", strings.Join(dangerous, "\n- ")), path, procInfo, scanned)
		return
	}

	// Run signature/YARA scanning on PHP configuration content.
	fm.scanSignatures(data, int64(len(data)), path, ".ini", procInfo, fd, scanned, nil)
}

var realtimePHPDecoders = [...]string{"base64_decode", "gzinflate", "gzuncompress", "str_rot13", "gzdecode"}

var directPHPDecoderExecutionRE = regexp.MustCompile(
	`(?i)\b(?:eval|assert)\s*\(\s*@?\s*(?:` +
		strings.Join(realtimePHPDecoders[:], "|") + `)\s*\(`,
)

// A decoder must be inside the argument list. A second expression in
// the same statement can be unrelated. For assert, keep the same-line
// restriction except for a decoder passed directly.
func hasDecodedPHPExecution(calls string) bool {
	if directPHPDecoderExecutionRE.MatchString(calls) {
		return true
	}
	depth, evalDepth, assertDepth := 0, 0, 0
	for i := 0; i < len(calls); i++ {
		switch calls[i] {
		case '(':
			depth++
			end := i
			for end > 0 && isPHPSpace(calls[end-1]) {
				end--
			}
			start := end
			for start > 0 && isPHPIdentifierPart(calls[start-1]) {
				start--
			}
			name := calls[start:end]
			switch name {
			case "eval":
				if evalDepth == 0 {
					evalDepth = depth
				}
			case "assert":
				if assertDepth == 0 {
					assertDepth = depth
				}
			default:
				if (evalDepth > 0 || assertDepth > 0) && slices.Contains(realtimePHPDecoders[:], name) {
					return true
				}
			}
		case ')':
			if depth == evalDepth {
				evalDepth = 0
			}
			if depth == assertDepth {
				assertDepth = 0
			}
			depth = max(depth-1, 0)
		case '\n':
			assertDepth = 0
		case ';', '{', '}':
			depth, evalDepth, assertDepth = 0, 0, 0
		}
	}
	return false
}

const packedPHPLiteral = `(?:'[a-z0-9+/=]{12,}'|"[a-z0-9+/=]{12,}")`

// phpGap is what PHP allows between two tokens. Comments inside an
// interpolated string are still in the text this is matched against.
const phpGap = `(?:\s|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/|(?:#|//)[^\r\n]*)*`

var packedLiteralPHPExecutionRE = regexp.MustCompile(strings.ReplaceAll(
	`(?i)^(?:eval|assert)\s*\(\s*@?\s*`+
		`(?:base64_decode\s*\(\s*`+packedPHPLiteral+`\s*\)`+
		`|(?:gzinflate|gzuncompress|str_rot13|gzdecode)\s*\(\s*`+
		`base64_decode\s*\(\s*`+packedPHPLiteral+`\s*\)\s*\))\s*\)`,
	`\s*`, phpGap))

var confirmedPHPExecNames = map[string]struct{}{
	"assert": {}, "create_function": {}, "eval": {}, "exec": {},
	"passthru": {}, "popen": {}, "proc_open": {}, "shell_exec": {},
	"system": {}, "file_get_contents": {},
}

var (
	phpFunctionImportRE = regexp.MustCompile(`(?is)\buse\s+function\s+([^;]+);`)
	// Only the clauses matter. A namespace prefix need not be ASCII.
	phpGroupImportRE = regexp.MustCompile(`(?is)\buse\s+[^;{}()]+\{([^{}]*)\}\s*;`)
	phpIdentifierRE  = regexp.MustCompile(`[a-z_][a-z0-9_]*`)
)

type phpNamespaceScope struct {
	id         int
	start, end int
	named      bool
}

// Every call in a packed expression must resolve to a built-in, including
// inner decoders that can be imported independently of the outer one.
func hasPackedLiteralPHPExecution(executable, structure, builtins string) bool {
	for _, match := range directPHPDecoderExecutionRE.FindAllStringIndex(builtins, -1) {
		start := match[0]
		if span := packedLiteralPHPExecutionRE.FindStringIndex(executable[start:]); span != nil &&
			structure[start:start+span[1]] == builtins[start:start+span[1]] {
			return true
		}
	}
	return false
}

// maskUserDispatchedPHPCalls blanks the names of execution primitives where
// they are not one. calls keeps every function call, and builtins only those
// that no function of the script can answer. Variable names are case-sensitive.
func maskUserDispatchedPHPCalls(structure string) (calls, builtins string) {
	code := lowerPHP(structure)
	masked, maskedUser := []byte(code), []byte(structure)
	scopes := phpNamespaceScopes(code)
	importedAliases := importedPHPFunctionAliases(code, scopes)
	for i := 0; i < len(code); {
		if !isPHPIdentifierStart(code[i]) {
			i++
			continue
		}
		end := i + 1
		for end < len(code) && isPHPIdentifierPart(code[end]) {
			end++
		}
		name := code[i:end]
		// PHP includes high bytes in identifiers. The regexp word boundary
		// does not, so an ASCII suffix must not prove a built-in call.
		if strings.IndexFunc(name, func(r rune) bool { return r >= 128 }) >= 0 {
			for j := i; j < end; j++ {
				masked[j], maskedUser[j] = ' ', ' '
			}
		}
		if _, dangerous := confirmedPHPExecNames[name]; !dangerous && !slices.Contains(realtimePHPDecoders[:], name) {
			i = end
			continue
		}
		next := end
		for next < len(code) && isPHPSpace(code[next]) {
			next++
		}
		previous := i - 1
		for previous >= 0 && isPHPSpace(code[previous]) {
			previous--
		}
		if next >= len(code) || code[next] != '(' {
			i = end
			continue
		}
		call := checks.StartsPHPFunctionCall(code, i)
		unsafeDispatch := !call
		qualified := previous >= 0 && code[previous] == '\\'
		if qualified && (name == "eval" || !isExplicitGlobalPHPCall(code, i)) {
			unsafeDispatch = true
		}
		if !qualified && name != "eval" {
			scopeID, named := phpNamespaceAt(scopes, i)
			if named || importedAliases[scopeID][name] {
				unsafeDispatch = true
			}
		}
		for j := i; j < end; j++ {
			if !call {
				masked[j] = ' '
			}
			if unsafeDispatch {
				maskedUser[j] = ' '
			}
		}
		i = end
	}
	return string(masked), string(maskedUser)
}

func importedPHPFunctionAliases(code string, scopes []phpNamespaceScope) map[int]map[string]bool {
	aliases := make(map[int]map[string]bool)
	addAliases := func(scopeID int, clauses string) {
		if aliases[scopeID] == nil {
			aliases[scopeID] = make(map[string]bool)
		}
		for clause := range strings.SplitSeq(clauses, ",") {
			identifiers := phpIdentifierRE.FindAllString(clause, -1)
			if len(identifiers) > 0 {
				aliases[scopeID][identifiers[len(identifiers)-1]] = true
			}
		}
	}
	for _, match := range phpFunctionImportRE.FindAllStringSubmatchIndex(code, -1) {
		if len(match) < 4 || match[2] < 0 {
			continue
		}
		scopeID, _ := phpNamespaceAt(scopes, match[0])
		addAliases(scopeID, code[match[2]:match[3]])
	}
	for _, match := range phpGroupImportRE.FindAllStringSubmatchIndex(code, -1) {
		if len(match) < 4 || match[2] < 0 {
			continue
		}
		scopeID, _ := phpNamespaceAt(scopes, match[0])
		for clause := range strings.SplitSeq(code[match[2]:match[3]], ",") {
			clause = strings.TrimSpace(clause)
			const keyword = "function"
			if !strings.HasPrefix(clause, keyword) || len(clause) == len(keyword) || !isPHPSpace(clause[len(keyword)]) {
				continue
			}
			addAliases(scopeID, clause[len(keyword):])
		}
	}
	return aliases
}

func phpNamespaceScopes(code string) []phpNamespaceScope {
	type declaration struct {
		start, body int
		brace       bool
		named       bool
	}
	var declarations []declaration
	for i := 0; i < len(code); {
		if !isPHPIdentifierStart(code[i]) {
			i++
			continue
		}
		end := i + 1
		for end < len(code) && isPHPIdentifierPart(code[end]) {
			end++
		}
		if code[i:end] != "namespace" {
			i = end
			continue
		}
		previous := i - 1
		for previous >= 0 && isPHPSpace(code[previous]) {
			previous--
		}
		if previous >= 0 && strings.ContainsRune("$>:\\", rune(code[previous])) {
			i = end
			continue
		}
		cursor := end
		for cursor < len(code) && isPHPSpace(code[cursor]) {
			cursor++
		}
		named := false
		if cursor < len(code) && isPHPIdentifierStart(code[cursor]) {
			named = true
			for cursor < len(code) {
				if isPHPIdentifierPart(code[cursor]) || code[cursor] == '\\' {
					cursor++
					continue
				}
				break
			}
			for cursor < len(code) && isPHPSpace(code[cursor]) {
				cursor++
			}
		}
		if cursor >= len(code) || code[cursor] != ';' && code[cursor] != '{' {
			i = end
			continue
		}
		declarations = append(declarations, declaration{start: i, body: cursor + 1, brace: code[cursor] == '{', named: named})
		i = cursor + 1
	}

	scopes := make([]phpNamespaceScope, 0, len(declarations))
	for index, declaration := range declarations {
		end := len(code)
		if declaration.brace {
			depth := 1
			for cursor := declaration.body; cursor < len(code); cursor++ {
				switch code[cursor] {
				case '{':
					depth++
				case '}':
					depth--
					if depth == 0 {
						end = cursor
						cursor = len(code)
					}
				}
			}
		} else if index+1 < len(declarations) {
			end = declarations[index+1].start
		}
		scopes = append(scopes, phpNamespaceScope{id: index + 1, start: declaration.body, end: end, named: declaration.named})
	}
	return scopes
}

func phpNamespaceAt(scopes []phpNamespaceScope, offset int) (int, bool) {
	for _, scope := range scopes {
		if offset >= scope.start && offset < scope.end {
			return scope.id, scope.named
		}
	}
	return 0, false
}

func isExplicitGlobalPHPCall(code string, nameStart int) bool {
	slash := nameStart - 1
	if slash < 0 || code[slash] != '\\' {
		return false
	}
	return slash == 0 || code[slash-1] != '\\' && !isPHPIdentifierPart(code[slash-1])
}

func isPHPIdentifierStart(b byte) bool {
	return b >= 0x80 || b == '_' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func isPHPIdentifierPart(b byte) bool {
	return isPHPIdentifierStart(b) || b >= '0' && b <= '9'
}

func isPHPSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

// phpExecution is what PHP code shows without its comments and strings, so
// neither can hide a call or fake one.
type phpExecution struct {
	flow   bool // request input reaches a built-in execution primitive
	packed bool // a literal encoded payload is executed
	// These also count calls that a function of the script may answer.
	suspectFlow   bool
	suspectDecode bool
	shellCall     bool
	eval          bool   // the eval construct is used
	decoder       string // named on the line of an eval or assert
}

func (e phpExecution) confirmed() bool { return e.flow || e.packed }

// judgePHPExecution takes the checks.PHPExecutableCode and
// checks.PHPRequestFlowStructure of one source, not lowered.
func judgePHPExecution(source, structure string) phpExecution {
	calls, builtins := maskUserDispatchedPHPCalls(structure)
	lowered := lowerPHP(source)
	judged := phpExecution{
		packed:        hasPackedLiteralPHPExecution(lowered, structure, builtins),
		suspectFlow:   looksLikePHPWebshell([]byte(calls)) && !checks.PHPReadsOnlyServerValues(source, structure),
		suspectDecode: hasDecodedPHPExecution(calls),
		shellCall:     checks.PHPShellCallReadsRequest(source, structure),
		eval:          phpEvalRE.MatchString(calls),
		decoder:       phpDecoderByExecution(lowered),
	}
	judged.flow = judged.suspectFlow && confirmedPHPFlow.matches([]byte(checks.MaskPHPServerValues(source, builtins)))
	request := checks.JudgePHPRequestCode(source, structure)
	judged.suspectFlow = judged.suspectFlow || request.Found()
	judged.flow = judged.flow || request.Proven
	return judged
}

var phpEvalRE = regexp.MustCompile(`\beval\s*\(`)

// phpDecoderByExecution returns the decoder that lowered code names on the line
// of an eval or assert. Same-line nesting only: plugins use these functions in
// unrelated places.
func phpDecoderByExecution(lowered string) string {
	for line := range strings.SplitSeq(lowered, "\n") {
		if !strings.Contains(line, "eval(") && !strings.Contains(line, "assert(") {
			continue
		}
		for _, decoder := range realtimePHPDecoders {
			if strings.Contains(line, decoder) {
				return decoder
			}
		}
	}
	return ""
}

// phpWindowAnchorRE finds text that is PHP code if it is a call of an execution
// primitive, an assignment of request input, a call that request input names or
// a shell command in backticks that holds request input.
var phpWindowAnchorRE = regexp.MustCompile(`(?i)\b(?:eval|assert|create_function|system|passthru|exec|shell_exec|popen|proc_open|pcntl_exec)` + phpGap + `\(` +
	`|\$\w+` + phpGap + `=` + phpGap + `@?` + phpGap + `(?:\$[_{G\s]|file_get_contents)` +
	`|\$_(?:GET|POST|REQUEST|COOKIE|SERVER)` + phpGap + `\[[^\]]{0,64}\]` + phpGap + `\(` +
	`|\bcall_user_func(?:_array)?` + phpGap + `\(` + phpGap + `@?` + phpGap + `\$_` +
	`|(?:=|\b(?:echo|print|return))` + phpGap + "`[^`<]{0,256}\\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\\b")

// phpWindowBudget bounds the bytes read again in a window that keeps opening
// strings and comments around calls.
const phpWindowBudget = 16 * phpRealtimeTailBytes

// judgePHPWindow judges a part of a PHP file that can open inside a string or a
// comment. It reads the code again from every anchor that no earlier reading
// shows as code. A reading can be wrong about the text before an anchor, so a
// call on a line it shows differently is judged once more with that line. A
// quoted call may be judged too: nothing here is proof.
func judgePHPWindow(window string) phpExecution {
	// The rest of the file may read any request input.
	const tag = "<?php $_;"
	var readings []string // each ends with the same bytes as window
	// A decoder can stand in text that no reading shows.
	judged := phpExecution{decoder: phpDecoderByExecution(lowerPHP(window))}
	budget := phpWindowBudget
	for from := 0; from < len(window); {
		match := phpWindowAnchorRE.FindStringIndex(window[from:])
		if match == nil {
			break
		}
		at := from + match[0]
		from = at + 1
		// The rest of the line can hold request input for the call.
		before := window[strings.LastIndexByte(window[:at], '\n')+1 : at]
		after := window[at:]
		shown := slices.IndexFunc(readings, func(read string) bool { return read[len(read)-len(after)] == window[at] })
		if shown >= 0 {
			read := readings[shown]
			offset := len(read) - len(after)
			// Text before it does not change an assignment. A call needs its
			// line as it is, and no quoted "->" further up that makes it a method.
			if window[at] == '$' || !checks.StartsPHPFunctionCall(before, len(before)) ||
				strings.HasSuffix(read[:offset], before) && checks.StartsPHPFunctionCall(read, offset) {
				continue
			}
			after = after[:phpCallLinesEnd(read[offset:])]
		}
		code := tag + phpUnquoted.Replace(phpInputRE.ReplaceAllString(before, "$$_POST")) + after
		if budget -= len(code); budget < 0 {
			// A long generated line of ordinary calls can exhaust the
			// budget too. It takes input or a decoder to warrant an alert.
			judged.suspectFlow = judged.suspectFlow || !checks.PHPReadsOnlyServerValues(window, window)
			lowered := lowerPHP(window)
			judged.suspectDecode = judged.suspectDecode || slices.ContainsFunc(realtimePHPDecoders[:], func(name string) bool {
				return strings.Contains(lowered, name)
			})
			break
		}
		if shown < 0 {
			readings = append(readings, checks.PHPCodeOutsideStrings(code))
		}
		seen := judgePHPExecution(checks.PHPExecutableCode(code), checks.PHPRequestFlowStructure(code))
		judged.suspectFlow = judged.suspectFlow || seen.suspectFlow
		judged.suspectDecode = judged.suspectDecode || seen.suspectDecode
		judged.shellCall = judged.shellCall || seen.shellCall
		judged.eval = judged.eval || seen.eval
	}
	return judged
}

// phpCallLinesEnd returns the end of the line on which the call at the start of
// code closes its argument list. code must have comments and strings blanked.
func phpCallLinesEnd(code string) int {
	depth, open := 0, strings.IndexByte(code, '(')
	for i, c := range []byte(code) {
		switch c {
		case '(':
			depth++
		case ')':
			depth--
		case '\n':
			if i > open && depth <= 0 {
				return i
			}
		}
	}
	return len(code)
}

var phpInputRE = regexp.MustCompile(`(?i)php://input`)

// phpUnquoted keeps the text before a call from opening a string, a comment or
// inline HTML. A request variable named by a string stays one.
var phpUnquoted = strings.NewReplacer("'_", " $_", `"_`, " $_", "'", " ", `"`, " ", "`", " ", "/", ";", "*", ";", "#", ";", "<", ";", "?", ";")

// lowerPHP lowers ASCII letters only. strings.ToLower changes the length of
// some text, and offsets must name the same byte in every view of a source.
func lowerPHP(code string) string {
	lowered := []byte(code)
	for i, c := range lowered {
		if c >= 'A' && c <= 'Z' {
			lowered[i] = c + 'a' - 'A'
		}
	}
	return string(lowered)
}

// phpWebshellAlert is how a file reports request input that reaches a PHP
// execution primitive.
type phpWebshellAlert struct{ check, message string }

var webshellContentAlert = phpWebshellAlert{"webshell_content_realtime", "Webshell pattern detected"}

// checkPHPContent reads PHP content from the event fd and checks for malicious patterns.
// C3 - reads from fd, not path.
func (fm *FileMonitor) checkPHPContent(fd int, path, procInfo string) bool {
	return fm.inspectPHPContent(fd, path, procInfo, webshellContentAlert).matched
}

// A missing verdict is distinct from a clean scan: only the latter may be
// reused when a file is placed at another name.
type contentScanResult struct {
	matched  bool
	complete bool
}

// Realtime reads the start and the end of a PHP file. Attackers append payloads
// to large legitimate files. Signatures match loose words of a large plugin, so
// they get only checks.RealtimeCodeHeadBytes of it here; the scheduled scan
// reads the rest.
const (
	phpRealtimeHeadBytes = 65536
	phpRealtimeTailBytes = 32768
)

func (fm *FileMonitor) inspectPHPContent(fd int, path, procInfo string, webshell phpWebshellAlert) contentScanResult {
	recordReadTruncation(fd, phpRealtimeHeadBytes, "php_check")
	data, scanned := readVersionedFileFromFd(fd, phpRealtimeHeadBytes)
	if data == nil {
		return contentScanResult{}
	}
	whole := scanned != nil && scanned.Size() == int64(len(data))
	complete := whole || scanned != nil && len(data) == phpRealtimeHeadBytes

	// An unconfirmed or suppressed finding leaves the event open to
	// independent checks. A completed response still ends the scan.
	var response *atomic.Bool
	report := func(data []byte, judged phpExecution, where string) (covered bool) {
		content := strings.ToLower(string(data))
		emit := func(f alert.Finding, confirmed bool) bool {
			if response == nil {
				response = new(atomic.Bool)
			}
			f.Severity = alert.Critical
			f.Message += ": " + f.FilePath
			f.Details += where
			f.ProcessInfo = procInfo
			f.RealtimeFileResponse = response
			if confirmed {
				fm.sendConfirmedPHPFinding(fd, data, scanned, f)
				return response.Load() || !fm.fileResponseSuppressed(f)
			}
			fm.sendScannedFinding(&f, scanned, nil, f.FilePath)
			return false
		}
		if judged.suspectFlow || looksLikePHPWebshell(data) {
			if emit(alert.Finding{
				Check: webshell.check, FilePath: path, Message: webshell.message,
				Details: "Request input reaches a dangerous PHP execution primitive",
			}, judged.confirmed()) {
				return true
			}
		} else if line := shellLineWithRequest(content); line != "" {
			emit(alert.Finding{
				Check: webshellContentAlert.check, FilePath: path, Message: webshellContentAlert.message,
				Details: "Shell execution with request input on same line: " + line,
			}, false)
		} else if judged.shellCall {
			emit(alert.Finding{
				Check: webshellContentAlert.check, FilePath: path, Message: webshellContentAlert.message,
				Details: "Shell execution with request input",
			}, false)
		}
		if message, details := phpDropperURL(content); message != "" {
			emit(alert.Finding{Check: "php_dropper_realtime", FilePath: path, Message: message, Details: details}, false)
		}
		if judged.packed {
			return emit(alert.Finding{
				Check: "obfuscated_php_realtime", FilePath: path, Message: "Obfuscated PHP detected",
				Details: "PHP code executes an encoded payload",
			}, true)
		}
		if message, details := phpObfuscation(content, judged); message != "" {
			emit(alert.Finding{Check: "obfuscated_php_realtime", FilePath: path, Message: message, Details: details}, false)
		}
		return false
	}
	code := string(data)
	if !whole {
		// The rest of the file may read any request input.
		code = "<?php $_; ?>" + code
	}
	start := judgePHPExecution(checks.PHPExecutableCode(code), checks.PHPRequestFlowStructure(code))
	if report(data, start, "") {
		return contentScanResult{matched: true}
	}
	if !whole {
		tail := readTailFromFd(fd, phpRealtimeTailBytes)
		complete = complete && len(tail) == phpRealtimeTailBytes
		end := judgePHPWindow(string(tail))
		end.eval = end.eval || start.eval
		report(tail, end, " (end of file)")
	}

	result := fm.scanPHPRules(fd, data, scanned, path, procInfo, response)
	result.matched = result.matched || response != nil
	result.complete = result.complete && complete
	return result
}

// A response shared by several checks must not turn a suppressed report
// into evidence that another check has already acted on the event.
func (fm *FileMonitor) fileResponseSuppressed(f alert.Finding) bool {
	cfg := fm.currentCfg()
	if cfg == nil || cfg.StatePath == "" {
		return false
	}
	suppressed, err := state.SuppressedAt(cfg.StatePath, f)
	return suppressed || err != nil
}

// phpObfuscation describes how lowered content hides the code it runs.
func phpObfuscation(content string, judged phpExecution) (message, details string) {
	if judged.decoder != "" {
		return "Obfuscated PHP detected", fmt.Sprintf("PHP code execution with %s on same line", judged.decoder)
	}
	if judged.suspectDecode {
		return "Obfuscated PHP detected", "PHP code execution with decoded text"
	}
	// Fragmented base64 evasion: $a="base"; $b="64_decode"; $c=$a.$b;
	if (judged.eval || strings.Contains(content, "eval(")) && (strings.Contains(content, `"base"`) || strings.Contains(content, "'base'")) && strings.Contains(content, "64_dec") {
		return "Fragmented base64_decode evasion detected", "base64_decode function name split across string variables"
	}
	// Massive variable concatenation payload ($z .= "xxxx"; repeated thousands of times)
	if concats := strings.Count(content, ".= \""); concats > 50 && (judged.eval || containsFunc(content, "eval(")) {
		return fmt.Sprintf("Concatenation payload detected (%d concat ops)", concats),
			"Variable built from hundreds of string concatenations then executed"
	}
	return "", ""
}

// phpDropperURL reports remote payload fetching. Paste sites are always
// suspicious. GitHub raw URLs only flag when combined with a dangerous call on
// the same line (legitimate plugins use GitHub for update checks).
func phpDropperURL(content string) (message, details string) {
	for _, p := range []string{"pastebin.com/raw", "paste.ee/r/", "ghostbin.co/paste/", "hastebin.com/raw/"} {
		if strings.Contains(content, p) {
			return "PHP dropper with paste site URL", "Fetches from: " + p
		}
	}
	for _, gh := range []string{"gist.githubusercontent.com", "raw.githubusercontent.com"} {
		if !strings.Contains(content, gh) {
			continue
		}
		for line := range strings.SplitSeq(content, "\n") {
			if !strings.Contains(line, gh) {
				continue
			}
			for _, fn := range []string{"file_put_contents(", "fwrite(", "shell_", "passthru(", "popen("} {
				if strings.Contains(line, fn) {
					return "PHP dropper fetching from GitHub with dangerous call", fmt.Sprintf("URL: %s, Function: %s", gh, fn)
				}
			}
		}
	}
	return "", ""
}

// shellLineWithRequest returns the first line of lowered content with both a
// shell function and a request variable. Same-line narrowing is the actual
// detection: admin panels with both tokens in unrelated contexts stay quiet
// because they never co-occur on one line. A file-wide allowlist (e.g. "skip
// when 'wp_filesystem' appears anywhere") would be forgeable by any webshell
// that pastes the token into a comment.
func shellLineWithRequest(content string) string {
	for line := range strings.SplitSeq(content, "\n") {
		if !slices.ContainsFunc([]string{"$_request", "$_post", "$_get", "$_cookie", "$_server"}, func(v string) bool { return strings.Contains(line, v) }) {
			continue
		}
		// containsFunc avoids substring false positives (e.g. "WP_Filesystem("
		// matching "system(", "preg_exec(" matching "exec(")
		if slices.ContainsFunc([]string{"system(", "passthru(", "exec(", "shell_exec(", "popen("}, func(fn string) bool { return containsFunc(line, fn) }) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// scanPHPRules runs the signature and YARA rules over the start of a PHP file.
func (fm *FileMonitor) scanPHPRules(fd int, data []byte, scanned os.FileInfo, path, procInfo string, response *atomic.Bool) contentScanResult {
	contentSize := ruleFileSize(fd, data, scanned)

	// Skip signature/YARA scanning for verified CMS core files.
	// The wp_core periodic check validates files against official checksums;
	// if a file's hash matches a known-clean core file, signature matches
	// on it are false positives (e.g. $_POST in wp-includes, mail() in
	// PHPMailer, fsockopen() in POP3.php).
	// Hashed from the event descriptor, not by re-opening the path: the path
	// can resolve to clean core content while the bytes just scanned were
	// malicious, which would skip signature and YARA scanning for the file
	// that was actually examined.
	if !checks.CMSCacheEmpty() && checks.CMSCacheMayContainSize(contentSize) &&
		checks.IsVerifiedCMSHash(hashEventFD(fd, data, contentSize)) {
		return contentScanResult{complete: true}
	}

	head := data[:min(len(data), checks.RealtimeCodeHeadBytes)]
	return fm.scanSignatures(head, contentSize, path, phpRuleExt(path, head), procInfo, fd, scanned, response)
}

// Images fitting the combined read budget are scanned in one piece so a
// payload cannot straddle two independently evaluated windows. Larger files
// get a head and tail window; the middle is left to the deep scan, subject
// to thresholds.full_scan_max_file_mb.
const (
	imagePayloadHeadBytes = 65536
	imagePayloadTailBytes = 65536
)

// checkImagePayload looks for executable PHP inside a file served as an image.
// Returns true when a finding was raised.
//
// Two shapes reach the same verdict. A polyglot is a genuine image container
// with PHP appended or stored in a metadata chunk: it renders in a browser,
// passes an upload filter that trusts getimagesize, and executes the moment
// any PHP file includes its path. A file that only wears an image name and
// holds PHP source is the same backdoor without the disguise. Neither is
// legitimate under a served tree, so the container is reported as context
// rather than used as a gate.
//
// A PHP opening tag by itself is not evidence. Plugin screenshots quote one
// in their description chunks, so an execution, inclusion or remote-fetch
// construct is required alongside it.
func (fm *FileMonitor) checkImagePayload(fd int, path, procInfo string) bool {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size <= 0 {
		return false
	}
	scanned := scannedIdentity(fd)
	const readBudget = imagePayloadHeadBytes + imagePayloadTailBytes
	headBytes := imagePayloadHeadBytes
	if st.Size <= readBudget {
		headBytes = int(st.Size)
	}
	recordReadTruncation(fd, readBudget, "image_payload")
	head := readFromFd(fd, headBytes)
	if len(head) == 0 {
		return false
	}
	container, _ := contenttype.ImageContainer(head)

	evidence, found := phpExecutableContent(head)
	if !found && st.Size > readBudget {
		// The container verdict came from the head, so the tail is examined
		// for the payload alone.
		if tail := readTailFromFd(fd, imagePayloadTailBytes); tail != nil {
			evidence, found = phpExecutableContent(tail)
		}
	}
	if !found {
		return false
	}

	describedContainer := container
	if describedContainer == "" {
		describedContainer = "none (file is not a valid image)"
	}
	fm.sendScannedAlert(alert.Critical, "php_in_image_realtime",
		fmt.Sprintf("Executable PHP inside image file: %s", path),
		fmt.Sprintf("Container: %s\nEvidence: %s\nRemediation: this path is the payload; find and remove the PHP file that includes it", describedContainer, evidence),
		path, procInfo, scanned)
	return true
}

// checkHTMLPhishing judges an HTML page a site serves: the brand heuristic
// first, then the signature rules, which every page meets whatever its size
// and whether or not it has a form.
// Both the content and its size come from the event descriptor.
func (fm *FileMonitor) checkHTMLPhishing(fd int, path, procInfo string) {
	// Only check files in web-accessible directories.
	//
	// No path-allowlist below this point: the content gates (credential
	// inputs + brand impersonation + exfil/trust-badge) reject legitimate
	// framework HTML on their own. A previous allowlist for /wp-admin/,
	// /wp-content/themes/, /wp-content/plugins/, /node_modules/, /vendor/,
	// /.well-known/ let an attacker who compromised any of those dirs drop
	// a credential-harvesting page with full suppression.
	if !fm.underDocRoot(path) {
		return
	}

	recordReadTruncation(fd, checks.RealtimePageHeadBytes, "html_phishing")
	data, scanned := readVersionedFileFromFd(fd, checks.RealtimePageHeadBytes)
	if data == nil {
		return
	}

	size := ruleFileSize(fd, data, scanned)
	if brand := impersonatedBrand(data, size); brand != "" {
		fm.sendScannedAlert(alert.Critical, "phishing_realtime",
			fmt.Sprintf("Phishing page created (%s impersonation): %s", brand, path),
			fmt.Sprintf("Size: %d bytes", size), path, procInfo, scanned)
	}

	// The rules know the whole size, so a size-limited one is not fooled by
	// the part that was read.
	fm.scanSignatures(data, size, path, ".html", procInfo, fd, scanned, nil)
}

// impersonatedBrand names the brand a page imitates: brand text, a credential
// input, and a redirect, off-page request or trust badge. It returns an empty
// string for any other page. size is the full page size behind data.
func impersonatedBrand(data []byte, size int64) string {
	if size < 500 || size > 500000 {
		return ""
	}
	raw := string(data)
	content := strings.ToLower(raw)

	// Must have a form with credential inputs
	if !strings.Contains(content, "<form") && !strings.Contains(content, "<input") {
		return ""
	}
	hasCredInput := strings.Contains(content, "type=\"email\"") ||
		strings.Contains(content, "type=\"password\"") ||
		strings.Contains(content, "type='email'") ||
		strings.Contains(content, "type='password'") ||
		strings.Contains(content, "name=\"email\"") ||
		strings.Contains(content, "name=\"password\"") ||
		strings.Contains(content, "placeholder=\"you@")
	if !hasCredInput {
		return ""
	}

	// Check for brand impersonation
	brands := []struct {
		name     string
		patterns []string
	}{
		{"Microsoft/SharePoint", []string{"sharepoint", "onedrive", "microsoft 365", "outlook web", "office 365"}},
		{"Google", []string{"google drive", "google docs", "accounts.google", "gmail", "secured by google"}},
		{"Dropbox", []string{"dropbox"}},
		{"DocuSign", []string{"docusign"}},
		{"Adobe", []string{"adobe sign", "adobe document"}},
		{"Apple/iCloud", []string{"icloud", "apple id"}},
		{"Webmail", []string{"roundcube", "horde", "webmail login", "zimbra"}},
		{"Generic", []string{"secure access", "verify your", "confirm your identity", "account verification"}},
	}

	brandMatch := ""
	brandBody := checks.PhishingBrandText(raw)
	for _, b := range brands {
		if b.name == "Google" && checks.GooglePhishingTitle(content) {
			brandMatch = b.name
			break
		}
		for _, p := range b.patterns {
			if strings.Contains(brandBody, p) {
				brandMatch = b.name
				break
			}
		}
		if brandMatch != "" {
			break
		}
	}

	// Check for redirect/exfiltration patterns
	exfilPatterns := []string{
		"window.location.href", "window.location.replace", "window.location =",
		".workers.dev", "fetch(", "xmlhttprequest",
	}
	hasExfil := false
	for _, p := range exfilPatterns {
		if strings.Contains(content, p) {
			hasExfil = true
			break
		}
	}

	// Also check for trust badges (strong phishing signal)
	hasTrustBadge := strings.Contains(content, "secured by microsoft") ||
		strings.Contains(content, "secured by google") ||
		strings.Contains(content, "256-bit encrypted") ||
		strings.Contains(content, "256‑bit encrypted")

	if hasExfil || hasTrustBadge {
		return brandMatch
	}
	return ""
}

// checkCredentialLog reads a text file and checks if it contains harvested
// email:password pairs - output from an active phishing kit. The path is used
// only for the suppression/location checks; the content is read from the
// fanotify event fd (not re-opened by path) so an attacker cannot swap the
// file between the event and the read.
func (fm *FileMonitor) checkCredentialLog(fd int, path, procInfo string) {
	if !fm.underDocRoot(path) {
		return
	}

	// Exclude known config file paths - these legitimately contain email-like patterns.
	if strings.HasPrefix(path, "/etc/") {
		return
	}
	for _, suffix := range []string{".conf", ".cfg", ".ini", ".yaml", ".yml"} {
		if strings.HasSuffix(path, suffix) {
			return
		}
	}

	data, scanned := readVersionedFileFromFd(fd, 4096)
	detail, credentials := checks.AnalyzeCredentialLog(data, path)
	// The exact names are specific enough to accept looser content.
	if !credentials && credentialLogNames[strings.ToLower(filepath.Base(atomicWriteContentPath(path)))] {
		credLines, emailCount := countLooseCredentialLines(string(data))
		if credLines >= 5 {
			credentials = true
			detail = fmt.Sprintf("%d credential lines (email:password format) found", credLines)
		} else if emailCount >= 10 {
			detail = fmt.Sprintf("%d email addresses found in %s", emailCount, filepath.Base(path))
		}
	}
	switch {
	case credentials:
		fm.sendScannedAlert(alert.Critical, "credential_log_realtime",
			fmt.Sprintf("Harvested credential log detected: %s", path), detail, path, procInfo, scanned)
	case detail != "":
		fm.sendScannedAlert(alert.High, "credential_log_realtime",
			fmt.Sprintf("Possible harvested email list: %s", path), detail, path, procInfo, scanned)
	}
}

func countLooseCredentialLines(content string) (credLines, emailCount int) {
	for _, line := range strings.Split(content, "\n") {
		if !strings.Contains(line, "@") {
			continue
		}
		emailCount++
		for _, delim := range []string{":", "|", "\t", ","} {
			parts := strings.SplitN(strings.TrimSpace(line), delim, 3)
			if len(parts) < 2 {
				continue
			}
			secret := strings.TrimSpace(parts[1])
			if strings.Contains(parts[0], "@") && secret != "" && !strings.Contains(secret, " ") {
				credLines++
				break
			}
		}
	}
	return credLines, emailCount
}

// checkPhishingZip checks if a newly created ZIP file matches known
// phishing-kit archive name patterns. The signal is the COMBINATION of a
// brand name and a phishing-suggestive token in the same filename --
// "office365-login.zip", "paypal-verify.zip", "microsoft-secure.zip".
// Plain plugin distribution backups (google-site-kit.zip, mailchimp.zip)
// have a brand without an action verb and don't fire.
func (fm *FileMonitor) checkPhishingZip(path, nameLower, procInfo string, fd int) {
	if !fm.underDocRoot(path) {
		return
	}

	// Brand impersonation targets: filenames mimicking a service users log in to.
	brands := []string{
		"office365", "office 365", "sharepoint", "onedrive",
		"microsoft", "outlook", "google", "gmail",
		"dropbox", "docusign", "adobe", "wetransfer",
		"paypal", "apple", "icloud", "netflix",
		"facebook", "instagram", "linkedin",
		"webmail", "roundcube", "cpanel",
	}
	// Phishing-suggestive verbs/nouns. These must co-occur with a brand
	// for the rule to fire. "kit" is intentionally NOT here -- many
	// official WordPress plugin slugs end in -kit (google-site-kit,
	// mailchimp-for-wp-kit) and were the dominant FP source.
	phishingIndicators := []string{
		"login", "signin", "sign-in", "sign_in",
		"verify", "verification",
		"secure", "security",
		"phish", "scam",
		"bank", "account",
		"capture", "harvest", "steal",
	}

	var matchedBrand string
	for _, b := range brands {
		if strings.Contains(nameLower, b) {
			matchedBrand = b
			break
		}
	}
	if matchedBrand == "" {
		return
	}
	var matchedIndicator string
	for _, p := range phishingIndicators {
		if strings.Contains(nameLower, p) {
			matchedIndicator = p
			break
		}
	}
	if matchedIndicator == "" {
		return
	}
	fm.sendScannedAlert(alert.High, "phishing_kit_realtime",
		fmt.Sprintf("Suspected phishing kit archive uploaded: %s", path),
		fmt.Sprintf("Filename combines brand '%s' with phishing indicator '%s'", matchedBrand, matchedIndicator),
		path, procInfo, scannedIdentity(fd))
}

// runSignatureScan runs YAML and YARA signature scanning on file content.
// Returns true if a match was found and an alert was sent.
// Non-critical YAML matches use directory-level dedup to avoid alert floods
// when a plugin directory has many files matching the same rule.
// Critical matches (backdoors, webshells) always alert per-file.
// scannedIdentity describes the object behind an event descriptor. Stat of the
// /proc magic link resolves the open file itself rather than walking the path
// again, so it still names the scanned inode after the path has been replaced.
// os.NewFile is avoided deliberately: its finalizer can close a descriptor the
// daemon still owns.
func scannedIdentity(fd int) os.FileInfo {
	info, err := os.Stat(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return nil
	}
	return info
}

func (fm *FileMonitor) runSignatureScan(data []byte, path, ext, procInfo string) bool {
	return fm.runSignatureScanWithSize(data, int64(len(data)), path, ext, procInfo, -1, nil)
}

// Use the size at the read. A later stat can describe an edit that the
// scanner never saw.
func ruleFileSize(fd int, data []byte, scanned os.FileInfo) int64 {
	size := int64(len(data))
	if scanned != nil {
		return max(size, scanned.Size())
	}
	// An unstable read has no version to fingerprint. A known larger
	// size still counts for rules with an upper bound.
	var st unix.Stat_t
	if unix.Fstat(fd, &st) == nil {
		return max(size, st.Size)
	}
	return size
}

// runEventSignatureScan runs both rule engines on data, read from the start of
// fd with room for window bytes. A shorter read reached the end of the file, so
// anything appended since was not judged and must not enter the fingerprint.
// Only a full window leaves a rest that the file size has to tell.
func (fm *FileMonitor) runEventSignatureScan(fd int, data []byte, window int, path, ext, procInfo string) contentScanResult {
	size, scanned := int64(len(data)), scannedIdentity(fd)
	if len(data) >= window && scanned != nil {
		size = max(size, scanned.Size())
	}
	return fm.scanSignatures(data, size, path, ext, procInfo, fd, scanned, nil)
}

func (fm *FileMonitor) runSignatureScanWithSize(data []byte, contentSize int64, path, ext, procInfo string, fd int, scanned os.FileInfo) bool {
	return fm.scanSignatures(data, contentSize, path, ext, procInfo, fd, scanned, nil).matched
}

func (fm *FileMonitor) scanSignatures(data []byte, contentSize int64, path, ext, procInfo string, fd int, scanned os.FileInfo, response *atomic.Bool) contentScanResult {
	// Both engines inspect the same event. Keep the stamp even when the
	// file is too large to hash, so delivery never fingerprints a new name.
	fingerprint := sync.OnceValues(func() (string, string) {
		version := checks.ContentDetectionVersionAs(path, ext, len(data))
		// Complete snapshots already contain every byte, even above
		// the limit for reading more data to finish a partial window.
		if int64(len(data)) == contentSize {
			return fmt.Sprintf("%x", sha256.Sum256(data)), version
		}
		if fd >= 0 {
			if scanned == nil || !scanned.Mode().IsRegular() || !checks.CanFingerprintContent(scanned.Size()) {
				return "", version
			}
			digest := hashEventFD(fd, data, scanned.Size())
			// Completing the prefix must not fold a later rewrite of the
			// tail into the fingerprint, even at the same file size.
			if !checks.SameFileVersion(scanned, scannedIdentity(fd)) {
				return "", version
			}
			return digest, version
		}
		return checks.FileContentSHA256(path), version
	})
	// Both engines see every file. A .yml hit used to end the scan here, so
	// a file matching a High .yml rule never met the Critical YARA rule and
	// the inline quarantine that only a Critical match triggers. Only a file
	// the .yml path already moved to quarantine is not handed to YARA.
	matched := false
	// One attempt per event: the same file under a second engine's name would
	// charge the response budget twice.
	attempted := false
	if scanner := signatures.Global(); scanner != nil {
		matches := scanner.ScanContentWithSize(data, ext, contentSize, filepath.Ext(path))
		if len(matches) > 0 {
			matched = true
			m, others := strongestMatch(matches)
			sev := alert.High
			if m.Severity == "critical" {
				sev = alert.Critical
			}
			finding := alert.Finding{
				Severity:    sev,
				Check:       "signature_match_realtime",
				Message:     fmt.Sprintf("Signature match [%s]: %s", m.RuleName, path),
				FilePath:    path,
				ProcessInfo: procInfo,
			}
			prepare := func() {
				finding.Details = fmt.Sprintf("Category: %s\nDescription: %s\nMatched: %s",
					m.Category, m.Description, strings.Join(m.Matched, ", "))
				if len(others) != 0 {
					finding.Details += "\nAlso matched: " + strings.Join(others, ", ")
				}
				finding.Details += phar.Detail(m.Part)
				finding.Details += signatures.ReferencedPayloadDetail(data)
				finding.ContentSHA256, finding.DetectLogic = fingerprint()
			}
			var qPath string
			var quarantined bool
			var paused *alert.Finding
			if sev == alert.Critical {
				// Capture provenance before remediation can remove the source.
				// A file cooldown must not prevent quarantine.
				prepare()
				if response == nil {
					response = new(atomic.Bool)
				}
				finding.RealtimeFileResponse = response
				fm.siteRoots.BindFinding(&finding)
				qPath, quarantined, paused = inlineQuarantineSignature(fm.currentCfg(), &finding, path, data, scanned)
				attempted = finding.AutoFileResponseEvaluated
				fm.sendScannedFinding(&finding, scanned, nil, path)
			} else {
				// One alert per rule and directory for a plugin update.
				dirKey := m.RuleName + ":" + filepath.Dir(path)
				fm.sendScannedFinding(&finding, scanned, prepare, dirKey, path)
			}
			if paused != nil {
				fm.enqueueFinding(*paused)
			}
			if quarantined {
				fm.reportInlineQuarantine(path, qPath, m.RuleName, fd)
				return contentScanResult{matched: true, complete: true}
			}
		}
	}

	if yaraScanner := yara.Active(); yaraScanner != nil {
		// The name only tells an archive, which PHP mapped to it is not.
		matches, err := yara.ScanSnapshotChecked(yaraScanner, path, ext, data, contentSize)
		if err != nil {
			fm.reportYARAScanError(path, err)
			return contentScanResult{matched: matched}
		}
		if len(matches) > 0 {
			m, severity, mayQuarantine, others := checks.StrongestYARAMatch(matches)
			digest, version := fingerprint()
			finding := alert.Finding{
				Severity:      severity,
				Check:         "yara_match_realtime",
				Message:       fmt.Sprintf("YARA rule match [%s]: %s", m.RuleName, path),
				Details:       fmt.Sprintf("Matched %d YARA rule(s)", len(matches)) + phar.Detail(m.Part),
				FilePath:      path,
				ProcessInfo:   procInfo,
				ContentSHA256: digest,
				DetectLogic:   version,

				RuleMayQuarantine:    mayQuarantine,
				RealtimeFileResponse: response,
			}
			finding.AutoFileResponseEvaluated = attempted && !fm.fileResponseSuppressed(finding)
			if len(others) != 0 {
				finding.Details += "\nAlso matched: " + strings.Join(others, ", ")
			}
			finding.Details += signatures.ReferencedPayloadDetail(data)
			var qPath string
			var quarantined bool
			var paused *alert.Finding
			checks.BindYARAResponse(&finding, scanned, data, m.RuleName, checks.NewYARAEvidence(yaraScanner))
			if finding.RuleMayQuarantine && !attempted {
				fm.siteRoots.BindFinding(&finding)
				qPath, quarantined, paused = inlineQuarantineSignature(fm.currentCfg(), &finding, path, data, scanned)
			}
			fm.sendScannedFinding(&finding, scanned, nil, path)
			if paused != nil {
				fm.enqueueFinding(*paused)
			}
			if quarantined {
				fm.reportInlineQuarantine(path, qPath, m.RuleName, fd)
			}
			return contentScanResult{matched: true, complete: true}
		}
	}

	return contentScanResult{matched: matched, complete: true}
}

func (fm *FileMonitor) reportInlineQuarantine(path, qPath, rule string, fd int) {
	fm.recordDropperQuarantine(path, fd)
	fm.sendAlert(alert.Critical, "auto_response",
		fmt.Sprintf("AUTO-QUARANTINE (inline): %s moved to quarantine", path),
		fmt.Sprintf("Quarantined to: %s\nRule: %s", qPath, rule))
}

// strongestMatch picks the match a finding reports and acts on, and names the
// other rules. Rules match in file order, so a weaker rule listed first must
// not lower the severity or keep a file out of quarantine.
func strongestMatch(matches []signatures.Match) (signatures.Match, []string) {
	rank := func(m signatures.Match) int {
		switch {
		case m.Severity != "critical":
			return 0
		case !checks.RealtimeQuarantineCategory(m.Category):
			return 1
		default:
			return 2
		}
	}
	best := 0
	for i := range matches {
		if rank(matches[i]) > rank(matches[best]) {
			best = i
		}
	}
	var others []string
	for i := range matches {
		if i != best {
			others = append(others, matches[i].RuleName)
		}
	}
	return matches[best], others
}

// stopping reports whether this monitor has been signalled to stop. A nil
// stopCh (a monitor built directly in a test) is never stopping, because a
// receive on a nil channel cannot proceed.
func (fm *FileMonitor) stopping() bool {
	select {
	case <-fm.stopCh:
		return true
	default:
		return false
	}
}

// reportYARAScanError names a changed file the scanner could not inspect.
// It is its own check rather than the deep scan's "yara_scan_incomplete",
// which reports scheduled coverage: that report fires for every archive past
// the scan size limit, roughly thirteen times a day forever on a live host,
// and sharing the name left a real scanning outage indistinguishable from
// routine backlog.
//
// Shutdown is not an outage. The daemon stops the YARA backend while this
// monitor's goroutine is still draining events, because the wait for workers
// comes after the teardown, so a clean restart otherwise reported a
// High-severity scanning failure every time. The teardown cannot move after
// that wait, which is unbounded and would hang on a wedged worker. The
// return happens before the rate-limit window is taken, so a suppressed
// shutdown report cannot swallow the first genuine failure afterwards.
func (fm *FileMonitor) reportYARAScanError(path string, err error) {
	if fm.stopping() {
		return
	}
	fm.yaraErrorReportMu.Lock()
	defer fm.yaraErrorReportMu.Unlock()
	if !fm.lastYARAError.IsZero() && time.Since(fm.lastYARAError) < time.Minute {
		return
	}
	if fm.sendAlert(alert.High, "yara_realtime_scan_error",
		"YARA real-time scan could not inspect a changed file",
		fmt.Sprintf("File: %s\nError: %v", path, err)) {
		fm.lastYARAError = time.Now()
	}
}

// sendAlert reports whether a system alert was queued. Callers own any
// rate limit. File findings use sendAlertWithPath for per-path deduplication.
func (fm *FileMonitor) sendAlert(severity alert.Severity, check, message, details string) bool {
	finding := alert.Finding{
		Severity:  severity,
		Check:     check,
		Message:   message,
		Details:   details,
		Timestamp: time.Now(),
	}
	return fm.enqueueFinding(finding)
}

func (fm *FileMonitor) enqueueFinding(finding alert.Finding) bool {
	fm.siteRoots.BindFinding(&finding)
	if !alert.TryEnqueue(fm.alertCh, finding) {
		checks.ReleaseSuppressionPause(fm.currentCfg(), finding)
		atomic.AddInt64(&fm.droppedAlerts, 1)
		return false
	}
	return true
}

// sendAlertWithPath is like sendAlert but also sets the FilePath and
// ProcessInfo fields for structured propagation to auto-response.
// Applies per-path deduplication to prevent alert storms from rapid writes.
func (fm *FileMonitor) sendAlertWithPath(severity alert.Severity, check, message, details, filePath, processInfo string) bool {
	return fm.sendFileFinding(alert.Finding{
		Severity:    severity,
		Check:       check,
		Message:     message,
		Details:     details,
		FilePath:    filePath,
		ProcessInfo: processInfo,
	})
}

var inlineQuarantineConfirmedPHP = checks.InlineQuarantineConfirmedPHPGatedIdentifiedFD
var inlineQuarantineSignature = checks.InlineQuarantineGatedIdentified

// sendConfirmedPHPFinding gives the existing automatic file-response policy
// the exact content window and file identity that proved a Critical PHP
// execution finding. The finding is published after the response decision so
// alert delivery cannot retry an attempt that already consumed the budget.
func (fm *FileMonitor) sendConfirmedPHPFinding(fd int, data []byte, scanned os.FileInfo, finding alert.Finding) {
	filePath, check := finding.FilePath, finding.Check
	dedupPath := fileVersionDedupPath(filePath, data, scanned)
	var qPath string
	var quarantined bool
	var paused *alert.Finding
	fm.withAlertCooldown(check, finding.Severity, time.Now(), func() {
		finding.Timestamp = time.Now()
		checks.StampContentFingerprint(&finding)
		fm.siteRoots.BindFinding(&finding)
		if scanned != nil {
			qPath, quarantined, paused = inlineQuarantineConfirmedPHP(
				fm.currentCfg(), &finding, filePath, data, scanned, fd,
			)
		}
	}, func() bool {
		return fm.enqueueFinding(finding)
	}, dedupPath)
	if paused != nil {
		fm.enqueueFinding(*paused)
	}
	if !quarantined {
		return
	}
	fm.recordDropperQuarantine(filePath, fd)
	fm.sendAlert(alert.Critical, "auto_response",
		fmt.Sprintf("AUTO-QUARANTINE (inline): %s moved to quarantine", filePath),
		fmt.Sprintf("Quarantined to: %s\nDetection: %s", qPath, check))
}

func (fm *FileMonitor) sendFileFinding(finding alert.Finding) bool {
	dedupPath := finding.FilePath
	if finding.DedupKey != "" {
		// A later header or digest can change a staged finding's identity
		// within the path cooldown. Let persistent dedup see that evidence.
		dedupPath = finding.Key()
	}
	return fm.sendFileFindingWithDedup(finding, dedupPath)
}

func (fm *FileMonitor) sendFileFindingWithDedup(finding alert.Finding, dedupPath string) bool {
	return fm.withAlertCooldown(finding.Check, finding.Severity, time.Now(), func() {
		finding.Timestamp = time.Now()
		checks.StampContentFingerprint(&finding)
	}, func() bool {
		return fm.enqueueFinding(finding)
	}, dedupPath)
}

func fileVersionDedupPath(path string, data []byte, scanned os.FileInfo) string {
	digest := sha256.Sum256(data)
	if scanned == nil {
		return fmt.Sprintf("%s\x00unstable:%x", path, digest)
	}
	if stat, ok := scanned.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%s\x00%d:%d:%d:%d:%d:%x", path, stat.Dev, stat.Ino, stat.Ctim.Sec, stat.Ctim.Nsec, scanned.Size(), digest)
	}
	return fmt.Sprintf("%s\x00%d:%d:%x", path, scanned.Size(), scanned.ModTime().UnixNano(), digest)
}

// alertClaim is an active cooldown and the severity it was taken for.
type alertClaim struct {
	at       time.Time
	severity alert.Severity
	version  os.FileInfo
	digest   string
}

// Keep preparation separate from the delivered cooldown. A failed upgrade
// must leave both a queued Warning and a slower worker's claim intact.
type pendingAlertKey struct {
	key      string
	severity alert.Severity
}

func (fm *FileMonitor) withAlertCooldown(check string, severity alert.Severity, now time.Time, prepare func(), send func() bool, paths ...string) bool {
	return fm.tryAlert(check, alertClaim{at: now, severity: severity}, prepare, func() (string, bool) {
		return "", send()
	}, paths...)
}

// A worker with its own reservation only competes with higher pending
// severities. After releasing it, a muted scan must also account for a peer
// still preparing the first alert. Delivery publishes before releasing.
func (fm *FileMonitor) blockingClaim(key string, claim alertClaim, reserved bool) (alertClaim, bool) {
	first := claim.severity
	if reserved {
		first++
	}
	for severity := first; severity <= alert.Critical; severity++ {
		if value, ok := fm.alertDedup.Load(pendingAlertKey{key, severity}); ok {
			held := value.(alertClaim)
			if claim.at.Sub(held.at) < alertDedupTTL {
				return held, true
			}
		}
	}
	if value, ok := fm.alertDedup.Load(key); ok {
		held := value.(alertClaim)
		if held.severity >= claim.severity && claim.at.Sub(held.at) < alertDedupTTL {
			return held, true
		}
	}
	return alertClaim{}, false
}

func (fm *FileMonitor) tryAlert(check string, claim alertClaim, prepare func(), send func() (string, bool), paths ...string) bool {
	now, severity := claim.at, claim.severity
	keys := make([]string, 0, len(paths))
	defer func() {
		for _, key := range keys {
			fm.alertDedup.CompareAndDelete(pendingAlertKey{key, severity}, claim)
		}
	}()
	for _, path := range paths {
		if path == "" {
			continue
		}
		key := check + ":" + path
		if !fm.claimAlert(pendingAlertKey{key, severity}, claim) {
			return false
		}
		keys = append(keys, key)
	}
	// Check after taking the reservation so an earlier sender cannot
	// finish and release it between the cooldown check and the claim.
	blocked := func(at time.Time) bool {
		candidate := claim
		candidate.at = at
		for _, key := range keys {
			if _, held := fm.blockingClaim(key, candidate, true); held {
				return true
			}
		}
		return false
	}
	if blocked(now) {
		return false
	}
	if prepare != nil {
		prepare()
		// During slow preparation a sweep may have removed the claims
		// or another worker may have reported. Reclaim without repeating
		// preparation or any inline quarantine.
		if time.Since(now) >= alertDedupTTL {
			retry := claim
			retry.at = time.Now()
			return fm.tryAlert(check, retry, nil, send, paths...)
		}
		if blocked(time.Now()) {
			return false
		}
	}
	digest, sent := send()
	if !sent {
		return false
	}
	delivered := alertClaim{at: time.Now(), severity: severity, version: claim.version, digest: digest}
	for _, key := range keys {
		fm.claimAlert(key, delivered)
	}
	return true
}

// claimAlert takes key unless an alert at least as severe holds it.
func (fm *FileMonitor) claimAlert(key any, claim alertClaim) bool {
	for {
		value, loaded := fm.alertDedup.LoadOrStore(key, claim)
		if !loaded {
			return true
		}
		held := value.(alertClaim)
		if held.severity >= claim.severity && claim.at.Sub(held.at) < alertDedupTTL {
			return false
		}
		if fm.alertDedup.CompareAndSwap(key, held, claim) {
			return true
		}
	}
}

// M7 - overflowReporter reports dropped events and alerts separately.
//
// Periodic ticks and eager signals feed this loop:
//   - 1-minute ticker: emits the periodic fanotify_overflow alert,
//     resets drop counters, runs reconcileDrops, and evicts stale alert
//     dedup entries.
//   - retry ticker: retries pending work even after new drops stop.
//   - reconcileSig: out-of-cycle reconcile triggered by sendEvent when
//     sustained drops cross eagerReconcileDropThreshold within the
//     current tick. Closes the latency gap between a drop and its
//     reconcile read so the file's change is still inside reconcileWindow.
func (fm *FileMonitor) overflowReporter() {
	defer fm.wg.Done()
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	// Retried work must not depend on another drop or a nonzero alert counter.
	retry := time.NewTicker(reconcileMinInterval)
	defer retry.Stop()

	for {
		select {
		case <-fm.stopCh:
			return
		case <-retry.C:
			fm.startReconcile()
		case <-fm.reconcileSig:
			// Eager reconcile: do not reset counters, do not emit the
			// minute-tick alert. Just walk the tracked dirs and surface
			// any interesting file inside reconcileWindow. The minute
			// tick will still fire its alert + drain the counters when
			// it arrives.
			fm.startReconcile()
		case <-ticker.C:
			droppedEv := atomic.SwapInt64(&fm.droppedEvents, 0)
			droppedAl := atomic.SwapInt64(&fm.droppedAlerts, 0)
			if droppedEv > 0 {
				fm.sendAlert(alert.Warning, "fanotify_overflow",
					fmt.Sprintf("fanotify event queue overflowed: %d events dropped in last minute", droppedEv),
					"Possible event storm (backup, bulk update) or high-volume attack")
				// Recover coverage: scan files in directories that saw drops
				// so a threat landing during the storm is still detected.
				fm.startReconcile()
			}
			if droppedAl > 0 {
				fmt.Fprintf(os.Stderr, "[%s] alert channel full: %d alerts dropped in last minute\n", ts(), droppedAl)
			}
			// Evict stale dedup entries every minute
			now := time.Now()
			fm.alertDedup.Range(func(key, value any) bool {
				if now.Sub(value.(alertClaim).at) > alertDedupTTL {
					// A pending rewrite may still need the digest of the
					// first delivery even though its cooldown expired.
					if path, ok := key.(string); ok && fm.muted.waiting(path) {
						return true
					}
					fm.alertDedup.CompareAndDelete(key, value)
				}
				return true
			})
			evictStaleWPPathStatCache(now)
		}
	}
}

// evictStaleWPPathStatCache bounds the package-level WordPress path stat cache.
// The compare-delete keeps the minute sweep from removing a fresh stat result
// stored by an analyzer worker after Range observed an older entry.
func evictStaleWPPathStatCache(now time.Time) {
	cutoff := 2 * wpPathCacheTTL
	wpPathStatCache.Range(func(key, value any) bool {
		entry, ok := value.(wpPathCacheEntry)
		if !ok {
			wpPathStatCache.Delete(key)
			return true
		}
		if now.Sub(entry.ts) > cutoff {
			wpPathStatCache.CompareAndDelete(key, entry)
		}
		return true
	})
}

// isPHPExtension returns true for all PHP file extensions that can execute code.
// containsFunc checks if content contains a function call that isn't part of
// a longer identifier. Prevents "WP_Filesystem(" matching "exec(" or
// "preg_match(" matching "exec(". Checks the character before the match
// is not a letter, digit, or underscore.
func containsFunc(content, funcCall string) bool {
	idx := 0
	for {
		pos := strings.Index(content[idx:], funcCall)
		if pos < 0 {
			return false
		}
		absPos := idx + pos
		if absPos == 0 {
			return true
		}
		prev := content[absPos-1]
		if (prev < 'a' || prev > 'z') && (prev < 'A' || prev > 'Z') &&
			(prev < '0' || prev > '9') && prev != '_' {
			return true
		}
		idx = absPos + len(funcCall)
		if idx >= len(content) {
			return false
		}
	}
}

func isPHPExtension(nameLower string) bool {
	// Single source of truth shared with the periodic content scanners and the
	// rule engines so no path drifts on which extensions execute PHP.
	return contenttype.IsExecutablePHPName(nameLower)
}

func isPHPSourceExtension(nameLower string) bool {
	return contenttype.IsPHPSourceName(nameLower)
}

func isCGIExtension(nameLower string) bool {
	return strings.HasSuffix(nameLower, ".pl") ||
		strings.HasSuffix(nameLower, ".cgi") ||
		strings.HasSuffix(nameLower, ".py") ||
		strings.HasSuffix(nameLower, ".sh") ||
		strings.HasSuffix(nameLower, ".rb")
}

// checkCGIBackdoor reads a CGI script and checks for backdoor patterns.
// Detects Perl/Python/Bash backdoors like the LEVIATHAN toolkit.
func (fm *FileMonitor) checkCGIBackdoor(fd int, path, procInfo string) {
	recordReadTruncation(fd, checks.RealtimeCodeHeadBytes, "cgi_backdoor")
	data, scanned := readVersionedFileFromFd(fd, checks.RealtimeCodeHeadBytes)
	if data == nil {
		return
	}
	content := strings.ToLower(string(data))

	// Backdoor indicators in CGI scripts
	indicators := 0
	var matched []string

	// Indicators weighted by suspicion level. Generic patterns like
	// "request_method" and "cmd" removed — they match every CGI script.
	shellPatterns := []struct {
		pattern string
		desc    string
	}{
		{"system(", "system() call"},
		{"os.popen", "os.popen() call"},
		{"`$", "backtick execution with variable"},
		{"content_length", "reads POST body length"},
		{"base64_decode", "base64 decoding"},
		{"$_post", "PHP POST input"},
		{"$_get", "PHP GET input"},
		{"param(", "CGI parameter read"},
		{"qs.parse", "query string parsing"},
	}

	for _, sp := range shellPatterns {
		if strings.Contains(content, sp.pattern) {
			indicators++
			matched = append(matched, sp.desc)
		}
	}

	// 4+ indicators = likely backdoor. Neither finding below has a file
	// response, so the signature scan still runs.
	if indicators >= 4 {
		fm.sendScannedAlert(alert.Critical, "cgi_backdoor_realtime",
			fmt.Sprintf("CGI backdoor detected: %s", path),
			fmt.Sprintf("Indicators (%d): %s", indicators, strings.Join(matched, ", ")), path, procInfo, scanned)
	} else if strings.Contains(path, "/img/") || strings.Contains(path, "/images/") ||
		strings.Contains(path, "/css/") || strings.Contains(path, "/js/") ||
		strings.Contains(path, "/fonts/") || strings.Contains(path, "/icons/") {
		// CGI scripts in unusual locations (images, css, js directories)
		fm.sendScannedAlert(alert.High, "cgi_suspicious_location_realtime",
			fmt.Sprintf("CGI script in non-CGI directory: %s", path),
			"Scripts should not exist in image/css/js directories", path, procInfo, scanned)
	}

	// Run signature scan on the content
	fm.scanSignatures(data, ruleFileSize(fd, data, scanned), path, filepath.Ext(path), procInfo, fd, scanned, nil)
}

// suppressedPath reports whether an operator suppression covers path.
func (fm *FileMonitor) suppressedPath(path string) bool {
	for _, ignore := range fm.currentCfg().Suppressions.IgnorePaths {
		if matchSuppression(ignore, path) {
			return true
		}
	}
	return false
}

// matchSuppression checks if a file path matches a suppression glob pattern.
// Supports patterns like "*/cache/*", "*/vendor/*", "*.log".
func matchSuppression(pattern, path string) bool {
	if pattern == "" {
		return false
	}
	// Direct match against full path
	if m, _ := filepath.Match(pattern, path); m {
		return true
	}
	// Match against basename (e.g. "*.log")
	if m, _ := filepath.Match(pattern, filepath.Base(path)); m {
		return true
	}
	if !strings.ContainsAny(pattern, "*?[") {
		return strings.Contains(path, pattern)
	}
	if strings.ContainsAny(pattern, "?[") || !hasLeadingAnyDepthSuppressionGlob(pattern) {
		return false
	}
	residue := strings.ReplaceAll(pattern, "*", "")
	if strings.Contains(residue, "/") && strings.Trim(residue, "/") != "" {
		return strings.Contains(path, residue)
	}
	return false
}

func hasLeadingAnyDepthSuppressionGlob(pattern string) bool {
	firstSlash := strings.Index(pattern, "/")
	if firstSlash <= 0 {
		return false
	}
	return strings.Trim(pattern[:firstSlash], "*") == ""
}

// readHead opens a file by path and reads the first maxBytes.
// Kept for path-based checks (HTML phishing, credential logs, ZIP checks)
// that need os.Stat for file size anyway.
func readHead(path string, maxBytes int) []byte {
	if maxBytes <= 0 {
		return nil
	}
	// #nosec G304 -- readHead scans files surfaced by fanotify/scanner;
	// reading user files for signature analysis is the daemon's purpose.
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	// ReadAll over a LimitReader, not a single f.Read into a pre-sized
	// buffer: a short read would hand only a prefix to the detectors and
	// silently miss content deeper in the file.
	buf, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)))
	if err != nil || len(buf) == 0 {
		return nil
	}
	return buf
}

// looksLikePluginUpdate checks if a PHP file in uploads looks like a plugin
// update temp directory (e.g., elementor_t0q9y). Returns true if it matches
// the pattern of a known plugin extracting an update.
// M3 - uses sync.Map cache with 5-minute TTL for plugin directory stat results.
func looksLikePluginUpdate(path string) bool {
	// WordPress plugin updates extract to /uploads/{pluginname}_{random}/
	// Detect by extracting the directory name under uploads/ and checking
	// if a matching plugin exists in wp-content/plugins/.
	// No hardcoded whitelist - works for all 60,000+ WP plugins.
	uploadsIdx := strings.Index(path, "/wp-content/uploads/")
	if uploadsIdx < 0 {
		return false
	}
	wpRoot := path[:uploadsIdx]
	afterUploads := path[uploadsIdx+len("/wp-content/uploads/"):]

	// Extract the first directory component: "header-footer_7ocsd"
	slashIdx := strings.Index(afterUploads, "/")
	if slashIdx < 0 {
		return false
	}
	dirName := afterUploads[:slashIdx]

	// Strip the random suffix (e.g. "_7ocsd") - WordPress appends _XXXXX
	// The plugin name is everything before the last underscore-followed-by-random
	pluginName := dirName
	if lastUnderscore := strings.LastIndex(dirName, "_"); lastUnderscore > 0 {
		suffix := dirName[lastUnderscore+1:]
		// Random suffixes are short alphanumeric strings (5-8 chars)
		if len(suffix) >= 4 && len(suffix) <= 10 {
			pluginName = dirName[:lastUnderscore]
		}
	}

	// Check if a matching plugin directory exists in plugins/
	return cachedPathExists(wpRoot + "/wp-content/plugins/" + pluginName)
}

// cachedPathExists answers whether path exists, memoised for wpPathCacheTTL
// when it does and for wpPathNegativeTTL when it does not. The realtime path
// asks this once per file event during an update, so an uncached stat per
// staged file would be paid thousands of times per package; a missing path
// during an update is transient, so its answer must expire quickly.
func cachedPathExists(path string) bool {
	if cached, ok := wpPathStatCache.Load(path); ok {
		if entry, ok := cached.(wpPathCacheEntry); ok {
			ttl := wpPathCacheTTL
			if !entry.exists {
				ttl = wpPathNegativeTTL
			}
			if time.Since(entry.ts) < ttl {
				return entry.exists
			}
		}
	}

	_, err := os.Stat(path)
	exists := err == nil
	wpPathStatCache.Store(path, wpPathCacheEntry{
		exists: exists,
		ts:     time.Now(),
	})
	return exists
}
