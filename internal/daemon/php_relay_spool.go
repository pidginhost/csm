//go:build linux

package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/emailspool"
)

// spoolWatcher watches /var/spool/exim/input for new -H files. cPanel hashes
// msgIDs into 64+ subdirs; the watcher enumerates them at start and watches
// IN_CREATE on the parent so subdirs that appear later are also picked up.
// Without split_spool_directory the -H files are in the parent itself.
//
// On every IN_CLOSE_WRITE / IN_MOVED_TO whose name ends in "-H", the
// supplied callback is invoked synchronously with the absolute path. The
// callback must not block long; spawn worker goroutines if needed.
type spoolWatcher struct {
	root            string
	onFile          func(path string)
	fd              int
	parentW         int
	mu              sync.Mutex
	subDirs         map[int]string // watch descriptor -> path
	queueHealthOnce sync.Once
	kernelQueue     *notificationQueue

	overflowCount uint64
	onOverflow    func() // invoked from Run() the moment IN_Q_OVERFLOW arrives
	metrics       *phpRelayMetrics
}

// SetOverflowHandler wires the recovery scan + Critical finding emission
// into the watcher. Caller passes a closure that calls runRecoveryScan
// against the spool root and emits findings via the daemon alerter.
func (w *spoolWatcher) SetOverflowHandler(fn func()) { w.onOverflow = fn }

// SetMetrics wires the phpRelayMetrics sink. Optional -- nil disables
// observation (used by tests). Must be called before Run; concurrent
// invocation after Run is not safe.
func (w *spoolWatcher) SetMetrics(m *phpRelayMetrics) { w.metrics = m }

func newSpoolWatcher(root string, onFile func(path string)) (*spoolWatcher, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("inotify_init1: %w", err)
	}
	parentMask := uint32(unix.IN_CREATE | unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO)
	parentW, err := unix.InotifyAddWatch(fd, root, parentMask)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("inotify_add_watch %s: %w", root, err)
	}
	w := &spoolWatcher{
		root:    root,
		onFile:  onFile,
		fd:      fd,
		parentW: parentW,
		subDirs: make(map[int]string),
	}
	if err := w.addSubdirs(); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return w, nil
}

// addSubdirs watches every subdirectory of the spool. A repeated watch
// returns the descriptor it already has.
func (w *spoolWatcher) addSubdirs() error {
	entries, err := os.ReadDir(w.root)
	if err != nil {
		return fmt.Errorf("readdir %s: %w", w.root, err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if err := w.addSubdir(filepath.Join(w.root, e.Name())); err != nil {
			// Non-fatal -- continue with what we have.
			continue
		}
	}
	return nil
}

func (w *spoolWatcher) addSubdir(path string) error {
	mask := uint32(unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO)
	w.initQueueHealth()
	wd, err := w.kernelQueue.useDescriptor(func() (int, error) {
		return unix.InotifyAddWatch(w.fd, path, mask)
	})
	if err != nil {
		return err
	}
	w.mu.Lock()
	w.subDirs[wd] = path
	w.mu.Unlock()
	return nil
}

func (w *spoolWatcher) Close() error {
	w.initQueueHealth()
	return w.kernelQueue.close()
}

// Run drains inotify events until ctx is cancelled.
func (w *spoolWatcher) Run(ctx context.Context) {
	w.initQueueHealth()
	defer func() { _ = w.Close() }()
	buf := make([]byte, 16*1024)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_, err := w.kernelQueue.read(buf, w.processEvents)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
				// Briefly yield via select so cancellation is responsive.
				select {
				case <-ctx.Done():
					return
				default:
					_, _ = w.kernelQueue.useDescriptor(func() (int, error) {
						// #nosec G115 -- Linux descriptors are nonnegative int32 values.
						return unix.Poll([]unix.PollFd{{Fd: int32(w.fd), Events: unix.POLLIN}}, 100)
					})
					continue
				}
			}
			// Treat other errors as fatal; supervisor will restart us.
			return
		}
	}
}

func (w *spoolWatcher) processEvents(buf []byte) {
	n := len(buf)
	offset := 0
	for offset+unix.SizeofInotifyEvent <= n {
		// #nosec G103 -- bounds-checked above; standard inotify decode pattern.
		ev := (*unix.InotifyEvent)(unsafe.Pointer(&buf[offset]))
		nameBytes := buf[offset+unix.SizeofInotifyEvent : offset+unix.SizeofInotifyEvent+int(ev.Len)]
		name := strings.TrimRight(string(nameBytes), "\x00")
		offset += unix.SizeofInotifyEvent + int(ev.Len)

		if ev.Mask&unix.IN_Q_OVERFLOW != 0 {
			w.kernelQueue.losses.Lose(time.Now(), 1)
			w.overflowCount++
			if w.metrics != nil {
				w.metrics.InotifyOverflows.Inc()
			}
			// The lost events can include a new subdirectory. Watch it before
			// the recovery lists files, so nothing lands between the two.
			if err := w.addSubdirs(); err != nil {
				fmt.Fprintf(os.Stderr, "[%s] php_relay: %v\n", ts(), err)
			}
			if w.onOverflow != nil {
				w.onOverflow()
			}
			continue
		}
		if int(ev.Wd) == w.parentW {
			if name == "" {
				continue
			}
			full := filepath.Join(w.root, name)
			if ev.Mask&(unix.IN_CREATE|unix.IN_MOVED_TO) != 0 {
				if fi, err := os.Stat(full); err == nil && fi.IsDir() {
					_ = w.addSubdir(full)
					// Exim may have written here before the watch existed. A file
					// seen twice is dropped by its message ID.
					walkSpoolHeaders(full, w.onFile)
					continue
				}
			}
			if ev.Mask&(unix.IN_CLOSE_WRITE|unix.IN_MOVED_TO) != 0 && strings.HasSuffix(name, "-H") {
				w.onFile(full)
			}
			continue
		}
		w.mu.Lock()
		dir, ok := w.subDirs[int(ev.Wd)]
		w.mu.Unlock()
		if !ok || name == "" {
			continue
		}
		if !strings.HasSuffix(name, "-H") {
			continue
		}
		w.onFile(filepath.Join(dir, name))
	}
}

// OverflowCount returns the number of IN_Q_OVERFLOW events observed.
// Used by the daemon to drive recovery scans (Task I3).
//
//nolint:unused // consumed by daemon wiring (Task O2)
func (w *spoolWatcher) OverflowCount() uint64 {
	return w.overflowCount
}

// spoolPipeline ties together: parse headers -> compute signals -> update
// windows -> evaluate paths -> emit findings via alerter callback.
type spoolPipeline struct {
	eng        *evaluator
	domains    *userDomainsResolver
	policies   *emailspool.Policies
	msgIndex   *msgIDIndex
	ignores    *ignoreList
	alerter    func(alert.Finding)
	rebuilding atomic.Bool
}

func newSpoolPipeline(eng *evaluator, domains *userDomainsResolver, pol *emailspool.Policies, idx *msgIDIndex, ignores *ignoreList, alerter func(alert.Finding)) *spoolPipeline {
	eng.SetPolicies(pol)
	return &spoolPipeline{
		eng: eng, domains: domains, policies: pol, msgIndex: idx, ignores: ignores, alerter: alerter,
	}
}

// SetRebuilding gates finding emission during the startup spool-walker
// rebuild pass. When true: state is updated, findings are NOT emitted.
func (p *spoolPipeline) SetRebuilding(v bool) { p.rebuilding.Store(v) }

// OnFile is the inotify callback for live spool events: it stamps the message
// at the current time.
func (p *spoolPipeline) OnFile(path string) {
	p.onFileAt(path, time.Now())
}

// onFileAt parses, signals, updates state, and evaluates a single -H file,
// attributing the message to event time `at`. Live callers pass time.Now(); the
// startup walker passes the -H file's ModTime so already-queued mail keeps its
// real age instead of being compressed into one instant. Exim rewrites the file
// of a message it cannot deliver yet; that must not make old mail new again.
func (p *spoolPipeline) onFileAt(path string, at time.Time) {
	h, err := emailspool.ParseHeaders(path)
	if (err != nil || h.Incomplete) && p.eng != nil && p.eng.metrics != nil {
		p.eng.metrics.SpoolReadErrors.Inc()
	}
	// A folded field at the limit does not invalidate later headers.
	if err != nil || h.XPHPScript == "" && !h.RepeatedPHPScript {
		return
	}
	// Other servers' mail says nothing about this host.
	if h.FromNetwork && (p.policies == nil || !p.policies.IsHostIP(h.HostIP)) {
		return
	}
	msgID := msgIDFromPath(path)
	if msgID == "" {
		return
	}
	// A rewritten message can be absent from the index after a restart,
	// a capped rebuild or an eviction. Charge it to its original window
	// while evaluating findings against the current clock.
	now := at
	if (p.rebuilding.Load() || p.msgIndex != nil) && !h.ReceivedAt.IsZero() && h.ReceivedAt.Before(at) {
		at = h.ReceivedAt
		if !p.rebuilding.Load() && !at.After(now.Add(-msgIndexMemoryTTL)) {
			return
		}
	}
	if p.msgIndex != nil && p.msgIndex.Has(msgID) {
		return // queue-runner re-write dedup
	}

	var auth map[string]struct{}
	var domainErr error
	if !h.FromNetwork {
		auth, domainErr = p.domains.Domains(h.EnvelopeUser)
	}
	sig := computeSignals(h, auth, p.policies)
	if sig.ScriptKey == "" {
		return
	}
	if p.ignores != nil && p.ignores.Covers(sig.ScriptKey) {
		return
	}

	if p.msgIndex != nil {
		p.msgIndex.Put(msgID, indexEntry{
			ScriptKey: string(sig.ScriptKey),
			SourceIP:  sig.SourceIP,
			CPUser:    h.EnvelopeUser,
			At:        at,
		})
	}

	owner := scriptOwner{sig.ScriptKey, h.EnvelopeUser, h.FromNetwork}
	state := p.eng.scripts.window(owner)
	// Path 2 includes cron-driven mail without an HTTP source IP, so every
	// script event carries its recipient parse outcome into the script window.
	state.appendMessage(scriptEvent{
		At:               at,
		MsgID:            msgID,
		Subject:          truncateDaemon(h.Subject, phpRelayBreakdownSubjectMax),
		FromMismatch:     sig.FromMismatch,
		AdditionalSignal: sig.AdditionalSignal,
		SourceIP:         sig.SourceIP,
	}, h.Recipients)
	// Settled mail counts, but needs no freeze. Mail sent to this host over
	// SMTP may be any account's, so it is reported and never frozen.
	if !h.Frozen && !h.ManualThaw && !h.FromNetwork {
		state.recordActive(msgID, at, sig.SourceIP)
	}

	if p.policies == nil || !p.policies.IsProxyIP(sig.SourceIP) {
		fanoutRecipients := h.Recipients
		if domainErr != nil || len(auth) == 0 {
			// Missing ownership data must not let earlier own-domain
			// notifications suppress this message's fanout window.
			fanoutRecipients = nil
		}
		windows := []string{owner.fanoutUser()}
		if !h.FromNetwork {
			// The shared window can get any account's mail frozen.
			windows = append(windows, "")
		}
		for _, user := range windows {
			p.eng.ips.appendMessage(fanoutClient(user, sig.SourceIP), sig.ScriptKey, at, h.Subject, fanoutRecipients, auth)
		}
	}
	formEligible := p.recordFormRelay(h, sig, auth, domainErr, msgID, at)

	if p.rebuilding.Load() {
		return
	}
	findings := p.eng.evaluateOwner(owner, sig.SourceIP, now)
	relayCfg := p.eng.config().EmailProtection.PHPRelay
	if formEligible && relayCfg.Enabled && relayCfg.IPRecipientSpread > 0 {
		window := time.Duration(relayCfg.IPRecipientWindowHours) * time.Hour
		var ignored func(scriptKey) bool
		if p.ignores != nil {
			ignored = p.ignores.Covers
		}
		findings = append(findings, p.eng.formRelayFindings(sig.ScriptKey, sig.SourceIP, h.EnvelopeUser, relayCfg.IPRecipientSpread, window, now, ignored)...)
	}
	for _, f := range findings {
		if f.Check == "email_php_form_relay" {
			// Exim's message ID keeps retries tied to the same observation.
			f.Observation = alert.Observation{
				Producer:   string(checkpolicy.ProducerPHPRelaySpool),
				Stream:     "exim_spool",
				Cursor:     msgID,
				ObservedAt: now,
			}
		}
		p.alerter(f)
	}
}

// recordFormRelay feeds Path 6 the message's outside recipients for its
// client. Every skip comes before classifying: classification counts an
// empty recipient list as one unparsed recipient, and a failed domain
// lookup leaves nothing to tell outside recipients from the account's own.
// Runs during the startup rebuild too; only emission waits. The result
// permits evaluation only for messages eligible to contribute evidence.
func (p *spoolPipeline) recordFormRelay(h emailspool.Headers, sig signals, auth map[string]struct{}, domainErr error, msgID string, at time.Time) bool {
	cfg := p.eng.config()
	relayCfg := cfg.EmailProtection.PHPRelay
	ip := sig.SourceIP
	if relayCfg.IPRecipientSpread <= 0 || ip == "" || domainErr != nil || len(auth) == 0 ||
		isWPCronScript(sig.ScriptKey) ||
		p.policies != nil && p.policies.IsProxyIP(ip) ||
		checks.IsInfraIP(ip, cfg.InfraIPs) { // also the Cloudflare ranges the daemon refreshes
		return false
	}
	key := formRelayKey(ip)
	if isAuthenticatedAdminScript(sig.ScriptKey) {
		p.eng.form.markStaff(h.EnvelopeUser, key, at)
		return false
	}
	if p.eng.form.isStaff(h.EnvelopeUser, key, at) {
		return false
	}
	outside, unparsed := classifyFormRelayRecipients(h.Recipients, auth)
	p.eng.form.record(key, h.EnvelopeUser, sig.ScriptKey, msgID, at, outside, unparsed,
		time.Duration(relayCfg.IPRecipientWindowHours)*time.Hour, relayCfg.IPRecipientSpread)
	return len(outside) > 0 || unparsed
}

// msgIDFromPath returns the msgID portion of a /path/<msgID>-H file.
func msgIDFromPath(path string) string {
	base := filepath.Base(path)
	if !strings.HasSuffix(base, "-H") {
		return ""
	}
	return strings.TrimSuffix(base, "-H")
}

// runRecoveryScan walks every -H file in the spool, keeps the newest
// maxFiles and replays those oldest first. Returns the number scanned
// and whether the cap was hit.
//
//nolint:unused // consumed by daemon wiring (Task O2)
func runRecoveryScan(spoolRoot string, maxFiles int, onFile func(string)) (int, bool) {
	type entry struct {
		path string
		mod  time.Time
	}
	var entries []entry
	walkSpoolHeaders(spoolRoot, func(path string) {
		if fi, err := os.Stat(path); err == nil {
			entries = append(entries, entry{path: path, mod: fi.ModTime()})
		}
	})
	sort.Slice(entries, func(i, j int) bool { return entries[i].mod.Before(entries[j].mod) })
	truncated := false
	if len(entries) > maxFiles {
		entries = entries[len(entries)-maxFiles:]
		truncated = true
	}
	for _, e := range entries {
		onFile(e.path)
	}
	return len(entries), truncated
}

// phpRelayStartupWalkMax bounds how many recent -H files the startup walker
// replays so a stuffed queue cannot stall daemon startup. The live watcher and
// the Path 2b history scan backstop anything beyond the cap.
const phpRelayStartupWalkMax = 20000

// maxDetectionWindow returns the widest window any php_relay path evaluates
// over. The startup spool walker skips -H files older than this: such mail can
// no longer contribute to any current detection and only costs parse time.
// Lives in this linux-only file because the walker is its sole caller.
func (e *evaluator) maxDetectionWindow() time.Duration {
	maxMin := 60 // Path 2 absolute-volume window is hardcoded at 60 min
	relayCfg := e.config().EmailProtection.PHPRelay
	if v := relayCfg.RateWindowMin; v > maxMin {
		maxMin = v
	}
	if v := relayCfg.FanoutWindowMin; v > maxMin {
		maxMin = v
	}
	if v := relayCfg.IPRecipientWindowHours * 60; relayCfg.IPRecipientSpread > 0 && v > maxMin {
		maxMin = v
	}
	return time.Duration(maxMin) * time.Minute
}

// runStartupSpoolWalker walks the currently-queued -H files through the pipeline
// in REBUILD mode, then performs one re-evaluation pass over the reconstructed
// scriptStates. Findings are emitted ONLY in the re-evaluation pass, so the
// rebuild itself never produces duplicate findings for the same in-queue mail.
//
// Each message is attributed to its -H file ModTime, so mail queued over days is
// not compressed into one instant (which used to fabricate Path 1/2/4 bursts and
// mass-freeze the legit queue). Files older than the widest detection window are
// skipped, and the walk is bounded to the newest phpRelayStartupWalkMax files so
// a stuffed queue cannot stall startup.
func runStartupSpoolWalker(spoolRoot string, p *spoolPipeline) {
	p.SetRebuilding(true)

	now := time.Now()
	cutoff := now.Add(-p.eng.maxDetectionWindow())
	type walkEntry struct {
		path string
		mod  time.Time
	}
	var entries []walkEntry
	walkSpoolHeaders(spoolRoot, func(path string) {
		fi, err := os.Stat(path)
		if err != nil {
			return
		}
		mod := fi.ModTime()
		if mod.After(now) {
			mod = now
		}
		if mod.Before(cutoff) {
			return // skip mail older than any detection window
		}
		entries = append(entries, walkEntry{path: path, mod: mod})
	})
	// Newest first, then cap: keep the most recent (most relevant) messages and
	// bound startup work on a stuffed queue.
	sort.Slice(entries, func(i, j int) bool { return entries[i].mod.After(entries[j].mod) })
	if len(entries) > phpRelayStartupWalkMax {
		entries = entries[:phpRelayStartupWalkMax]
	}
	// Replay chronologically so bounded per-script/per-account rings retain the
	// newest events after their own caps are applied.
	sort.Slice(entries, func(i, j int) bool { return entries[i].mod.Before(entries[j].mod) })
	for _, e := range entries {
		p.onFileAt(e.path, e.mod)
	}

	p.SetRebuilding(false)

	// Re-evaluation pass.
	for k := range p.eng.scripts.Snapshot() {
		// We don't have per-script source IP in the snapshot; pass empty
		// sourceIP. Path 4 (HTTP-IP fanout) is keyed off perIPWindow which
		// was already populated in OnFile, so an empty SourceIP here just
		// means the per-script Path 4 finding doesn't carry an IP -- the
		// window itself still triggers correctly via direct OnFile calls
		// during normal operation.
		for _, f := range p.eng.evaluateOwner(k, "", now) {
			p.alerter(f)
		}
	}
}

// spoolSupervisor wraps a goroutine that may panic. After maxRestarts
// consecutive panics, it stops trying and invokes OnFailed (used to emit
// a Critical finding email_php_relay_watcher_failed).
type spoolSupervisor struct {
	fn          func(ctx context.Context)
	maxRestarts int
	OnFailed    func()
}

//nolint:unused // consumed by daemon wiring (Task O2)
func newSpoolSupervisor(fn func(ctx context.Context), maxRestarts int) *spoolSupervisor {
	return &spoolSupervisor{fn: fn, maxRestarts: maxRestarts, OnFailed: func() {}}
}

func (s *spoolSupervisor) Run(ctx context.Context) {
	backoff := 100 * time.Millisecond
	for attempt := 0; attempt <= s.maxRestarts; attempt++ {
		select {
		case <-ctx.Done():
			return
		default:
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					_ = r // Panic recovered; loop will sleep + retry.
				}
			}()
			s.fn(ctx)
		}()
		if ctx.Err() != nil {
			return
		}
		if attempt == s.maxRestarts {
			s.OnFailed()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 5*time.Second {
			backoff *= 2
		}
	}
}
