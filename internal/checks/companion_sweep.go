package checks

import (
	"bytes"
	"container/heap"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/contenttype"
	"github.com/pidginhost/csm/internal/phptaint"
)

// companionPlantWindow is how far another file's change time may lie from the
// detected file's and still count as planted in the same session. A dropper or
// a scripted upload writes a whole kit within seconds; a person driving a
// webshell's file manager uploads a handful of files within a few minutes. Ten
// minutes either side covers both with margin and stays short enough that
// unrelated writes to the directory, hours or days apart, fall outside it.
// Change time is used because an unprivileged writer cannot set it; kits
// backdate modification times.
const companionPlantWindow = 10 * time.Minute

// companionClaimTTL is how long a swept plant window stays claimed. A finding
// that persists is alerted again after a day, and the sweep repeats with it.
const companionClaimTTL = 24 * time.Hour

// companionSampleLimit bounds how many files one report names. The report
// always states the full count.
const companionSampleLimit = 25

// companionBackdateGap is how much older than its change time a modification
// time must be before the report marks it. Unpacking an archive keeps old
// modification times too, so the mark is a hint, not proof.
const companionBackdateGap = 24 * time.Hour

// companionReadDirBatch is how many entries one directory read returns, so a
// huge directory is streamed rather than held in memory.
const companionReadDirBatch = 512

// companionSweepTriggers are the findings that prove one file malicious by its
// content, a scanner rule or a known backdoor name. Only a Critical one starts
// a sweep. Findings that rest on location alone are left out: their file may
// be legitimate, and so would its neighbours be.
var companionSweepTriggers = map[string]bool{
	"backdoor_binary":           true,
	"cgi_backdoor_realtime":     true,
	"js_keylogger_dataflow":     true,
	"new_webshell_file":         true,
	"obfuscated_php":            true,
	"obfuscated_php_realtime":   true,
	"php_dropper_realtime":      true,
	"php_in_image_realtime":     true,
	"php_in_uploads_realtime":   true,
	"php_remote_taint":          true,
	"signature_match_realtime":  true,
	"suspicious_php_content":    true,
	"webshell":                  true,
	"webshell_content_realtime": true,
	"webshell_realtime":         true,
	"yara_match_realtime":       true,
	"yara_match_scheduled":      true,
}

// companionSweeps is the daemon's queue. Detections and quarantines feed it;
// RunCompanionSweeps drains it.
var companionSweeps = newCompanionSweepQueue()

// QueueCompanionSweeps queues a sweep for every confirmed malicious file in
// findings that is still present. A file already moved to quarantine was
// queued by the quarantine itself, with the stat taken before the move.
func QueueCompanionSweeps(findings []alert.Finding) {
	companionSweeps.observe(findings, time.Now())
}

// RunCompanionSweeps sweeps queued directories until ctx ends, one at a time,
// and hands each result to emit.
func RunCompanionSweeps(ctx context.Context, cfg func() *config.Config, emit func([]alert.Finding)) {
	companionSweeps.run(ctx, cfg, emit)
}

// companionSweepFindings sweeps at once for every confirmed detection in
// findings, for a scan that returns a report instead of alerting.
func companionSweepFindings(ctx context.Context, cfg *config.Config, findings []alert.Finding) []alert.Finding {
	q := newCompanionSweepQueue()
	now := time.Now()
	for i := range findings {
		if ctx.Err() != nil {
			return nil
		}
		q.observe(findings[i:i+1], now)
	}
	var out []alert.Finding
	for _, a := range q.pending {
		if ctx.Err() != nil {
			break
		}
		out = append(out, sweepCompanions(ctx, cfg, *a)...)
	}
	return out
}

// companionAnchor is one detected file and the plant window around it.
type companionAnchor struct {
	path    string
	info    os.FileInfo
	changed time.Time
	due     time.Time
	// detected holds other detections in the same window; they have their own
	// findings and are not reported again.
	detected   map[[2]uint64]companionDetection
	detectedMu *sync.Mutex
	claim      *companionClaim
}

type companionDetection struct {
	info os.FileInfo
	at   time.Time
}

func newCompanionAnchor(path string, info os.FileInfo, now time.Time) (companionAnchor, bool) {
	changed, ok := changeTimeOf(info)
	if !ok || !filepath.IsAbs(path) || InJailMount(path) || !info.Mode().IsRegular() {
		return companionAnchor{}, false
	}
	// A file caught as it is written may be the first of its kit to land, so
	// its sweep waits for the window to close. A change time in the future
	// (clock step) cannot postpone it past one window from now.
	due := changed.Add(companionPlantWindow)
	if limit := now.Add(companionPlantWindow); due.After(limit) {
		due = limit
	}
	a := companionAnchor{path: filepath.Clean(path), info: info, changed: changed, due: due,
		detected: make(map[[2]uint64]companionDetection), detectedMu: new(sync.Mutex)}
	a.rememberAt(info, now)
	return a, true
}

func (a companionAnchor) isDetected(info os.FileInfo) bool {
	id, ok := selfWriteIdentityFromFileInfo(info)
	if !ok {
		return false
	}
	a.detectedMu.Lock()
	defer a.detectedMu.Unlock()
	return sameDetectedFile(a.info, info) || sameDetectedFile(a.detected[[2]uint64{id.Device, id.Inode}].info, info)
}

func (a companionAnchor) rememberAt(info os.FileInfo, now time.Time) {
	id, ok := selfWriteIdentityFromFileInfo(info)
	if !ok {
		return
	}
	a.detectedMu.Lock()
	defer a.detectedMu.Unlock()
	a.detected[[2]uint64{id.Device, id.Inode}] = companionDetection{info: info, at: now}
}

// sameDetectedFile also compares size and modification time: the detected file
// may be gone, and a new file can reuse its inode number.
func sameDetectedFile(a, b os.FileInfo) bool {
	if !sameFileIdentity(a, b) || !sameContentShape(a, b) || a.Mode() != b.Mode() || !sameFileOwner(a, b) {
		return false
	}
	ac, aok := changeTimeOf(a)
	bc, bok := changeTimeOf(b)
	return aok && bok && ac.Equal(bc)
}

type companionClaim struct {
	changed time.Time
	at      time.Time
	// pending is the queued sweep for this window, nil once it has started.
	pending *companionAnchor
	anchor  companionAnchor
}

type companionDirectoryKey struct {
	dir string
	uid uint32
}

// companionSweepQueue holds sweeps until their window closes and claims each
// plant window of a directory once, so the other members of a kit, repeated
// alerts and the quarantine of a detected file do not sweep it again.
type companionSweepQueue struct {
	mu      sync.Mutex
	pending companionHeap
	claims  map[companionDirectoryKey][]*companionClaim
	pruned  time.Time
	wake    chan struct{}
	closed  bool
}

func newCompanionSweepQueue() *companionSweepQueue {
	return &companionSweepQueue{claims: map[companionDirectoryKey][]*companionClaim{}, wake: make(chan struct{}, 1)}
}

func (q *companionSweepQueue) observe(findings []alert.Finding, now time.Time) {
	for _, f := range findings {
		if f.Severity != alert.Critical || !companionSweepTriggers[f.Check] || f.FilePath == "" {
			continue
		}
		info, err := osFS.Lstat(f.FilePath)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		q.add(f.FilePath, info, now)
	}
}

// add queues a sweep for path unless its directory already has one claimed
// for an overlapping window. It reports whether a sweep was queued.
func (q *companionSweepQueue) add(path string, info os.FileInfo, now time.Time) bool {
	a, ok := newCompanionAnchor(path, info, now)
	if !ok {
		return false
	}
	dir := companionDirectoryKey{dir: filepath.Dir(a.path), uid: info.Sys().(*syscall.Stat_t).Uid}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return false
	}
	q.pruneLocked(now)
	claims := q.claims[dir]
	live := claims[:0]
	claimed := false
	for _, c := range claims {
		if c.pending == nil && now.Sub(c.at) > companionClaimTTL {
			continue
		}
		live = append(live, c)
		if c.anchor.isDetected(info) {
			claimed = true
		}
		if gap := a.changed.Sub(c.changed); !claimed && gap <= companionPlantWindow && gap >= -companionPlantWindow {
			claimed = true
			c.anchor.rememberAt(info, now)
		}
	}
	clear(claims[len(live):])
	if claimed {
		q.claims[dir] = live
		return false
	}
	if len(live) > 0 {
		// Overlapping windows share exact file versions. A result emitted by
		// one sweep must neither be emitted again nor enqueue another sweep.
		a.detected, a.detectedMu = live[0].anchor.detected, live[0].anchor.detectedMu
		a.rememberAt(info, now)
	}
	queued := &a
	queued.claim = &companionClaim{changed: a.changed, at: now, pending: queued, anchor: a}
	q.claims[dir] = append(live, queued.claim)
	heap.Push(&q.pending, queued)
	select {
	case q.wake <- struct{}{}:
	default:
	}
	return true
}

// next returns the earliest sweep that is due. Otherwise it returns how long
// until one is, or zero when nothing is queued.
func (q *companionSweepQueue) next(now time.Time) (companionAnchor, time.Duration, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.pruneLocked(now)
	if len(q.pending) == 0 {
		return companionAnchor{}, 0, false
	}
	top := q.pending[0]
	if top.due.After(now) {
		return companionAnchor{}, top.due.Sub(now), false
	}
	heap.Pop(&q.pending)
	top.claim.pending = nil
	top.claim.at = now
	return *top, 0, true
}

// pruneLocked drops expired claims of directories that saw no new detection.
// It runs at most once per window so a burst of detections stays linear.
func (q *companionSweepQueue) pruneLocked(now time.Time) {
	if now.Sub(q.pruned) < companionPlantWindow {
		return
	}
	q.pruned = now
	prunedDetections := make(map[*sync.Mutex]bool)
	for dir, claims := range q.claims {
		live := claims[:0]
		for _, c := range claims {
			if !prunedDetections[c.anchor.detectedMu] {
				prunedDetections[c.anchor.detectedMu] = true
				c.anchor.detectedMu.Lock()
				for key, detection := range c.anchor.detected {
					if now.Sub(detection.at) > companionClaimTTL {
						delete(c.anchor.detected, key)
					}
				}
				c.anchor.detectedMu.Unlock()
			}
			if c.pending != nil || now.Sub(c.at) <= companionClaimTTL {
				live = append(live, c)
			}
		}
		clear(claims[len(live):])
		if len(live) == 0 {
			delete(q.claims, dir)
		} else {
			q.claims[dir] = live
		}
	}
}

func (q *companionSweepQueue) run(ctx context.Context, cfg func() *config.Config, emit func([]alert.Finding)) {
	defer func() {
		q.mu.Lock()
		defer q.mu.Unlock()
		q.closed = true
		q.pending = nil
		clear(q.claims)
	}()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for ctx.Err() == nil {
		a, wait, ok := q.next(time.Now())
		if ok {
			sweepCompanionsTo(ctx, cfg(), a, emit)
			continue
		}
		if wait <= 0 || wait > companionPlantWindow {
			wait = companionPlantWindow
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
		case <-q.wake:
		case <-timer.C:
		}
	}
}

type companionHeap []*companionAnchor

func (h companionHeap) Len() int           { return len(h) }
func (h companionHeap) Less(i, j int) bool { return h[i].due.Before(h[j].due) }
func (h companionHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *companionHeap) Push(x any)        { *h = append(*h, x.(*companionAnchor)) }
func (h *companionHeap) Pop() any {
	old := *h
	last := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	return last
}

// plantedFile is one unmatched file of a plant window.
type plantedFile struct {
	name     string
	kind     string
	note     string
	size     int64
	changed  time.Time
	modified time.Time
	taint    phpTaintCounts
}

// sweepCompanions examines the detected file's own directory, without
// descending. The first pass only stats entries: the content scan is bounded
// to files written in the plant window, which an attacker had to write and the
// normal scans read anyway, plus the directory's .htaccess. Matches are
// ordinary findings; files that match nothing but are of a kind a kit carries
// are named together in one report. Nothing is quarantined here.
func sweepCompanions(ctx context.Context, cfg *config.Config, a companionAnchor) []alert.Finding {
	var findings []alert.Finding
	sweepCompanionsTo(ctx, cfg, a, func(batch []alert.Finding) { findings = append(findings, batch...) })
	return findings
}

func sweepCompanionsTo(parent context.Context, cfg *config.Config, a companionAnchor, emit func([]alert.Finding)) {
	if parent.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(parent, timeoutFor("malware_companion_files"))
	defer cancel()
	dir := filepath.Dir(a.path)
	defer func() {
		if ctx.Err() == context.DeadlineExceeded && parent.Err() == nil {
			emit([]alert.Finding{{Severity: alert.Warning, Check: "check_timeout", FilePath: dir,
				Message: "Companion scan did not finish: " + dir, Timestamp: time.Now()}})
		}
	}()
	slot := scanBudgetFrom(ctx).acquire(ctx)
	if slot == nil {
		return
	}
	defer func() { slot.release() }()

	dirInfo, err := osFS.Lstat(dir)
	if err != nil || !dirInfo.IsDir() {
		return
	}
	d, err := openTenantDirectory(dir)
	if err != nil {
		return
	}
	defer func() { _ = d.Close() }()
	if opened, statErr := d.Stat(); statErr != nil || !opened.IsDir() || !sameFileIdentity(dirInfo, opened) {
		return
	}

	from, to := a.changed.Add(-companionPlantWindow), a.changed.Add(companionPlantWindow)
	maxBytes := FullScanMaxFileBytes(cfg)
	if limit := scanMaxFileBytes(ctx); limit > 0 {
		maxBytes = limit
	}
	respectIgnores := scanRespectsIgnores(ctx, cfg)
	var findings []alert.Finding
	var planted []plantedFile
	total := 0
	failed := 0
	failureExample := ""
	var taint phpTaintCounts
	defer func() {
		if taint != (phpTaintCounts{}) {
			fmt.Fprintf(os.Stderr, "php taint companion sweep: unresolved=%d unchecked=%d\n", taint.unresolved, taint.unchecked)
		}
	}()
	flush := func() {
		// Alert delivery can wait on a busy dispatcher. It must not retain a
		// scan slot or all matches from a tenant's directory while waiting.
		slot.release()
		slot = nil
		if len(findings) > 0 && parent.Err() == nil {
			now := time.Now()
			for i := range findings {
				if findings[i].Timestamp.IsZero() {
					findings[i].Timestamp = now
				}
			}
			emit(findings)
		}
		findings = nil
	}
	defer flush()
	defer func() {
		if failed > 0 {
			findings = append(findings, alert.Finding{Severity: alert.Warning, Check: "malware_companion_scan_incomplete", FilePath: dir,
				Message: "Companion content scan incomplete: " + dir,
				Details: fmt.Sprintf("Could not fully scan %d file(s). Example: %s", failed, failureExample)})
		}
	}()
	for {
		if ctx.Err() != nil {
			return
		}
		if slot == nil {
			slot = scanBudgetFrom(ctx).acquire(ctx)
			if slot == nil {
				return
			}
		}
		entries, readErr := d.ReadDir(companionReadDirBatch)
		for _, entry := range entries {
			if ctx.Err() != nil {
				return
			}
			if !entry.Type().IsRegular() {
				continue
			}
			path := filepath.Join(dir, entry.Name())
			if respectIgnores && PathMatchesIgnore(path, cfg.Suppressions.IgnorePaths) {
				continue
			}
			info, err := osFS.Lstat(path)
			// An unprivileged writer can only create files it owns, so a file
			// of another owner cannot be part of the same drop.
			if err != nil || !info.Mode().IsRegular() || !sameFileOwner(info, a.info) || a.isDetected(info) {
				continue
			}
			changed, _ := changeTimeOf(info)
			inWindow := !changed.Before(from) && !changed.After(to)
			if !inWindow && entry.Name() != ".htaccess" {
				continue
			}
			matches, file := scanCompanionFile(ctx, cfg, d, path, info, maxBytes)
			findings = append(findings, matches...)
			taint.unresolved += file.taint.unresolved
			taint.unchecked += file.taint.unchecked
			if file.note != "" {
				failed++
				if failureExample == "" {
					failureExample = strconv.QuoteToASCII(path) + ": " + file.note
				}
			}
			if len(matches) > 0 {
				a.rememberAt(info, time.Now())
			}
			matched := false
			for _, f := range matches {
				if f.Check != "php_taint_scan_incomplete" {
					matched = true
				}
			}
			if inWindow && !matched && file.kind != "" {
				total++
				if len(planted) < companionSampleLimit {
					planted = append(planted, file)
				}
			}
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				findings = append(findings, alert.Finding{Severity: alert.Warning, Check: "malware_companion_scan_incomplete", FilePath: dir,
					Message: "Companion scan could not finish reading directory: " + dir, Details: readErr.Error()})
			}
			break
		}
		flush()
	}
	if total > 0 && ctx.Err() == nil {
		findings = append(findings, plantedFilesFinding(a, planted, total))
	}
}

// scanCompanionFile runs the content engines over one file regardless of any
// scan cache or modification-time skip.
func scanCompanionFile(ctx context.Context, cfg *config.Config, dir *tenantDirectory, path string, info os.FileInfo, maxBytes int64) ([]alert.Finding, plantedFile) {
	name := filepath.Base(path)
	changed, _ := changeTimeOf(info)
	file := plantedFile{name: name, size: info.Size(), changed: changed, modified: info.ModTime()}
	php := info.Size() <= phptaint.MaxSourceBytes && !phpTaintDeepConsumerDisabled(cfg) && phpTaintAnalyzerReady()
	// PHP has its own ceiling on scheduled sweeps. An explicit account
	// limit still bounds every consumer's read.
	readLimit := maxBytes
	if php && scanMaxFileBytes(ctx) == 0 {
		readLimit = max(readLimit, phptaint.MaxSourceBytes)
	}
	data, note := readCompanionFileFrom(ctx, dir, path, info, readLimit)
	file.kind = companionKind(name, info, data)
	if note != "" {
		file.note = note
		return nil, file
	}
	digest := sha256.Sum256(data)
	contentSHA256 := hex.EncodeToString(digest[:])

	var findings []alert.Finding
	scan := captureYARA(activeYARABackend, yaraDeepConsumerDisabled(cfg), min(maxBytes, FullScanMaxFileBytes(cfg)))
	scan.path, scan.data, scan.info = path, data, info
	phpOnly := info.Size() > maxBytes
	if phpOnly {
		file.note = "larger than the scan limit, only PHP taint checked"
	} else if !scan.disabled {
		switch {
		case scan.backend != nil && scan.backend.RuleCount() > 0:
			matches, err := scan.scan()
			if err != nil {
				file.note = "YARA could not scan it"
			}
			evidence := NewYARAEvidence(scan.backend)
			for _, m := range matches {
				f := scheduledYARAFinding(m, path, data, contentSHA256)
				BindYARAResponse(&f, info, data, m.RuleName, evidence)
				findings = append(findings, f)
			}
		case yaraAvailable():
			// YARA should have checked this file and could not: say so
			// rather than list it as if it had been scanned.
			file.note = "YARA could not scan it"
		}
	}
	if !phpOnly && contenttype.IsPHPSourceName(strings.ToLower(name)) && !runnerDisabled(cfg, "php_content") {
		if result := analyzePHPContentReaderAt(path, bytes.NewReader(data), int64(len(data))); result.severity >= 0 {
			finding := phpContentFinding(path, result, info, contentSHA256)
			finding.ScanFileIdentity = accountContentIdentity(ctx, info, contentSHA256)
			findings = append(findings, finding)
		}
	}
	if php {
		gaps := newPHPTaintGapCollector()
		findings = append(findings, analyzePHPTaintSnapshot(ctx, path, contentSHA256, data, gaps,
			func() phpTaintJudgment { return scan.judge(ctx) })...)
		findings = append(findings, gaps.findings()...)
		file.taint = gaps.phpTaintCounts
	}
	if !phpOnly && name == ".htaccess" && !runnerDisabled(cfg, "htaccess") {
		if len(data) > htaccessMaxFileBytes {
			file.note = "too large to audit"
		} else {
			audit, _ := auditHtaccessContent(ctx, path, data)
			findings = append(findings, audit...)
		}
	}
	return dropStockFindings(ctx, findings, 0), file
}

// readCompanionFile reads the file the stat pass selected, refusing a symlink,
// a special file or a different object swapped into its place.
func readCompanionFile(path string, info os.FileInfo, maxBytes int64) ([]byte, string) {
	dir, err := openTenantDirectory(filepath.Dir(path))
	if err != nil {
		return nil, "could not be opened"
	}
	defer func() { _ = dir.Close() }()
	return readCompanionFileFrom(context.Background(), dir, path, info, maxBytes)
}

// companionFileStat lets filesystem providers supply matching metadata for
// both the selection pass and the opened descriptor in tests.
var companionFileStat = (*os.File).Stat

func readCompanionFileFrom(ctx context.Context, dir *tenantDirectory, path string, info os.FileInfo, maxBytes int64) ([]byte, string) {
	f, err := dir.open(filepath.Base(path))
	if err != nil {
		return nil, "could not be opened"
	}
	defer func() { _ = f.Close() }()
	opened, err := companionFileStat(f)
	if err != nil || !opened.Mode().IsRegular() || !sameDetectedFile(info, opened) {
		return nil, "changed while it was read"
	}
	if opened.Size() > maxBytes {
		return nil, "larger than the scan limit, not scanned"
	}
	data, err := io.ReadAll(io.LimitReader(companionContextReader{ctx: ctx, reader: f}, opened.Size()+1))
	if err != nil || int64(len(data)) != opened.Size() {
		return nil, "could not be read whole"
	}
	after, err := companionFileStat(f)
	if err != nil || !sameDetectedFile(opened, after) {
		return nil, "changed while it was read"
	}
	return data, ""
}

type companionContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r companionContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

// companionKind names the kinds of file a kit carries. Anything else in the
// window, such as images or stylesheets, is not reported. Content decides
// where a name would mislead. A binary is named before PHP: droppers carry the
// PHP they write.
func companionKind(name string, info os.FileInfo, data []byte) string {
	lower := strings.ToLower(name)
	ext := filepath.Ext(lower)
	switch {
	case name == ".htaccess":
		return "htaccess"
	case bytes.HasPrefix(data, []byte("\x7fELF")):
		return "executable"
	case contenttype.IsPHPSourceName(lower) || contenttype.HasPHPOpenTag(data):
		return "php"
	case info.Mode().Perm()&0o111 != 0:
		return "executable"
	case contenttype.IsArchiveExt(ext) || contenttype.IsCompressedArchive(data):
		return "archive"
	case ext == "":
		return "no extension"
	}
	return ""
}

func plantedFilesFinding(a companionAnchor, planted []plantedFile, total int) alert.Finding {
	sort.Slice(planted, func(i, j int) bool { return planted[i].name < planted[j].name })
	var b strings.Builder
	fmt.Fprintf(&b, "Detected file: %s\n", a.path)
	fmt.Fprintf(&b, "Detected file changed: %s\n", a.changed.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "Window: %s either side\n", companionPlantWindow)
	fmt.Fprintf(&b, "Planted files: %d\n", total)
	for _, p := range planted {
		fmt.Fprintf(&b, "- %s: %s, %d bytes, changed %s, modified %s",
			strconv.QuoteToASCII(p.name), p.kind, p.size,
			p.changed.UTC().Format(time.RFC3339), p.modified.UTC().Format(time.RFC3339))
		if gap := p.changed.Sub(p.modified); gap > companionBackdateGap {
			fmt.Fprintf(&b, ", modified %d days before its change, possible backdating", int(gap/(24*time.Hour)))
		}
		if p.note != "" {
			fmt.Fprintf(&b, ", %s", p.note)
		}
		b.WriteString("\n")
	}
	if extra := total - len(planted); extra > 0 {
		fmt.Fprintf(&b, "... and %d more\n", extra)
	}
	b.WriteString("No scanner matched these files. Review them before removal; CSM never quarantines them automatically.")
	return alert.Finding{
		Severity: alert.High,
		Check:    "malware_companion_files",
		Message:  "Files planted alongside detected malware: " + a.path,
		Details:  b.String(),
		FilePath: filepath.Dir(a.path),
	}
}

// changeTimeOf returns the inode change time recorded in info.
func changeTimeOf(info os.FileInfo) (time.Time, bool) {
	id, ok := selfWriteIdentityFromFileInfo(info)
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(id.ChangeSec, id.ChangeNsec), true
}

func sameFileOwner(a, b os.FileInfo) bool {
	as, aok := a.Sys().(*syscall.Stat_t)
	bs, bok := b.Sys().(*syscall.Stat_t)
	return aok && bok && as.Uid == bs.Uid
}

// runnerDisabled reports whether the operator disabled a check runner, by its
// own name or one of its finding names.
func runnerDisabled(cfg *config.Config, runner string) bool {
	_, disabled := splitDisabledChecks(cfg, []namedCheck{{name: runner}})
	return len(disabled) > 0
}
