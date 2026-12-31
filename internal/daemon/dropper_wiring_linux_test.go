//go:build linux

package daemon

import (
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
)

// dropperWebrootFixture returns a writable document root outside the system
// temp prefixes. isInteresting treats /tmp, /dev/shm, and /var/tmp as always
// content-interesting, which would make handleEvent classify a fixture there as
// a content event rather than a dropper-only one -- unrelated to the path under
// test. Real web roots live under /home, never system temp, so root the fixture
// under the package working directory (writable in CI and container runs).
func dropperWebrootFixture(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(".", "dropper-webroot-")
	if err != nil {
		t.Fatalf("create webroot fixture: %v", err)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Fatalf("resolve webroot fixture: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(abs) })
	return abs
}

func newDropperWiringTestMonitor(docroot string, ttl time.Duration) *FileMonitor {
	fm := &FileMonitor{
		cfg:     &config.Config{},
		alertCh: make(chan alert.Finding, 8),
		stopCh:  make(chan struct{}),
	}
	fm.dropper = newDropperEngine(dropperEngineConfig{ttl: ttl, selfPID: 99999})
	fm.dropperQuarantines = newDropperQuarantineLedger(ttl + time.Minute)
	fm.dropperDocroots.Store(checks.NewDocrootIndex([]string{docroot}))
	return fm
}

func TestDropperObservePreservesFDOffsetAndRefreshesRewrite(t *testing.T) {
	docroot := t.TempDir()
	path := filepath.Join(docroot, ".temp.123.payload.php")
	content := []byte("<?php if (isset($_GET['x'])) { system($_GET['x']); }")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Seek(7, io.SeekStart); err != nil {
		t.Fatal(err)
	}

	fm := newDropperWiringTestMonitor(docroot, time.Minute)
	first := fm.observeDropperCandidate(fileEvent{
		path: path, fd: int(f.Fd()), pid: 4242, mask: FAN_CLOSE_WRITE,
	}, "pid=4242 cmd=php")
	if first == nil {
		t.Fatal("first close-write was not admitted")
	}
	closed := fm.observeDropperCandidate(fileEvent{
		path: path, fd: int(f.Fd()), pid: 4242, mask: FAN_CLOSE_WRITE,
	}, "pid=4242 cmd=php")
	if closed == nil {
		t.Fatal("second close-write did not refresh the tracked candidate")
	}
	if got, err := f.Seek(0, io.SeekCurrent); err != nil || got != 7 {
		t.Fatalf("event fd offset = %d, err=%v, want 7", got, err)
	}
	if closed.Digest != sha256.Sum256(content) || !closed.DigestKnown {
		t.Fatalf("close digest known=%v digest=%x, want full SHA-256", closed.DigestKnown, closed.Digest)
	}

	due := fm.dropper.tr.Due(time.Now().Add(2 * time.Minute))
	if len(due) != 1 {
		t.Fatalf("tracked candidates = %d, want one merged entry", len(due))
	}
	if due[0].Size != int64(len(content)) || !due[0].DigestKnown {
		t.Fatalf("merged candidate = %+v", due[0])
	}
}

func TestDropperDigestFromFDEmptyAndChunked(t *testing.T) {
	for _, content := range [][]byte{nil, make([]byte, 3*dropperDigestChunk+17)} {
		f, err := os.CreateTemp(t.TempDir(), "digest-")
		if err != nil {
			t.Fatal(err)
		}
		if len(content) > 0 {
			for i := range content {
				content[i] = byte(i % 251)
			}
			if _, err := f.Write(content); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.Seek(3, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		got, ok := digestFromFD(int(f.Fd()), int64(len(content)))
		if !ok || got != sha256.Sum256(content) {
			t.Errorf("digest len=%d known=%v got=%x", len(content), ok, got)
		}
		if offset, err := f.Seek(0, io.SeekCurrent); err != nil || offset != 3 {
			t.Errorf("digest changed fd offset to %d, err=%v", offset, err)
		}
		_ = f.Close()
	}
}

func TestDropperObserveSkipsDigestWithoutRenameShape(t *testing.T) {
	docroot := t.TempDir()
	path := filepath.Join(docroot, "payload.php")
	if err := os.WriteFile(path, []byte("<?php return true;"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	fm := newDropperWiringTestMonitor(docroot, time.Minute)
	c := fm.observeDropperCandidate(fileEvent{
		path: path, fd: int(f.Fd()), pid: 4242, mask: FAN_CLOSE_WRITE,
	}, "")
	if c == nil {
		t.Fatal("PHP candidate was not admitted")
	}
	if c.DigestKnown {
		t.Fatal("non-rename candidate paid for an unused full-file digest")
	}
}

func TestDropperHandleEventPreservesMaskForAtomicStage(t *testing.T) {
	docroot := t.TempDir()
	path := filepath.Join(docroot, ".temp.123.payload.php")
	if err := os.WriteFile(path, []byte("<?php return true;"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	dupFD, err := unix.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}

	fm := newDropperWiringTestMonitor(docroot, time.Minute)
	fm.analyzerCh = make(chan fileEvent, 1)
	fm.handleEvent(dupFD, 4242, FAN_CLOSE_WRITE)
	event := <-fm.analyzerCh
	defer func() { _ = unix.Close(event.fd) }()
	if event.mask != FAN_CLOSE_WRITE {
		t.Fatalf("queued mask = %#x, want CLOSE_WRITE", event.mask)
	}
	if event.dropperOnly {
		t.Fatal("atomic staging path must receive normal content checks")
	}
}

func TestDropperHandleEventKeepsAlreadyDeletedPHP(t *testing.T) {
	docroot := t.TempDir()
	path := filepath.Join(docroot, "short-lived.php")
	if err := os.WriteFile(path, []byte("<?php return true;"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	dupFD, err := unix.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	fm := newDropperWiringTestMonitor(docroot, time.Minute)
	fm.analyzerCh = make(chan fileEvent, 1)
	fm.handleEvent(dupFD, 4242, FAN_CLOSE_WRITE)
	event := <-fm.analyzerCh
	defer func() { _ = unix.Close(event.fd) }()
	if event.path != path {
		t.Fatalf("queued deleted path = %q, want %q", event.path, path)
	}
	if candidate := fm.observeDropperCandidate(event, ""); candidate == nil {
		t.Fatal("already-deleted PHP event was not admitted")
	}
}

func TestDropperHandleEventAdmitsArbitraryExecutableUnderDocroot(t *testing.T) {
	docroot := dropperWebrootFixture(t)
	path := filepath.Join(docroot, "worker.bin")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nid\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	dupFD, err := unix.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}

	fm := newDropperWiringTestMonitor(docroot, time.Minute)
	fm.analyzerCh = make(chan fileEvent, 1)
	fm.handleEvent(dupFD, 4242, FAN_CLOSE_WRITE)
	event := <-fm.analyzerCh
	defer func() { _ = unix.Close(event.fd) }()
	if !event.dropperOnly {
		t.Fatal("arbitrary executable should be queued only for dropper tracking")
	}
}

func TestDropperHandleEventAdmitsInheritedPHPHandler(t *testing.T) {
	for _, tc := range []struct {
		extension   string
		dropperOnly bool
	}{{".jpg", false}, {".custom", true}} {
		t.Run(tc.extension, func(t *testing.T) {
			docroot := dropperWebrootFixture(t)
			path := filepath.Join(docroot, "payload"+tc.extension)
			if err := os.WriteFile(filepath.Join(docroot, ".htaccess"),
				[]byte("AddHandler application/x-httpd-php "+tc.extension+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("<?php system($_GET['x']);"), 0o644); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			// A host-shared mount stamps birth with the host clock, which can
			// run ahead of this one, and a future birth is not fresh.
			if birth, ok := statxBirthFromFD(int(f.Fd())); ok {
				skew := time.Until(birth)
				if skew > 5*time.Second {
					t.Fatalf("file birth is %v ahead of the local clock", skew)
				}
				time.Sleep(skew)
			}
			dupFD, err := unix.Dup(int(f.Fd()))
			if err != nil {
				t.Fatal(err)
			}

			fm := newDropperWiringTestMonitor(docroot, time.Minute)
			fm.docRootPatterns = newWebRootSet([]string{docroot})
			fm.analyzerCh = make(chan fileEvent, 1)
			fm.handleEvent(dupFD, 4242, FAN_CLOSE_WRITE)
			event := <-fm.analyzerCh
			defer func() { _ = unix.Close(event.fd) }()
			if event.dropperOnly != tc.dropperOnly || !event.phpExecutable {
				t.Fatalf("handler-mapped event = %+v, want dropperOnly=%v and PHP tracking", event, tc.dropperOnly)
			}
			c := fm.observeDropperCandidate(event, "")
			if c == nil || !c.PHPExecutable {
				t.Fatalf("handler-mapped candidate = %+v", c)
			}
		})
	}
}

func TestDropperPHPHandlerCacheInvalidatesOnHtaccessEvent(t *testing.T) {
	docroot := t.TempDir()
	path := filepath.Join(docroot, "payload.jpg")
	if err := os.WriteFile(path, []byte("<?php return true;"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	fm := newDropperWiringTestMonitor(docroot, time.Minute)
	if interesting, _ := fm.dropperInterestingAt(fm.dropperDocroots.Load().Lookup(path), path, int(f.Fd())); interesting {
		t.Fatal("plain .jpg unexpectedly executable before handler mapping")
	}
	if err := os.WriteFile(filepath.Join(docroot, ".htaccess"),
		[]byte("AddHandler application/x-httpd-php .jpg\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fm.invalidateDropperPHPHandlerCache(filepath.Join(docroot, ".htaccess"))
	if interesting, phpExecutable := fm.dropperInterestingAt(fm.dropperDocroots.Load().Lookup(path), path, int(f.Fd())); !interesting || !phpExecutable {
		t.Fatalf("handler-mapped .jpg interesting=%v phpExecutable=%v", interesting, phpExecutable)
	}
	if err := os.Remove(filepath.Join(docroot, ".htaccess")); err != nil {
		t.Fatal(err)
	}
	fm.dropperHandlerMu.Lock()
	for key, entry := range fm.dropperHandlerCache {
		entry.loaded = time.Now().Add(-dropperPHPHandlerCacheTTL)
		fm.dropperHandlerCache[key] = entry
	}
	fm.dropperHandlerMu.Unlock()
	if interesting, _ := fm.dropperInterestingAt(fm.dropperDocroots.Load().Lookup(path), path, int(f.Fd())); interesting {
		t.Fatal("expired handler cache survived .htaccess removal")
	}
}

func TestDropperAtomicStageScansAndRetainsSuspiciousContentVerdict(t *testing.T) {
	docroot := t.TempDir()
	path := filepath.Join(docroot, ".temp.123.payload.php")
	content := []byte("<?php system($_GET['x']);")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	fm := newDropperWiringTestMonitor(docroot, time.Minute)
	alerts := make(chan alert.Finding, 8)
	fm.alertCh = alerts
	fm.analyzeFile(fileEvent{
		path: path, fd: int(f.Fd()), mask: FAN_CLOSE_WRITE,
	})
	due := fm.dropper.tr.Due(time.Now().Add(2 * time.Minute))
	if len(due) != 1 || !due[0].ContentSuspicious {
		t.Fatalf("tracked candidates = %+v, want suspicious atomic-stage content", due)
	}
	if got := len(alerts); got != 1 {
		t.Fatalf("staging content produced %d alerts, want one immediate alert", got)
	}
	finding := <-alerts
	if finding.Check != "webshell_content_realtime" || finding.Severity != alert.Critical || finding.FilePath != path {
		t.Fatalf("unexpected staging finding: %+v", finding)
	}
}

func TestDropperProbeDistinguishesENOENTFromENOTDIR(t *testing.T) {
	docroot := t.TempDir()
	prober := dropperFSProbe{}
	absent := prober.probe(dropperCandidate{
		Path: filepath.Join(docroot, "gone.php"), Docroot: docroot,
	})
	if !absent.Conclusive || absent.AtPath != nil {
		t.Fatalf("ENOENT probe = %+v, want conclusive absence", absent)
	}

	parentFile := filepath.Join(docroot, "not-a-directory")
	if err := os.WriteFile(parentFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	transient := prober.probe(dropperCandidate{
		Path: filepath.Join(parentFile, "child.php"), Docroot: docroot,
	})
	if transient.Conclusive {
		t.Fatalf("ENOTDIR probe = %+v, want inconclusive", transient)
	}
}

func TestDropperProbeUsesSingleFDSnapshotForSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "link")
	if err := os.WriteFile(target, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	state, err := statPathToFileState(link, true)
	if err != nil {
		t.Fatal(err)
	}
	if state.mode&unix.S_IFMT != unix.S_IFLNK {
		t.Fatalf("mode = %#o, want symlink", state.mode)
	}
	if state.file.DigestKnown {
		t.Fatal("O_PATH symlink snapshot must not claim a content digest")
	}
}

func TestDropperFindRenameTargetSelectsMatchingDestination(t *testing.T) {
	docroot := t.TempDir()
	source := filepath.Join(docroot, "wp-content", "upgrade", "stage", "sample", "x.php")
	pluginTarget := filepath.Join(docroot, "wp-content", "plugins", "sample", "x.php")
	themeTarget := filepath.Join(docroot, "wp-content", "themes", "sample", "x.php")
	for _, target := range []string{pluginTarget, themeTarget} {
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(pluginTarget, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	wantContent := []byte("<?php return 'matching theme';")
	if err := os.WriteFile(themeTarget, wantContent, 0o644); err != nil {
		t.Fatal(err)
	}
	c := dropperCandidate{
		Path: source, Docroot: docroot, Size: int64(len(wantContent)),
		Digest: sha256.Sum256(wantContent), DigestKnown: true,
	}
	target, _, ok, err := dropperFindRenameTarget(c)
	if err != nil || !ok || target != themeTarget {
		t.Fatalf("rename target = %q ok=%v err=%v, want %q", target, ok, err, themeTarget)
	}
}

func TestDropperProbeMatchesExactQuarantineRecord(t *testing.T) {
	docroot := t.TempDir()
	content := []byte("<?php system($_GET['x']);")
	original := filepath.Join(docroot, "gone.php")
	quarantine := filepath.Join(t.TempDir(), "quarantined")
	if err := os.WriteFile(quarantine, content, 0o600); err != nil {
		t.Fatal(err)
	}
	state, err := statPathToFileState(quarantine, false)
	if err != nil {
		t.Fatal(err)
	}
	ledger := newDropperQuarantineLedger(time.Minute)
	ledger.record(original, state.file, time.Now())
	c := dropperCandidate{
		Path: original, Docroot: docroot, Device: state.file.Device,
		Inode: state.file.Inode, Birth: state.file.Birth, BirthKnown: state.file.BirthKnown,
		Size: int64(len(content)), Digest: sha256.Sum256(content), DigestKnown: true,
	}
	replay := c
	replay.Inode++
	if ledger.matched(replay, time.Now()) {
		t.Fatal("identical content from a different inode consumed quarantine record")
	}
	probe := (dropperFSProbe{quarantines: ledger}).probe(c)
	if !probe.Conclusive || !probe.QuarantineMatched {
		t.Fatalf("quarantine probe = %+v, want exact match", probe)
	}
	if ledger.matched(c, time.Now()) {
		t.Fatal("quarantine record must be consumed after a match")
	}
}

func TestDropperQuarantineRejectsReusedInode(t *testing.T) {
	now := time.Now()
	state := dropperFileState{Device: 1, Inode: 2, Birth: now, BirthKnown: true}
	c := dropperCandidate{Path: "/payload.php", Device: 1, Inode: 2, Birth: now, BirthKnown: true}
	ledger := newDropperQuarantineLedger(time.Minute)
	ledger.record(c.Path, state, now)
	reused := c
	reused.Birth = now.Add(time.Second)
	if ledger.matched(reused, now) {
		t.Fatal("a different inode generation consumed the quarantine record")
	}
	reused.BirthKnown = false
	if ledger.matched(reused, now) {
		t.Fatal("an unknown inode generation consumed the quarantine record")
	}
	if !ledger.matched(c, now) || ledger.matched(c, now) {
		t.Fatal("original identity must consume the quarantine record exactly once")
	}
}

func TestDropperProbeMatchesQuarantineWithReplantedPath(t *testing.T) {
	docroot := t.TempDir()
	path := filepath.Join(docroot, "payload.php")
	body := []byte("<?php system($_POST['command']);")
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
	fd := openRawFd(t, path)
	fm := newDropperWiringTestMonitor(docroot, time.Minute)
	original := fm.observeDropperCandidate(fileEvent{
		path: path, fd: fd, pid: 4242, mask: FAN_CLOSE_WRITE,
	}, "")
	if original == nil {
		t.Fatal("original payload was not tracked")
	}
	original.ContentSuspicious = true
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	fm.recordDropperQuarantine(path, fd)
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
	replanted := fm.observeDropperCandidate(fileEvent{
		path: path, fd: openRawFd(t, path), pid: 4242, mask: FAN_CLOSE_WRITE,
	}, "")
	if replanted == nil || replanted.Inode == original.Inode {
		t.Fatal("replacement payload must be tracked as a new inode")
	}
	replanted.ContentSuspicious = true
	prober := fm.newDropperFSProbe()
	if probe := prober.probe(*replanted); probe.QuarantineMatched {
		t.Fatal("replacement consumed the original's quarantine record")
	}
	probe := prober.probe(*original)
	if !probe.QuarantineMatched || assessDropper(*original, probe) != dropperBenign {
		t.Fatalf("quarantined original with replacement = %+v, want benign quarantine match", probe)
	}
	if fm.dropperQuarantines.matched(*original, time.Now()) {
		t.Fatal("quarantine record was not consumed")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	probe = prober.probe(*replanted)
	if probe.QuarantineMatched || assessDropper(*replanted, probe) != dropperSuspect {
		t.Fatalf("self-deleted replacement = %+v, want suspect without quarantine match", probe)
	}
}

func TestDropperOverflowReportsOnlyNewLoss(t *testing.T) {
	fm := newDropperWiringTestMonitor(t.TempDir(), time.Minute)
	fm.dropper.tr.maxTracked = 0
	c := dropperCandidate{Path: "/x.php", Device: 1, Inode: 1}
	if fm.dropper.tr.Observe(c) {
		t.Fatal("zero-capacity tracker accepted candidate")
	}
	fm.reportDropperOverflow()
	fm.reportDropperOverflow()
	if got := len(fm.alertCh); got != 1 {
		t.Fatalf("alerts after one loss and two reports = %d, want 1", got)
	}
	c.Inode++
	fm.dropper.tr.Observe(c)
	fm.reportDropperOverflow()
	if got := len(fm.alertCh); got != 1 {
		t.Fatalf("rate-limited alerts = %d, want 1", got)
	}
	fm.lastDropperOverflowReport = time.Now().Add(-time.Minute)
	fm.reportDropperOverflow()
	if got := len(fm.alertCh); got != 2 {
		t.Fatalf("alerts after a new loss = %d, want 2", got)
	}
}

func TestDropperProbeLoopStopsAndBalancesWaitGroup(t *testing.T) {
	fm := newDropperWiringTestMonitor(t.TempDir(), time.Minute)
	fm.wg.Add(1)
	go fm.dropperProbeLoop()
	close(fm.stopCh)
	done := make(chan struct{})
	go func() {
		fm.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("dropper probe loop did not stop")
	}
}

// Inline quarantine copies the file out and unlinks the original. The probe
// that later finds the path empty must recognise CSM's own removal instead of
// reporting it as a self-deleting dropper.
func TestDropperProbeMatchesInlineQuarantine(t *testing.T) {
	for _, tc := range []struct {
		name         string
		body         string
		unidentified bool
		scan         func(fm *FileMonitor, fd int, path string, body []byte) bool
	}{
		{
			name: "signature rule",
			body: "<?php /* EVIL_MARKER_A " + strings.Repeat("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-", 32) + " */",
			scan: func(fm *FileMonitor, fd int, path string, body []byte) bool {
				return fm.runEventSignatureScan(fd, body, checks.RealtimeCodeHeadBytes, path, ".php", "").matched
			},
		},
		{
			name: "confirmed php execution",
			body: `<?php system($_POST['command']);`,
			scan: func(fm *FileMonitor, fd int, path string, _ []byte) bool {
				return fm.checkPHPContent(fd, path, "pid=1 cmd=php")
			},
		},
		{
			name:         "signature rule without event descriptor",
			body:         "<?php /* EVIL_MARKER_A " + strings.Repeat("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-", 32) + " */",
			unidentified: true,
			scan: func(fm *FileMonitor, _ int, path string, body []byte) bool {
				return fm.runSignatureScan(body, path, ".php", "")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useRealtimeRules(t, strings.NewReplacer("severity: high", "severity: critical", "category: obfuscation", "category: dropper").Replace(realtimeHighRule))
			root := t.TempDir()
			t.Cleanup(checks.SetQuarantineDirForTest(filepath.Join(root, "quarantine")))
			cfg := &config.Config{StatePath: root}
			cfg.AutoResponse.Enabled = true
			cfg.AutoResponse.QuarantineFiles = true
			cfg.AutoResponse.DryRun = new(false)
			docroot := dropperWebrootFixture(t)
			path := filepath.Join(docroot, "payload.php")
			if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			state, err := statPathToFileState(path, false)
			if err != nil {
				t.Fatal(err)
			}
			c := dropperCandidate{
				Path: path, Docroot: docroot, Device: state.file.Device, Inode: state.file.Inode,
				Birth: state.file.Birth, BirthKnown: state.file.BirthKnown, Size: state.file.Size,
			}
			fd := openRawFd(t, path)
			alerts := make(chan alert.Finding, 8)
			fm := newDropperWiringTestMonitor(docroot, time.Minute)
			fm.cfg, fm.alertCh = cfg, alerts

			if !tc.scan(fm, fd, path, []byte(tc.body)) {
				t.Fatal("payload was not detected")
			}
			if got := drainChecks(alerts); got["auto_response"] != alert.Critical {
				t.Fatalf("inline quarantine did not run: %v", got)
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("payload still at its path: %v", err)
			}
			if tc.unidentified {
				if fm.dropperQuarantines.count != 0 {
					t.Fatal("scan without an event descriptor recorded a quarantine identity")
				}
				return
			}
			replay := c
			replay.Inode++
			if (dropperFSProbe{quarantines: fm.dropperQuarantines}).probe(replay).QuarantineMatched {
				t.Fatal("another inode at the same path consumed the quarantine record")
			}
			if probe := (dropperFSProbe{quarantines: fm.dropperQuarantines}).probe(c); !probe.QuarantineMatched {
				t.Fatalf("probe = %+v, want CSM's quarantine recognised", probe)
			}
		})
	}
}
